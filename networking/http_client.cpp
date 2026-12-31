// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file http_client.cpp
 * @brief HTTP client implementation with socket operations
 *
 * HTTP/1.1 over plain or TLS sockets. Each response is read exactly to the
 * end its headers announce (see http_response_reader.hpp), and connections
 * the server keeps open go back to a per-host pool for the next request.
 */

#include "http_client.hpp"
#include "http_response_reader.hpp"
#include "ssl_context.hpp"
#include "cookie_manager.hpp"
#include "dns_resolver.hpp"
#include "hsts_store.hpp"
#include "site.hpp"

#include <cerrno>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
static inline int closeSocket(int s) { return ::closesocket(static_cast<SOCKET>(s)); }
static inline int pollSockets(WSAPOLLFD* fds, ULONG n, int timeoutMs) { return ::WSAPoll(fds, n, timeoutMs); }
static inline bool dontBlock(int s) {
    u_long on = 1;
    return ::ioctlsocket(static_cast<SOCKET>(s), FIONBIO, &on) == 0;
}
static inline bool wouldBlock() { return ::WSAGetLastError() == WSAEWOULDBLOCK; }
static inline bool interrupted() { return ::WSAGetLastError() == WSAEINTR; }
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
static inline int closeSocket(int s) { return ::close(s); }
static inline int pollSockets(struct pollfd* fds, nfds_t n, int timeoutMs) { return ::poll(fds, n, timeoutMs); }
static inline bool dontBlock(int s) {
    const int flags = ::fcntl(s, F_GETFL, 0);
    return flags >= 0 && ::fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
static inline bool wouldBlock() { return errno == EAGAIN || errno == EWOULDBLOCK; }
static inline bool interrupted() { return errno == EINTR; }
#endif

#include <sstream>
#include <chrono>
#include <cmath>
#include <thread>
#include <atomic>
#include <fstream>
#include <mutex>
#include <algorithm>
#include <iostream>
#include <cstring>

namespace Zepra::Networking {

using Clock = std::chrono::steady_clock;

static double msBetween(Clock::time_point a, Clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
}

#ifdef MSG_NOSIGNAL
static constexpr int SEND_FLAGS = MSG_NOSIGNAL;
#else
static constexpr int SEND_FLAGS = 0;
#endif

// =============================================================================
// Connection
// =============================================================================

/// Whether a request is still wanted; asked now and then while it waits
using StillWanted = std::function<bool()>;
static constexpr int ASK_EVERY_MS = 250;

/// Waits until the socket can be read (or written); false on a timeout or an
/// error, or when the request is not wanted any more
static bool waitForSocket(int socket, bool forWrite, int timeoutMs, const StillWanted& stillWanted) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
        const int left = static_cast<int>(std::max(0.0, std::ceil(msBetween(Clock::now(), deadline))));
        struct pollfd pfd = {};
        pfd.fd = socket;
        pfd.events = forWrite ? POLLOUT : POLLIN;
        const int ready = pollSockets(&pfd, 1, stillWanted ? std::min(left, ASK_EVERY_MS) : left);
        if (ready > 0) return true;
        if (ready < 0 && !interrupted()) return false;
        if (stillWanted && !stillWanted()) return false;
        if (Clock::now() >= deadline) return false;
    }
}

/// Its socket does not block: each call waits for itself, so that a peer that
/// sends half a TLS record, or takes nothing, cannot hold the thread
struct Connection {
    int socket = -1;
    std::unique_ptr<SSLContext::SSLSocket> sslSocket;
    std::string key;  // pool key: scheme, host, port, verification
    std::chrono::steady_clock::time_point lastUsed;
    bool reused = false;

    ~Connection() { close(); }

    // Waits up to timeoutMs for the peer to send something; >0 bytes, 0 when the
    // peer closed, -1 on error/timeout or when not wanted any more
    long read(char* buffer, size_t size, int timeoutMs, const StillWanted& stillWanted) {
        using WaitsFor = SSLContext::SSLSocket::WaitsFor;
        for (;;) {
            bool forWrite = false;
            if (sslSocket) {
                const int n = sslSocket->read(buffer, size);
                if (n != 0 || sslSocket->waitsFor() == WaitsFor::Nothing) return n;
                forWrite = sslSocket->waitsFor() == WaitsFor::Write;
            } else {
                const long n = ::recv(socket, buffer, static_cast<int>(size), 0);
                if (n >= 0) return n;
                if (interrupted()) continue;
                if (!wouldBlock()) return -1;
            }
            if (!waitForSocket(socket, forWrite, timeoutMs, stillWanted)) return -1;
        }
    }

    bool writeAll(const char* data, size_t len, int timeoutMs, const StillWanted& stillWanted) {
        using WaitsFor = SSLContext::SSLSocket::WaitsFor;
        while (len > 0) {
            const long n = sslSocket ? sslSocket->write(data, len)
                                     : ::send(socket, data, static_cast<int>(len), SEND_FLAGS);
            if (n > 0) {
                data += n;
                len -= static_cast<size_t>(n);
                continue;
            }
            bool forWrite = true;
            if (sslSocket) {
                if (sslSocket->waitsFor() == WaitsFor::Nothing) return false;
                forWrite = sslSocket->waitsFor() == WaitsFor::Write;
            } else {
                if (interrupted()) continue;
                if (!wouldBlock()) return false;
            }
            if (!waitForSocket(socket, forWrite, timeoutMs, stillWanted)) return false;
        }
        return true;
    }

    // An idle connection is usable only if the server hasn't closed it or sent anything
    bool isIdleAndOpen() const {
        if (socket < 0) return false;
        if (sslSocket && sslSocket->pending() > 0) return false;
        struct pollfd pfd = {};
        pfd.fd = socket;
        pfd.events = POLLIN;
        int r = pollSockets(&pfd, 1, 0);
        return r == 0;  // readable here means EOF, an error, or stray bytes
    }

    void close() {
        if (sslSocket) {
            sslSocket->close();
            sslSocket.reset();
        }
        if (socket >= 0) {
            closeSocket(socket);
            socket = -1;
        }
    }
};

// =============================================================================
// Connection Pool (idle keep-alive connections, shared by all HttpClients)
// =============================================================================

class ConnectionPool {
public:
    static constexpr size_t MAX_IDLE = 16;
    static constexpr size_t MAX_IDLE_PER_HOST = 6;
    static constexpr int IDLE_TIMEOUT_SEC = 30;

    std::unique_ptr<Connection> take(const std::string& key) {
        std::lock_guard<std::mutex> lock(mutex_);
        evictExpired();
        // Most recently used first: least likely to have been closed by the server
        for (size_t i = idle_.size(); i-- > 0;) {
            if (idle_[i]->key != key) continue;
            std::unique_ptr<Connection> conn = std::move(idle_[i]);
            idle_.erase(idle_.begin() + static_cast<long>(i));
            if (conn->isIdleAndOpen()) {
                conn->reused = true;
                return conn;
            }
            // Server closed it; drop and keep looking
        }
        return nullptr;
    }

    void put(std::unique_ptr<Connection> conn) {
        std::lock_guard<std::mutex> lock(mutex_);
        evictExpired();
        conn->lastUsed = std::chrono::steady_clock::now();
        size_t sameHost = 0;
        for (const auto& c : idle_) {
            if (c->key == conn->key) sameHost++;
        }
        if (sameHost >= MAX_IDLE_PER_HOST) return;  // conn closes on destruction
        if (idle_.size() >= MAX_IDLE) idle_.erase(idle_.begin());  // oldest
        idle_.push_back(std::move(conn));
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        idle_.clear();
    }

private:
    void evictExpired() {
        auto now = std::chrono::steady_clock::now();
        idle_.erase(std::remove_if(idle_.begin(), idle_.end(),
            [&](const std::unique_ptr<Connection>& c) {
                return now - c->lastUsed > std::chrono::seconds(IDLE_TIMEOUT_SEC);
            }), idle_.end());
    }

    std::mutex mutex_;
    std::vector<std::unique_ptr<Connection>> idle_;
};

static ConnectionPool& getConnectionPool() {
    // Never destroyed: closing TLS connections during static teardown could run
    // after OpenSSL's own atexit cleanup
    static ConnectionPool* pool = new ConnectionPool();
    return *pool;
}

// =============================================================================
// Helpers
// =============================================================================

// "https://host:port" part of a URL
static std::string originOf(const std::string& url) {
    size_t schemeEnd = url.find("://");
    if (schemeEnd == std::string::npos) return url;
    size_t end = url.find_first_of("/?#", schemeEnd + 3);
    return end == std::string::npos ? url : url.substr(0, end);
}

// Resolves a Location header against the URL that was requested
static std::string resolveLocation(const HttpRequest& request, std::string location) {
    // In an http(s) URL "\\" is a "/" up to the query (URL Standard). Left as it is,
    // "https://bank.example\\@evil.example/" names one host to the cookie store and
    // another to the connection, which would hand bank.example's cookies to evil.example
    const std::string scheme = schemeOfUrl(location);
    const bool otherScheme = !scheme.empty() && location.compare(scheme.size(), 3, "://") == 0 &&
                             scheme != "http" && scheme != "https";
    if (!otherScheme) {
        const size_t pathEnd = std::min(location.find_first_of("?#"), location.size());
        std::replace(location.begin(), location.begin() + static_cast<std::ptrdiff_t>(pathEnd), '\\', '/');
    }
    size_t colon = location.find("://");
    if (colon != std::string::npos && location.find_first_of("/?#") > colon) {
        return location;  // absolute
    }
    if (location.rfind("//", 0) == 0) return request.scheme() + ":" + location;
    std::string origin = originOf(request.url());
    if (!location.empty() && location[0] == '/') return origin + location;
    std::string path = request.path();
    if (!location.empty() && location[0] == '?') return origin + path + location;   // the same page, another query
    return origin + path.substr(0, path.rfind('/') + 1) + location;
}

// =============================================================================
// Internal Implementation
// =============================================================================

class HttpClientImpl {
public:
    HttpClientImpl(HttpClientConfig& config) : config_(config) {}

    HttpResponse send(const HttpRequest& request) {
        return sendFollowingRedirects(request, config_.maxRedirects, config_.useCookies);
    }

private:
    // The configured context for this hop: a redirected POST may have become a GET
    CookieContext cookieContext(const HttpRequest& request) const {
        CookieContext context = config_.cookieContext;
        HttpMethod method = request.method();
        context.safeMethod = method == HttpMethod::GET || method == HttpMethod::HEAD || method == HttpMethod::OPTIONS;
        return context;
    }

    // `cookies`: send and store them on this hop (config_.useCookies, unless a redirect hook turned them off)
    HttpResponse sendFollowingRedirects(const HttpRequest& original, int redirectsLeft, bool cookies) {
        HttpResponse response;
        auto startTime = std::chrono::steady_clock::now();

        // A known HSTS host is only ever asked over https
        const HttpRequest* requestPtr = &original;
        HttpRequest upgraded;
        if (config_.useHsts) {
            std::string secureUrl = getHstsStore().upgradeUrl(original.url(), hstsNow());
            if (secureUrl != original.url()) {
                upgraded = original;
                upgraded.setUrl(secureUrl);
                requestPtr = &upgraded;
            }
        }
        const HttpRequest& request = *requestPtr;

        exchange(request, response, cookies);

        // Strict-Transport-Security counts only over https (RFC 6797 section 8.1)
        if (config_.useHsts && !response.hasError() && request.isSecure() &&
            response.hasHeader("Strict-Transport-Security")) {
            getHstsStore().noteHeader(request.host(), response.header("Strict-Transport-Security"), hstsNow());
        }

        // Handle cookies
        if (cookies && !response.hasError()) {
            for (const auto& setCookie : response.setCookieHeaders()) {
                getCookieManager().setCookie(setCookie, request.url(), cookieContext(request));
            }
        }

        // Handle redirects
        if (config_.followRedirects && !response.hasError() && response.isRedirect() &&
            !response.location().empty() && redirectsLeft > 0) {
            std::string target = resolveLocation(request, response.location());
            int code = response.statusCode();
            const bool keepMethod = code == 307 || code == 308;
            bool nextCookies = cookies;
            if (config_.onRedirect) {
                // The caller's policy for this hop: where it may go, with what
                RedirectHop hop;
                hop.fromUrl = request.url();
                hop.toUrl = target;
                hop.status = code;
                hop.method = keepMethod ? request.method() : HttpMethod::GET;
                hop.keepsHeaders = keepMethod && originOf(target) == originOf(request.url());
                hop.sendCookies = cookies;
                if (!config_.onRedirect(hop)) {
                    HttpResponse blocked;
                    blocked.setUrl(target);
                    blocked.setError(hop.blockReason.empty() ? "Redirect to " + target + " was blocked"
                                                             : hop.blockReason);
                    blocked.setTimingMs(msBetween(startTime, Clock::now()));
                    return blocked;
                }
                target = hop.toUrl;
                nextCookies = cookies && hop.sendCookies;
            }
            HttpResponse final;
            if (keepMethod && originOf(target) == originOf(request.url())) {
                // Same method and body; headers only stay within the same origin
                HttpRequest next = request;
                next.setUrl(target);
                final = sendFollowingRedirects(next, redirectsLeft - 1, nextCookies);
            } else {
                HttpRequest next(keepMethod ? request.method() : HttpMethod::GET, target);
                if (keepMethod) next.setBody(request.body());
                next.setBodyProgress(request.bodyProgress());
                next.setBodySink(request.bodySink());
                final = sendFollowingRedirects(next, redirectsLeft - 1, nextCookies);
            }
            // The timings describe the final hop; this hop counts as redirect time
            double total = msBetween(startTime, Clock::now());
            HttpTimings timings = final.timings();
            timings.redirectMs += std::max(0.0, total - final.timingMs());
            final.setTimings(timings);
            final.setTimingMs(total);
            return final;
        }

        response.setUrl(request.url());

        response.setTimingMs(msBetween(startTime, Clock::now()));

        return response;
    }

    // One request/response on a pooled or new connection
    void exchange(const HttpRequest& request, HttpResponse& response, bool cookies) {
        std::string invalid;
        if (!request.validate(invalid)) {
            response.setError(invalid);
            return;
        }
        std::string host = request.host();
        int port = request.port();
        bool secure = request.isSecure();
        std::string key = (secure ? "https://" : "http://") + host + ":" + std::to_string(port) +
                          (secure && !config_.verifySsl ? "#noverify" : "");
        HttpHeaderList sentHeaders;
        std::string requestBytes = buildRequest(request, host, port, secure, sentHeaders, cookies);
        response.setRequestHeaders(std::move(sentHeaders));
        bool headRequest = request.method() == HttpMethod::HEAD;
        int readTimeoutMs = config_.readTimeoutMs > 0 ? config_.readTimeoutMs : 30000;

        // The caller's say over the transfer; once it said no it is not asked again
        HttpWireResponse wire;
        BodyProgress progress;
        bool stopped = false;
        bool headCame = false;
        auto lastAsked = Clock::now();
        const auto ask = [&](size_t held) {
            if (stopped) return false;
            progress.held = held;
            progress.announced = wire.contentLength;
            progress.status = headCame ? wire.statusCode : 0;
            progress.headers = headCame ? &wire.headers : nullptr;
            lastAsked = Clock::now();
            stopped = !request.bodyProgress()(progress);
            return !stopped;
        };
        StillWanted stillWanted;
        std::function<bool(size_t)> bodyGrew;
        if (request.bodyProgress()) {
            stillWanted = [&] { return ask(static_cast<size_t>(progress.held)); };
            bodyGrew = [&](size_t held) {
                headCame = true;
                return ask(held);
            };
        }
        std::function<BodyReceiver()> bodySink;
        if (request.bodySink()) {
            bodySink = [&] {
                headCame = true;
                return request.bodySink()(BodyHead{wire.statusCode, wire.headers, request.url(), wire.contentLength});
            };
        }
        const auto stop = [&] {
            if (headCame) fillResponse(wire, response);
            response.setBody(std::vector<uint8_t>());
            response.setBytesReceived(wire.bytesReceived);
            response.setError("The transfer was stopped", NetErrorKind::Stopped);
        };

        // A reused connection may have been closed by the server just as we sent;
        // if nothing came back, the request is retried once on a new connection
        for (int attempt = 0; attempt < 2; ++attempt) {
            HttpTimings timings;   // of this attempt only
            std::unique_ptr<Connection> conn;
            if (attempt == 0) conn = getConnectionPool().take(key);
            if (!conn) {
                std::string error;
                NetErrorKind kind = NetErrorKind::Other;
                int certError = 0;
                conn = openConnection(host, port, secure, error, timings, kind, certError, stillWanted);
                if (stopped) return stop();
                if (!conn) {
                    response.setTimings(timings);
                    response.setError(error, kind);
                    response.setCertError(certError);
                    return;
                }
                conn->key = key;
            }
            bool reused = conn->reused;

            auto sendStart = Clock::now();
            bool sent = conn->writeAll(requestBytes.data(), requestBytes.size(), config_.connectTimeoutMs, stillWanted);
            auto sendEnd = Clock::now();
            timings.sendMs = msBetween(sendStart, sendEnd);
            if (!sent) {
                if (stopped) return stop();
                if (reused) continue;
                std::cerr << "[HTTPClient] Send failed!" << std::endl;
                response.setError("Failed to send request");
                return;
            }

            wire = HttpWireResponse{};
            Connection* c = conn.get();
            Clock::time_point firstByte;
            bool gotByte = false;
            bool ok = readHttpResponse(
                [&, c](char* buf, size_t len) -> long {
                    // (a server that never pauses is not waited for)
                    if (stillWanted && msBetween(lastAsked, Clock::now()) >= ASK_EVERY_MS && !stillWanted()) return -1;
                    long n = c->read(buf, len, readTimeoutMs, stillWanted);
                    if (n > 0 && !gotByte) { gotByte = true; firstByte = Clock::now(); }
                    return n;
                },
                headRequest, wire, bodyGrew, bodySink);
            auto readEnd = Clock::now();
            timings.waitMs = msBetween(sendEnd, gotByte ? firstByte : readEnd);
            timings.receiveMs = gotByte ? msBetween(firstByte, readEnd) : 0;
            response.setTimings(timings);
            if (stopped || wire.stopped) return stop();
            if (!ok) {
                if (reused && wire.bytesReceived == 0) continue;
                if (wire.bytesReceived == 0) {
                    response.setError("No response from the server", NetErrorKind::Timeout);
                } else {
                    response.setError("Invalid response: " + wire.error, NetErrorKind::Protocol);
                }
                return;
            }
            if (!wire.complete) {
                std::cerr << "[HTTPClient] Response body ended early (" << wire.bytesReceived
                          << " bytes received): " << request.url() << std::endl;
            }

            fillResponse(wire, response);
            response.setBytesReceived(wire.bytesReceived);
            response.setConnectionReused(reused);
            response.setBodyComplete(wire.complete);
            if (wire.keepAlive) getConnectionPool().put(std::move(conn));
            return;
        }
        response.setError("Connection closed by server");
    }

    // The request's bytes; `sent` gets its header lines in the order written
    std::string buildRequest(const HttpRequest& request, const std::string& host, int port, bool secure,
                             HttpHeaderList& sent, bool cookies) {
        std::ostringstream reqStream;
        std::string pathAndQuery = request.path();
        if (pathAndQuery.empty()) pathAndQuery = "/";  // Use / for empty path
        if (!request.query().empty()) {
            pathAndQuery += "?" + request.query();
        }

        reqStream << request.methodString() << " " << pathAndQuery << " HTTP/1.1\r\n";
        reqStream << "Host: " << request.hostHeader();
        if ((secure && port != 443) || (!secure && port != 80)) {
            reqStream << ":" << port;
        }
        reqStream << "\r\n";

        // Add headers
        for (const auto& [name, value] : request.headers()) {
            reqStream << name << ": " << value << "\r\n";
        }

        // Add default headers if not present
        if (!request.hasHeader("User-Agent")) {
            reqStream << "User-Agent: " << config_.userAgent << "\r\n";
        }
        if (!request.hasHeader("Accept")) {
            reqStream << "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n";
        }
        if (!request.hasHeader("Accept-Language")) {
            reqStream << "Accept-Language: en-US,en;q=0.5\r\n";
        }
        if (!request.hasHeader("Accept-Encoding")) {
            reqStream << "Accept-Encoding: identity\r\n";  // No compression for now
        }
        if (!request.hasHeader("Connection")) {
            reqStream << "Connection: keep-alive\r\n";
        }

        // Add cookies
        if (cookies) {
            std::string cookies = getCookieManager().getCookiesForUrl(request.url(), cookieContext(request));
            if (!cookies.empty()) {
                reqStream << "Cookie: " << cookies << "\r\n";
            }
        }

        // Add body
        if (!request.body().empty() && !request.hasHeader("Content-Length")) {
            reqStream << "Content-Length: " << request.body().size() << "\r\n";
        }

        reqStream << "\r\n";

        std::string bytes = reqStream.str();

        // Every "Name: value" line between the request line and the blank line
        size_t pos = bytes.find("\r\n") + 2;
        for (size_t end; (end = bytes.find("\r\n", pos)) != std::string::npos && end > pos; pos = end + 2) {
            size_t colon = bytes.find(':', pos);
            if (colon == std::string::npos || colon > end) continue;
            size_t value = bytes.find_first_not_of(' ', colon + 1);
            if (value == std::string::npos || value > end) value = end;
            sent.emplace_back(bytes.substr(pos, colon - pos), bytes.substr(value, end - value));
        }
        bytes.append(request.body().begin(), request.body().end());
        return bytes;
    }

    // A new connection; fills the DNS, connect and TLS phases of `timings`
    std::unique_ptr<Connection> openConnection(const std::string& host, int port, bool secure,
                                               std::string& error, HttpTimings& timings,
                                               NetErrorKind& kind, int& certError,
                                               const StillWanted& stillWanted) {
#if !defined(_WIN32) && !defined(SO_NOSIGPIPE)
        // TLS writes go through OpenSSL's write(), which MSG_NOSIGNAL can't reach:
        // a server closing a kept-alive connection must not kill the process
        static std::once_flag sigpipeOnce;
        std::call_once(sigpipeOnce, [] {
            struct sigaction current = {};
            if (sigaction(SIGPIPE, nullptr, &current) == 0 && current.sa_handler == SIG_DFL) {
                signal(SIGPIPE, SIG_IGN);
            }
        });
#endif

        // Resolve DNS
        auto dnsStart = Clock::now();
        DnsResult dns = getDnsResolver().resolve(host);
        auto connectStart = Clock::now();
        timings.dnsMs = msBetween(dnsStart, connectStart);
        if (!dns.success || dns.addresses.empty()) {
            error = "DNS resolution failed: " + dns.error;
            kind = NetErrorKind::Dns;
            return nullptr;
        }

        // Loop over addresses to connect robustly
        int sock = -1;
        bool connected = false;

        for (const auto& addrStr : dns.addresses) {
            bool isIPv6 = addrStr.find(':') != std::string::npos;
            sock = socket(isIPv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
            if (sock < 0) continue;

            // Set socket options
#ifdef _WIN32
            // Winsock takes the timeout as a DWORD of milliseconds
            DWORD timeout = static_cast<DWORD>(config_.connectTimeoutMs);
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#else
            struct timeval timeout;
            timeout.tv_sec = config_.connectTimeoutMs / 1000;
            timeout.tv_usec = (config_.connectTimeoutMs % 1000) * 1000;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#endif
#ifdef SO_NOSIGPIPE
            int noSigpipe = 1;
            setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigpipe, sizeof(noSigpipe));
#endif
            // Requests go out in one write; don't hold them back waiting for ACKs
            int noDelay = 1;
            setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay), sizeof(noDelay));

            // Connect
            if (isIPv6) {
                struct sockaddr_in6 errAddr;
                memset(&errAddr, 0, sizeof(errAddr));
                errAddr.sin6_family = AF_INET6;
                errAddr.sin6_port = htons(port);
                inet_pton(AF_INET6, addrStr.c_str(), &errAddr.sin6_addr);
                if (connect(sock, (struct sockaddr*)&errAddr, sizeof(errAddr)) == 0) {
                    connected = true; break;
                }
            } else {
                struct sockaddr_in errAddr;
                memset(&errAddr, 0, sizeof(errAddr));
                errAddr.sin_family = AF_INET;
                errAddr.sin_port = htons(port);
                inet_pton(AF_INET, addrStr.c_str(), &errAddr.sin_addr);
                if (connect(sock, (struct sockaddr*)&errAddr, sizeof(errAddr)) == 0) {
                    connected = true; break;
                }
            }
            closeSocket(sock);
            sock = -1;
        }

        timings.connectMs = msBetween(connectStart, Clock::now());
        if (!connected || sock < 0) {
            error = "Connection failed to all resolved IPs";
            kind = NetErrorKind::Connect;
            return nullptr;
        }

        auto conn = std::make_unique<Connection>();
        conn->socket = sock;
        if (!dontBlock(sock)) {
            error = "Failed to set up the connection";
            kind = NetErrorKind::Connect;
            return nullptr;
        }

        // SSL handshake if HTTPS
        if (secure) {
            // Verification is set on this socket only, not on the shared context
            conn->sslSocket = getSSLContext().createSocket(sock, config_.verifySsl);
            if (!conn->sslSocket) {
                error = "Failed to create SSL socket";
                return nullptr;
            }

            auto tlsStart = Clock::now();
            bool handshake = conn->sslSocket->connect(
                host, host + ":" + std::to_string(port),
                [&](bool forWrite) { return waitForSocket(sock, forWrite, config_.connectTimeoutMs, stillWanted); });
            timings.tlsMs = msBetween(tlsStart, Clock::now());
            if (!handshake) {
                CertVerifyResult cert = conn->sslSocket->getVerifyResult();
                if (config_.verifySsl && cert != CertVerifyResult::OK && cert != CertVerifyResult::UNKNOWN_ERROR) {
                    error = std::string("Certificate not accepted: ") + certVerifyResultText(cert);
                    kind = NetErrorKind::Certificate;
                    certError = static_cast<int>(cert);
                } else {
                    error = "SSL handshake failed";
                    kind = NetErrorKind::Tls;
                }
                return nullptr;
            }
        }

        return conn;
    }

    void fillResponse(HttpWireResponse& wire, HttpResponse& response) {
        response.setStatusCode(wire.statusCode);
        response.setStatusMessage(wire.statusMessage);

        for (const auto& [name, value] : wire.headers) {
            // Handle multiple Set-Cookie headers
            std::string nameLower = name;
            std::transform(nameLower.begin(), nameLower.end(),
                           nameLower.begin(), ::tolower);

            if (nameLower == "set-cookie" && response.hasHeader("Set-Cookie")) {
                std::string existing = response.header("Set-Cookie");
                response.setHeader(name, existing + "\n" + value);
            } else {
                response.setHeader(name, value);
            }
        }

        response.setHeaderList(std::move(wire.headers));
        response.setBody(std::move(wire.body));
    }

    HttpClientConfig& config_;
};

// =============================================================================
// HttpClient Implementation
// =============================================================================

HttpClient::HttpClient() : impl_(std::make_unique<HttpClientImpl>(config_)) {}

HttpClient::HttpClient(const HttpClientConfig& config)
    : config_(config), impl_(std::make_unique<HttpClientImpl>(config_)) {}

HttpClient::~HttpClient() = default;

HttpResponse HttpClient::send(const HttpRequest& request) {
    return impl_->send(request);
}

std::future<HttpResponse> HttpClient::sendAsync(const HttpRequest& request) {
    return std::async(std::launch::async, [this, request]() {
        return impl_->send(request);
    });
}

HttpResponse HttpClient::get(const std::string& url) {
    HttpRequest request(HttpMethod::GET, url);
    return send(request);
}

HttpResponse HttpClient::post(const std::string& url, const std::string& body,
                               const std::string& contentType) {
    HttpRequest request(HttpMethod::POST, url);
    request.setBody(body);
    request.setContentType(contentType);
    return send(request);
}

bool HttpClient::download(const std::string& url, const std::string& filePath,
                           ProgressCallback progress) {
    HttpRequest request(HttpMethod::GET, url);
    HttpResponse response = send(request);

    if (!response.isSuccess()) {
        return false;
    }

    std::ofstream file(filePath, std::ios::binary);
    if (!file.is_open()) {
        return false;
    }

    const auto& body = response.body();
    file.write(reinterpret_cast<const char*>(body.data()), body.size());

    if (progress) {
        progress(body.size(), body.size());
    }

    return true;
}

void HttpClient::cancelAll() {
    // TODO: Implement request cancellation
}

void HttpClient::closeIdleConnections() {
    getConnectionPool().clear();
}

} // namespace Zepra::Networking
