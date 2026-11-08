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
#include "content_decoding.hpp"
#include "ssl_context.hpp"
#include "cookie_manager.hpp"
#include "dns_resolver.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
static inline int closeSocket(int s) { return ::closesocket(static_cast<SOCKET>(s)); }
static inline int pollSockets(WSAPOLLFD* fds, ULONG n, int timeoutMs) { return ::WSAPoll(fds, n, timeoutMs); }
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
#endif

#include <sstream>
#include <chrono>
#include <thread>
#include <atomic>
#include <fstream>
#include <mutex>
#include <algorithm>
#include <iostream>
#include <cstring>
#include <cerrno>
#include <vector>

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

struct Connection {
    int socket = -1;
    std::unique_ptr<SSLContext::SSLSocket> sslSocket;
    std::string key;  // pool key: scheme, host, port, verification
    std::chrono::steady_clock::time_point lastUsed;
    bool reused = false;

    ~Connection() { close(); }

    // Waits up to timeoutMs for data; >0 bytes, 0 when the peer closed, -1 on error/timeout
    long read(char* buffer, size_t size, int timeoutMs) {
        auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
        for (;;) {
            // Bytes OpenSSL already decrypted are invisible to poll()
            if (!(sslSocket && sslSocket->pending() > 0)) {
                auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
                if (left.count() <= 0) return -1;
                struct pollfd pfd = {};
                pfd.fd = socket;
                pfd.events = POLLIN;
                if (pollSockets(&pfd, 1, static_cast<int>(left.count())) <= 0) return -1;
            }
            if (sslSocket) {
                int n = sslSocket->read(buffer, size);
                // Readable, but no response bytes yet (a TLS 1.3 session ticket):
                // keep waiting until the read timeout, the connection is open
                if (n == SSLContext::SSLSocket::WOULD_BLOCK) continue;
                return n;
            }
            long n = ::recv(socket, buffer, static_cast<int>(size), 0);
            return n < 0 ? -1 : n;
        }
    }

    bool writeAll(const char* data, size_t len) {
        while (len > 0) {
            long n = sslSocket ? sslSocket->write(data, len)
                               : ::send(socket, data, static_cast<int>(len), SEND_FLAGS);
            if (n <= 0) return false;
            data += n;
            len -= static_cast<size_t>(n);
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
static std::string resolveLocation(const HttpRequest& request, const std::string& location) {
    size_t colon = location.find("://");
    if (colon != std::string::npos && location.find_first_of("/?#") > colon) {
        return location;  // absolute
    }
    if (location.rfind("//", 0) == 0) return request.scheme() + ":" + location;
    std::string origin = originOf(request.url());
    if (!location.empty() && location[0] == '/') return origin + location;
    std::string path = request.path();
    return origin + path.substr(0, path.rfind('/') + 1) + location;
}

// =============================================================================
// Connecting (Happy Eyeballs, RFC 8305)
// =============================================================================

static void setNonBlocking(int sock, bool on) {
#ifdef _WIN32
    u_long mode = on ? 1 : 0;
    ioctlsocket(static_cast<SOCKET>(sock), FIONBIO, &mode);
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) fcntl(sock, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
#endif
}

static bool connectInProgress() {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
#else
    return errno == EINPROGRESS || errno == EINTR;
#endif
}

// A new socket for addr with the client's options, its connect() started without
// blocking; -1 if it failed at once
static int startConnect(const std::string& addr, int port, int ioTimeoutMs) {
    bool isIPv6 = addr.find(':') != std::string::npos;
    struct sockaddr_storage ss = {};
    socklen_t len = 0;
    if (isIPv6) {
        auto* a = reinterpret_cast<struct sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, addr.c_str(), &a->sin6_addr) != 1) return -1;
        len = sizeof(*a);
    } else {
        auto* a = reinterpret_cast<struct sockaddr_in*>(&ss);
        a->sin_family = AF_INET;
        a->sin_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, addr.c_str(), &a->sin_addr) != 1) return -1;
        len = sizeof(*a);
    }

    int sock = static_cast<int>(::socket(isIPv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0));
    if (sock < 0) return -1;

    // Blocking reads and writes after connect (TLS handshake, request) stop
    // after ioTimeoutMs instead of hanging on a silent server
#ifdef _WIN32
    // Winsock takes the timeout as a DWORD of milliseconds
    DWORD timeout = static_cast<DWORD>(ioTimeoutMs);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#else
    struct timeval timeout;
    timeout.tv_sec = ioTimeoutMs / 1000;
    timeout.tv_usec = (ioTimeoutMs % 1000) * 1000;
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

    setNonBlocking(sock, true);
    if (::connect(sock, reinterpret_cast<struct sockaddr*>(&ss), len) == 0 || connectInProgress()) {
        return sock;
    }
    closeSocket(sock);
    return -1;
}

// IPv6 and IPv4 addresses alternated, starting with the family the resolver
// put first (RFC 8305 section 4)
std::vector<std::string> interleaveAddressFamilies(const std::vector<std::string>& addresses) {
    std::vector<std::string> first, second;
    bool firstIsV6 = !addresses.empty() && addresses[0].find(':') != std::string::npos;
    for (const auto& a : addresses) {
        if (std::find(first.begin(), first.end(), a) != first.end() ||
            std::find(second.begin(), second.end(), a) != second.end()) continue;
        bool v6 = a.find(':') != std::string::npos;
        (v6 == firstIsV6 ? first : second).push_back(a);
    }
    std::vector<std::string> out;
    for (size_t i = 0; i < std::max(first.size(), second.size()); ++i) {
        if (i < first.size()) out.push_back(first[i]);
        if (i < second.size()) out.push_back(second[i]);
    }
    return out;
}

// Connects to the first address that answers. A new attempt starts every
// 250 ms (or as soon as one fails) while earlier ones keep going, so a dead
// IPv6 route or an unreachable address costs a quarter second instead of the
// whole connect timeout per address. Returns a blocking socket or -1.
static int connectToAny(const std::vector<std::string>& addresses, int port, int timeoutMs,
                        std::string& error) {
    constexpr int ATTEMPT_DELAY_MS = 250;
    if (timeoutMs <= 0) timeoutMs = 10000;
    std::vector<std::string> order = interleaveAddressFamilies(addresses);
    auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);

    std::vector<int> pending;
    size_t next = 0;
    int winner = -1;
    bool anyRefused = false;
    auto nextAttemptAt = Clock::now();

    while (winner < 0) {
        auto now = Clock::now();
        if (now >= deadline) break;
        // Start the next address when it's time, or right away if nothing is in flight
        if (next < order.size() && (now >= nextAttemptAt || pending.empty())) {
            int sock = startConnect(order[next++], port, timeoutMs);
            if (sock >= 0) pending.push_back(sock);
            else anyRefused = true;
            nextAttemptAt = Clock::now() + std::chrono::milliseconds(ATTEMPT_DELAY_MS);
            continue;
        }
        if (pending.empty()) break;  // every address failed

        auto until = next < order.size() ? std::min(nextAttemptAt, deadline) : deadline;
        int waitMs = static_cast<int>(std::max<long long>(0,
            std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count()));
        std::vector<struct pollfd> fds(pending.size());
        for (size_t i = 0; i < pending.size(); ++i) {
            fds[i] = {};
            fds[i].fd = pending[i];
            fds[i].events = POLLOUT;
        }
        int ready = pollSockets(fds.data(), fds.size(), waitMs);
        if (ready <= 0) continue;  // time for the next attempt, or the deadline

        std::vector<int> stillPending;
        for (size_t i = 0; i < fds.size(); ++i) {
            int sock = pending[i];
            if (winner >= 0 || fds[i].revents == 0) {
                if (winner >= 0) closeSocket(sock); else stillPending.push_back(sock);
                continue;
            }
            int soError = 0;
            socklen_t errLen = sizeof(soError);
            getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soError), &errLen);
            if (soError == 0 && (fds[i].revents & POLLOUT)) {
                winner = sock;
            } else {
                anyRefused = true;
                closeSocket(sock);
                nextAttemptAt = Clock::now();  // a failure starts the next address at once
            }
        }
        pending.swap(stillPending);
    }

    for (int sock : pending) closeSocket(sock);
    if (winner < 0) {
        error = Clock::now() >= deadline || !anyRefused ? "Connection timed out"
                                                        : "Connection failed to all resolved IPs";
        return -1;
    }
    setNonBlocking(winner, false);
    return winner;
}

// Downloads an intermediate certificate a server left out of its chain (the
// URL comes from the server's own certificate). One level only: a download
// that itself needs a missing intermediate is not completed.
static std::vector<uint8_t> fetchIssuerCertificate(const std::string& url) {
    static thread_local bool fetching = false;
    if (fetching) return {};
    fetching = true;
    HttpClientConfig config;
    config.connectTimeoutMs = 5000;
    config.readTimeoutMs = 5000;
    config.followRedirects = true;
    config.maxRedirects = 3;
    config.useCookies = false;
    config.verifySsl = true;
    HttpClient client(config);
    HttpRequest request(HttpMethod::GET, url);
    request.setHeader("Accept", "application/pkix-cert, application/pkcs7-mime, */*");
    HttpResponse response = client.send(request);
    fetching = false;
    if (response.hasError() || !response.isSuccess()) {
        std::cerr << "[HTTPClient] Could not fetch issuer certificate " << url << ": "
                  << (response.hasError() ? response.error() : std::to_string(response.statusCode())) << std::endl;
        return {};
    }
    return response.body();
}

// =============================================================================
// Internal Implementation
// =============================================================================

class HttpClientImpl {
public:
    HttpClientImpl(HttpClientConfig& config) : config_(config) {}

    HttpResponse send(const HttpRequest& request) {
        return sendFollowingRedirects(request, config_.maxRedirects);
    }

private:
    HttpResponse sendFollowingRedirects(const HttpRequest& request, int redirectsLeft) {
        HttpResponse response;
        auto startTime = std::chrono::steady_clock::now();

        exchange(request, response);

        // Handle cookies
        if (config_.useCookies && !response.hasError()) {
            for (const auto& setCookie : response.setCookieHeaders()) {
                getCookieManager().setCookie(setCookie, request.url());
            }
        }

        // Handle redirects
        if (config_.followRedirects && !response.hasError() && response.isRedirect() &&
            !response.location().empty() && redirectsLeft > 0) {
            std::string target = resolveLocation(request, response.location());
            int code = response.statusCode();
            HttpResponse final;
            if ((code == 307 || code == 308) && originOf(target) == originOf(request.url())) {
                // Same method and body; headers only stay within the same origin
                HttpRequest next = request;
                next.setUrl(target);
                final = sendFollowingRedirects(next, redirectsLeft - 1);
            } else {
                HttpRequest next(code == 307 || code == 308 ? request.method() : HttpMethod::GET, target);
                if (code == 307 || code == 308) next.setBody(request.body());
                final = sendFollowingRedirects(next, redirectsLeft - 1);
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
    void exchange(const HttpRequest& request, HttpResponse& response) {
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
        std::string requestBytes = buildRequest(request, host, port, secure, sentHeaders);
        response.setRequestHeaders(std::move(sentHeaders));
        bool headRequest = request.method() == HttpMethod::HEAD;
        int readTimeoutMs = config_.readTimeoutMs > 0 ? config_.readTimeoutMs : 30000;

        // A reused connection may have been closed by the server just as we sent;
        // if nothing came back, the request is retried once on a new connection
        for (int attempt = 0; attempt < 2; ++attempt) {
            HttpTimings timings;   // of this attempt only
            std::unique_ptr<Connection> conn;
            if (attempt == 0) conn = getConnectionPool().take(key);
            if (!conn) {
                std::string error;
                conn = openConnection(host, port, secure, error, timings);
                if (!conn) {
                    response.setTimings(timings);
                    response.setError(error);
                    return;
                }
                conn->key = key;
            }
            bool reused = conn->reused;

            auto sendStart = Clock::now();
            bool sent = conn->writeAll(requestBytes.data(), requestBytes.size());
            auto sendEnd = Clock::now();
            timings.sendMs = msBetween(sendStart, sendEnd);
            if (!sent) {
                if (reused) continue;
                std::cerr << "[HTTPClient] Send failed!" << std::endl;
                response.setError("Failed to send request");
                return;
            }

            HttpWireResponse wire;
            Connection* c = conn.get();
            Clock::time_point firstByte;
            bool gotByte = false;
            bool ok = readHttpResponse(
                [c, readTimeoutMs, &firstByte, &gotByte](char* buf, size_t len) {
                    long n = c->read(buf, len, readTimeoutMs);
                    if (n > 0 && !gotByte) { gotByte = true; firstByte = Clock::now(); }
                    return n;
                },
                headRequest, wire);
            auto readEnd = Clock::now();
            timings.waitMs = msBetween(sendEnd, gotByte ? firstByte : readEnd);
            timings.receiveMs = gotByte ? msBetween(firstByte, readEnd) : 0;
            response.setTimings(timings);
            if (!ok) {
                if (reused && wire.bytesReceived == 0) continue;
                response.setError("Invalid response: " + wire.error);
                return;
            }
            if (!wire.complete) {
                std::cerr << "[HTTPClient] Response body ended early (" << wire.body.size()
                          << " bytes): " << request.url() << std::endl;
            }

            if (const std::string* coding = wire.header("Content-Encoding")) {
                // Decoded like browsers do; a body that doesn't decode is kept as sent
                std::string decodeError;
                if (!decodeContentEncoding(*coding, wire.body, decodeError)) {
                    std::cerr << "[HTTPClient] Content-Encoding \"" << *coding << "\" not decoded ("
                              << decodeError << "): " << request.url() << std::endl;
                }
            }

            fillResponse(wire, response);
            response.setBytesReceived(wire.bytesReceived);
            response.setConnectionReused(reused);
            if (wire.keepAlive) getConnectionPool().put(std::move(conn));
            return;
        }
        response.setError("Connection closed by server");
    }

    // The request's bytes; `sent` gets its header lines in the order written
    std::string buildRequest(const HttpRequest& request, const std::string& host, int port, bool secure,
                             HttpHeaderList& sent) {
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
            reqStream << "Accept-Encoding: " << kAcceptEncoding << "\r\n";
        }
        if (!request.hasHeader("Connection")) {
            reqStream << "Connection: keep-alive\r\n";
        }

        // Add cookies
        if (config_.useCookies) {
            std::string cookies = getCookieManager().getCookiesForUrl(request.url(), secure);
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
                                               std::string& error, HttpTimings& timings) {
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
            return nullptr;
        }

        std::string connectError;
        int sock = connectToAny(dns.addresses, port, config_.connectTimeoutMs, connectError);
        timings.connectMs = msBetween(connectStart, Clock::now());
        if (sock < 0) {
            error = connectError;
            return nullptr;
        }

        auto conn = std::make_unique<Connection>();
        conn->socket = sock;

        // SSL handshake if HTTPS
        if (secure) {
            // Verification is set on this socket only, not on the shared context
            conn->sslSocket = getSSLContext().createSocket(sock, config_.verifySsl);
            if (!conn->sslSocket) {
                error = "Failed to create SSL socket";
                return nullptr;
            }

            if (config_.verifySsl) conn->sslSocket->setIssuerFetcher(&fetchIssuerCertificate);

            auto tlsStart = Clock::now();
            bool handshake = conn->sslSocket->connect(host, host + ":" + std::to_string(port));
            timings.tlsMs = msBetween(tlsStart, Clock::now());
            if (!handshake) {
                error = "SSL handshake failed";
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
