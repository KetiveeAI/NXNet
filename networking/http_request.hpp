/**
 * @file http_request.hpp
 * @brief HTTP request representation
 */

#pragma once

#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include <cstdint>
#include <functional>

// <winnt.h> defines DELETE as an access-right constant, which collides with HttpMethod::DELETE
#if defined(_WIN32) && defined(DELETE)
#undef DELETE
#endif

namespace Zepra::Networking {

/**
 * @brief HTTP method
 */
enum class HttpMethod {
    GET,
    POST,
    PUT,
    DELETE,
    PATCH,
    HEAD,
    OPTIONS
};

/**
 * @brief How far the answer to a request is (HttpRequest::setBodyProgress)
 */
struct BodyProgress {
    uint64_t held = 0;        ///< body bytes in memory, as they came: content codings are the caller's to undo
    int64_t announced = -1;   ///< the Content-Length of the body, -1 when there is none
    int status = 0;           ///< 0 until the head of the response is there
    const std::vector<std::pair<std::string, std::string>>* headers = nullptr;   ///< in arrival order; null until then
};

/// False stops the transfer: its connection is closed, and the response has
/// the error NetErrorKind::Stopped, its status and headers, and no body
using BodyProgressCallback = std::function<bool(const BodyProgress&)>;

/**
 * @brief The head of an answer whose body is about to be read (HttpRequest::setBodySink)
 */
struct BodyHead {
    int status;
    const std::vector<std::pair<std::string, std::string>>& headers;   ///< in arrival order
    const std::string& url;   ///< of this hop
    int64_t length;           ///< the Content-Length of the body, -1 when there is none
};

/// Gets a body piece by piece, transfer framing removed, content codings not.
/// False stops the transfer, as BodyProgressCallback does.
using BodyReceiver = std::function<bool(const uint8_t* data, size_t size)>;

/// Who gets the body of this answer; an empty function: the response holds it, as usual
using BodySink = std::function<BodyReceiver(const BodyHead&)>;

/**
 * @brief HTTP Request
 */
class HttpRequest {
public:
    HttpRequest() = default;
    explicit HttpRequest(const std::string& url);
    HttpRequest(HttpMethod method, const std::string& url);
    
    // URL
    void setUrl(const std::string& url);
    const std::string& url() const { return url_; }
    
    // Method
    void setMethod(HttpMethod method) { method_ = method; }
    HttpMethod method() const { return method_; }
    std::string methodString() const;
    
    // Headers
    void setHeader(const std::string& name, const std::string& value);
    void addHeader(const std::string& name, const std::string& value);
    std::string header(const std::string& name) const;
    bool hasHeader(const std::string& name) const;
    const std::unordered_map<std::string, std::string>& headers() const { return headers_; }
    
    // Body
    void setBody(const std::string& body);
    void setBody(const std::vector<uint8_t>& body);
    const std::vector<uint8_t>& body() const { return body_; }
    std::string bodyString() const;
    
    // Content type
    void setContentType(const std::string& type);
    std::string contentType() const;
    
    // Timeout
    void setTimeout(int ms) { timeoutMs_ = ms; }
    int timeout() const { return timeoutMs_; }

    /// Asked on the thread of the request, for each hop of a redirect: when the
    /// head came, for everything read after it, at the end of the body, and every
    /// quarter of a second from the TLS handshake on, however little the server
    /// sends. Looking up the name and connecting are not interrupted.
    void setBodyProgress(BodyProgressCallback callback) { bodyProgress_ = std::move(callback); }
    const BodyProgressCallback& bodyProgress() const { return bodyProgress_; }

    /// For bodies too large to hold. Asked on the thread of the request, for each
    /// hop of a redirect that has a body. What a receiver takes is not in the
    /// response, nor in BodyProgress::held; see HttpResponse::bodyComplete().
    void setBodySink(BodySink sink) { bodySink_ = std::move(sink); }
    const BodySink& bodySink() const { return bodySink_; }
    
    // URL components
    std::string scheme() const;
    std::string host() const;
    int port() const;
    std::string path() const;
    std::string query() const;
    
    bool isSecure() const;

    // Host as it goes in the Host header (an IPv6 literal keeps its brackets)
    std::string hostHeader() const;

    // False (with a reason) if the URL or a header can't be sent as written: not
    // http(s), no host, a port outside 1..65535, a space or control character in the
    // request target, or a line break in a header (request splitting)
    bool validate(std::string& error) const;
    
private:
    std::string url_;
    HttpMethod method_ = HttpMethod::GET;
    std::unordered_map<std::string, std::string> headers_;
    std::vector<uint8_t> body_;
    int timeoutMs_ = 30000;
    BodyProgressCallback bodyProgress_;
    BodySink bodySink_;
};

} // namespace Zepra::Networking
