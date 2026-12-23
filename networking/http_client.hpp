/**
 * @file http_client.hpp
 * @brief HTTP/HTTPS client for network requests
 */

#pragma once

#include "http_request.hpp"
#include "http_response.hpp"
#include "ssl_context.hpp"
#include "cookie_manager.hpp"

#include <string>
#include <memory>
#include <functional>
#include <future>

namespace Zepra::Networking {

/**
 * @brief One redirect about to be followed (HttpClientConfig::onRedirect)
 */
struct RedirectHop {
    std::string fromUrl;          ///< the request that was redirected
    std::string toUrl;            ///< where it goes next, absolute; the hook may change it (an https upgrade)
    int status = 0;               ///< 301, 302, 303, 307 or 308
    HttpMethod method = HttpMethod::GET;   ///< of the next request (307/308 keep it, others become GET)
    bool keepsHeaders = false;    ///< the next request keeps the headers (307/308 within one origin)
    bool sendCookies = true;      ///< for this and later hops; the hook may turn them off
    std::string blockReason;      ///< with a false return: the response's error
};

/**
 * @brief HTTP Client configuration
 */
struct HttpClientConfig {
    int connectTimeoutMs = 30000;
    int readTimeoutMs = 60000;
    int maxRedirects = 10;
    bool followRedirects = true;
    bool verifySsl = true;
    bool useCookies = true;          ///< send and store cookies (credentials)
    CookieContext cookieContext;     ///< who asks; safeMethod follows the request's method
    bool useHsts = true;             ///< upgrade http to https for HSTS hosts, and learn new ones
    std::string userAgent = "Zepra/1.0";
    std::string proxyUrl;
    /// Asked before each redirect is followed (none: all are). False stops
    /// there: the response is an error (RedirectHop::blockReason), no status.
    std::function<bool(RedirectHop&)> onRedirect;
};

/**
 * @brief HTTP Client
 */
class HttpClient {
public:
    HttpClient();
    explicit HttpClient(const HttpClientConfig& config);
    ~HttpClient();
    
    /**
     * @brief Synchronous request
     */
    HttpResponse send(const HttpRequest& request);
    
    /**
     * @brief Asynchronous request
     */
    std::future<HttpResponse> sendAsync(const HttpRequest& request);
    
    /**
     * @brief GET request
     */
    HttpResponse get(const std::string& url);
    
    /**
     * @brief POST request
     */
    HttpResponse post(const std::string& url, const std::string& body,
                      const std::string& contentType = "application/x-www-form-urlencoded");
    
    /**
     * @brief Download to file
     */
    using ProgressCallback = std::function<void(size_t downloaded, size_t total)>;
    bool download(const std::string& url, const std::string& filePath,
                  ProgressCallback progress = nullptr);
    
    /**
     * @brief Cancel all pending requests
     */
    void cancelAll();

    /**
     * @brief Close the kept-alive connections waiting for reuse (all clients share them)
     */
    static void closeIdleConnections();
    
    /**
     * @brief Get/Set configuration
     */
    const HttpClientConfig& config() const { return config_; }
    void setConfig(const HttpClientConfig& config) { config_ = config; }
    
private:
    HttpClientConfig config_;
    std::unique_ptr<class HttpClientImpl> impl_;
};

} // namespace Zepra::Networking
