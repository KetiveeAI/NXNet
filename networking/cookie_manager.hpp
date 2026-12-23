/**
 * @file cookie_manager.hpp
 * @brief HTTP Cookie management and storage
 * 
 * RFC 6265bis: which cookies a response or a script may set (domain, public
 * suffixes, Secure, HttpOnly, SameSite, name prefixes) and which ones a
 * request or document.cookie gets.
 */

#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <chrono>
#include <mutex>
#include <cstdint>
#include <functional>
#include <memory>

namespace Zepra::Networking {

/**
 * @brief SameSite cookie attribute
 */
enum class SameSite {
    None,
    Lax,
    Strict
};

/**
 * @brief Who asks for cookies, or sets them
 */
struct CookieContext {
    /// The URL of the page the request or script belongs to. Empty for what
    /// the user started (address bar, reload, bookmark), which counts as
    /// same-site; so a page's request must always name its page.
    std::string initiator;
    /// The request loads a page into a tab: a cross-site one still gets Lax cookies
    bool topLevelNavigation = false;
    /// GET, HEAD, OPTIONS or TRACE; a cross-site POST gets no Lax cookies
    bool safeMethod = true;
    /// document.cookie: HttpOnly cookies are neither shown nor replaced
    bool script = false;
};

/**
 * @brief HTTP Cookie
 */
struct Cookie {
    std::string name;
    std::string value;
    std::string domain;
    bool hostOnly = false;    // No Domain attribute: only for that exact host
    std::string path = "/";
    
    std::chrono::system_clock::time_point expires;
    bool persistent = false;  // Has explicit expiry
    
    bool secure = false;      // HTTPS only
    bool httpOnly = false;    // No JavaScript access
    SameSite sameSite = SameSite::Lax;
    
    std::chrono::system_clock::time_point creationTime;
    std::chrono::system_clock::time_point lastAccessTime;
    
    /**
     * @brief Check if cookie is expired
     */
    bool isExpired() const;
    
    /**
     * @brief Check if cookie matches URL
     */
    bool matches(const std::string& url, bool isSecure) const;
    
    /**
     * @brief Check if domain matches
     */
    bool matchesDomain(const std::string& requestDomain) const;
    
    /**
     * @brief Check if path matches
     */
    bool matchesPath(const std::string& requestPath) const;
    
    /**
     * @brief Whether a request to `url` made in `context` may carry this cookie
     * (RFC 6265bis 5.8.3)
     */
    bool allowedFor(const std::string& url, const CookieContext& context) const;
    
    /**
     * @brief Serialize to Set-Cookie format
     */
    std::string toSetCookieString() const;
    
    /**
     * @brief Serialize to Cookie header format
     */
    std::string toCookieString() const;
};

/**
 * @brief Parse Set-Cookie header
 *
 * The result has an empty `domain` when the cookie must be ignored: a
 * malformed one, or one the URL may not set (RFC 6265bis 5.6 and 5.7).
 */
Cookie parseCookie(const std::string& setCookieHeader, const std::string& requestUrl);

/**
 * @brief Cookie storage backend interface
 */
class CookieStore {
public:
    virtual ~CookieStore() = default;
    
    virtual bool save(const std::vector<Cookie>& cookies) = 0;
    virtual std::vector<Cookie> load() = 0;
    virtual void clear() = 0;
};

/**
 * @brief File-based cookie storage
 *
 * Tab-separated lines with every attribute (HttpOnly, SameSite and host-only
 * included); only persistent cookies are written. The file is replaced
 * atomically and created readable by its owner only (0600).
 */
class FileCookieStore : public CookieStore {
public:
    explicit FileCookieStore(const std::string& path);
    
    bool save(const std::vector<Cookie>& cookies) override;
    std::vector<Cookie> load() override;
    void clear() override;
    
private:
    std::string path_;
};

/**
 * @brief SQLite-based cookie storage
 */
class SQLiteCookieStore : public CookieStore {
public:
    explicit SQLiteCookieStore(const std::string& dbPath);
    ~SQLiteCookieStore();
    
    bool save(const std::vector<Cookie>& cookies) override;
    std::vector<Cookie> load() override;
    void clear() override;
    
private:
    void initDatabase();
    
    std::string dbPath_;
    void* db_ = nullptr;  // sqlite3*
};

/**
 * @brief Cookie Manager
 * 
 * Thread-safe cookie management with persistent storage.
 */
class CookieManager {
public:
    CookieManager();
    explicit CookieManager(std::unique_ptr<CookieStore> store);
    ~CookieManager();
    
    /**
     * @brief Set cookie from a Set-Cookie header or, with `context.script`, document.cookie
     * @return false when the cookie was refused
     */
    bool setCookie(const std::string& setCookieHeader, const std::string& requestUrl,
                   const CookieContext& context = {});
    
    /**
     * @brief Set cookie directly, without the checks (the browser's own UI)
     */
    void setCookie(const Cookie& cookie);
    
    /**
     * @brief Get cookies for URL
     * @return Cookie header value (what document.cookie reads, with `context.script`)
     */
    std::string getCookiesForUrl(const std::string& url, const CookieContext& context = {});
    
    /**
     * @brief Get all cookies for domain
     */
    std::vector<Cookie> getCookiesForDomain(const std::string& domain);
    
    /**
     * @brief Get all cookies
     */
    std::vector<Cookie> getAllCookies();
    
    /**
     * @brief Delete cookie
     */
    void deleteCookie(const std::string& domain, const std::string& name, 
                      const std::string& path = "/");
    
    /**
     * @brief Delete all cookies for domain
     */
    void deleteCookiesForDomain(const std::string& domain);
    
    /**
     * @brief Delete all cookies
     */
    void deleteAllCookies();
    
    /**
     * @brief Delete expired cookies
     */
    void deleteExpiredCookies();
    
    /**
     * @brief Save cookies to persistent storage
     */
    bool saveToDisk();
    
    /**
     * @brief Load cookies from persistent storage
     */
    bool loadFromDisk();
    
    /**
     * @brief Get cookie count
     */
    size_t count() const;

    /**
     * @brief Use `store` for saveToDisk/loadFromDisk (loads it now)
     */
    void setStore(std::unique_ptr<CookieStore> store);

    /**
     * @brief Bumped on every change; a saver compares it to skip writing an unchanged jar
     */
    uint64_t changeCount() const;
    
    /**
     * @brief Set cookie change callback
     */
    using CookieChangeCallback = std::function<void(const Cookie&, bool removed)>;
    void setChangeCallback(CookieChangeCallback callback);
    
private:
    void addCookie(Cookie cookie);
    void removeExpired();
    
    mutable std::mutex mutex_;
    
    // Domain -> (name, path and host-only flag -> Cookie)
    std::unordered_map<std::string, 
        std::unordered_map<std::string, Cookie>> cookies_;
    
    std::unique_ptr<CookieStore> store_;
    CookieChangeCallback changeCallback_;
    uint64_t changes_ = 0;
    
    size_t maxCookiesPerDomain_ = 50;
    size_t maxTotalCookies_ = 3000;
};

/**
 * @brief Global cookie manager instance
 */
CookieManager& getCookieManager();

} // namespace Zepra::Networking
