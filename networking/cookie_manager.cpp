// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file cookie_manager.cpp
 * @brief HTTP Cookie management implementation
 */

#include "cookie_manager.hpp"
#include "site.hpp"

#include <sstream>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <ctime>
#include <cstdio>
#include <cstring>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef _WIN32
#include <cstring>
#include <iomanip>
#include <locale>
#include <sstream>
// The Windows CRT has no POSIX strptime; parse with std::get_time in the C locale.
static char* strptime(const char* s, const char* format, struct tm* tm) {
    std::istringstream in(s);
    in.imbue(std::locale::classic());
    in >> std::get_time(tm, format);
    if (in.fail()) return nullptr;
    // tellg() reports -1 once the whole input has been consumed
    size_t consumed = in.eof() ? std::strlen(s) : static_cast<size_t>(in.tellg());
    return const_cast<char*>(s + consumed);
}
static inline time_t timegm(struct tm* tm) { return _mkgmtime(tm); }
#endif

namespace Zepra::Networking {

namespace {

/// RFC 6265bis 5.5: the longest an expiry may lie ahead
constexpr long long kMaxAgeSeconds = 400LL * 24 * 60 * 60;
constexpr size_t kMaxNameValueBytes = 4096;
constexpr size_t kMaxAttributeBytes = 1024;

std::string lowerCase(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

std::string trimmed(const std::string& s) {
    size_t start = s.find_first_not_of(" \t");
    if (start == std::string::npos) return "";
    return s.substr(start, s.find_last_not_of(" \t") - start + 1);
}

/// The path of a URL, without query and fragment
std::string pathOfUrl(const std::string& url) {
    size_t scheme = url.find("://");
    if (scheme == std::string::npos) return "/";
    size_t start = url.find_first_of("/?#", scheme + 3);
    if (start == std::string::npos || url[start] != '/') return "/";
    size_t end = url.find_first_of("?#", start);
    return url.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

/// RFC 6265bis 5.1.4: the path of a cookie that names none
std::string defaultPath(const std::string& url) {
    std::string path = pathOfUrl(url);
    size_t slash = path.rfind('/');
    return slash == 0 || slash == std::string::npos ? "/" : path.substr(0, slash);
}

bool isSecureUrl(const std::string& url) {
    std::string scheme = schemeOfUrl(url);
    return scheme == "https" || scheme == "wss";
}

bool startsWithIgnoringCase(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && lowerCase(s.substr(0, prefix.size())) == lowerCase(prefix);
}

/// Cookies set or read for another site's page or request
bool isCrossSite(const std::string& url, const CookieContext& context) {
    return !context.initiator.empty() && !isSameSite(context.initiator, url);
}

std::string jarKey(const Cookie& cookie) {
    return cookie.name + "|" + cookie.path + (cookie.hostOnly ? "|host" : "|domain");
}

} // namespace

// =============================================================================
// Cookie Implementation
// =============================================================================

bool Cookie::isExpired() const {
    if (!persistent) return false;
    return std::chrono::system_clock::now() > expires;
}

bool Cookie::matches(const std::string& url, bool isSecure) const {
    if (secure && !isSecure) return false;
    return matchesDomain(hostOfUrl(url)) && matchesPath(pathOfUrl(url));
}

bool Cookie::allowedFor(const std::string& url, const CookieContext& context) const {
    if (!matches(url, isSecureUrl(url))) return false;
    if (httpOnly && context.script) return false;
    if (sameSite == SameSite::None || !isCrossSite(url, context)) return true;
    // Cross-site: only a Lax cookie, and only as the user follows a link
    return sameSite == SameSite::Lax && context.topLevelNavigation && context.safeMethod && !context.script;
}

bool Cookie::matchesDomain(const std::string& requestDomain) const {
    if (domain.empty()) return false;
    
    std::string cookieDomain = domain;
    std::string reqDomain = requestDomain;
    
    // Normalize to lowercase
    std::transform(cookieDomain.begin(), cookieDomain.end(), 
                   cookieDomain.begin(), ::tolower);
    std::transform(reqDomain.begin(), reqDomain.end(), 
                   reqDomain.begin(), ::tolower);
    
    // Remove leading dot
    if (!cookieDomain.empty() && cookieDomain[0] == '.') {
        cookieDomain = cookieDomain.substr(1);
    }
    
    // Exact match
    if (reqDomain == cookieDomain) return true;
    if (hostOnly || isIpAddress(reqDomain)) return false;
    
    // Domain suffix match
    if (reqDomain.length() > cookieDomain.length()) {
        size_t pos = reqDomain.length() - cookieDomain.length();
        if (reqDomain[pos - 1] == '.' && 
            reqDomain.substr(pos) == cookieDomain) {
            return true;
        }
    }
    
    return false;
}

bool Cookie::matchesPath(const std::string& requestPath) const {
    if (path.empty() || path == "/") return true;
    if (requestPath.empty()) return false;
    
    // Exact match
    if (requestPath == path) return true;
    
    // Prefix match
    if (requestPath.length() > path.length()) {
        if (requestPath.substr(0, path.length()) == path) {
            if (path.back() == '/' || requestPath[path.length()] == '/') {
                return true;
            }
        }
    }
    
    return false;
}

std::string Cookie::toSetCookieString() const {
    std::ostringstream oss;
    oss << name << "=" << value;
    
    if (!domain.empty() && !hostOnly) {
        oss << "; Domain=" << domain;
    }
    if (!path.empty()) {
        oss << "; Path=" << path;
    }
    if (persistent) {
        auto time = std::chrono::system_clock::to_time_t(expires);
        char buf[64];
        std::strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", std::gmtime(&time));
        oss << "; Expires=" << buf;
    }
    if (secure) {
        oss << "; Secure";
    }
    if (httpOnly) {
        oss << "; HttpOnly";
    }
    switch (sameSite) {
        case SameSite::Strict: oss << "; SameSite=Strict"; break;
        case SameSite::Lax: oss << "; SameSite=Lax"; break;
        case SameSite::None: oss << "; SameSite=None"; break;
    }
    
    return oss.str();
}

std::string Cookie::toCookieString() const {
    return name.empty() ? value : name + "=" + value;
}

// =============================================================================
// Parse Cookie
// =============================================================================

Cookie parseCookie(const std::string& setCookieHeader, const std::string& requestUrl) {
    Cookie cookie;
    cookie.creationTime = std::chrono::system_clock::now();
    cookie.lastAccessTime = cookie.creationTime;
    
    const std::string host = hostOfUrl(requestUrl);
    if (host.empty()) return cookie;
    for (unsigned char c : setCookieHeader) {
        if ((c < 0x20 && c != '\t') || c == 0x7f) return cookie;
    }
    
    std::istringstream iss(setCookieHeader);
    std::string token;
    std::getline(iss, token, ';');
    size_t eq = token.find('=');
    cookie.name = eq == std::string::npos ? "" : trimmed(token.substr(0, eq));
    cookie.value = trimmed(eq == std::string::npos ? token : token.substr(eq + 1));
    if (cookie.name.empty() && cookie.value.empty()) return cookie;
    if (cookie.name.size() + cookie.value.size() > kMaxNameValueBytes) return cookie;
    
    std::string domain;
    bool hasPath = false, hasMaxAge = false;
    cookie.path = defaultPath(requestUrl);
    while (std::getline(iss, token, ';')) {
        eq = token.find('=');
        const std::string key = lowerCase(trimmed(token.substr(0, eq)));
        const std::string val = eq == std::string::npos ? "" : trimmed(token.substr(eq + 1));
        if (val.size() > kMaxAttributeBytes) continue;
        
        // The last attribute of a name counts
        if (key == "domain") {
            domain = lowerCase(!val.empty() && val[0] == '.' ? val.substr(1) : val);
        }
        else if (key == "path") {
            hasPath = !val.empty() && val[0] == '/';
            cookie.path = hasPath ? val : defaultPath(requestUrl);
        }
        else if (key == "expires" && !hasMaxAge) {   // Max-Age wins over Expires
            struct tm tm = {};
            if (strptime(val.c_str(), "%a, %d %b %Y %H:%M:%S", &tm) ||
                strptime(val.c_str(), "%a, %d-%b-%Y %H:%M:%S", &tm)) {
                cookie.expires = std::min(std::chrono::system_clock::from_time_t(timegm(&tm)),
                                          cookie.creationTime + std::chrono::seconds(kMaxAgeSeconds));
                cookie.persistent = true;
            }
        }
        else if (key == "max-age") {
            size_t digits = val[0] == '-' ? 1 : 0;
            if (digits == val.size() || val.find_first_not_of("0123456789", digits) != std::string::npos) continue;
            // Nine digits are past the limit already
            long long seconds = digits ? 0 : val.size() > 9 ? kMaxAgeSeconds : std::stoll(val);
            // Zero or less: expired on arrival
            cookie.expires = seconds > 0 ? cookie.creationTime + std::chrono::seconds(std::min(seconds, kMaxAgeSeconds))
                                         : std::chrono::system_clock::time_point{};
            cookie.persistent = hasMaxAge = true;
        }
        else if (key == "secure") {
            cookie.secure = true;
        }
        else if (key == "httponly") {
            cookie.httpOnly = true;
        }
        else if (key == "samesite") {
            const std::string mode = lowerCase(val);
            cookie.sameSite = mode == "strict" ? SameSite::Strict : mode == "none" ? SameSite::None : SameSite::Lax;
        }
    }
    
    // The domain: the host itself or a parent of it, but no public suffix
    cookie.hostOnly = domain.empty() || (domain == host && (isIpAddress(host) || isPublicSuffix(host)));
    if (!cookie.hostOnly) {
        Cookie covers;
        covers.domain = domain;
        if (isPublicSuffix(domain) || !covers.matchesDomain(host)) return cookie;
    }
    
    if (cookie.secure && !isSecureUrl(requestUrl)) return cookie;
    if (cookie.sameSite == SameSite::None && !cookie.secure) return cookie;
    
    // Name prefixes promise the server how the cookie was set. One without a
    // name is sent as its bare value, which must not look like a promise.
    const std::string& promise = cookie.name.empty() ? cookie.value : cookie.name;
    const bool hostPrefix = startsWithIgnoringCase(promise, "__Host-");
    if (hostPrefix || startsWithIgnoringCase(promise, "__Secure-")) {
        if (cookie.name.empty() || !cookie.secure) return cookie;
        if (hostPrefix && (!domain.empty() || !hasPath || cookie.path != "/")) return cookie;
    }
    
    cookie.domain = cookie.hostOnly ? host : domain;
    return cookie;
}

// =============================================================================
// FileCookieStore Implementation
// =============================================================================

static const char* kCookieFileHeader = "# Zepra cookies v2";

FileCookieStore::FileCookieStore(const std::string& path) : path_(path) {}

static const char* sameSiteName(SameSite s) {
    switch (s) {
        case SameSite::Strict: return "strict";
        case SameSite::None: return "none";
        default: return "lax";
    }
}

bool FileCookieStore::save(const std::vector<Cookie>& cookies) {
    std::string text = std::string(kCookieFileHeader) + "\n";
    for (const auto& cookie : cookies) {
        // Session cookies end with the browser session
        if (!cookie.persistent || cookie.isExpired() || cookie.domain.empty()) continue;
        text += cookie.domain + "\t" + (cookie.hostOnly ? "TRUE" : "FALSE") + "\t" + cookie.path + "\t" +
                (cookie.secure ? "TRUE" : "FALSE") + "\t" + (cookie.httpOnly ? "TRUE" : "FALSE") + "\t" +
                sameSiteName(cookie.sameSite) + "\t" +
                std::to_string(static_cast<long long>(std::chrono::system_clock::to_time_t(cookie.expires))) + "\t" +
                cookie.name + "\t" + cookie.value + "\n";
    }

    std::string tmp = path_ + ".tmp";
#ifdef _WIN32
    {
        std::ofstream file(tmp, std::ios::binary | std::ios::trunc);
        if (!file.is_open()) return false;
        file << text;
        if (!file.good()) return false;
    }
    std::remove(path_.c_str());
#else
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ::fchmod(fd, 0600);   // an older temp file may have had wider permissions
    size_t off = 0;
    while (off < text.size()) {
        ssize_t n = ::write(fd, text.data() + off, text.size() - off);
        if (n <= 0) {
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<size_t>(n);
    }
    ::fsync(fd);
    ::close(fd);
#endif
    if (std::rename(tmp.c_str(), path_.c_str()) != 0) {
        std::remove(tmp.c_str());
        return false;
    }
    return true;
}

std::vector<Cookie> FileCookieStore::load() {
    std::vector<Cookie> cookies;
    
    std::ifstream file(path_);
    if (!file.is_open()) return cookies;
    
    std::string line;
    if (!std::getline(file, line) || line != kCookieFileHeader) return cookies;   // unknown format
    while (std::getline(file, line)) {
        if (line.empty() || line[0] == '#') continue;
        
        std::istringstream iss(line);
        std::string domain, hostOnly, path, secureFlag, httpOnly, sameSite, expiresStr, name, value;
        
        if (std::getline(iss, domain, '\t') &&
            std::getline(iss, hostOnly, '\t') &&
            std::getline(iss, path, '\t') &&
            std::getline(iss, secureFlag, '\t') &&
            std::getline(iss, httpOnly, '\t') &&
            std::getline(iss, sameSite, '\t') &&
            std::getline(iss, expiresStr, '\t') &&
            std::getline(iss, name, '\t') &&
            std::getline(iss, value)) {
            
            Cookie cookie;
            cookie.domain = domain;
            cookie.hostOnly = hostOnly == "TRUE";
            cookie.path = path.empty() ? "/" : path;
            cookie.secure = (secureFlag == "TRUE");
            cookie.httpOnly = httpOnly == "TRUE";
            cookie.sameSite = sameSite == "strict" ? SameSite::Strict
                            : sameSite == "none"   ? SameSite::None
                                                   : SameSite::Lax;
            cookie.name = name;
            cookie.value = value;
            try {
                time_t expires = static_cast<time_t>(std::stoll(expiresStr));
                cookie.expires = std::chrono::system_clock::from_time_t(expires);
                cookie.persistent = true;
            } catch (...) {
                continue;
            }
            
            cookie.creationTime = std::chrono::system_clock::now();
            cookie.lastAccessTime = cookie.creationTime;
            
            if (!cookie.isExpired() && !cookie.domain.empty()) cookies.push_back(cookie);
        }
    }
    
    return cookies;
}

void FileCookieStore::clear() {
    std::remove(path_.c_str());
}

// =============================================================================
// CookieManager Implementation
// =============================================================================

CookieManager::CookieManager() {}

CookieManager::CookieManager(std::unique_ptr<CookieStore> store)
    : store_(std::move(store)) {
    loadFromDisk();
}

CookieManager::~CookieManager() {
    saveToDisk();
}

bool CookieManager::setCookie(const std::string& setCookieHeader, const std::string& requestUrl,
                              const CookieContext& context) {
    Cookie cookie = parseCookie(setCookieHeader, requestUrl);
    if (cookie.domain.empty()) return false;
    if (context.script && cookie.httpOnly) return false;
    // Another site's page may not plant Lax or Strict cookies, unless the
    // user is going to this site
    if (cookie.sameSite != SameSite::None && isCrossSite(requestUrl, context) &&
        (context.script || !context.topLevelNavigation)) {
        return false;
    }
    
    std::lock_guard<std::mutex> lock(mutex_);
    if (!cookie.secure && !isSecureUrl(requestUrl)) {
        // Plain HTTP may not shadow a Secure cookie (RFC 6265bis 5.7 step 16)
        for (const auto& [domain, domainCookies] : cookies_) {
            for (const auto& [key, old] : domainCookies) {
                if (!old.secure || old.name != cookie.name || old.isExpired()) continue;
                Cookie a = old, b = cookie;
                a.hostOnly = b.hostOnly = false;
                if ((a.matchesDomain(cookie.domain) || b.matchesDomain(old.domain)) && old.matchesPath(cookie.path)) {
                    return false;
                }
            }
        }
    }
    auto jar = cookies_.find(cookie.domain);
    if (jar != cookies_.end()) {
        auto old = jar->second.find(jarKey(cookie));
        if (old != jar->second.end() && !old->second.isExpired()) {
            if (context.script && old->second.httpOnly) return false;
            cookie.creationTime = old->second.creationTime;
        }
    }
    addCookie(std::move(cookie));
    return true;
}

void CookieManager::setCookie(const Cookie& cookie) {
    std::lock_guard<std::mutex> lock(mutex_);
    addCookie(cookie);
}

void CookieManager::addCookie(Cookie cookie) {
    // Validate
    if (cookie.domain.empty() || (cookie.name.empty() && cookie.value.empty())) return;
    
    auto& domainCookies = cookies_[cookie.domain];
    const std::string key = jarKey(cookie);
    
    // An expired cookie deletes the one it replaces
    if (cookie.isExpired()) {
        bool existed = domainCookies.erase(key) > 0;
        if (existed) changes_++;
        if (existed && changeCallback_) changeCallback_(cookie, true);
        return;
    }
    
    if (domainCookies.size() >= maxCookiesPerDomain_ && !domainCookies.count(key)) {
        // Make room: an expired cookie first, then one without Secure, then
        // the one longest unused
        auto rank = [](const Cookie& c) { return c.isExpired() ? 0 : c.secure ? 2 : 1; };
        auto victim = domainCookies.begin();
        for (auto it = domainCookies.begin(); it != domainCookies.end(); ++it) {
            int a = rank(it->second), b = rank(victim->second);
            if (a < b || (a == b && it->second.lastAccessTime < victim->second.lastAccessTime)) victim = it;
        }
        domainCookies.erase(victim);
    }
    
    domainCookies[key] = cookie;
    changes_++;
    
    // Callback
    if (changeCallback_) {
        changeCallback_(cookie, false);
    }
}

std::string CookieManager::getCookiesForUrl(const std::string& url, const CookieContext& context) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::vector<Cookie*> matching;
    auto now = std::chrono::system_clock::now();
    
    for (auto& [domain, domainCookies] : cookies_) {
        for (auto& [key, cookie] : domainCookies) {
            if (cookie.isExpired() || !cookie.allowedFor(url, context)) continue;
            cookie.lastAccessTime = now;
            matching.push_back(&cookie);
        }
    }
    
    // Longer paths first, then the older cookie
    std::sort(matching.begin(), matching.end(), [](Cookie* a, Cookie* b) {
        if (a->path.length() != b->path.length()) return a->path.length() > b->path.length();
        return a->creationTime < b->creationTime;
    });
    
    // Build cookie header
    std::ostringstream oss;
    for (size_t i = 0; i < matching.size(); ++i) {
        if (i > 0) oss << "; ";
        oss << matching[i]->toCookieString();
    }
    
    return oss.str();
}

std::vector<Cookie> CookieManager::getCookiesForDomain(const std::string& domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::vector<Cookie> result;
    auto it = cookies_.find(domain);
    if (it != cookies_.end()) {
        for (auto& [key, cookie] : it->second) {
            if (!cookie.isExpired()) {
                result.push_back(cookie);
            }
        }
    }
    return result;
}

std::vector<Cookie> CookieManager::getAllCookies() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::vector<Cookie> result;
    for (auto& [domain, domainCookies] : cookies_) {
        for (auto& [key, cookie] : domainCookies) {
            if (!cookie.isExpired()) {
                result.push_back(cookie);
            }
        }
    }
    return result;
}

void CookieManager::deleteCookie(const std::string& domain, 
                                  const std::string& name,
                                  const std::string& path) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto it = cookies_.find(domain);
    if (it == cookies_.end()) return;
    for (auto cit = it->second.begin(); cit != it->second.end();) {
        if (cit->second.name != name || cit->second.path != path) {
            ++cit;
            continue;
        }
        Cookie removed = std::move(cit->second);
        cit = it->second.erase(cit);
        changes_++;
        if (changeCallback_) {
            changeCallback_(removed, true);
        }
    }
}

void CookieManager::deleteCookiesForDomain(const std::string& domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (cookies_.erase(domain)) changes_++;
}

void CookieManager::deleteAllCookies() {
    std::lock_guard<std::mutex> lock(mutex_);
    cookies_.clear();
    changes_++;
}

void CookieManager::deleteExpiredCookies() {
    std::lock_guard<std::mutex> lock(mutex_);
    removeExpired();
}

void CookieManager::removeExpired() {
    for (auto& [domain, domainCookies] : cookies_) {
        for (auto it = domainCookies.begin(); it != domainCookies.end();) {
            if (it->second.isExpired()) {
                it = domainCookies.erase(it);
            } else {
                ++it;
            }
        }
    }
}

bool CookieManager::saveToDisk() {
    if (!store_) return false;
    return store_->save(getAllCookies());
}

bool CookieManager::loadFromDisk() {
    if (!store_) return false;
    
    std::vector<Cookie> loaded = store_->load();
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& cookie : loaded) {
        addCookie(cookie);
    }
    return true;
}

void CookieManager::setStore(std::unique_ptr<CookieStore> store) {
    store_ = std::move(store);
    loadFromDisk();
}

uint64_t CookieManager::changeCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return changes_;
}

size_t CookieManager::count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    size_t total = 0;
    for (const auto& [domain, cookies] : cookies_) {
        total += cookies.size();
    }
    return total;
}

void CookieManager::setChangeCallback(CookieChangeCallback callback) {
    changeCallback_ = std::move(callback);
}

// =============================================================================
// Global Instance
// =============================================================================

CookieManager& getCookieManager() {
    static CookieManager instance;
    return instance;
}

} // namespace Zepra::Networking
