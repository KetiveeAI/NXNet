/**
 * @file hsts_store.hpp
 * @brief HTTP Strict Transport Security (RFC 6797)
 *
 * An https response with a Strict-Transport-Security header makes later
 * http:// requests to that host (and its subdomains with includeSubDomains)
 * go out as https://. HttpClient consults the shared store before each
 * request and redirect hop; the browser loads and saves it with the profile.
 */

#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

namespace Zepra::Networking {

class HstsStore {
public:
    /// Records a Strict-Transport-Security header received over https from
    /// `host`. max-age=0 removes the host. IP addresses are ignored.
    void noteHeader(const std::string& host, const std::string& headerValue, int64_t nowSeconds);

    /// True when http requests to `host` must be upgraded to https
    bool isKnownHost(const std::string& host, int64_t nowSeconds) const;

    /// `url` with http:// replaced by https:// when its host is known (port 80 dropped)
    std::string upgradeUrl(const std::string& url, int64_t nowSeconds) const;

    /// Persistence: one "host expiry includeSubDomains" line each, written
    /// atomically with mode 0600
    bool load(const std::string& path);
    bool save(const std::string& path) const;
    uint64_t changeCount() const;

    size_t size() const;
    void clear();

private:
    struct Entry {
        int64_t expires = 0;
        bool includeSubdomains = false;
    };
    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> hosts_;
    uint64_t changes_ = 0;
};

/// The store every HttpClient uses
HstsStore& getHstsStore();

/// Seconds since the epoch (system clock)
int64_t hstsNow();

} // namespace Zepra::Networking
