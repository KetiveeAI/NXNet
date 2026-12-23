// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file hsts_store.cpp
 * @brief HSTS host store: header parsing, lookups, persistence
 */

#include "hsts_store.hpp"
#include "site.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace Zepra::Networking {

namespace {

std::string lowerHost(std::string host) {
    for (char& c : host) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    while (!host.empty() && host.back() == '.') host.pop_back();
    return host;
}

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t");
    return s.substr(a, b - a + 1);
}

constexpr int64_t kMaxAgeCap = 2LL * 365 * 24 * 3600;   // two years
constexpr size_t kMaxHosts = 10000;

} // namespace

int64_t hstsNow() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

void HstsStore::noteHeader(const std::string& hostIn, const std::string& headerValue, int64_t nowSeconds) {
    std::string host = lowerHost(hostIn);
    if (host.empty() || isIpAddress(host)) return;
    // RFC 6797 section 6.1: directives separated by ';', max-age required, each once
    bool haveMaxAge = false;
    int64_t maxAge = 0;
    bool includeSubdomains = false;
    std::stringstream parts(headerValue);
    std::string directive;
    while (std::getline(parts, directive, ';')) {
        directive = trim(directive);
        if (directive.empty()) continue;
        size_t eq = directive.find('=');
        std::string name = trim(directive.substr(0, eq));
        std::transform(name.begin(), name.end(), name.begin(), ::tolower);
        std::string value = eq == std::string::npos ? "" : trim(directive.substr(eq + 1));
        if (value.size() >= 2 && value.front() == '"' && value.back() == '"') value = value.substr(1, value.size() - 2);
        if (name == "max-age") {
            if (haveMaxAge || value.empty() || !std::all_of(value.begin(), value.end(), ::isdigit)) return;
            haveMaxAge = true;
            maxAge = value.size() > 12 ? kMaxAgeCap : std::min<int64_t>(std::stoll(value), kMaxAgeCap);
        } else if (name == "includesubdomains") {
            includeSubdomains = true;
        }
    }
    if (!haveMaxAge) return;
    std::lock_guard<std::mutex> lock(mutex_);
    if (maxAge == 0) {
        if (hosts_.erase(host)) changes_++;
        return;
    }
    if (hosts_.size() >= kMaxHosts && !hosts_.count(host)) {
        // Make room: the entry closest to expiring goes
        auto soonest = std::min_element(hosts_.begin(), hosts_.end(),
                                        [](const auto& a, const auto& b) { return a.second.expires < b.second.expires; });
        if (soonest != hosts_.end()) hosts_.erase(soonest);
    }
    Entry& entry = hosts_[host];
    int64_t expires = nowSeconds + maxAge;
    if (entry.expires != expires || entry.includeSubdomains != includeSubdomains) changes_++;
    entry.expires = expires;
    entry.includeSubdomains = includeSubdomains;
}

bool HstsStore::isKnownHost(const std::string& hostIn, int64_t nowSeconds) const {
    std::string host = lowerHost(hostIn);
    if (host.empty() || isIpAddress(host)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = hosts_.find(host);
    if (it != hosts_.end() && it->second.expires > nowSeconds) return true;
    // A superdomain with includeSubDomains
    for (size_t dot = host.find('.'); dot != std::string::npos; dot = host.find('.', dot + 1)) {
        auto parent = hosts_.find(host.substr(dot + 1));
        if (parent != hosts_.end() && parent->second.includeSubdomains && parent->second.expires > nowSeconds) {
            return true;
        }
    }
    return false;
}

std::string HstsStore::upgradeUrl(const std::string& url, int64_t nowSeconds) const {
    if (url.size() < 7) return url;
    std::string scheme = url.substr(0, 7);
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), ::tolower);
    if (scheme != "http://") return url;
    size_t authorityEnd = url.find_first_of("/?#", 7);
    std::string authority = url.substr(7, authorityEnd == std::string::npos ? std::string::npos : authorityEnd - 7);
    size_t at = authority.rfind('@');
    std::string hostPort = at == std::string::npos ? authority : authority.substr(at + 1);
    if (!hostPort.empty() && hostPort[0] == '[') return url;   // IP literal
    size_t colon = hostPort.rfind(':');
    std::string host = hostPort.substr(0, colon);
    if (!isKnownHost(host, nowSeconds)) return url;
    std::string rest = authorityEnd == std::string::npos ? "" : url.substr(authorityEnd);
    std::string userinfo = at == std::string::npos ? "" : authority.substr(0, at + 1);
    std::string port = colon == std::string::npos ? "" : hostPort.substr(colon);
    if (port == ":80") port.clear();   // RFC 6797 section 8.3: port 80 becomes 443
    return "https://" + userinfo + host + port + rest;
}

bool HstsStore::load(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) return false;
    int64_t now = hstsNow();
    std::lock_guard<std::mutex> lock(mutex_);
    std::string line;
    while (std::getline(file, line) && hosts_.size() < kMaxHosts) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream in(line);
        std::string host;
        long long expires = 0;
        int sub = 0;
        if (!(in >> host >> expires >> sub)) continue;
        host = lowerHost(host);
        if (expires <= now || host.empty() || isIpAddress(host)) continue;
        hosts_[host] = Entry{std::min<int64_t>(expires, now + kMaxAgeCap), sub != 0};
    }
    return true;
}

bool HstsStore::save(const std::string& path) const {
    std::string text = "# Zepra HSTS hosts: host expiry includeSubDomains\n";
    {
        std::lock_guard<std::mutex> lock(mutex_);
        int64_t now = hstsNow();
        for (const auto& [host, entry] : hosts_) {
            if (entry.expires <= now) continue;
            text += host + " " + std::to_string(entry.expires) + " " + (entry.includeSubdomains ? "1" : "0") + "\n";
        }
    }
    std::string tmp = path + ".tmp";
#ifdef _WIN32
    {
        std::ofstream file(tmp, std::ios::binary | std::ios::trunc);
        if (!file.is_open()) return false;
        file << text;
        if (!file.good()) return false;
    }
    std::remove(path.c_str());
#else
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ::fchmod(fd, 0600);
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
    ::close(fd);
#endif
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        return false;
    }
    return true;
}

uint64_t HstsStore::changeCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return changes_;
}

size_t HstsStore::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return hosts_.size();
}

void HstsStore::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    hosts_.clear();
    changes_++;
}

HstsStore& getHstsStore() {
    static HstsStore* store = new HstsStore();   // used by fetch threads until exit
    return *store;
}

} // namespace Zepra::Networking
