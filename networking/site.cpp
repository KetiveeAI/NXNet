// Copyright (c) 2026 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file site.cpp
 * @brief Hosts, public suffixes and the same-site comparison (see site.hpp)
 */

#include "site.hpp"

#include <algorithm>
#include <cctype>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace Zepra::Networking {

namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

/// Registries that sell names at the third level: country code -> the second
/// level labels that are suffixes ("co" under "uk")
const std::unordered_map<std::string_view, std::unordered_set<std::string_view>>& countrySuffixes() {
    static const std::unordered_map<std::string_view, std::unordered_set<std::string_view>> table = {
        {"ae", {"ac", "co", "gov", "mil", "net", "org", "sch"}},
        {"ar", {"com", "edu", "gob", "gov", "int", "mil", "net", "org", "tur"}},
        {"at", {"ac", "co", "gv", "or"}},
        {"au", {"asn", "com", "edu", "gov", "id", "net", "org"}},
        {"bd", {"ac", "co", "com", "edu", "gov", "mil", "net", "org"}},
        {"br", {"adv", "art", "blog", "com", "eco", "edu", "eng", "gov", "ind", "jus", "leg", "med", "mil", "net", "org", "tv"}},
        {"cn", {"ac", "com", "edu", "gov", "mil", "net", "org"}},
        {"co", {"com", "edu", "gov", "mil", "net", "nom", "org"}},
        {"cr", {"ac", "co", "ed", "fi", "go", "or", "sa"}},
        {"cy", {"ac", "com", "gov", "mil", "net", "org"}},
        {"ec", {"com", "edu", "fin", "gob", "gov", "mil", "net", "org"}},
        {"eg", {"ac", "com", "edu", "gov", "mil", "net", "org", "sci"}},
        {"es", {"com", "edu", "gob", "nom", "org"}},
        {"fr", {"asso", "com", "gouv", "nom"}},
        {"gr", {"com", "edu", "gov", "net", "org"}},
        {"gt", {"com", "edu", "gob", "ind", "mil", "net", "org"}},
        {"hk", {"com", "edu", "gov", "idv", "net", "org"}},
        {"hu", {"co", "info", "org"}},
        {"id", {"ac", "biz", "co", "desa", "go", "mil", "my", "net", "or", "sch", "web"}},
        {"il", {"ac", "co", "gov", "idf", "k12", "muni", "net", "org"}},
        {"in", {"ac", "co", "com", "edu", "firm", "gen", "gov", "ind", "mil", "net", "nic", "org", "res"}},
        {"it", {"co", "edu", "gov"}},
        {"jp", {"ac", "ad", "co", "ed", "go", "gr", "lg", "ne", "or"}},
        {"ke", {"ac", "co", "go", "info", "me", "mobi", "ne", "or", "sc"}},
        {"kr", {"ac", "co", "es", "go", "hs", "kg", "mil", "ms", "ne", "or", "pe", "re", "sc"}},
        {"kw", {"com", "edu", "emb", "gov", "ind", "net", "org"}},
        {"lb", {"com", "edu", "gov", "net", "org"}},
        {"lk", {"ac", "com", "edu", "gov", "net", "org", "sch"}},
        {"ma", {"ac", "co", "gov", "net", "org", "press"}},
        {"mx", {"com", "edu", "gob", "net", "org"}},
        {"my", {"biz", "com", "edu", "gov", "mil", "name", "net", "org"}},
        {"ng", {"com", "edu", "gov", "mil", "mobi", "name", "net", "org", "sch"}},
        {"np", {"com", "edu", "gov", "mil", "net", "org"}},
        {"nz", {"ac", "co", "cri", "geek", "gen", "govt", "health", "iwi", "kiwi", "maori", "mil", "net", "org", "school"}},
        {"om", {"co", "com", "edu", "gov", "med", "net", "org"}},
        {"pe", {"com", "edu", "gob", "mil", "net", "nom", "org"}},
        {"ph", {"com", "edu", "gov", "mil", "net", "ngo", "org"}},
        {"pk", {"ac", "com", "edu", "gob", "gov", "net", "org", "web"}},
        {"pl", {"co", "com", "edu", "gov", "info", "mil", "net", "org", "waw"}},
        {"pt", {"com", "edu", "gov", "net", "org"}},
        {"py", {"com", "coop", "edu", "gov", "mil", "net", "org"}},
        {"qa", {"com", "edu", "gov", "mil", "net", "org", "sch"}},
        {"ro", {"com", "info", "nom", "org", "store", "www"}},
        {"rs", {"ac", "co", "edu", "gov", "in", "org"}},
        {"sa", {"com", "edu", "gov", "med", "net", "org", "pub", "sch"}},
        {"sg", {"com", "edu", "gov", "net", "org"}},
        {"sv", {"com", "edu", "gob", "org", "red"}},
        {"th", {"ac", "co", "go", "in", "mi", "net", "or"}},
        {"tr", {"av", "bel", "biz", "com", "edu", "gen", "gov", "info", "k12", "mil", "name", "net", "org", "web"}},
        {"tw", {"com", "edu", "gov", "idv", "mil", "net", "org"}},
        {"tz", {"ac", "co", "go", "me", "mil", "ne", "or", "sc"}},
        {"ua", {"co", "com", "edu", "gov", "in", "kiev", "kyiv", "lviv", "net", "org"}},
        {"ug", {"ac", "co", "com", "edu", "go", "gov", "mil", "ne", "or", "org", "sc"}},
        {"uk", {"ac", "co", "gov", "ltd", "me", "net", "nhs", "org", "plc", "police", "sch"}},
        {"uy", {"com", "edu", "gub", "mil", "net", "org"}},
        {"ve", {"co", "com", "edu", "gob", "gov", "info", "mil", "net", "org", "web"}},
        {"vn", {"ac", "biz", "com", "edu", "gov", "info", "name", "net", "org"}},
        {"za", {"ac", "co", "edu", "gov", "law", "mil", "net", "nom", "org", "school", "web"}},
        {"zm", {"ac", "co", "com", "edu", "gov", "mil", "net", "org", "sch"}},
        {"zw", {"ac", "co", "gov", "mil", "org"}},
    };
    return table;
}

/// Hosting services that give each customer a name under their domain
const std::unordered_set<std::string_view>& hostingSuffixes() {
    static const std::unordered_set<std::string_view> table = {
        "a.run.app", "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net", "deno.dev",
        "duckdns.org", "firebaseapp.com", "fly.dev", "github.io", "gitlab.io", "herokuapp.com",
        "myshopify.com", "netlify.app", "ngrok-free.app", "ngrok.io", "onrender.com", "pages.dev",
        "r2.dev", "readthedocs.io", "repl.co", "s3.amazonaws.com", "streamlit.app", "translate.goog",
        "vercel.app", "web.app", "workers.dev",
    };
    return table;
}

} // namespace

std::string schemeOfUrl(const std::string& url) {
    size_t colon = url.find(':');
    if (colon == std::string::npos || colon == 0) return "";
    for (size_t i = 0; i < colon; ++i) {
        unsigned char c = static_cast<unsigned char>(url[i]);
        if (!std::isalnum(c) && c != '+' && c != '-' && c != '.') return "";
    }
    return lower(url.substr(0, colon));
}

std::string hostOfUrl(const std::string& url) {
    size_t scheme = url.find("://");
    if (scheme == std::string::npos) return "";
    size_t start = scheme + 3;
    size_t end = url.find_first_of("/?#\\", start);
    std::string host = url.substr(start, end == std::string::npos ? std::string::npos : end - start);
    size_t at = host.rfind('@');
    if (at != std::string::npos) host = host.substr(at + 1);
    if (!host.empty() && host[0] == '[') {
        size_t close = host.find(']');
        return close == std::string::npos ? "" : lower(host.substr(0, close + 1));
    }
    size_t port = host.find(':');
    if (port != std::string::npos) host.resize(port);
    if (!host.empty() && host.back() == '.') host.pop_back();
    return lower(host);
}

bool isIpAddress(const std::string& host) {
    if (!host.empty() && host[0] == '[') return true;
    // The URL Standard reads a host as IPv4 when its last label is a number
    size_t dot = host.rfind('.');
    std::string last = dot == std::string::npos ? host : host.substr(dot + 1);
    return !last.empty() && std::all_of(last.begin(), last.end(), [](unsigned char c) { return std::isdigit(c); });
}

bool isPublicSuffix(const std::string& host) {
    if (host.empty() || isIpAddress(host)) return false;
    size_t dot = host.rfind('.');
    if (dot == std::string::npos) return true;
    if (hostingSuffixes().count(host)) return true;
    if (host.rfind('.', dot - 1) != std::string::npos) return false;   // three labels or more
    std::string_view view(host);
    auto country = countrySuffixes().find(view.substr(dot + 1));
    return country != countrySuffixes().end() && country->second.count(view.substr(0, dot)) > 0;
}

std::string registrableDomain(const std::string& host) {
    if (host.empty() || isIpAddress(host) || isPublicSuffix(host)) return host;
    // The longest suffix of the host that is public, plus the label before it
    size_t start = 0;
    for (size_t dot = host.find('.'); dot != std::string::npos; dot = host.find('.', dot + 1)) {
        if (isPublicSuffix(host.substr(dot + 1))) return host.substr(start);
        start = dot + 1;
    }
    return host;
}

bool isSameSite(const std::string& a, const std::string& b) {
    auto siteScheme = [](const std::string& url) {
        std::string scheme = schemeOfUrl(url);
        return scheme == "ws" ? std::string("http") : scheme == "wss" ? std::string("https") : scheme;
    };
    std::string hostA = hostOfUrl(a), hostB = hostOfUrl(b);
    return !hostA.empty() && !hostB.empty() && siteScheme(a) == siteScheme(b) &&
           registrableDomain(hostA) == registrableDomain(hostB);
}

} // namespace Zepra::Networking
