// Copyright (c) 2026 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file site.hpp
 * @brief Which URLs belong to the same site: hosts, public suffixes and
 *        registrable domains, for cookies and other cross-site rules
 */

#pragma once

#include <string>

namespace Zepra::Networking {

/// The scheme of a URL, lower case, without ':' ("" when there is none)
std::string schemeOfUrl(const std::string& url);

/// The host of a URL with an authority, lower case, without user info, port
/// or a trailing dot; IPv6 keeps its brackets ("" when there is none)
std::string hostOfUrl(const std::string& url);

/// Whether `host` is an IPv4 or (bracketed) IPv6 address
bool isIpAddress(const std::string& host);

/**
 * @brief Whether anyone can register a name directly under `host` ("com",
 * "co.uk", "github.io"), so no cookie may cover it.
 *
 * A built-in table of common suffixes, not the whole Public Suffix List: a
 * suffix it does not know counts as an ordinary domain. A single label
 * ("com", "localhost") always is one.
 */
bool isPublicSuffix(const std::string& host);

/// The public suffix and one label more ("example.co.uk"); the host itself
/// for an IP address or a public suffix
std::string registrableDomain(const std::string& host);

/**
 * @brief Whether two URLs are same-site (HTML "schemefully same site"): the
 * same scheme (ws is http, wss is https) and the same registrable domain.
 * A URL without a host (data:, file:, about:) is same-site with nothing.
 */
bool isSameSite(const std::string& a, const std::string& b);

} // namespace Zepra::Networking
