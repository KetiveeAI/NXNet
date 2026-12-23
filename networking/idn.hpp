/**
 * @file idn.hpp
 * @brief Internationalised host names: Punycode (RFC 3492) and IDNA labels
 *
 * DNS and the Host header carry ASCII only, so a host typed or linked as
 * "bücher.example" goes out as "xn--bcher-kva.example". The address bar
 * shows the Unicode form only when it cannot be mistaken for another host
 * (see displayHost).
 */

#pragma once

#include <string>

namespace Zepra::Networking::Idn {

/// The ASCII (xn--) form of `host`, lowercased. Hosts that are already ASCII
/// come back lowercased; "" when a label is not valid UTF-8 or too long.
std::string toAscii(const std::string& host);

/// The Unicode form of `host`: each xn-- label decoded. A label that does not
/// decode is kept as written.
std::string toUnicode(const std::string& host);

/// What the address bar shows for an ASCII host: its Unicode form when every
/// decoded label uses one script (plus digits and hyphens), else the xn--
/// form, so a Cyrillic "аpple.com" never passes for "apple.com".
std::string displayHost(const std::string& asciiHost);

/// `url` with a non-ASCII host replaced by its ASCII form (userinfo, port,
/// path and query untouched). Returns `url` unchanged when it has no
/// authority or the host is ASCII already.
std::string asciiUrl(const std::string& url);

} // namespace Zepra::Networking::Idn
