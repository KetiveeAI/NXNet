// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file content_decoding.hpp
 * @brief Undoes HTTP Content-Encoding (gzip, deflate) on a response body
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace Zepra::Networking {

/** @brief The Accept-Encoding value for the codings decodeContentEncoding() handles */
inline constexpr const char* kAcceptEncoding = "gzip, deflate";

/**
 * @brief Decodes body in place for a Content-Encoding header value
 *
 * Handles "gzip", "x-gzip", "deflate" (zlib-wrapped or raw, servers send both)
 * and "identity", including lists such as "gzip, gzip" (applied in order, so
 * undone in reverse). On failure body is left as it was and error says why.
 * @return true if body now holds the decoded bytes (or needed no decoding)
 */
bool decodeContentEncoding(const std::string& encoding, std::vector<uint8_t>& body, std::string& error);

} // namespace Zepra::Networking
