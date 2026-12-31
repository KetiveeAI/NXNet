// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file http_response_reader.hpp
 * @brief Reads one HTTP/1.x response off a connection and finds where it ends
 *
 * The body length comes from the response itself (RFC 9112 section 6.3):
 * no body for HEAD/1xx/204/304, chunked decoding, Content-Length, or read
 * until the server closes. Reading stops as soon as the body is complete,
 * so the connection can carry the next request.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace Zepra::Networking {

/**
 * @brief Reads up to len bytes into buf
 * @return bytes read (> 0), 0 when the peer closed, -1 on error or timeout
 */
using HttpReadFn = std::function<long(char* buf, size_t len)>;

/** @brief Takes a piece of a body; false: no more */
using HttpBodyFn = std::function<bool(const uint8_t* data, size_t size)>;

struct HttpWireResponse {
    int versionMinor = 1;              // HTTP/1.<minor>
    int statusCode = 0;
    std::string statusMessage;
    std::vector<std::pair<std::string, std::string>> headers;  // in arrival order
    std::vector<uint8_t> body;         // chunked framing removed
    long long contentLength = -1;      // what Content-Length says the body has, -1: nothing
    bool complete = false;             // body ended where the framing said it would
    bool stopped = false;              // `progress` said no; there is no body
    bool keepAlive = false;            // connection may carry another request
    size_t bytesReceived = 0;          // raw bytes read off the connection
    std::string error;                 // set when no response head could be read

    /** @brief First header with this name (case-insensitive), or nullptr */
    const std::string* header(const std::string& name) const;
};

/**
 * @brief Reads one response; 1xx interim responses (except 101) are skipped
 * @param headRequest the request was HEAD, so the response has no body
 * @param progress asked with the size of the body so far: once the head is in
 *        `out`, before each read after that, and at the end. False: stop reading.
 * @param sink asked once, when the head of a response with a body is in `out`:
 *        the function that gets the body in place of out.body (false from it:
 *        stop reading), or an empty one
 * @return false when no valid status line and headers arrived (see out.error)
 */
bool readHttpResponse(const HttpReadFn& read, bool headRequest, HttpWireResponse& out,
                      const std::function<bool(size_t held)>& progress = {},
                      const std::function<HttpBodyFn()>& sink = {});

} // namespace Zepra::Networking
