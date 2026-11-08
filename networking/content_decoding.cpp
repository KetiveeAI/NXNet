// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file content_decoding.cpp
 * @brief gzip / deflate response bodies through zlib
 */

#include "content_decoding.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>

namespace Zepra::Networking {

namespace {

constexpr size_t MAX_DECODED = 256u * 1024 * 1024;  // a "zip bomb" stops here

std::string trimLower(const std::string& s) {
    size_t b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    size_t e = s.find_last_not_of(" \t");
    std::string out = s.substr(b, e - b + 1);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

// windowBits: 16+MAX_WBITS gzip, MAX_WBITS zlib, -MAX_WBITS raw deflate.
// Concatenated gzip members (allowed by RFC 1952) are all decoded.
bool inflateWith(int windowBits, const std::vector<uint8_t>& in, std::vector<uint8_t>& out, std::string& error) {
    out.clear();
    size_t offset = 0;
    do {
        z_stream zs = {};
        if (inflateInit2(&zs, windowBits) != Z_OK) {
            error = "zlib init failed";
            return false;
        }
        zs.next_in = const_cast<Bytef*>(in.data() + offset);
        zs.avail_in = static_cast<uInt>(in.size() - offset);
        uint8_t chunk[64 * 1024];
        int rc = Z_OK;
        while (rc != Z_STREAM_END) {
            zs.next_out = chunk;
            zs.avail_out = sizeof(chunk);
            rc = inflate(&zs, Z_NO_FLUSH);
            if (rc != Z_OK && rc != Z_STREAM_END) {
                // Input that ends mid-stream still yields what was decoded so far,
                // like browsers do for a truncated body
                bool truncated = rc == Z_BUF_ERROR && zs.avail_in == 0;
                out.insert(out.end(), chunk, chunk + (sizeof(chunk) - zs.avail_out));
                inflateEnd(&zs);
                if (truncated && !out.empty()) return true;
                error = zs.msg ? zs.msg : "corrupt compressed data";
                return false;
            }
            out.insert(out.end(), chunk, chunk + (sizeof(chunk) - zs.avail_out));
            if (out.size() > MAX_DECODED) {
                inflateEnd(&zs);
                error = "decoded body too large";
                return false;
            }
        }
        offset = in.size() - zs.avail_in;
        inflateEnd(&zs);
        // Another gzip member follows only if its magic bytes do (trailing junk is ignored)
    } while (windowBits > MAX_WBITS && offset + 1 < in.size() && in[offset] == 0x1f && in[offset + 1] == 0x8b);
    return true;
}

bool decodeOne(const std::string& coding, std::vector<uint8_t>& body, std::string& error) {
    if (coding.empty() || coding == "identity") return true;
    std::vector<uint8_t> out;
    if (coding == "gzip" || coding == "x-gzip") {
        if (!inflateWith(16 + MAX_WBITS, body, out, error)) return false;
    } else if (coding == "deflate") {
        // "deflate" should be zlib-wrapped, but some servers send raw deflate
        std::string zlibError;
        if (!inflateWith(MAX_WBITS, body, out, zlibError) &&
            !inflateWith(-MAX_WBITS, body, out, error)) return false;
    } else {
        error = "unsupported Content-Encoding: " + coding;
        return false;
    }
    body.swap(out);
    return true;
}

} // namespace

bool decodeContentEncoding(const std::string& encoding, std::vector<uint8_t>& body, std::string& error) {
    std::vector<std::string> codings;
    size_t start = 0;
    for (;;) {
        size_t comma = encoding.find(',', start);
        codings.push_back(trimLower(encoding.substr(start, comma == std::string::npos ? std::string::npos
                                                                                      : comma - start)));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    if (body.empty()) return true;  // HEAD, 204, 304 and empty bodies

    std::vector<uint8_t> work = body;
    for (auto it = codings.rbegin(); it != codings.rend(); ++it) {
        if (!decodeOne(*it, work, error)) return false;
    }
    body.swap(work);
    return true;
}

} // namespace Zepra::Networking
