// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file idn.cpp
 * @brief Punycode (RFC 3492) and the address bar's host display rule
 */

#include "idn.hpp"

#include <cstdint>
#include <vector>

namespace Zepra::Networking::Idn {

namespace {

constexpr uint32_t kBase = 36, kTMin = 1, kTMax = 26, kSkew = 38, kDamp = 700;
constexpr uint32_t kInitialBias = 72, kInitialN = 128;
constexpr size_t kMaxLabel = 63;

char lowerAscii(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

bool hasNonAscii(const std::string& s) {
    for (unsigned char c : s) {
        if (c >= 0x80) return true;
    }
    return false;
}

// Strict UTF-8 decoding: overlong forms, surrogates and truncated sequences fail
bool decodeUtf8(const std::string& in, std::vector<uint32_t>& out) {
    out.clear();
    size_t i = 0;
    while (i < in.size()) {
        unsigned char c = static_cast<unsigned char>(in[i]);
        uint32_t cp;
        size_t len;
        if (c < 0x80) { cp = c; len = 1; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; len = 2; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; len = 3; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; len = 4; }
        else return false;
        if (i + len > in.size()) return false;
        for (size_t k = 1; k < len; ++k) {
            unsigned char cc = static_cast<unsigned char>(in[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) ||
            cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;
        }
        out.push_back(cp);
        i += len;
    }
    return true;
}

void appendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

uint32_t adapt(uint32_t delta, uint32_t numPoints, bool first) {
    delta = first ? delta / kDamp : delta / 2;
    delta += delta / numPoints;
    uint32_t k = 0;
    while (delta > ((kBase - kTMin) * kTMax) / 2) {
        delta /= kBase - kTMin;
        k += kBase;
    }
    return k + (kBase - kTMin + 1) * delta / (delta + kSkew);
}

char encodeDigit(uint32_t d) { return static_cast<char>(d < 26 ? 'a' + d : '0' + (d - 26)); }

int decodeDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0' + 26;
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    return -1;
}

bool punycodeEncode(const std::vector<uint32_t>& input, std::string& out) {
    out.clear();
    for (uint32_t cp : input) {
        if (cp < 0x80) out += lowerAscii(static_cast<char>(cp));
    }
    const uint32_t basic = static_cast<uint32_t>(out.size());
    uint32_t handled = basic;
    if (basic > 0) out += '-';
    uint32_t n = kInitialN, delta = 0, bias = kInitialBias;
    while (handled < input.size()) {
        uint32_t m = UINT32_MAX;
        for (uint32_t cp : input) {
            if (cp >= n && cp < m) m = cp;
        }
        if (m - n > (UINT32_MAX - delta) / (handled + 1)) return false;
        delta += (m - n) * (handled + 1);
        n = m;
        for (uint32_t cp : input) {
            if (cp < n && ++delta == 0) return false;
            if (cp != n) continue;
            uint32_t q = delta;
            for (uint32_t k = kBase;; k += kBase) {
                uint32_t t = k <= bias ? kTMin : (k >= bias + kTMax ? kTMax : k - bias);
                if (q < t) break;
                out += encodeDigit(t + (q - t) % (kBase - t));
                q = (q - t) / (kBase - t);
            }
            out += encodeDigit(q);
            bias = adapt(delta, handled + 1, handled == basic);
            delta = 0;
            ++handled;
        }
        ++delta;
        ++n;
    }
    return out.size() + 4 <= kMaxLabel;
}

bool punycodeDecode(const std::string& in, std::vector<uint32_t>& out) {
    out.clear();
    size_t lastDash = in.rfind('-');
    size_t start = 0;
    if (lastDash != std::string::npos) {
        for (size_t i = 0; i < lastDash; ++i) {
            unsigned char c = static_cast<unsigned char>(in[i]);
            if (c >= 0x80) return false;
            out.push_back(static_cast<uint32_t>(lowerAscii(static_cast<char>(c))));
        }
        start = lastDash + 1;
    }
    uint32_t n = kInitialN, i = 0, bias = kInitialBias;
    for (size_t pos = start; pos < in.size();) {
        uint32_t oldI = i, w = 1;
        for (uint32_t k = kBase;; k += kBase) {
            if (pos >= in.size()) return false;
            int digit = decodeDigit(in[pos++]);
            if (digit < 0) return false;
            if (static_cast<uint32_t>(digit) > (UINT32_MAX - i) / w) return false;
            i += static_cast<uint32_t>(digit) * w;
            uint32_t t = k <= bias ? kTMin : (k >= bias + kTMax ? kTMax : k - bias);
            if (static_cast<uint32_t>(digit) < t) break;
            if (w > UINT32_MAX / (kBase - t)) return false;
            w *= kBase - t;
        }
        uint32_t len = static_cast<uint32_t>(out.size()) + 1;
        bias = adapt(i - oldI, len, oldI == 0);
        if (i / len > UINT32_MAX - n) return false;
        n += i / len;
        i %= len;
        if (n > 0x10FFFF || (n >= 0xD800 && n <= 0xDFFF)) return false;
        out.insert(out.begin() + i, n);
        ++i;
    }
    return true;
}

std::vector<std::string> splitLabels(const std::string& host) {
    std::vector<std::string> labels;
    size_t start = 0;
    while (true) {
        size_t dot = host.find('.', start);
        labels.push_back(host.substr(start, dot == std::string::npos ? std::string::npos : dot - start));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return labels;
}

// Scripts, coarse: enough to tell a single-script label from a mixed one
enum Script { Common, Latin, Greek, Cyrillic, Armenian, Hebrew, Arabic, Indic, Thai, Han, Kana, Hangul, Other };

Script scriptOf(uint32_t cp) {
    if ((cp >= '0' && cp <= '9') || cp == '-') return Common;
    if ((cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z')) return Latin;
    if ((cp >= 0x00C0 && cp <= 0x024F && cp != 0x00D7 && cp != 0x00F7) || (cp >= 0x1E00 && cp <= 0x1EFF)) return Latin;
    if ((cp >= 0x0370 && cp <= 0x03FF) || (cp >= 0x1F00 && cp <= 0x1FFF)) return Greek;
    if (cp >= 0x0400 && cp <= 0x052F) return Cyrillic;
    if (cp >= 0x0530 && cp <= 0x058F) return Armenian;
    if (cp >= 0x0590 && cp <= 0x05FF) return Hebrew;
    if ((cp >= 0x0600 && cp <= 0x06FF) || (cp >= 0x0750 && cp <= 0x077F)) return Arabic;
    if (cp >= 0x0900 && cp <= 0x0DFF) return Indic;
    if (cp >= 0x0E00 && cp <= 0x0E7F) return Thai;
    if ((cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0x3400 && cp <= 0x4DBF)) return Han;
    if (cp >= 0x3040 && cp <= 0x30FF) return Kana;
    if ((cp >= 0xAC00 && cp <= 0xD7AF) || (cp >= 0x1100 && cp <= 0x11FF)) return Hangul;
    return Other;
}

// Cyrillic letters drawn like Latin ones (the whole-script confusables of
// Unicode TR 39, as Chromium lists them): a label made only of these reads as Latin
bool isLatinLookalikeCyrillic(uint32_t cp) {
    switch (cp) {
        case 0x0430: /* а */ case 0x0433: /* г */ case 0x0435: /* е */ case 0x043E: /* о */
        case 0x043F: /* п */ case 0x0440: /* р */ case 0x0441: /* с */ case 0x0443: /* у */
        case 0x0445: /* х */ case 0x044A: /* ъ */ case 0x044B: /* ы */ case 0x044C: /* ь */
        case 0x044E: /* ю */ case 0x0455: /* ѕ */ case 0x0456: /* і */ case 0x0458: /* ј */
        case 0x0461: /* ѡ */ case 0x0475: /* ѵ */ case 0x04AF: /* ү */ case 0x04BB: /* һ */
        case 0x04BD: /* ҽ */ case 0x04CF: /* ӏ */ case 0x0501: /* ԁ */ case 0x050D: /* ԍ */
        case 0x0517: /* ԗ */ case 0x051B: /* ԛ */ case 0x051D: /* ԝ */ case 0x042C: /* Ь */
            return true;
        default:
            return false;
    }
}

// Greek letters drawn like Latin ones
bool isLatinLookalikeGreek(uint32_t cp) {
    switch (cp) {
        case 0x03B1: /* α */ case 0x03B5: /* ε */ case 0x03B7: /* η */ case 0x03B9: /* ι */
        case 0x03BA: /* κ */ case 0x03BD: /* ν */ case 0x03BF: /* ο */ case 0x03C1: /* ρ */
        case 0x03C4: /* τ */ case 0x03C5: /* υ */ case 0x03C7: /* χ */ case 0x03C9: /* ω */
        case 0x03F2: /* ϲ */ case 0x03F3: /* ϳ */
            return true;
        default:
            return false;
    }
}

// A Unicode label the address bar may show as such. `tld`: the script of
// the name's last label (a Cyrillic name under .рф is not posing as Latin)
bool labelIsSafeToShow(const std::vector<uint32_t>& cps, Script tld) {
    Script main = Common;
    bool cjk = false;          // Han, Kana and Hangul mix in Japanese and Korean names
    bool onlyLookalikes = true;
    for (uint32_t cp : cps) {
        Script s = scriptOf(cp);
        if (s == Other) return false;
        if (s == Common) continue;
        if (s == Han || s == Kana || s == Hangul) {
            cjk = true;
            s = Han;
        }
        if (s == Latin && cjk) continue;     // "abc漢字" is common in Asian brand names
        if (main == Common) main = s;
        else if (main != s && !(main == Latin && s == Han)) return false;
        if (s == Han && main == Latin) main = Han;
        if (s == Cyrillic && !isLatinLookalikeCyrillic(cp)) onlyLookalikes = false;
        else if (s == Greek && !isLatinLookalikeGreek(cp)) onlyLookalikes = false;
        else if (s != Cyrillic && s != Greek) onlyLookalikes = false;
    }
    if ((main == Cyrillic || main == Greek) && onlyLookalikes && tld != main) return false;
    return true;
}

// The script of a label as the address bar would show it (Common: ASCII or undecodable)
Script labelScript(const std::string& label) {
    std::vector<uint32_t> cps;
    if (label.size() > 4 && lowerAscii(label[0]) == 'x' && lowerAscii(label[1]) == 'n' && label[2] == '-' &&
        label[3] == '-') {
        if (!punycodeDecode(label.substr(4), cps)) return Common;
    }
    for (uint32_t cp : cps) {
        Script s = scriptOf(cp);
        if (s != Common) return s;
    }
    return Common;
}

} // namespace

std::string toAscii(const std::string& host) {
    if (!hasNonAscii(host)) {
        std::string lower = host;
        for (char& c : lower) c = lowerAscii(c);
        return lower;
    }
    std::string out;
    for (const std::string& label : splitLabels(host)) {
        std::string encoded;
        if (hasNonAscii(label)) {
            std::vector<uint32_t> cps;
            if (!decodeUtf8(label, cps) || cps.empty()) return "";
            // Lowercase the ASCII and Latin-1/Greek/Cyrillic capitals simply
            for (uint32_t& cp : cps) {
                if (cp >= 'A' && cp <= 'Z') cp += 32;
                else if ((cp >= 0x00C0 && cp <= 0x00DE && cp != 0x00D7) ||
                         (cp >= 0x0391 && cp <= 0x03AB && cp != 0x03A2)) cp += 32;
                else if (cp >= 0x0410 && cp <= 0x042F) cp += 32;
                else if (cp >= 0x0400 && cp <= 0x040F) cp += 80;
            }
            std::string puny;
            if (!punycodeEncode(cps, puny)) return "";
            encoded = "xn--" + puny;
        } else {
            encoded = label;
            for (char& c : encoded) c = lowerAscii(c);
            if (encoded.size() > kMaxLabel) return "";
        }
        out += encoded;
        out += '.';
    }
    out.pop_back();
    return out;
}

std::string toUnicode(const std::string& host) {
    std::string out;
    bool first = true;
    for (const std::string& label : splitLabels(host)) {
        if (!first) out += '.';
        first = false;
        if (label.size() > 4 && (label[0] == 'x' || label[0] == 'X') && (label[1] == 'n' || label[1] == 'N') &&
            label[2] == '-' && label[3] == '-') {
            std::vector<uint32_t> cps;
            if (punycodeDecode(label.substr(4), cps)) {
                for (uint32_t cp : cps) appendUtf8(out, cp);
                continue;
            }
        }
        out += label;
    }
    return out;
}

std::string displayHost(const std::string& asciiHost) {
    std::string out;
    bool first = true;
    const std::vector<std::string> labels = splitLabels(asciiHost);
    const Script tld = labels.empty() ? Common : labelScript(labels.back());
    for (const std::string& label : labels) {
        if (!first) out += '.';
        first = false;
        if (label.size() > 4 && lowerAscii(label[0]) == 'x' && lowerAscii(label[1]) == 'n' && label[2] == '-' &&
            label[3] == '-') {
            std::vector<uint32_t> cps;
            if (punycodeDecode(label.substr(4), cps) && labelIsSafeToShow(cps, tld)) {
                for (uint32_t cp : cps) appendUtf8(out, cp);
                continue;
            }
        }
        out += label;
    }
    return out;
}

std::string asciiUrl(const std::string& url) {
    if (!hasNonAscii(url)) return url;
    size_t schemeEnd = url.find("://");
    if (schemeEnd == std::string::npos) return url;
    size_t authorityStart = schemeEnd + 3;
    size_t authorityEnd = url.find_first_of("/?#", authorityStart);
    if (authorityEnd == std::string::npos) authorityEnd = url.size();
    std::string authority = url.substr(authorityStart, authorityEnd - authorityStart);
    size_t at = authority.rfind('@');
    size_t hostStart = at == std::string::npos ? 0 : at + 1;
    if (hostStart < authority.size() && authority[hostStart] == '[') return url;   // IPv6 literal
    size_t colon = authority.find(':', hostStart);
    size_t hostEnd = colon == std::string::npos ? authority.size() : colon;
    std::string host = authority.substr(hostStart, hostEnd - hostStart);
    if (!hasNonAscii(host)) return url;
    std::string ascii = toAscii(host);
    if (ascii.empty()) return url;   // left as is: the request is refused as an invalid host
    return url.substr(0, authorityStart + hostStart) + ascii + url.substr(authorityStart + hostEnd);
}

} // namespace Zepra::Networking::Idn
