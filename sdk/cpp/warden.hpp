// Warden C++ SDK: a single header (C++17).
//
//   #include "warden.hpp"
//   warden::Client app("YOUR_APP_ID", "YOUR_PUBLIC_KEY", "1.0", "https://wardenauth.dev/api/v1");
//   if (!app.init().success) return 1;
//   auto res = app.license(key);
//
// Windows: no dependencies. It uses WinHTTP and the system RNG; Visual Studio links them
// automatically, MinGW needs `-lwinhttp -lbcrypt`.
// Linux / macOS: the system libcurl (`-lcurl`).
//
// Every response is verified against your application's Ed25519 public key, and the nonce and
// timestamp are checked, so a fake or tampered auth server is rejected. SHA-2, Ed25519
// verification (a port of TweetNaCl's) and JSON are implemented below.
#ifndef WARDEN_HPP
#define WARDEN_HPP

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>
#ifdef _MSC_VER
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#endif
#else
#include <curl/curl.h>
#include <unistd.h>
#endif

namespace warden {

inline constexpr const char* kSdkVersion = "1.2.0";

// ============================================================================================
// JSON
// ============================================================================================

class Json {
public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Json() = default;
    static Json parse(const std::string& text, bool* ok = nullptr) {
        size_t i = 0;
        Json out;
        bool good = parse_value(text, i, out, 0);
        skip_ws(text, i);
        if (i != text.size()) good = false;
        if (ok) *ok = good;
        return good ? out : Json();
    }

    Type type() const { return type_; }
    bool is_null() const { return type_ == Type::Null; }
    bool is_bool() const { return type_ == Type::Bool; }
    bool is_number() const { return type_ == Type::Number; }
    bool is_string() const { return type_ == Type::String; }
    bool is_array() const { return type_ == Type::Array; }
    bool is_object() const { return type_ == Type::Object; }

    bool as_bool() const { return type_ == Type::Bool && bool_; }
    double as_number() const { return type_ == Type::Number ? number_ : 0; }
    int64_t as_int() const { return type_ == Type::Number ? static_cast<int64_t>(std::llround(number_)) : 0; }
    const std::string& as_string() const {
        static const std::string empty;
        return type_ == Type::String ? string_ : empty;
    }
    const std::vector<Json>& items() const {
        static const std::vector<Json> empty;
        return type_ == Type::Array ? array_ : empty;
    }
    const std::map<std::string, Json>& members() const {
        static const std::map<std::string, Json> empty;
        return type_ == Type::Object ? object_ : empty;
    }
    bool contains(const std::string& key) const { return type_ == Type::Object && object_.count(key) > 0; }
    // Missing keys (or non-objects) give null, so lookups can be chained safely.
    const Json& operator[](const std::string& key) const {
        static const Json null;
        if (type_ != Type::Object) return null;
        auto it = object_.find(key);
        return it == object_.end() ? null : it->second;
    }

private:
    Type type_ = Type::Null;
    bool bool_ = false;
    double number_ = 0;
    std::string string_;
    std::vector<Json> array_;
    std::map<std::string, Json> object_;

    static void skip_ws(const std::string& s, size_t& i) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
    }

    static void append_utf8(std::string& out, uint32_t cp) {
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

    static bool parse_hex4(const std::string& s, size_t i, uint32_t& out) {
        if (i + 4 > s.size()) return false;
        out = 0;
        for (size_t k = 0; k < 4; ++k) {
            char c = s[i + k];
            out <<= 4;
            if (c >= '0' && c <= '9') out |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') out |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') out |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        return true;
    }

    static bool parse_string(const std::string& s, size_t& i, std::string& out) {
        if (i >= s.size() || s[i] != '"') return false;
        ++i;
        while (i < s.size()) {
            char c = s[i++];
            if (c == '"') return true;
            if (c != '\\') {
                out += c;
                continue;
            }
            if (i >= s.size()) return false;
            char e = s[i++];
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    uint32_t cp;
                    if (!parse_hex4(s, i, cp)) return false;
                    i += 4;
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                        uint32_t lo;
                        if (parse_hex4(s, i + 2, lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            i += 6;
                        }
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    static bool parse_value(const std::string& s, size_t& i, Json& out, int depth) {
        if (depth > 64) return false;
        skip_ws(s, i);
        if (i >= s.size()) return false;
        char c = s[i];
        if (c == '{') {
            out.type_ = Type::Object;
            ++i;
            skip_ws(s, i);
            if (i < s.size() && s[i] == '}') return ++i, true;
            while (true) {
                skip_ws(s, i);
                std::string key;
                if (!parse_string(s, i, key)) return false;
                skip_ws(s, i);
                if (i >= s.size() || s[i] != ':') return false;
                ++i;
                Json value;
                if (!parse_value(s, i, value, depth + 1)) return false;
                out.object_[key] = std::move(value);
                skip_ws(s, i);
                if (i < s.size() && s[i] == ',') { ++i; continue; }
                if (i < s.size() && s[i] == '}') return ++i, true;
                return false;
            }
        }
        if (c == '[') {
            out.type_ = Type::Array;
            ++i;
            skip_ws(s, i);
            if (i < s.size() && s[i] == ']') return ++i, true;
            while (true) {
                Json value;
                if (!parse_value(s, i, value, depth + 1)) return false;
                out.array_.push_back(std::move(value));
                skip_ws(s, i);
                if (i < s.size() && s[i] == ',') { ++i; continue; }
                if (i < s.size() && s[i] == ']') return ++i, true;
                return false;
            }
        }
        if (c == '"') {
            out.type_ = Type::String;
            return parse_string(s, i, out.string_);
        }
        if (s.compare(i, 4, "true") == 0) { out.type_ = Type::Bool; out.bool_ = true; i += 4; return true; }
        if (s.compare(i, 5, "false") == 0) { out.type_ = Type::Bool; out.bool_ = false; i += 5; return true; }
        if (s.compare(i, 4, "null") == 0) { out.type_ = Type::Null; i += 4; return true; }
        // Number. from_chars is locale-independent (strtod would honour a "," decimal locale).
        size_t start = i;
        while (i < s.size() && (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '-' || s[i] == '+' || s[i] == '.' || s[i] == 'e' || s[i] == 'E')) ++i;
        if (start == i) return false;
        double value = 0;
        auto [ptr, ec] = std::from_chars(s.data() + start, s.data() + i, value);
        if (ec != std::errc() || ptr != s.data() + i) return false;
        out.type_ = Type::Number;
        out.number_ = value;
        return true;
    }
};

namespace detail {

inline std::string json_quote(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out + "\"";
}

inline std::string json_object(const std::map<std::string, std::string>& fields) {
    std::string out = "{";
    for (const auto& [k, v] : fields) {
        if (out.size() > 1) out += ',';
        out += json_quote(k) + ':' + json_quote(v);
    }
    return out + "}";
}

// ============================================================================================
// Hex, SHA-256, SHA-512
// ============================================================================================

inline std::string to_hex(const uint8_t* data, size_t len) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 15];
    }
    return out;
}

inline std::optional<std::vector<uint8_t>> from_hex(const std::string& hex) {
    if (hex.size() % 2) return std::nullopt;
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        auto [p, ec] = std::from_chars(hex.data() + 2 * i, hex.data() + 2 * i + 2, out[i], 16);
        if (ec != std::errc() || p != hex.data() + 2 * i + 2) return std::nullopt;
    }
    return out;
}

inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
inline uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

inline std::vector<uint8_t> sha256(const uint8_t* data, size_t len) {
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    uint64_t bits = static_cast<uint64_t>(len) * 8;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>(bits >> (i * 8)));
    for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(msg[chunk + 4 * i]) << 24) | (uint32_t(msg[chunk + 4 * i + 1]) << 16) |
                   (uint32_t(msg[chunk + 4 * i + 2]) << 8) | uint32_t(msg[chunk + 4 * i + 3]);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = hh + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
            uint32_t t2 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::vector<uint8_t> out(32);
    for (int i = 0; i < 32; ++i) out[i] = static_cast<uint8_t>(h[i / 4] >> (24 - 8 * (i % 4)));
    return out;
}

inline std::string sha256_hex(const std::string& s) {
    auto d = sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return to_hex(d.data(), d.size());
}

inline std::vector<uint8_t> sha512(const uint8_t* data, size_t len) {
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
    };
    uint64_t h[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                     0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while (msg.size() % 128 != 112) msg.push_back(0);
    for (int i = 0; i < 8; ++i) msg.push_back(0);  // high 64 bits of the 128-bit length
    uint64_t bits = static_cast<uint64_t>(len) * 8;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>(bits >> (i * 8)));
    for (size_t chunk = 0; chunk < msg.size(); chunk += 128) {
        uint64_t w[80];
        for (int i = 0; i < 16; ++i) {
            w[i] = 0;
            for (int k = 0; k < 8; ++k) w[i] = (w[i] << 8) | msg[chunk + 8 * i + k];
        }
        for (int i = 16; i < 80; ++i) {
            uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; ++i) {
            uint64_t t1 = hh + (rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
            uint64_t t2 = (rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::vector<uint8_t> out(64);
    for (int i = 0; i < 64; ++i) out[i] = static_cast<uint8_t>(h[i / 8] >> (56 - 8 * (i % 8)));
    return out;
}

// ============================================================================================
// Ed25519 verification: field elements are 16 limbs of 16 bits in int64, as in TweetNaCl.
// ============================================================================================

struct Gf {
    int64_t v[16] = {};
};

inline Gf gf(int64_t x) {
    Gf o;
    o.v[0] = x;
    return o;
}

inline void car(Gf& o) {
    for (int i = 0; i < 16; ++i) {
        o.v[i] += int64_t(1) << 16;
        int64_t c = o.v[i] >> 16;  // arithmetic shift (floor), as in TweetNaCl
        if (i < 15) o.v[i + 1] += c - 1;
        else o.v[0] += 38 * (c - 1);
        o.v[i] -= c * (int64_t(1) << 16);
    }
}

inline Gf add(const Gf& a, const Gf& b) { Gf o; for (int i = 0; i < 16; ++i) o.v[i] = a.v[i] + b.v[i]; return o; }
inline Gf sub(const Gf& a, const Gf& b) { Gf o; for (int i = 0; i < 16; ++i) o.v[i] = a.v[i] - b.v[i]; return o; }

inline Gf mul(const Gf& a, const Gf& b) {
    int64_t t[31] = {};
    for (int i = 0; i < 16; ++i)
        for (int j = 0; j < 16; ++j) t[i + j] += a.v[i] * b.v[j];
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    Gf o;
    for (int i = 0; i < 16; ++i) o.v[i] = t[i];
    car(o);
    car(o);
    return o;
}

inline Gf sq(const Gf& a) { return mul(a, a); }

inline Gf inv(const Gf& i) {
    Gf c = i;
    for (int a = 253; a >= 0; --a) {
        c = sq(c);
        if (a != 2 && a != 4) c = mul(c, i);
    }
    return c;
}

inline Gf pow2523(const Gf& i) {
    Gf c = i;
    for (int a = 250; a >= 0; --a) {
        c = sq(c);
        if (a != 1) c = mul(c, i);
    }
    return c;
}

inline void pack25519(uint8_t out[32], const Gf& n) {
    Gf t = n;
    car(t);
    car(t);
    car(t);
    for (int j = 0; j < 2; ++j) {
        Gf m;
        m.v[0] = t.v[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m.v[i] = t.v[i] - 0xffff - ((m.v[i - 1] >> 16) & 1);
            m.v[i - 1] &= 0xffff;
        }
        m.v[15] = t.v[15] - 0x7fff - ((m.v[14] >> 16) & 1);
        int64_t b = (m.v[15] >> 16) & 1;
        m.v[14] &= 0xffff;
        if (b == 0) t = m;
    }
    for (int i = 0; i < 16; ++i) {
        out[2 * i] = static_cast<uint8_t>(t.v[i] & 0xff);
        out[2 * i + 1] = static_cast<uint8_t>((t.v[i] >> 8) & 0xff);
    }
}

inline bool gf_equal(const Gf& a, const Gf& b) {
    uint8_t x[32], y[32];
    pack25519(x, a);
    pack25519(y, b);
    return std::memcmp(x, y, 32) == 0;
}

inline int parity(const Gf& a) {
    uint8_t d[32];
    pack25519(d, a);
    return d[0] & 1;
}

inline Gf unpack25519(const uint8_t* n) {
    Gf o;
    for (int i = 0; i < 16; ++i) o.v[i] = n[2 * i] + (int64_t(n[2 * i + 1]) << 8);
    o.v[15] &= 0x7fff;
    return o;
}

struct Point {
    Gf x, y, z, t;
};

struct Curve {
    Gf d, d2, sqrt_m1;
    Point base;
};

inline bool decode_point(const uint8_t s[32], bool negate, const Curve& c, Point& out);

inline const Curve& curve() {
    static const Curve c = [] {
        Curve k;
        k.d = mul(sub(gf(0), gf(121665)), inv(gf(121666)));
        k.d2 = add(k.d, k.d);
        k.sqrt_m1 = mul(sq(pow2523(gf(2))), gf(2));  // sqrt(-1) = 2^((p-1)/4)
        uint8_t y[32];
        pack25519(y, mul(gf(4), inv(gf(5))));        // base point: y = 4/5, x even
        decode_point(y, false, k, k.base);
        return k;
    }();
    return c;
}

// Decompresses a point; negate=true gives -P (verification uses -A).
inline bool decode_point(const uint8_t s[32], bool negate, const Curve& c, Point& out) {
    Gf y = unpack25519(s);
    Gf one = gf(1);
    Gf num = sq(y);
    Gf den = mul(num, c.d);
    num = sub(num, one);
    den = add(one, den);
    Gf den2 = sq(den), den4 = sq(den2), den6 = mul(den4, den2);
    Gf t = mul(mul(den6, num), den);
    t = pow2523(t);
    t = mul(mul(mul(t, num), den), den);
    Gf x = mul(t, den);
    if (!gf_equal(mul(sq(x), den), num)) x = mul(x, c.sqrt_m1);
    if (!gf_equal(mul(sq(x), den), num)) return false;
    int sign = s[31] >> 7;
    if ((parity(x) == sign) == negate) x = sub(gf(0), x);
    out = {x, y, one, mul(x, y)};
    return true;
}

inline Point point_add(const Point& p, const Point& q, const Curve& c) {
    Gf a = mul(sub(p.y, p.x), sub(q.y, q.x));
    Gf b = mul(add(p.x, p.y), add(q.x, q.y));
    Gf cc = mul(mul(p.t, q.t), c.d2);
    Gf d = mul(p.z, q.z);
    d = add(d, d);
    Gf e = sub(b, a), f = sub(d, cc), g = add(d, cc), h = add(b, a);
    return {mul(e, f), mul(h, g), mul(g, f), mul(e, h)};
}

inline void pack_point(uint8_t out[32], const Point& p) {
    Gf zi = inv(p.z);
    Gf tx = mul(p.x, zi), ty = mul(p.y, zi);
    pack25519(out, ty);
    out[31] ^= static_cast<uint8_t>(parity(tx) << 7);
}

// [s]P for a 32-byte little-endian scalar (public data, so a plain double-and-add is fine).
inline Point scalar_mult(const Point& p, const uint8_t s[32], const Curve& c) {
    Point r{gf(0), gf(1), gf(1), gf(0)};
    for (int i = 255; i >= 0; --i) {
        r = point_add(r, r, c);
        if ((s[i / 8] >> (i & 7)) & 1) r = point_add(r, p, c);
    }
    return r;
}

inline const int64_t kL[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                               0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

// A 64-byte little-endian number mod L (TweetNaCl's modL).
inline void reduce(uint8_t r[32], const uint8_t h[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = h[i];
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * kL[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * kL[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) x[j] -= carry * kL[j];
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = static_cast<uint8_t>(x[i] & 255);
    }
}

inline bool less_than_l(const uint8_t s[32]) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] != kL[i]) return s[i] < kL[i];
    }
    return false;
}

}  // namespace detail

/// RFC 8032 Ed25519 signature verification.
inline bool ed25519_verify(const uint8_t sig[64], const uint8_t* msg, size_t msg_len, const uint8_t pub[32]) {
    using namespace detail;
    const Curve& c = curve();
    Point neg_a;
    if (!decode_point(pub, true, c, neg_a) || !less_than_l(sig + 32)) return false;
    std::vector<uint8_t> input(sig, sig + 32);
    input.insert(input.end(), pub, pub + 32);
    input.insert(input.end(), msg, msg + msg_len);
    auto digest = sha512(input.data(), input.size());
    uint8_t h[32];
    reduce(h, digest.data());
    // [s]B + [h](-A) must equal R.
    Point p = point_add(scalar_mult(c.base, sig + 32, c), scalar_mult(neg_a, h, c), c);
    uint8_t packed[32];
    pack_point(packed, p);
    return std::memcmp(packed, sig, 32) == 0;
}

// ============================================================================================
// Platform: HTTP, randomness, machine id
// ============================================================================================

namespace detail {

struct HttpResult {
    long status = 0;  // 0 = no response
    std::map<std::string, std::string> headers;  // lower-case names
    std::string body;
    std::string error;
};

#ifdef _WIN32
inline std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

inline std::string narrow(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

inline HttpResult http(const std::string& method, const std::string& url, const std::string& body,
                       const std::map<std::string, std::string>& headers) {
    HttpResult res;
    std::wstring wurl = widen(url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof parts;
    wchar_t host[256] = {}, path[2048] = {};
    parts.lpszHostName = host;
    parts.dwHostNameLength = 256;
    parts.lpszUrlPath = path;
    parts.dwUrlPathLength = 2048;
    wchar_t extra[2048] = {};
    parts.lpszExtraInfo = extra;
    parts.dwExtraInfoLength = 2048;
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &parts)) {
        res.error = "invalid URL";
        return res;
    }
    HINTERNET session = WinHttpOpen(L"warden-cpp/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {  // WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY needs Windows 8.1+
        session = WinHttpOpen(L"warden-cpp/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                              WINHTTP_NO_PROXY_BYPASS, 0);
    }
    if (!session) {
        res.error = "WinHttpOpen failed";
        return res;
    }
    WinHttpSetTimeouts(session, 15000, 15000, 15000, 15000);
    HINTERNET connect = WinHttpConnect(session, host, parts.nPort, 0);
    std::wstring target = std::wstring(path) + extra;
    HINTERNET request = connect ? WinHttpOpenRequest(connect, widen(method).c_str(), target.c_str(), nullptr, WINHTTP_NO_REFERER,
                                                     WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                     parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0)
                                : nullptr;
    auto cleanup = [&] {
        if (request) WinHttpCloseHandle(request);
        if (connect) WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
    };
    if (!request) {
        res.error = "could not open a connection";
        cleanup();
        return res;
    }
    std::wstring header_block;
    for (const auto& [k, v] : headers) header_block += widen(k + ": " + v + "\r\n");
    BOOL ok = WinHttpSendRequest(request, header_block.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : header_block.c_str(),
                                 header_block.empty() ? 0 : static_cast<DWORD>(-1L),
                                 body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
                                 static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0);
    if (!ok || !WinHttpReceiveResponse(request, nullptr)) {
        res.error = "request failed (error " + std::to_string(GetLastError()) + ")";
        cleanup();
        return res;
    }
    DWORD status = 0, size = sizeof status;
    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status,
                        &size, WINHTTP_NO_HEADER_INDEX);
    res.status = static_cast<long>(status);

    DWORD raw_len = 0;
    WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, WINHTTP_NO_OUTPUT_BUFFER, &raw_len,
                        WINHTTP_NO_HEADER_INDEX);
    if (raw_len > 0) {
        std::wstring raw(raw_len / sizeof(wchar_t), L'\0');
        if (WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, raw.data(), &raw_len,
                                WINHTTP_NO_HEADER_INDEX)) {
            std::string text = narrow(raw);
            size_t pos = 0;
            while (pos < text.size()) {
                size_t end = text.find("\r\n", pos);
                if (end == std::string::npos) end = text.size();
                std::string line = text.substr(pos, end - pos);
                size_t colon = line.find(':');
                if (colon != std::string::npos) {
                    std::string key = line.substr(0, colon);
                    std::transform(key.begin(), key.end(), key.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
                    std::string value = line.substr(colon + 1);
                    value.erase(0, value.find_first_not_of(" \t"));
                    value.erase(value.find_last_not_of(" \t") + 1);
                    res.headers[key] = value;
                }
                pos = end + 2;
            }
        }
    }
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request, &available) || available == 0) break;
        std::string chunk(available, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(request, chunk.data(), available, &read) || read == 0) break;
        res.body.append(chunk.data(), read);
    }
    cleanup();
    return res;
}

inline void random_bytes(uint8_t* out, size_t len) {
    BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

inline std::string machine_id() {
    // KEY_WOW64_64KEY: MachineGuid only exists in the 64-bit view, so 32-bit builds must ask for it.
    HKEY key;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return {};
    char buf[128] = {};
    DWORD size = sizeof buf - 1, type = 0;
    LONG rc = RegQueryValueExA(key, "MachineGuid", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size);
    RegCloseKey(key);
    return rc == ERROR_SUCCESS && type == REG_SZ ? std::string(buf) : std::string{};
}

inline std::string executable_path() {
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH * 4);
    return n ? narrow(std::wstring(buf, n)) : std::string{};
}

inline std::ifstream open_binary(const std::string& path) { return std::ifstream(widen(path).c_str(), std::ios::binary); }
#else
inline size_t curl_write(char* ptr, size_t size, size_t n, void* ud) {
    static_cast<std::string*>(ud)->append(ptr, size * n);
    return size * n;
}

inline size_t curl_header(char* ptr, size_t size, size_t n, void* ud) {
    std::string line(ptr, size * n);
    size_t colon = line.find(':');
    if (colon != std::string::npos) {
        std::string key = line.substr(0, colon);
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        std::string value = line.substr(colon + 1);
        value.erase(0, value.find_first_not_of(" \t"));
        value.erase(value.find_last_not_of("\r\n \t") + 1);
        (*static_cast<std::map<std::string, std::string>*>(ud))[key] = value;
    }
    return size * n;
}

inline HttpResult http(const std::string& method, const std::string& url, const std::string& body,
                       const std::map<std::string, std::string>& headers) {
    static const bool initialized = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    HttpResult res;
    CURL* curl = initialized ? curl_easy_init() : nullptr;
    if (!curl) {
        res.error = "could not initialise libcurl";
        return res;
    }
    curl_slist* list = nullptr;
    for (const auto& [k, v] : headers) list = curl_slist_append(list, (k + ": " + v).c_str());
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (method == "POST") {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.data());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &res.body);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, curl_header);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &res.headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
    CURLcode rc = curl_easy_perform(curl);
    if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &res.status);
    else res.error = curl_easy_strerror(rc);
    curl_slist_free_all(list);
    curl_easy_cleanup(curl);
    return res;
}

inline void random_bytes(uint8_t* out, size_t len) {
    std::ifstream f("/dev/urandom", std::ios::binary);
    f.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
}

inline std::string machine_id() {
    for (const char* path : {"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
        std::ifstream f(path);
        std::string id;
        if (f && std::getline(f, id) && !id.empty()) return id;
    }
#ifdef __APPLE__
    if (FILE* p = popen("ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null", "r")) {
        char line[512];
        std::string id;
        while (fgets(line, sizeof line, p)) {
            std::string s(line);
            size_t k = s.find("\"IOPlatformUUID\" = \"");
            if (k != std::string::npos) {
                size_t start = k + 20, end = s.find('"', start);
                id = s.substr(start, end - start);
            }
        }
        pclose(p);
        if (!id.empty()) return id;
    }
#endif
    return {};
}

inline std::string executable_path() {
#ifdef __APPLE__
    return {};
#else
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, static_cast<size_t>(n)) : std::string{};
#endif
}

inline std::ifstream open_binary(const std::string& path) { return std::ifstream(path, std::ios::binary); }
#endif

inline std::string env(const char* name) {
#ifdef _MSC_VER
    char* v = nullptr;
    size_t len = 0;
    if (_dupenv_s(&v, &len, name) != 0 || !v) return {};
    std::string out(v);
    std::free(v);
    return out;
#else
    const char* v = std::getenv(name);
    return v ? v : "";
#endif
}

inline std::vector<uint8_t> base64_decode(const std::string& in) {
    static const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::vector<uint8_t> out;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : in) {
        size_t v = alphabet.find(c);
        if (v == std::string::npos) continue;  // skips '=', whitespace
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xff));
        }
    }
    return out;
}

}  // namespace detail

// ============================================================================================
// Client
// ============================================================================================

struct Subscription {
    std::string name;
    int level = 0;
    int64_t expiry = 0;
    int64_t timeleft = 0;
};

struct User {
    std::string username;
    std::string ip;
    std::string hwid;
    int64_t createdate = 0;
    int64_t lastlogin = 0;  // 0 if never
    std::vector<Subscription> subscriptions;
};

struct AppInfo {
    int64_t num_users = 0;
    int64_t num_online_users = 0;
    int64_t num_keys = 0;
    std::string version;
};

/// A file's details. release and notes are the dashboard release label and notes (empty if none).
struct FileInfo {
    std::string name;
    int64_t size = 0;
    std::string sha256;
    std::string version;
    std::string release;
    std::string notes;
};

struct ChatMessage {
    std::string author;
    std::string message;
    int64_t timestamp = 0;
};

/// Result of every call. `data` holds the server's (verified) reply.
struct Response {
    bool success = false;
    std::string message;
    Json data;
};

class Client {
public:
    Client(std::string app_id, std::string public_key_hex, std::string version = "1.0",
           std::string api_url = "https://wardenauth.dev/api/v1")
        : hwid(machine_hwid()), app_id_(std::move(app_id)), version_(std::move(version)), api_url_(std::move(api_url)) {
        while (!api_url_.empty() && api_url_.back() == '/') api_url_.pop_back();
        auto key = detail::from_hex(public_key_hex);
        valid_key_ = key && key->size() == 32;
        if (valid_key_) std::copy(key->begin(), key->end(), public_key_);
    }

    Response init(const std::string& file_hash = executable_hash()) {
        Response res = request("init", {{"ver", version_}, {"hash", file_hash}, {"hwid", hwid}});
        if (res.success) {
            session_id = res.data["sessionid"].as_string();
            app_info = to_app_info(res.data["appinfo"]);
        }
        return res;
    }

    Response login(const std::string& username, const std::string& password) {
        return set_user(request("login", {{"username", username}, {"pass", password}, {"hwid", hwid}}));
    }

    /// Creates an account by redeeming a license key.
    Response register_user(const std::string& username, const std::string& password, const std::string& key,
                           const std::string& email = "") {
        return set_user(request("register", {{"username", username}, {"pass", password}, {"key", key}, {"email", email}, {"hwid", hwid}}));
    }

    /// Logs in with just a license key.
    Response license(const std::string& key) { return set_user(request("license", {{"key", key}, {"hwid", hwid}})); }

    Response upgrade(const std::string& username, const std::string& key) {
        return request("upgrade", {{"username", username}, {"key", key}, {"hwid", hwid}});
    }

    /// Whether the session is still authenticated.
    bool check() { return request("check").success; }
    /// Whether this machine's IP or HWID is blacklisted.
    bool check_blacklist() { return request("checkblacklist", {{"hwid", hwid}}).success; }

    /// A global variable, or nullopt on failure (see last_error).
    std::optional<std::string> var(const std::string& name) { return value_of(request("var", {{"varid", name}}), "value"); }
    std::optional<std::string> get_var(const std::string& name) { return value_of(request("getvar", {{"var", name}}), "response"); }
    Response set_var(const std::string& name, const std::string& value) { return request("setvar", {{"var", name}, {"data", value}}); }

    /// A file's details without downloading it, or nullopt on failure (see last_error).
    std::optional<FileInfo> file_info(const std::string& file_id) {
        Response res = request("file", {{"fileid", file_id}, {"meta", "1"}});
        if (!res.success) return std::nullopt;
        auto& d = res.data;
        return FileInfo{d["name"].as_string(), d["size"].as_int(), d["sha256"].as_string(), d["version"].as_string(), d["release"].as_string(), d["notes"].as_string()};
    }

    /// Downloads a file into memory.
    std::optional<std::vector<uint8_t>> file(const std::string& file_id) {
        Response res = request("file", {{"fileid", file_id}});
        if (!res.success) return std::nullopt;
        if (res.data["contents"].is_string()) return detail::base64_decode(res.data["contents"].as_string());
        auto got = detail::http("GET", res.data["url"].as_string(), "", {});
        if (got.status < 200 || got.status >= 300) {
            last_error = "Could not download file.";
            return std::nullopt;
        }
        return std::vector<uint8_t>(got.body.begin(), got.body.end());
    }

    std::optional<std::string> webhook(const std::string& web_id, const std::string& params = "", const std::string& body = "",
                                       const std::string& content_type = "application/json") {
        return value_of(request("webhook", {{"webid", web_id}, {"params", params}, {"body", body}, {"conttype", content_type}}), "response");
    }

    Response log(const std::string& message) {
        std::string pc_user = detail::env("USERNAME");
        if (pc_user.empty()) pc_user = detail::env("USER");
        return request("log", {{"message", message}, {"pcuser", pc_user}});
    }

    Response ban(const std::string& reason = "") { return request("ban", {{"reason", reason}}); }

    // Report tampering your program detected. kind: "debugger", "tool", "hook" or "modified"; detail
    // names what was found (e.g. "x64dbg.exe"). On success, res.data["action"] is "continue",
    // "refuse" (stop, and show res.data["message"]) or "banned", per the app's tamper setting.
    Response tamper(const std::string& kind, const std::string& detail = "") {
        return request("tamper", {{"kind", kind}, {"detail", detail}, {"hwid", hwid}});
    }

    std::vector<std::string> fetch_online() {
        std::vector<std::string> names;
        // Keep the Response alive: a range-for over request(...).data[...] would iterate freed memory.
        const Response res = request("fetchonline");
        for (const auto& u : res.data["users"].items()) names.push_back(u["credential"].as_string());
        return names;
    }

    Response fetch_stats() {
        Response res = request("fetchstats");
        if (res.success) app_info = to_app_info(res.data["appinfo"]);
        return res;
    }

    std::vector<ChatMessage> chat_get(const std::string& channel) {
        std::vector<ChatMessage> out;
        const Response res = request("chatget", {{"channel", channel}});
        for (const auto& m : res.data["messages"].items())
            out.push_back({m["author"].as_string(), m["message"].as_string(), m["timestamp"].as_int()});
        return out;
    }

    Response chat_send(const std::string& channel, const std::string& message) {
        return request("chatsend", {{"channel", channel}, {"message", message}});
    }

    Response logout() {
        Response res = request("logout");
        if (res.success) {
            session_id.clear();
            user = User{};
        }
        return res;
    }

    /// Hashed, stable identifier for this machine.
    static std::string machine_hwid() {
        std::string raw = detail::machine_id();
        if (raw.empty()) raw = detail::env("COMPUTERNAME");
        if (raw.empty()) raw = detail::env("HOSTNAME");
        return detail::sha256_hex("warden:" + raw);
    }

    /// SHA-256 (hex) of the running executable, for the dashboard's hash check.
    static std::string executable_hash() {
        std::string path = detail::executable_path();
        if (path.empty()) return {};
        std::ifstream f = detail::open_binary(path);
        if (!f) return {};
        std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        return detail::sha256_hex(data);
    }

    /// Hashed machine id sent with auth calls. May be overridden before init().
    std::string hwid;
    /// Extra HTTP headers sent with every request.
    std::map<std::string, std::string> headers;
    std::string session_id;
    User user;
    AppInfo app_info;
    /// Message of the most recent failed call.
    std::string last_error;

private:
    static constexpr int64_t kMaxClockSkew = 300;  // seconds

    std::string app_id_, version_, api_url_;
    uint8_t public_key_[32] = {};
    bool valid_key_ = false;

    Response fail(std::string message, Json data = {}) {
        last_error = message;
        return {false, std::move(message), std::move(data)};
    }

    Response request(const std::string& type, const std::map<std::string, std::string>& params = {}) {
        if (!valid_key_) return fail("Invalid public key. Copy it from the Warden dashboard.");
        uint8_t nonce_bytes[16];
        detail::random_bytes(nonce_bytes, sizeof nonce_bytes);
        const std::string nonce = detail::to_hex(nonce_bytes, sizeof nonce_bytes);

        std::map<std::string, std::string> payload{{"type", type}, {"app_id", app_id_}, {"nonce", nonce}};
        if (!session_id.empty() && type != "init") payload["sessionid"] = session_id;
        for (const auto& [k, v] : params)
            if (!v.empty()) payload[k] = v;

        std::map<std::string, std::string> req_headers = headers;
        req_headers["Content-Type"] = "application/json";
        detail::HttpResult http = detail::http("POST", api_url_, detail::json_object(payload), req_headers);
        if (http.status == 0) return fail("Could not reach the Warden server: " + http.error);

        auto sig = http.headers.find("x-warden-signature");
        auto ts = http.headers.find("x-warden-timestamp");
        if (sig == http.headers.end() || ts == http.headers.end()) {
            Json j = Json::parse(http.body);
            std::string msg = j["message"].as_string();
            return fail(msg.empty() ? "Unexpected response (HTTP " + std::to_string(http.status) + ")" : msg);
        }

        auto sig_bytes = detail::from_hex(sig->second);
        std::string signed_text = ts->second + "." + http.body;
        if (!sig_bytes || sig_bytes->size() != 64 ||
            !ed25519_verify(sig_bytes->data(), reinterpret_cast<const uint8_t*>(signed_text.data()), signed_text.size(), public_key_))
            return fail("Response signature is invalid. The server may be spoofed.");

        int64_t stamp = 0;
        std::from_chars(ts->second.data(), ts->second.data() + ts->second.size(), stamp);
        int64_t now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        if (std::llabs(now - stamp) > kMaxClockSkew)
            return fail("Response timestamp is outside the allowed window. Check your system clock.");

        bool ok = false;
        Json data = Json::parse(http.body, &ok);
        if (!ok || !data.is_object()) return fail("Malformed response.");
        if (data["nonce"].as_string() != nonce) return fail("Response nonce mismatch (possible replay).");
        if (!data["success"].as_bool()) {
            std::string msg = data["message"].as_string();
            return fail(msg.empty() ? "Request failed" : msg, data);
        }
        last_error.clear();
        return {true, data["message"].as_string(), std::move(data)};
    }

    Response set_user(Response res) {
        if (!res.success) return res;
        const Json& info = res.data["info"];
        User u;
        u.username = info["username"].as_string();
        u.ip = info["ip"].as_string();
        u.hwid = info["hwid"].as_string();
        u.createdate = info["createdate"].as_int();
        u.lastlogin = info["lastlogin"].as_int();
        for (const auto& s : info["subscriptions"].items())
            u.subscriptions.push_back({s["subscription"].as_string(), static_cast<int>(s["level"].as_int()), s["expiry"].as_int(), s["timeleft"].as_int()});
        user = std::move(u);
        return res;
    }

    std::optional<std::string> value_of(const Response& res, const char* key) {
        if (!res.success) return std::nullopt;
        return res.data[key].as_string();
    }

    static AppInfo to_app_info(const Json& d) {
        return {d["numUsers"].as_int(), d["numOnlineUsers"].as_int(), d["numKeys"].as_int(), d["version"].as_string()};
    }
};

}  // namespace warden

#endif  // WARDEN_HPP
