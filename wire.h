// LitecoinZ P2P wire codec. MIT license; see COPYING.
#pragma once
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
#include <openssl/sha.h>

namespace wire {
using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;
using Hash256 = std::array<uint8_t, 32>;
constexpr size_t MAX_PAYLOAD = 256 * 1024;
constexpr size_t HEADER_SIZE = 24;
constexpr size_t BLOCK_PREFIX_SIZE = 140;
constexpr size_t MAX_ADDR = 1000;
constexpr size_t MAX_INV = 5000;
constexpr size_t MAX_AGENT = 256;

struct Error : std::runtime_error { using std::runtime_error::runtime_error; };

class Reader {
    View bytes_;
    size_t pos_ = 0;
public:
    explicit Reader(View bytes) : bytes_(bytes) {}
    size_t pos() const { return pos_; }
    size_t remaining() const { return bytes_.size() - pos_; }
    View take(size_t n) {
        if (n > remaining()) throw Error("truncated payload");
        auto out = bytes_.subspan(pos_, n);
        pos_ += n;
        return out;
    }
    uint64_t le(size_t n) {
        if (n > 8) throw Error("invalid integer width");
        auto b = take(n);
        uint64_t x = 0;
        for (size_t i = 0; i < n; ++i) x |= uint64_t(b[i]) << (8 * i);
        return x;
    }
    int32_t i32() { return std::bit_cast<int32_t>(static_cast<uint32_t>(le(4))); }
    uint64_t compact(uint64_t max) {
        uint64_t n = le(1);
        if (n == 253) { n = le(2); if (n < 253) throw Error("noncanonical CompactSize"); }
        else if (n == 254) { n = le(4); if (n <= 0xffff) throw Error("noncanonical CompactSize"); }
        else if (n == 255) { n = le(8); if (n <= 0xffffffffULL) throw Error("noncanonical CompactSize"); }
        if (n > max) throw Error("CompactSize exceeds limit");
        return n;
    }
    void end() const { if (remaining()) throw Error("trailing payload bytes"); }
};
inline void append(Bytes& out, View data) { out.insert(out.end(), data.begin(), data.end()); }
inline void le(Bytes& out, uint64_t x, size_t n) {
    for (size_t i = 0; i < n; ++i) { out.push_back(static_cast<uint8_t>(x)); x >>= 8; }
}
inline void compact(Bytes& out, uint64_t n) {
    if (n < 253) le(out, n, 1);
    else if (n <= 0xffff) { le(out, 253, 1); le(out, n, 2); }
    else if (n <= 0xffffffffULL) { le(out, 254, 1); le(out, n, 4); }
    else { le(out, 255, 1); le(out, n, 8); }
}
inline Hash256 hash(View bytes) {
    Hash256 first{}, result{};
    SHA256(bytes.data(), bytes.size(), first.data());
    SHA256(first.data(), first.size(), result.data());
    return result;
}
inline int digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
// Displayed block hashes use reverse byte order relative to the P2P encoding.
inline Hash256 parse_hash(const std::string& hex) {
    if (hex.size() != 64) throw Error("expected 64 hexadecimal digits");
    Hash256 result{};
    for (size_t i = 0; i < result.size(); ++i) {
        int a = digit(hex[2*i]), b = digit(hex[2*i+1]);
        if (a < 0 || b < 0) throw Error("invalid hexadecimal block hash");
        result[31-i] = static_cast<uint8_t>(a*16+b);
    }
    if (std::all_of(result.begin(), result.end(), [](auto c){return c==0;})) throw Error("zero block hash");
    return result;
}
inline std::string hex_hash(const Hash256& value) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    for (auto i = value.rbegin(); i != value.rend(); ++i) {
        out.push_back(hex[*i >> 4]); out.push_back(hex[*i & 15]);
    }
    return out;
}
inline std::string agent(Reader& in) {
    auto data = in.take(in.compact(MAX_AGENT));
    std::string out;
    for (uint8_t c : data) out.push_back(c >= 32 && c < 127 && c != '"' && c != '\\' ? char(c) : '?');
    return out;
}
inline bool check_header(View payload, const Hash256& expected) {
    Reader in(payload);
    if (in.compact(1) != 1) return false;
    size_t start = in.pos();
    in.take(BLOCK_PREFIX_SIZE);
    // LitecoinZ mainnet/testnet Equihash 200,9 and 144,5 solutions.
    auto solution = in.compact(1344);
    if (solution != 100 && solution != 1344) return false;
    in.take(solution);
    size_t end = in.pos();
    if (in.compact(0) != 0) return false; // headers carry no transactions
    in.end();
    return hash(payload.subspan(start, end-start)) == expected;
}
} // namespace wire
