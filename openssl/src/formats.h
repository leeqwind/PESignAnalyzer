#pragma once

#include "internal.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <string_view>
#include <utility>

namespace pesign::detail::formats {

using Bytes = std::vector<std::uint8_t>;
constexpr std::size_t max_entries = 10000;
constexpr std::size_t max_expanded = 128u << 20;

struct Error : ParseError {
    Error(const char* message, const char* state = "malformed") : ParseError(message), status(state) {}
    const char* status;
};

inline void check(bool ok, const char* reason) {
    if (!ok) throw Error(reason);
}
inline void limit(bool ok) {
    if (!ok) throw Error("Format exceeds resource limits", "resource_exhausted");
}
inline void bounds(const Bytes& b, std::size_t p, std::size_t n) {
    check(p <= b.size() && n <= b.size() - p, "Truncated container");
}
inline std::uint16_t u16(const Bytes& b, std::size_t p) {
    bounds(b, p, 2);
    return static_cast<std::uint16_t>(b[p] | (b[p + 1] << 8));
}
inline std::uint32_t u32(const Bytes& b, std::size_t p) {
    bounds(b, p, 4);
    return u16(b, p) | (static_cast<std::uint32_t>(u16(b, p + 2)) << 16);
}
inline std::uint64_t u64(const Bytes& b, std::size_t p) {
    bounds(b, p, 8);
    return u32(b, p) | (static_cast<std::uint64_t>(u32(b, p + 4)) << 32);
}
inline void append(Bytes& out, const Bytes& in, std::size_t p, std::size_t n) {
    bounds(in, p, n);
    out.insert(out.end(), in.begin() + p, in.begin() + p + n);
}
inline void little(Bytes& out, std::uint64_t value, unsigned width) {
    for (unsigned i = 0; i < width; ++i, value >>= 8)
        out.push_back(static_cast<std::uint8_t>(value));
}

class Hash {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
public:
    explicit Hash(const EVP_MD* md) {
        check(ctx && EVP_DigestInit_ex(ctx.get(), md, nullptr) == 1, "Hash initialization failed");
    }
    void update(const std::uint8_t* p, std::size_t n) {
        if (n) check(EVP_DigestUpdate(ctx.get(), p, n) == 1, "Hash update failed");
    }
    void update(const Bytes& b) { update(b.data(), b.size()); }
    Bytes finish() {
        Bytes value(static_cast<std::size_t>(EVP_MD_CTX_size(ctx.get())));
        check(EVP_DigestFinal_ex(ctx.get(), value.data(), nullptr) == 1, "Hash failed");
        return value;
    }
};

inline Bytes hash(const EVP_MD* md, const Bytes& input) {
    Hash h(md);
    h.update(input);
    return h.finish();
}

Bytes decode_base64(std::string_view input);
Bytes script(const Bytes& input, const std::string& ext, SubjectData& data);
Bytes rdp(const Bytes& input, Bytes& detached, std::string& scope);
Bytes installer(const Bytes& input, SubjectData& data);
bool package_digest(const AnalysisContext& options, Signature& item);
Bytes package(const Bytes& input, AnalysisContext& options, bool verify);

} // namespace pesign::detail::formats
