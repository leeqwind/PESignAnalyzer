#pragma once

#include "formats.h"

namespace pesign::detail::formats::appx {

inline constexpr auto manifest = "AppxManifest.xml";
inline constexpr auto bundle = "AppxMetadata/AppxBundleManifest.xml";
inline constexpr auto catalog = "AppxMetadata/CodeIntegrity.cat";
inline constexpr auto types = "[Content_Types].xml";
inline constexpr auto blocks = "AppxBlockMap.xml";
inline constexpr auto signature = "AppxSignature.p7x";

struct Budget {
    std::size_t bytes = max_expanded, entries = max_entries;
};

struct Part {
    std::string name;
    std::size_t central = 0, local = 0, start = 0, end = 0;
    Bytes data;
    bool directory() const { return name.back() == '/'; }
};

std::string part_name(std::string_view raw, bool encoded);
std::string lower_ascii(std::string value);

struct Archive {
    const Bytes& bytes;
    std::size_t tail;
    bool zip64;
    std::vector<Part> parts;
    std::map<std::string, std::size_t> index;

    Archive(const Bytes& input, Budget& budget);
    const Part& get(const std::string& name) const;
    Bytes digest(const EVP_MD* md) const;
};

} // namespace pesign::detail::formats::appx
