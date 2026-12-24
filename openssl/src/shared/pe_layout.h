#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace pesign_image {
template<class Error>
class Layout {
public:
    Layout(const std::uint8_t* bytes, std::size_t size) : bytes_(bytes), size_(size) {}
    void require(std::size_t offset, std::size_t size) const {
        if (offset > size_ || size > size_ - offset)
            throw Error("Out-of-bounds Authenticode hashing range");
    }
    std::uint16_t u16(std::size_t offset) const {
        require(offset, 2);
        return static_cast<std::uint16_t>(bytes_[offset] | (bytes_[offset + 1] << 8));
    }
    std::uint32_t u32(std::size_t offset) const {
        require(offset, 4);
        return std::uint32_t(bytes_[offset]) | (std::uint32_t(bytes_[offset + 1]) << 8) |
            (std::uint32_t(bytes_[offset + 2]) << 16) | (std::uint32_t(bytes_[offset + 3]) << 24);
    }
private:
    const std::uint8_t* bytes_;
    std::size_t size_;
};

struct HashLayout {
    typedef std::pair<std::size_t, std::size_t> Range;
    std::vector<Range> ranges; // Half-open file offsets.
    std::size_t certificate_offset, certificate_size;
};

struct SectionOverlap {
    std::size_t first = 0, second = 0, start = 0, end = 0;
};

template<class Error>
HashLayout hash_layout(const std::uint8_t* data, std::size_t file_size,
                       SectionOverlap* evidence = nullptr) {
    const Layout<Error> layout(data, file_size);
    layout.require(0, 64);
    if (layout.u16(0) != 0x5a4d) throw Error("Missing DOS header while hashing");
    const std::size_t pe = layout.u32(60);
    layout.require(pe, 24);
    if (pe < 64 || layout.u32(pe) != 0x4550) throw Error("Missing PE header while hashing");
    const std::size_t optional = pe + 24;
    const std::size_t optional_size = layout.u16(pe + 20);
    layout.require(optional, optional_size);
    if (optional_size < 2) throw Error("Missing optional header while hashing");
    const auto magic = layout.u16(optional);
    const std::size_t directories = magic == 0x10b ? 96 : magic == 0x20b ? 112 : 0;
    if (!directories || optional_size < directories) throw Error("Invalid optional header while hashing");
    const std::size_t count = layout.u32(optional + directories - 4);
    if (count > (optional_size - directories) / 8) throw Error("Invalid directory count while hashing");
    const std::size_t checksum = optional + 64;
    const std::size_t security = optional + directories + 32;
    const bool has_security = count > 4;
    const std::size_t headers = layout.u32(optional + 60);
    const std::size_t section_count = layout.u16(pe + 6);
    const std::size_t section_table = optional + optional_size;
    layout.require(section_table, section_count * 40);
    layout.require(0, headers);
    if (headers < section_table + section_count * 40 || headers < checksum + 4 ||
        (has_security && headers < security + 8))
        throw Error("SizeOfHeaders does not cover the PE headers");
    std::size_t cert_offset = 0, cert_size = 0;
    if (has_security) {
        cert_offset = layout.u32(security);
        cert_size = layout.u32(security + 4);
        if ((cert_offset == 0) != (cert_size == 0)) throw Error("Invalid certificate table while hashing");
        if (cert_size) {
            layout.require(cert_offset, cert_size);
            if (cert_offset < headers || (cert_offset & 7)) throw Error("Invalid certificate offset while hashing");
        }
    }
    typedef std::pair<std::size_t, std::size_t> Extent;
    std::vector<std::pair<Extent, std::size_t>> sections;
    for (std::size_t i = 0; i < section_count; ++i) {
        const std::size_t size = layout.u32(section_table + i * 40 + 16);
        const std::size_t offset = layout.u32(section_table + i * 40 + 20);
        if (!size) continue;
        layout.require(offset, size);
        if (offset < headers || (cert_size && offset < cert_offset + cert_size && offset + size > cert_offset))
            throw Error("Section overlaps headers or certificate table while hashing");
        sections.emplace_back(Extent(offset, offset + size), i);
    }
    std::sort(sections.begin(), sections.end());
    std::size_t last_end = headers;
    std::size_t last_index = 0;
    for (const auto& item : sections) {
        const Extent& section = item.first;
        if (section.first < last_end) {
            if (!evidence) throw Error("Overlapping PE sections cannot be hashed safely");
            if (!evidence->end) {
                evidence->first = last_index;
                evidence->second = item.second;
                evidence->start = section.first;
                evidence->end = (std::min)(last_end, section.second);
            }
        }
        if (section.second > last_end) {
            last_end = section.second;
            last_index = item.second;
        }
    }
    // Authenticate gaps and overlays in file order, excluding only the certificate table.
    if (cert_size && cert_offset < last_end)
        throw Error("Certificate table precedes the end of the PE sections");
    HashLayout result;
    result.certificate_offset = cert_offset;
    result.certificate_size = cert_size;
    result.ranges.emplace_back(0, checksum);
    if (has_security) {
        result.ranges.emplace_back(checksum + 4, security);
        result.ranges.emplace_back(security + 8, cert_size ? cert_offset : file_size);
    } else {
        result.ranges.emplace_back(checksum + 4, file_size);
    }
    if (cert_size) result.ranges.emplace_back(cert_offset + cert_size, file_size);
    return result;
}
} // namespace pesign_image
