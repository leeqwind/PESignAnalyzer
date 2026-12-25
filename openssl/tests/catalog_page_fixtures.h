#pragma once

#include "timing_fixtures.h"
#include <algorithm>

namespace verification_fixture {
namespace catalog_pe {

inline Bytes sample(bool plus = false) {
    auto bytes = image(plus);
    put32(bytes, 0x98 + 32, 4096);
    put32(bytes, 0x98 + 36, 512);
    put32(bytes, 0x98 + 64, 0x12345678);
    return bytes;
}

// Independent oracle for the fixture's fixed 512-byte header and single
// partial section. Omit the checksum and security directory entirely.
inline Bytes pages(const Bytes& pe, bool plus = false) {
    const auto start = pe.begin();
    const auto entry = start + security(plus);
    const auto checksum = start + 0x98 + 64;
    auto header = join({Bytes(start, checksum), Bytes(checksum + 4, entry), Bytes(entry + 8, start + 512)});
    header.resize(4096 - 12);
    Bytes section(start + 512, pe.end());
    section.resize(4096);
    return join({{0,0,0,0}, hash(header, EVP_sha256()), {0,2,0,0}, hash(section, EVP_sha256()),
                 {0,4,0,0}, Bytes(32)});
}

inline Bytes plain() {
    return {0x30,0x0a,0x03,0x02,0x05,0xa0,0xa0,0x04,0xa2,0x02,0x80,0x00};
}

inline Bytes paged(const Bytes& table, const char* type = "1.3.6.1.4.1.311.2.3.2",
                   const Bytes& flags = {5,0xa0}) {
    const auto data = tlv(0x30, concat(oid(type), tlv(0x31, tlv(4, table))));
    const auto cls = tlv(4, {0xa6,0xb5,0x86,0xd5,0xb4,0xa1,0x24,0x66,0xae,0x05,0xa2,0x17,0xda,0x8e,0x60,0xd6});
    const auto link = tlv(0xa1, concat(cls, tlv(4, tlv(0x31, data))));
    return tlv(0x30, concat(tlv(3, flags), tlv(0xa0, link)));
}

inline Bytes attr(const char* name, const Bytes& data) {
    return tlv(0x30, concat(oid(name), tlv(0x31, data)));
}

inline Bytes info() {
    return attr("1.3.6.1.4.1.311.12.2.3", {0x80,0});
}

inline Bytes name_value(const std::string& name, const std::string& text, const Bytes& flags) {
    Bytes key, value;
    for (const unsigned char ch : name) key.insert(key.end(), {0,ch});
    for (const unsigned char ch : text) value.insert(value.end(), {ch,0});
    value.insert(value.end(), {0,0});
    return tlv(0x30, join({tlv(0x1e, key), tlv(2, flags), tlv(4, value)}));
}

inline Bytes named(const std::string& name, const std::string& text, const Bytes& flags = {0x10,1,0,1}) {
    return attr("1.3.6.1.4.1.311.12.2.1", name_value(name, text, flags));
}

inline Bytes extension(const std::string& name, const std::string& text, const Bytes& flags = {1,0,1}) {
    return tlv(0x30, concat(oid("1.3.6.1.4.1.311.12.2.1"), tlv(4, name_value(name, text, flags))));
}

inline Bytes spc(const Bytes& digest, const Bytes& image, const char* subject = "1.3.6.1.4.1.311.2.1.15") {
    const auto algorithm = tlv(0x30, concat(oid("2.16.840.1.101.3.4.2.1"), {5,0}));
    return tlv(0x30, concat(tlv(0x30, concat(oid(subject), image)),
                            tlv(0x30, concat(algorithm, tlv(4, digest)))));
}

inline Bytes indirect(const Bytes& digest, const Bytes& image, const char* subject = "1.3.6.1.4.1.311.2.1.15") {
    return attr("1.3.6.1.4.1.311.2.1.4", spc(digest, image, subject));
}

inline Bytes attributes(std::vector<Bytes> fields) {
    std::sort(fields.begin(), fields.end());
    Bytes result;
    for (const auto& field : fields) result.insert(result.end(), field.begin(), field.end());
    return result;
}

} // namespace catalog_pe
} // namespace verification_fixture
