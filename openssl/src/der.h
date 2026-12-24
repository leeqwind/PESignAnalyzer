#pragma once

#include <cstddef>
#include <limits>
#include <vector>

namespace pesign::detail::asn1 {

struct Bytes {
    const unsigned char* data = nullptr;
    std::size_t size = 0;
};

struct DerValue {
    unsigned char tag = 0;
    Bytes encoded;
    Bytes content;
};

// Bounded, definite-length DER fields within an already decoded PKCS#7 or CMS object.
inline bool read_der(Bytes bytes, std::size_t& cursor, DerValue& value) {
    const std::size_t start = cursor;
    if (cursor >= bytes.size) return false;
    value.tag = bytes.data[cursor++];
    if ((value.tag & 0x1f) == 0x1f) {
        if (cursor >= bytes.size || bytes.data[cursor] == 0x80) return false;
        unsigned tag_bytes = 0;
        do {
            if (cursor >= bytes.size || ++tag_bytes > 5) return false;
        } while (bytes.data[cursor++] & 0x80);
    }
    if (cursor >= bytes.size) return false;
    const unsigned char first_length = bytes.data[cursor++];
    std::size_t length = first_length;
    if (first_length & 0x80) {
        const unsigned count = first_length & 0x7f;
        if (count == 0 || count > sizeof(std::size_t) ||
            count > bytes.size - cursor || bytes.data[cursor] == 0) return false;
        length = 0;
        for (unsigned i = 0; i < count; ++i) {
            if (length > (std::numeric_limits<std::size_t>::max() >> 8)) return false;
            length = (length << 8) | bytes.data[cursor++];
        }
        if (length < 128) return false;
    }
    if (length > bytes.size - cursor) return false;
    value.content = {bytes.data + cursor, length};
    cursor += length;
    value.encoded = {bytes.data + start, cursor - start};
    return true;
}

inline std::vector<unsigned char> wrap_sequence(Bytes value) {
    std::vector<unsigned char> encoded{0x30};
    if (value.size < 128) encoded.push_back(static_cast<unsigned char>(value.size));
    else {
        unsigned char length[sizeof(std::size_t)]{};
        std::size_t count = 0, remaining = value.size;
        while (remaining) { length[count++] = static_cast<unsigned char>(remaining & 0xff); remaining >>= 8; }
        encoded.push_back(static_cast<unsigned char>(0x80 | count));
        while (count) encoded.push_back(length[--count]);
    }
    encoded.insert(encoded.end(), value.data, value.data + value.size);
    return encoded;
}

} // namespace pesign::detail::asn1
