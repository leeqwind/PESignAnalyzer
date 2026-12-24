#include "package_zip.h"

#include <zlib.h>

#include <charconv>

namespace pesign::detail::formats::appx {
namespace {

constexpr std::uint32_t wide = 0xffffffff;

void expand(const Bytes& input, Part& part, std::uint16_t method, std::uint32_t compressed,
            std::uint32_t size, std::uint32_t crc) {
    auto& out = part.data;
    if (!method) {
        check(compressed == size, "Invalid stored part length");
        append(out, input, part.start, size);
    } else {
        out.resize(static_cast<std::size_t>(size) + 1);
        z_stream stream{};
        stream.next_in = const_cast<Bytef*>(input.data() + part.start);
        stream.avail_in = compressed;
        stream.next_out = out.data();
        stream.avail_out = size + 1;
        check(inflateInit2(&stream, -MAX_WBITS) == Z_OK, "Cannot initialize DEFLATE");
        const int status = inflate(&stream, Z_FINISH);
        inflateEnd(&stream);
        check(status == Z_STREAM_END && stream.total_out == size && stream.total_in == compressed,
              "Invalid DEFLATE stream or part length");
        out.resize(size);
    }
    check(crc32(0, out.data(), size) == crc, "Package part CRC mismatch");
}

// ZIP64 values occur only for fields carrying their sentinel, in field order.
void sizes(const Bytes& b, std::size_t pos, std::size_t length, std::uint32_t& size,
           std::uint32_t& compressed, std::uint32_t& offset) {
    bounds(b, pos, length);
    const auto end = pos + length;
    while (pos < end) {
        check(end - pos >= 4, "Invalid ZIP extra field");
        const auto type = u16(b, pos), n = u16(b, pos + 2);
        pos += 4;
        check(n <= end - pos, "Invalid ZIP extra length");
        if (type == 1) {
            auto cursor = pos;
            for (auto field : {&size, &compressed, &offset}) {
                if (*field != wide) continue;
                check(pos + n - cursor >= 8 && u64(b, cursor) < wide, "Unsupported ZIP64 extent");
                *field = static_cast<std::uint32_t>(u64(b, cursor));
                cursor += 8;
            }
            check(cursor == pos + n, "Unexpected ZIP64 field");
        }
        pos += n;
    }
    check(size != wide && compressed != wide && offset != wide, "Missing ZIP64 extent");
}

Part read_part(const Bytes& b, std::size_t& cursor, bool zip64, Budget& budget) {
    Part part;
    const auto p = part.central = cursor;
    bounds(b, p, 46);
    check(u32(b, p) == 0x02014b50 && !u32(b, p + 32), "Invalid package central directory entry");
    const auto flags = u16(b, p + 8), method = u16(b, p + 10);
    if ((flags & ~0x80e) || (method != 0 && method != 8))
        throw Error("Encrypted or unsupported package compression", "unsupported");
    const auto crc = u32(b, p + 16);
    auto compressed = u32(b, p + 20), size = u32(b, p + 24), offset = u32(b, p + 42);
    const auto name = u16(b, p + 28), extra = u16(b, p + 30);
    bounds(b, p + 46, name + extra);
    part.name = part_name({reinterpret_cast<const char*>(b.data() + p + 46), name}, true);
    cursor = p + 46 + name + extra;
    sizes(b, p + 46 + name, extra, size, compressed, offset);
    limit(size <= budget.bytes && (part.name != signature || size <= max_table_bytes));
    budget.bytes -= size;

    const auto local = part.local = offset;
    bounds(b, local, 30);
    check(u32(b, local) == 0x04034b50 && u16(b, local + 6) == flags &&
          u16(b, local + 8) == method && u16(b, local + 26) == name, "Mismatched ZIP headers");
    const auto local_extra = u16(b, local + 28);
    bounds(b, local + 30, name + local_extra);
    check(!std::memcmp(b.data() + local + 30, b.data() + p + 46, name), "Mismatched ZIP names");
    auto local_compressed = u32(b, local + 18), local_size = u32(b, local + 22);
    std::uint32_t unused = 0;
    sizes(b, local + 30 + name, local_extra, local_size, local_compressed, unused);
    part.start = local + 30 + name + local_extra;
    bounds(b, part.start, compressed);
    part.end = part.start + compressed;
    const auto matches = [&](std::uint32_t field, std::uint32_t actual) {
        return field == actual || ((flags & 8) && !field);
    };
    check(matches(u32(b, local + 14), crc) && matches(local_compressed, compressed) &&
          matches(local_size, size), "Mismatched ZIP sizes or CRC");
    if (flags & 8) {
        const auto d = part.end;
        bounds(b, d, zip64 ? 24 : 16);
        check(u32(b, d) == 0x08074b50 && u32(b, d + 4) == crc &&
              (zip64 ? u64(b, d + 8) == compressed && u64(b, d + 16) == size :
                       u32(b, d + 8) == compressed && u32(b, d + 12) == size), "Invalid ZIP descriptor");
        part.end += zip64 ? 24 : 16;
    }
    expand(b, part, method, compressed, size, crc);
    return part;
}

} // namespace

std::string lower_ascii(std::string value) {
    for (auto& c : value)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return value;
}

std::string part_name(std::string_view raw, bool encoded) {
    std::string result;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '%' && encoded) {
            check(raw.size() - i >= 3, "Incomplete package escape");
            unsigned value = 0;
            const auto end = raw.data() + i + 3;
            auto parsed = std::from_chars(end - 2, end, value, 16);
            check(parsed.ec == std::errc{} && parsed.ptr == end && value != '/' && value != '\\',
                  "Invalid package escape");
            c = static_cast<char>(value);
            i += 2;
        }
        check(c && c != ':', "Invalid package part name");
        result += c == '\\' ? '/' : c;
    }
    check(!result.empty(), "Empty package part name");
    std::string_view rest(result);
    while (!rest.empty()) {
        auto pos = rest.find('/');
        auto component = rest.substr(0, pos);
        check(!component.empty() && component != "." && component != "..", "Invalid package part path");
        if (pos == rest.npos) break;
        rest.remove_prefix(pos + 1);
    }
    return result;
}

Archive::Archive(const Bytes& input, Budget& budget) : bytes(input) {
    check(bytes.size() >= 22, "Truncated ZIP");
    const auto e = bytes.size() - 22;
    zip64 = e >= 76 && u32(bytes, e - 20) == 0x07064b50;
    const auto disks = u32(bytes, e + 4);
    check(u32(bytes, e) == 0x06054b50 && (!disks || (zip64 && disks == wide)) && !u16(bytes, e + 20) &&
          u16(bytes, e + 8) == u16(bytes, e + 10), "Invalid ZIP end record");
    std::uint64_t count = u16(bytes, e + 10), length = u32(bytes, e + 12), pos = u32(bytes, e + 16);
    tail = e;
    if (zip64) {
        tail -= 76;
        check(u32(bytes, tail) == 0x06064b50 && u64(bytes, tail + 4) == 44 &&
              !u64(bytes, tail + 16) && !u32(bytes, e - 16) && u64(bytes, e - 12) == tail &&
              u32(bytes, e - 4) == 1 && u64(bytes, tail + 24) == u64(bytes, tail + 32),
              "Invalid ZIP64 end records");
        auto resolve = [&](std::uint64_t& field, std::size_t at, std::uint32_t sentinel) {
            const auto value = u64(bytes, tail + at);
            check(field == sentinel || field == value, "Inconsistent ZIP64 directory");
            field = value;
        };
        resolve(count, 32, 0xffff);
        resolve(length, 40, wide);
        resolve(pos, 48, wide);
    }
    check(pos <= tail && length == tail - pos, "Invalid ZIP directory extent");
    limit(count <= budget.entries);
    budget.entries -= static_cast<std::size_t>(count);
    std::size_t cursor = static_cast<std::size_t>(pos);
    std::set<std::string> names;
    std::map<std::size_t, std::size_t> ranges;
    for (std::size_t i = 0; i < count; ++i) {
        auto part = read_part(bytes, cursor, zip64, budget);
        check(names.insert(lower_ascii(part.name)).second, "Duplicate package part");
        check(part.end <= pos && ranges.emplace(part.local, part.end).second, "Invalid ZIP part extent");
        index.emplace(part.name, parts.size());
        parts.push_back(std::move(part));
    }
    check(cursor == tail, "Invalid central directory length");
    std::size_t end = 0;
    for (const auto& range : ranges) {
        check(range.first == end, "Overlapping or noncontiguous ZIP records");
        end = range.second;
    }
    check(end == pos, "Unexpected bytes before central directory");
}

const Part& Archive::get(const std::string& name) const {
    const auto found = index.find(name);
    check(found != index.end(), "Missing package part");
    return parts[found->second];
}

// AppxSip hashes a virtual ZIP without directories or the signature part.
Bytes Archive::digest(const EVP_MD* md) const {
    check(zip64, "Signed application packages require ZIP64 end records");
    Hash payload(md), directory(md);
    std::uint64_t offset = 0, size = 0, count = 0;
    for (const auto& part : parts) {
        if (part.name == signature || part.directory()) continue;
        const auto p = part.central;
        const auto name = u16(bytes, p + 28), extra = u16(bytes, p + 30);
        check(u16(bytes, p + 4) == 45 && !u32(bytes, p + 38), "Unexpected package ZIP attributes");
        const auto flags = u16(bytes, p + 8);
        Bytes header;
        append(header, bytes, part.local, 14);
        little(header, flags & 8 ? 0 : u32(bytes, p + 16), 4);
        little(header, flags & 8 ? 0 : part.end - part.start, 4);
        little(header, flags & 8 ? 0 : part.data.size(), 4);
        append(header, bytes, p + 28, 4);
        append(header, bytes, p + 46, name + extra);
        payload.update(header);
        payload.update(bytes.data() + part.start, part.end - part.start);
        offset += header.size() + part.end - part.start;

        Bytes cd, fields;
        if (u32(bytes, p + 24) == wide) little(fields, part.data.size(), 8);
        if (u32(bytes, p + 20) == wide) little(fields, part.end - part.start - ((flags & 8) ? 24 : 0), 8);
        if (u32(bytes, p + 42) == wide) little(fields, part.local, 8);
        append(cd, bytes, p, 30);
        little(cd, fields.empty() ? 0 : 4 + fields.size(), 2);
        append(cd, bytes, p + 32, 14 + name);
        if (!fields.empty()) {
            little(cd, 1, 2);
            little(cd, fields.size(), 2);
            append(cd, fields, 0, fields.size());
        }
        directory.update(cd);
        size += cd.size();
        ++count;
    }
    Bytes footer;
    append(footer, bytes, tail, 24);
    for (const auto value : {count, count, size, offset}) little(footer, value, 8);
    append(footer, bytes, tail + 56, 8);
    little(footer, offset + size, 8);
    append(footer, bytes, tail + 72, 8);
    little(footer, 0, 4);
    for (auto i : {84, 86}) little(footer, u16(bytes, tail + i) == 0xffff ? 0xffff : count, 2);
    little(footer, u32(bytes, tail + 88) == wide ? wide : size, 4);
    little(footer, u32(bytes, tail + 92) == wide ? wide : offset, 4);
    little(footer, 0, 2);
    directory.update(footer);

    Bytes result{'A','P','P','X'};
    const auto add = [&](const char* tag, const Bytes& value) {
        result.insert(result.end(), tag, tag + 4);
        append(result, value, 0, value.size());
    };
    add("AXPC", payload.finish());
    add("AXCD", directory.finish());
    add("AXCT", hash(md, get(types).data));
    add("AXBM", hash(md, get(blocks).data));
    if (index.count(catalog)) add("AXCI", hash(md, get(catalog).data));
    return result;
}

} // namespace pesign::detail::formats::appx
