#include "formats.h"

namespace pesign::detail::formats {
namespace {

using Text = std::u16string;
using View = std::u16string_view;

void encode(Bytes& out, View text) {
    for (const auto unit : text) little(out, unit, 2);
}

Text utf16(const Bytes& b, std::size_t start, bool big) {
    check(b.size() % 2 == 0, "Incomplete UTF-16 character");
    Text out;
    for (auto p = start; p < b.size(); p += 2)
        out.push_back(static_cast<char16_t>(big ? (b[p] << 8) | b[p + 1] : u16(b, p)));
    return out;
}

bool utf8(const Bytes& bytes, Text& out) {
    for (std::size_t p = 0; p < bytes.size();) {
        std::uint32_t c = bytes[p++];
        if (c >= 128) {
            if (c < 0xc2 || c > 0xf4) return false;
            const unsigned n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
            c &= 0x3f >> n;
            for (unsigned i = 0; i < n; ++i) {
                if (p == bytes.size() || (bytes[p] & 0xc0) != 0x80) return false;
                c = (c << 6) | (bytes[p++] & 63);
            }
            if ((n == 2 && c < 0x800) || (n == 3 && c < 0x10000) ||
                (c >= 0xd800 && c <= 0xdfff) || c > 0x10ffff) return false;
        }
        if (c > 0xffff) {
            c -= 0x10000;
            out.push_back(static_cast<char16_t>(0xd800 | (c >> 10)));
            c = 0xdc00 | (c & 1023);
        }
        out.push_back(static_cast<char16_t>(c));
    }
    return true;
}

Text ansi(const Bytes& b) {
    static constexpr char16_t c1[] = {
        0x20ac,0x81,0x201a,0x192,0x201e,0x2026,0x2020,0x2021,0x2c6,0x2030,0x160,0x2039,
        0x152,0x8d,0x17d,0x8f,0x90,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,
        0x2dc,0x2122,0x161,0x203a,0x153,0x9d,0x17e,0x178
    };
    Text out;
    out.reserve(b.size());
    for (auto c : b) out.push_back(c >= 128 && c < 160 ? c1[c - 128] : static_cast<char16_t>(c));
    return out;
}

std::string ascii(View text) {
    std::string out;
    for (auto c : text) {
        check(c && c < 128, "Expected ASCII text");
        out.push_back(static_cast<char>(c));
    }
    return out;
}

View next(View& text, char16_t separator) {
    const auto i = text.find(separator);
    auto part = text.substr(0, i);
    text.remove_prefix(i == View::npos ? text.size() : i + 1);
    return part;
}

View trim(View text, bool right = true) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (right && !text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
    return text;
}

struct Markers {
    Text begin, end, prefix, suffix;
    bool wsh;
};

Markers markers(const std::string& ext) {
    if (ext == "wsf") return {u"<signature>", u"</signature>", u"** SIG ** ", {}, true};
    if (ext == "js" || ext == "jse" || ext == "vbs" || ext == "vbe") {
        Text prefix = ext[0] == 'j' ? u"// SIG // " : u"'' SIG '' ";
        return {prefix + u"Begin signature block", prefix + u"End signature block", prefix, {}, true};
    }
    Text prefix = u"#", suffix;
    if (ext == "mof") { prefix = u"/*"; suffix = u"*/"; }
    if (ext == "ps1xml" || ext == "psc1" || ext == "cdxml") { prefix = u"<!--"; suffix = u"-->"; }
    Text tag = prefix == u"#" ? u"# SIG # " : prefix + u" SIG # ";
    auto tail = suffix.empty() ? Text{} : u" " + suffix;
    return {tag + u"Begin signature block" + tail, tag + u"End signature block" + tail,
            prefix, suffix, false};
}

Bytes split_script(View text, const Markers& m, Bytes& content, std::string& binding_error) {
    auto start = m.wsh ? text.rfind(m.begin) : text.find(m.begin);
    if (start == View::npos) throw Error("Missing script signature", "unsigned");
    const auto body = start + m.begin.size();
    auto end = text.find(m.end, body);
    check(end != View::npos, "Unterminated script signature");
    if (start >= 2 && text.substr(start - 2, 2) == u"\r\n") start -= 2;
    else check(!m.wsh && (start == 0 || text[start - 1] == '\n' || text[start - 1] == 0xfeff),
               "Invalid script signature marker");
    auto lines = text.substr(body, end - body);
    check(!lines.empty() && lines.back() == '\n' && (lines.front() == '\r' || lines.front() == '\n'),
          "Invalid signature lines");
    std::string encoded;
    while (!lines.empty()) {
        auto line = next(lines, '\n');
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        line = trim(line);
        if (line.empty()) continue;
        check(line.size() >= m.prefix.size() + m.suffix.size() &&
              line.substr(0, m.prefix.size()) == m.prefix &&
              line.substr(line.size() - m.suffix.size()) == m.suffix, "Invalid script signature comment");
        line.remove_prefix(m.prefix.size());
        line.remove_suffix(m.suffix.size());
        encoded += ascii(trim(line));
    }
    end += m.end.size();
    if (text.substr(end, 2) == u"\r\n") end += 2;
    else {
        check(end == text.size() || text[end] == '\n', "Invalid script signature ending");
        if (m.wsh) binding_error = "WSH signature lacks its terminating CRLF";
    }
    content.reserve(2 * (start + text.size() - end) + (m.wsh ? 4 : 0));
    encode(content, text.substr(0, start));
    encode(content, text.substr(end));
    if (m.wsh) little(content, start, 4);
    return decode_base64(encoded);
}

Text lower(View name) {
    Text result(name);
    for (auto& c : result)
        if (c >= 'A' && c <= 'Z') c = static_cast<char16_t>(c + 32);
    return result;
}

} // namespace

Bytes decode_base64(std::string_view input) {
    limit(input.size() <= 4 * ((max_table_bytes + 2) / 3));
    check(!input.empty() && input.size() % 4 == 0, "Invalid Base64 length");
    auto body = input;
    if (body.back() == '=') body.remove_suffix(1);
    if (body.back() == '=') body.remove_suffix(1);
    for (const char c : body)
        check((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/', "Invalid Base64 character");
    Bytes out(3 * (input.size() / 4));
    int count = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(input.data()),
                                static_cast<int>(input.size()));
    check(count == static_cast<int>(out.size()), "Base64 decoding failed");
    // EVP_DecodeBlock emits three bytes per quartet, including zero padding.
    for (auto i = body.size(); i < input.size(); ++i) out.pop_back();
    limit(out.size() <= max_table_bytes);
    return out;
}

Bytes script(const Bytes& b, const std::string& ext, SubjectData& data) {
    limit(b.size() <= 2 * max_table_bytes);
    const auto m = markers(ext);
    const auto bom = b.size() >= 2 ? u16(b, 0) : 0;
    if (bom == 0xfeff || bom == 0xfffe) {
        const bool big = bom == 0xfffe;
        return split_script(utf16(b, big || m.wsh ? 2 : 0, big), m, data.content, data.binding_error);
    }
    const bool utf8_bom = b.size() >= 3 && !std::memcmp(b.data(), "\xef\xbb\xbf", 3);
    Text text;
    if (!utf8(b, text)) {
        check(!utf8_bom, "Invalid UTF-8 script");
        data.legacy_only = true;
        return split_script(ansi(b), m, data.content, data.binding_error);
    }
    if (m.wsh && utf8_bom) text.erase(0, 1);
    auto signature = split_script(text, m, data.content, data.binding_error);
    if (!utf8_bom && text.size() != b.size())
        check(split_script(ansi(b), m, data.legacy_content, data.binding_error) == signature, "Ambiguous signature encoding");
    return signature;
}

Bytes rdp(const Bytes& b, Bytes& detached, std::string& scope) {
    limit(b.size() <= max_table_bytes);
    Text text;
    const auto bom = b.size() >= 2 ? u16(b, 0) : 0;
    if (bom == 0xfeff || bom == 0xfffe) text = utf16(b, 2, bom == 0xfffe);
    else if (b.size() >= 2 && (!b[0] || !b[1])) text = utf16(b, 0, !b[0]);
    else {
        check(utf8(b, text), "Invalid RDP encoding");
        if (!text.empty() && text[0] == 0xfeff) text.erase(0, 1);
    }
    check(text.find(u'\0') == Text::npos, "Unexpected NUL in RDP file");
    struct Record { View name; char16_t kind; View value; };
    std::map<Text, Record> records;
    View lines(text);
    unsigned count = 0;
    while (!lines.empty()) {
        limit(++count <= 1024);
        auto line = next(lines, '\n');
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.find(':') == View::npos) continue;
        auto name = trim(next(line, ':'));
        check(!name.empty() && line.find(':') != View::npos, "Malformed RDP setting");
        auto kind = lower(trim(next(line, ':')));
        check(kind == u"s" || kind == u"i" || kind == u"b", "Unknown RDP value type");
        check(records.emplace(lower(name), Record{name, kind[0], trim(line, false)}).second,
              "Duplicate RDP setting");
    }
    auto sig = records.find(u"signature");
    if (sig == records.end()) throw Error("No RDP signature", "unsigned");
    auto fields = records.find(u"signscope");
    check(fields != records.end() && fields->second.kind == 's' && sig->second.kind == 's', "Invalid RDP scope");
    auto names = fields->second.value;
    limit(names.size() <= 4096);
    check(!names.empty() && names.back() != ',', "Invalid RDP scope");
    scope = ascii(names);
    const auto add = [&](const Record& r) {
        encode(detached, r.name);
        little(detached, ':', 2);
        little(detached, r.kind, 2);
        little(detached, ':', 2);
        encode(detached, r.value);
        encode(detached, u"\r\n");
    };
    std::set<Text> seen;
    while (!names.empty()) {
        auto key = lower(next(names, ','));
        auto found = records.find(key);
        check(key != u"signature" && key != u"signscope" && seen.insert(key).second &&
              found != records.end(), "Unknown or duplicate setting in RDP scope");
        add(found->second);
    }
    add(fields->second);
    little(detached, 0, 2);
    auto blob = decode_base64(ascii(trim(sig->second.value)));
    check(blob.size() > 12 && u32(blob, 0) == 0x10001 && u32(blob, 4) == 1 &&
          u32(blob, 8) == blob.size() - 12, "Invalid RDP signature header");
    return Bytes(blob.begin() + 12, blob.end());
}

} // namespace pesign::detail::formats
