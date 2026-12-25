#include "verification_internal.h"
#include "formats.h"
#include "shared/catalog_index.h"

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <memory>
#include <set>

namespace pesign::detail {
namespace {
struct View { const std::uint8_t* data = nullptr; std::size_t size = 0; };
struct Element { unsigned tag = 0; View body; View encoded; };
bool next(View view, std::size_t& cursor, Element& element) {
    const auto start = cursor;
    if (cursor >= view.size) return false;
    element.tag = view.data[cursor++];
    if ((element.tag & 31) == 31 || cursor >= view.size) return false;
    unsigned first = view.data[cursor++];
    std::size_t length = first;
    if (first & 128) {
        const unsigned count = first & 127;
        if (!count || count > sizeof(std::size_t) || count > view.size - cursor || view.data[cursor] == 0)
            return false;
        length = 0;
        for (unsigned i = 0; i < count; ++i) length = (length << 8) | view.data[cursor++];
        if (length < 128) return false;
    }
    if (length > view.size - cursor) return false;
    element.body = {view.data + cursor, length};
    cursor += length;
    element.encoded = {view.data + start, cursor - start};
    return true;
}
std::string oid(const Element& element) {
    if (element.tag != 6 || element.encoded.size > 256) return {};
    const auto* cursor = element.encoded.data;
    std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> object(
        d2i_ASN1_OBJECT(nullptr, &cursor, static_cast<long>(element.encoded.size)), ASN1_OBJECT_free);
    if (!object || cursor != element.encoded.data + element.encoded.size) return {};
    char text[256]{};
    const auto size = OBJ_obj2txt(text, sizeof(text), object.get(), 1);
    return size > 0 && size < static_cast<int>(sizeof(text)) ? text : "";
}
View content(PKCS7* message) {
    if (!message || !PKCS7_type_is_signed(message) || !message->d.sign || !message->d.sign->contents) return {};
    PKCS7* inner = message->d.sign->contents;
    char type[64]{};
    OBJ_obj2txt(type, sizeof(type), inner->type, 1);
    if (std::string(type) != "1.3.6.1.4.1.311.10.1" || !PKCS7_type_is_other(inner) || !inner->d.other) return {};
    const ASN1_TYPE* other = inner->d.other;
    const ASN1_STRING* bytes = other->type == V_ASN1_SEQUENCE ? other->value.sequence :
        other->type == V_ASN1_OCTET_STRING ? other->value.octet_string : nullptr;
    const int size = bytes ? ASN1_STRING_length(bytes) : 0;
    return size > 0 ? View{ASN1_STRING_get0_data(bytes), static_cast<std::size_t>(size)} : View{};
}
std::string utf8(const std::filesystem::path& path) {
    const auto bytes = path.u8string();
    return std::string(bytes.begin(), bytes.end());
}
std::vector<std::vector<std::uint8_t>> candidate_digests(const std::vector<std::uint8_t>& pe, const AnalysisContext& context) {
    std::vector<std::vector<std::uint8_t>> digests;
    static const std::vector<std::string> algorithms = {"2.16.840.1.101.3.4.2.1", "1.3.14.3.2.26",
        "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3"};
    compute_image_digests(pe, algorithms, context.digests);
    for (const auto& oid : algorithms) digests.push_back(context.digests.at(oid));
    return digests;
}
// Borrow the original DER while checking duplicate PE members. Neither a
// file name nor a path hint is a key for selecting a trusted member.
enum class MemberName { unknown, hint, file, os_attr };
struct PeMemberLayout {
    View image, before, after;
    MemberName name = MemberName::unknown;
    View os_attr, digest_info, hint, supplemental_file;
    bool pe_trusted = false;
    bool member_info = false;
    bool understood = true;
};
struct MemberProbe {
    const AnalysisContext& options;
    const std::vector<std::uint8_t>& pe;
    CatalogMembership result;
    View first;
    PeMemberLayout first_layout;
    bool identical = true;
    bool same_image = true;
    bool name_only = true;
    bool single_usage = false;
    View extensions{};
};
bool visit_members(View encoded, const pesign_catalog::VisitMember& visit, MemberProbe* probe = nullptr);

bool read_members(const std::vector<std::uint8_t>& catalog, const pesign_catalog::VisitMember& visit) {
    if (catalog.empty()) return false;
    const auto* cursor = catalog.data();
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> message(
        d2i_PKCS7(nullptr, &cursor, static_cast<long>(catalog.size())), PKCS7_free);
    if (!message || !std::all_of(cursor, catalog.data() + catalog.size(), [](std::uint8_t byte) {return byte == 0;}))
        return false;
    return visit_members(content(message.get()), visit);
}
bool contains_digest(const std::vector<std::uint8_t>& catalog,
                     const std::vector<std::vector<std::uint8_t>>& digests) {
    bool found = false;
    const bool valid = read_members(catalog, [&](const std::uint8_t* bytes, std::size_t size) {
        for (const auto& digest : digests)
            if (size == digest.size() && std::equal(digest.begin(), digest.end(), bytes)) found = true;
    });
    return valid && found;
}
std::vector<std::filesystem::path> search_directories(const Options& options, bool has_file) {
    auto directories = options.catalog_directories;
#ifdef _WIN32
    if (has_file) {
        const wchar_t* windows = _wgetenv(L"SystemRoot");
        if (!windows) windows = _wgetenv(L"WINDIR");
        if (windows) {
            // A 32-bit process needs Sysnative to see the native system CatRoot.
            auto native = std::filesystem::path(windows) / L"Sysnative" / L"CatRoot";
            std::error_code error;
            directories.push_back(std::filesystem::is_directory(native, error) ? native :
                std::filesystem::path(windows) / L"System32" / L"CatRoot");
        }
    }
#else
    (void)has_file;
#endif
    return directories;
}
template<class Match>
void scan_directories(const std::vector<std::filesystem::path>& directories,
                      const std::vector<std::vector<std::uint8_t>>& digests,
                      std::vector<std::string>& warnings, std::vector<std::string>& errors,
                      bool report_skipped, Match match) {
    std::set<std::filesystem::path> seen;
    std::size_t inspected = 0;
    for (const auto& directory : directories) {
        std::error_code error;
        const auto flags = report_skipped ? std::filesystem::directory_options::none :
                                           std::filesystem::directory_options::skip_permission_denied;
        std::filesystem::recursive_directory_iterator iterator(directory, flags, error), end;
        if (error) {warnings.push_back("Cannot read catalog directory: " + utf8(directory)); continue;}
        for (; iterator != end; iterator.increment(error)) {
            if (error) break;
            if (!iterator->is_regular_file(error)) {
                if (error && report_skipped && warnings.size() < 32)
                    warnings.push_back("Cannot inspect catalog path: " + utf8(iterator->path()));
                error.clear();
                continue;
            }
            auto extension = utf8(iterator->path().extension());
            std::transform(extension.begin(), extension.end(), extension.begin(),
                [](unsigned char byte) {return static_cast<char>(std::tolower(byte));});
            if (extension != ".cat" || !seen.insert(iterator->path()).second) continue;
            if (++inspected > 100000) {errors.push_back("Catalog scan exceeds 100000-file limit"); return;}
            try {
                static pesign_catalog::Index index;
                std::vector<std::uint8_t> payload;
                const auto& path = iterator->path();
                const bool possible = index.candidate(path.native(), digests, [&](const pesign_catalog::VisitMember& visit) {
                    payload = read_file(path, max_catalog_bytes);
                    return catalog_within_limits(payload) && read_members(payload, visit);
                });
                if (!possible) continue;
                if (payload.empty()) payload = read_file(path, max_catalog_bytes);
                if (catalog_within_limits(payload) && contains_digest(payload, digests) &&
                    !match(path, std::move(payload))) return;
            } catch (const ParseError& ex) {
                if (report_skipped && warnings.size() < 32) warnings.push_back(ex.what());
            }
        }
        if (error && report_skipped) warnings.push_back("Catalog traversal interrupted: " + utf8(directory));
    }
}

std::filesystem::path discover(const std::vector<std::uint8_t>& pe,
    const AnalysisContext& options, bool has_file, Analysis& result, std::vector<std::uint8_t>& matched) {
    const auto directories = search_directories(options, has_file);
    if (directories.empty()) return {};
    std::filesystem::path found;
    try {
        scan_directories(directories, candidate_digests(pe, options), result.warnings, result.errors, false,
            [&](const auto& path, auto&& payload) {
                found = path;
                matched = std::move(payload);
                return false;
            });
    } catch (const ParseError& error) {
        result.warnings.push_back(std::string("Catalog lookup skipped: ") + error.what());
    }
    return found;
}

bool pair_fields(View input, Element& first, Element& second) {
    std::size_t cursor = 0;
    return next(input, cursor, first) && next(input, cursor, second) && cursor == input.size;
}

bool absent_or_null(View algorithm, std::size_t pos) {
    Element parameters;
    return pos == algorithm.size || (next(algorithm, pos, parameters) && parameters.tag == 5 &&
                                     !parameters.body.size && pos == algorithm.size);
}

bool same_bytes(View a, View b) {
    return a.size == b.size && (!a.size || std::equal(a.data, a.data + a.size, b.data));
}

// Accept only the complete serialized SHA-256 page-hash moniker. All
// wrappers are single-valued, with no trailing data or unparsed extensions.
enum class ImageSource { catalog, embedded };
View page_table(View image, ImageSource source = ImageSource::catalog) {
    static constexpr std::uint8_t profile[] = {0x03,0x02,0x05,0xa0};
    static constexpr std::uint8_t empty_flags[] = {0x03,0x01,0x00};
    const View required = source == ImageSource::catalog ? View{profile, sizeof(profile)}
                                                        : View{empty_flags, sizeof(empty_flags)};
    static constexpr std::uint8_t class_id[] = {
        0xa6,0xb5,0x86,0xd5,0xb4,0xa1,0x24,0x66,0xae,0x05,0xa2,0x17,0xda,0x8e,0x60,0xd6};
    const auto single = [](View data, unsigned tag, Element& out) {
        std::size_t pos = 0;
        return next(data, pos, out) && pos == data.size && out.tag == tag;
    };
    Element pe, flags, link, moniker, cls, serialized, objects, attr, type, values, table;
    if (!single(image, 0x30, pe) || !pair_fields(pe.body, flags, link) ||
        !same_bytes(flags.encoded, required) || link.tag != 0xa0 ||
        !single(link.body, 0xa1, moniker) || !pair_fields(moniker.body, cls, serialized) ||
        cls.tag != 4 || !same_bytes(cls.body, {class_id, sizeof(class_id)}) || serialized.tag != 4 ||
        !single(serialized.body, 0x31, objects) || !single(objects.body, 0x30, attr) ||
        !pair_fields(attr.body, type, values) || oid(type) != "1.3.6.1.4.1.311.2.3.2" ||
        values.tag != 0x31 || !single(values.body, 4, table) || !table.body.size ||
        table.body.size > max_table_bytes || table.body.size % 36) return {};
    return table.body;
}

bool plain_image(View image) {
    static constexpr std::uint8_t plain[] = {0x30,0x0a,0x03,0x02,0x05,0xa0,0xa0,0x04,0xa2,0x02,0x80,0x00};
    return same_bytes(image, {plain, sizeof(plain)});
}

bool verified_table(const AnalysisContext& options, const std::vector<std::uint8_t>& pe, View table) {
    auto& expected = options.pe_page_hashes;
    if (!expected) {
        try {
            expected = compute_pe_page_hashes(pe);
        } catch (const ParseError&) {
            expected.emplace(); // Fail closed, including on subsequent candidates.
        }
    }
    return same_bytes(table, {expected->data(), expected->size()});
}

void check_duplicate(MemberProbe& probe, const PeMemberLayout& entry) {
    auto& check = *probe.result.duplicate_check;
    const auto& first = probe.first_layout;
    if (!probe.single_usage || !entry.understood || !entry.member_info || entry.name != first.name ||
        !same_bytes(entry.os_attr, first.os_attr) || !same_bytes(entry.digest_info, first.digest_info))
        check.consistent_metadata = false;

    // The empty file link is a distinct, fully encoded form. A broken
    // page-hash list must never be interpreted as absence of page hashes.
    if (plain_image(entry.image)) {
        ++check.supported_images;
        return;
    }
    const auto table = page_table(entry.image);
    if (!table.data) return;
    ++check.supported_images;
    ++check.page_hash_entries;
    if (verified_table(probe.options, probe.pe, table)) ++check.verified_page_hash_entries;
}

// CAT_NAMEVALUE has a BMPString key and a terminated UTF-16LE value here.
// Distinguish the exact flag encodings. Never mask off unknown action bits.
struct NameValue {
    View key, value;
    bool authenticated = false;

    template<std::size_t N>
    bool named(const char (&name)[N]) const {
        if (key.size != 2 * (N - 1)) return false;
        for (std::size_t i = 0; i < N - 1; ++i)
            if (key.data[2*i] || key.data[2*i+1] != name[i]) return false;
        return true;
    }
};

NameValue name_value(View values) {
    static constexpr std::uint8_t flags[] = {0x10,0x01,0x00,0x01};
    static constexpr std::uint8_t text_flags[] = {0x01,0x00,0x01};
    Element sequence, key, type, value;
    std::size_t pos = 0, offset = 0;
    if (!next(values, pos, sequence) || pos != values.size || sequence.tag != 0x30 ||
        !next(sequence.body, offset, key) || key.tag != 0x1e ||
        !next(sequence.body, offset, type) || type.tag != 2 ||
        !next(sequence.body, offset, value) || value.tag != 4 || offset != sequence.body.size) return {};
    const bool authenticated = same_bytes(type.body, {flags, sizeof(flags)});
    if (!authenticated && !same_bytes(type.body, {text_flags, sizeof(text_flags)})) return {};
    const auto s = value.body;
    if (s.size < 4 || s.size % 2 || s.data[s.size - 1] || s.data[s.size - 2]) return {};
    bool high = false;
    for (std::size_t i = 0; i < s.size - 2; i += 2) {
        const int unit = s.data[i] | (s.data[i + 1] << 8);
        if (!unit || high != (unit >= 0xdc00 && unit <= 0xdfff)) return {};
        high = unit >= 0xd800 && unit <= 0xdbff;
    }
    if (high) return {};
    return {key.body, s, authenticated};
}

MemberName member_name(const NameValue& attr) {
    if (!attr.authenticated) return MemberName::unknown;
    if (attr.named("Hint")) return MemberName::hint;
    if (attr.named("File")) return MemberName::file;
    if (attr.named("OSAttr")) return MemberName::os_attr;
    return MemberName::unknown;
}

// The catalog-level marker must be in this CTL's own extensions. A member
// cannot borrow a marker from another signer, a nested CTL or the host.
bool pe_trust_extensions(View extensions) {
    static constexpr std::uint8_t trusted[] = {'T',0,'R',0,'U',0,'S',0,'T',0,'E',0,'D',0,0,0};
    Element list, extension, type, bytes;
    std::size_t pos = 0;
    if (!next(extensions, pos, list) || list.tag != 0x30 || pos != extensions.size) return false;
    bool pe = false, package = false, os = false;
    pos = 0;
    while (pos < list.body.size) {
        if (!next(list.body, pos, extension) || extension.tag != 0x30 ||
            !pair_fields(extension.body, type, bytes) || oid(type) != "1.3.6.1.4.1.311.12.2.1" ||
            bytes.tag != 4) return false;
        const auto attr = name_value(bytes.body);
        if (attr.authenticated) return false;
        if (!pe && attr.named("PE") && same_bytes(attr.value, {trusted, sizeof(trusted)})) pe = true;
        else if (!package && attr.named("PackageName")) package = true;
        else if (!os && attr.named("OSAttr")) os = true;
        else return false;
    }
    return pe;
}

// Match signed labels only within the CTL. No filesystem lookup, case
// folding, path normalization or comparison with the caller's filename.
bool component_hint(View hint, View file) {
    if (hint.size <= file.size + 2) return false;
    const auto separator = hint.size - file.size - 2;
    if (hint.data[separator] != '\\' || hint.data[separator + 1] ||
        !same_bytes({hint.data + separator + 2, file.size}, file)) return false;
    for (std::size_t i = 0; i < hint.size - 2; i += 2) {
        if (i == separator) continue;
        const auto c = hint.data[i];
        if (hint.data[i+1] || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return false;
        if (c == '.' && (i == 0 || i + 2 == separator || i == separator + 2 || i + 4 == hint.size))
            return false;
    }
    return true;
}

// Recognize exactly one ordinary binding and one page-bound supplementary
// record. PETrusted is a Protected Environment annotation, never a source
// of Authenticode trust. All ordinary digest and page checks still apply.
void check_pe_trust_pair(MemberProbe& probe, const PeMemberLayout& current) {
    const auto& first = probe.first_layout;
    auto& check = *probe.result.duplicate_check;
    if (!first.pe_trusted && !current.pe_trusted && !first.supplemental_file.data &&
        !current.supplemental_file.data && check.pe_trust_profile.empty()) return;
    const auto& extra = first.pe_trusted ? first : current;
    const auto& ordinary = first.pe_trusted ? current : first;
    const auto file = extra.supplemental_file;
    if (probe.result.identifiers == 2 && check.consistent_metadata && extra.pe_trusted && file.data &&
        !ordinary.pe_trusted && !ordinary.supplemental_file.data && plain_image(ordinary.image) &&
        check.page_hash_entries == 1 && !same_bytes(extra.hint, ordinary.hint) &&
        component_hint(extra.hint, file) && component_hint(ordinary.hint, file) &&
        pe_trust_extensions(probe.extensions)) {
        check.pe_trust_profile = "metadata_only";
    } else {
        check.pe_trust_profile = "unsupported";
        check.consistent_metadata = false;
    }
}

View indirect_data(View encoded, CatalogMemberKind kind, bool sha256, PeMemberLayout* layout) {
    const auto subject_oid = kind == CatalogMemberKind::pe ? "1.3.6.1.4.1.311.2.1.15" :
                             kind == CatalogMemberKind::cab ? "1.3.6.1.4.1.311.2.1.28" : "1.3.6.1.4.1.311.2.1.25";
    const unsigned subject_tag = kind == CatalogMemberKind::pe ? 0x30 : kind == CatalogMemberKind::cab ? 0xa1 : 0xa2;
    std::size_t offset = 0;
    Element indirect, subject, info, image_type, image, algorithm, hash;
    if (!next(encoded, offset, indirect) || offset != encoded.size ||
        indirect.tag != 0x30 || !pair_fields(indirect.body, subject, info) ||
        subject.tag != 0x30 || !pair_fields(subject.body, image_type, image) ||
        oid(image_type) != subject_oid || image.tag != subject_tag ||
        info.tag != 0x30 || !pair_fields(info.body, algorithm, hash) ||
        algorithm.tag != 0x30 || hash.tag != 4 || hash.body.size != (sha256 ? 32u : 20u)) return {};
    if (kind == CatalogMemberKind::cab) {
        // The CAB SpcLink is a serialized moniker, not a PE image or flat-file link.
        Element class_id, serialized;
        if (!pair_fields(image.body, class_id, serialized) || class_id.tag != 4 ||
            class_id.body.size != 16 || serialized.tag != 4 || !serialized.body.size) return {};
    }
    Element hash_oid;
    offset = 0;
    if (!next(algorithm.body, offset, hash_oid) || oid(hash_oid) != (sha256 ? sha256_oid : "1.3.14.3.2.26") ||
        !absent_or_null(algorithm.body, offset)) return {};
    if (layout) {
        layout->image = image.encoded;
        layout->digest_info = info.encoded;
    }
    return hash.body;
}

// Require a unique SpcIndirectDataContent in the same CTL entry as the tag.
View indirect_member(View attributes, CatalogMemberKind kind, bool sha256, PeMemberLayout* layout = nullptr) {
    std::size_t pos = 0, count = 0;
    View digest, previous;
    bool os_attr = false, ambiguous = false;
    while (pos < attributes.size) {
        const auto start = pos;
        Element attr, type, values;
        if (++count > max_attributes || !next(attributes, pos, attr) || attr.tag != 0x30 ||
            !pair_fields(attr.body, type, values) || values.tag != 0x31) return {};
        const auto id = oid(type);
        if (id.empty()) return {};
        if (layout) {
            // A DER SET OF is sorted by the complete encoded attributes.
            if (previous.data && std::lexicographical_compare(attr.encoded.data,
                attr.encoded.data + attr.encoded.size, previous.data, previous.data + previous.size))
                layout->understood = false;
            previous = attr.encoded;
        }
        if (layout && !ambiguous && id == "1.3.6.1.4.1.311.12.2.1") {
            const auto field = name_value(values.body);
            const auto name = member_name(field);
            static constexpr std::uint8_t one[] = {'1',0,0,0};
            if (field.named("PETrusted") && field.authenticated && !layout->pe_trusted &&
                same_bytes(field.value, {one, sizeof(one)})) {
                layout->pe_trusted = true;
            } else if (field.named("File") && !field.authenticated && !layout->supplemental_file.data) {
                layout->supplemental_file = field.value;
            } else if (name == MemberName::os_attr && !os_attr) {
                // Keep OSAttr in the byte comparison. Only File may accompany it.
                os_attr = true;
                layout->os_attr = attr.encoded;
            } else if (layout->before.data || (name != MemberName::hint && name != MemberName::file)) {
                ambiguous = true;
            } else {
                layout->name = name;
                if (name == MemberName::hint) layout->hint = field.value;
                layout->before = {attributes.data, start};
                layout->after = {attributes.data + pos, attributes.size - pos};
            }
        }
        if (id != "1.3.6.1.4.1.311.2.1.4") {
            if (layout && id == "1.3.6.1.4.1.311.12.2.3") {
                // CAT_MEMBERINFO2 with the default PE subject, exactly once.
                if (layout->member_info || values.body.size != 2 ||
                    values.body.data[0] != 0x80 || values.body.data[1] != 0) layout->understood = false;
                layout->member_info = true;
            } else if (layout && id != "1.3.6.1.4.1.311.12.2.1") {
                layout->understood = false;
            }
            continue;
        }
        if (digest.data) return {};
        digest = indirect_data(values.body, kind, sha256, layout);
        if (!digest.data) return {};
    }
    if (layout && (ambiguous || (os_attr && layout->name != MemberName::file))) {
        layout->name = MemberName::unknown;
        layout->understood = false;
    }
    return digest;
}

// A Microsoft v1 PE member can use a NUL-terminated UTF-16LE SHA-1 tag.
bool legacy_tag_matches(View tag, View digest) {
    if (tag.size != 82 || tag.data[80] || tag.data[81] || digest.size != 20) return false;
    constexpr char hex[] = "0123456789ABCDEF";
    for (std::size_t i = 0; i < 40; ++i) {
        const auto nibble = (digest.data[i / 2] >> (i % 2 ? 0 : 4)) & 15;
        const auto c = tag.data[2 * i];
        if (tag.data[2 * i + 1] || (c != hex[nibble] &&
            !(c >= 'a' && c <= 'f' && c - 'a' + 'A' == hex[nibble]))) return false;
    }
    return true;
}

void probe_member(MemberProbe& probe, View encoded, View tag, View attributes, bool legacy) {
    const auto& target = legacy ? probe.options.catalog_member_sha1 : probe.options.catalog_member_sha256;
    if (legacy) {
        if (!legacy_tag_matches(tag, {target.data(), target.size()})) return;
    } else if (target.size() != 32 || tag.size != 32 || !std::equal(target.begin(), target.end(), tag.data)) {
        return;
    }
    // Count identifiers even when their own attributes disagree. Never pair
    // one entry's identifier with another entry's indirect data.
    auto& result = probe.result;
    PeMemberLayout layout;
    const auto kind = probe.options.catalog_member_kind;
    const auto hash = indirect_member(attributes, kind, !legacy,
        !legacy && kind == CatalogMemberKind::pe ? &layout : nullptr);
    if (++result.identifiers == 1) {
        probe.first = encoded;
        probe.first_layout = layout;
    } else {
        probe.identical = probe.identical && same_bytes(encoded, probe.first);
        const auto& first = probe.first_layout;
        probe.same_image = probe.same_image && same_bytes(layout.image, first.image);
        probe.name_only = probe.name_only && layout.name != MemberName::unknown && layout.name == first.name &&
            same_bytes(layout.before, first.before) && same_bytes(layout.after, first.after);
        if (probe.options.verify_duplicate_members && !legacy && kind == CatalogMemberKind::pe) {
            if (result.identifiers == 2) {
                result.duplicate_check.emplace();
                check_duplicate(probe, first);
            }
            check_duplicate(probe, layout);
            check_pe_trust_pair(probe, layout);
        }
    }
    if (hash.size == target.size() && std::equal(target.begin(), target.end(), hash.data))
        ++result.matching_indirect_data;
}

bool visit_members(View encoded, const pesign_catalog::VisitMember& visit, MemberProbe* probe) {
    if (!encoded.data || !encoded.size) return false;
    Element root, field;
    std::size_t cursor = 0;
    if (!next(encoded, cursor, root) || root.tag != 0x30 || cursor != encoded.size) return false;
    cursor = 0;
    if (!next(root.body, cursor, field)) return false;
    if (field.tag == 2 && !next(root.body, cursor, field)) return false; // Optional version.
    if (field.tag != 0x30) return false; // SubjectUsage.
    std::size_t usage_cursor = 0;
    Element usage;
    bool microsoft_list = false;
    while (usage_cursor < field.body.size) {
        if (!next(field.body, usage_cursor, usage)) return false;
        const auto id = oid(usage);
        if (id.empty()) return false;
        if (id == "1.3.6.1.4.1.311.12.1.1") microsoft_list = true;
        if (probe && microsoft_list && usage.encoded.size == field.body.size) probe->single_usage = true;
    }
    if (!next(root.body, cursor, field)) return false;
    if (field.tag == 4 && !next(root.body, cursor, field)) return false; // ListIdentifier.
    if (field.tag == 2 && !next(root.body, cursor, field)) return false; // SequenceNumber.
    if (field.tag != 0x17 && field.tag != 0x18) return false;
    if (!next(root.body, cursor, field)) return false;
    if ((field.tag == 0x17 || field.tag == 0x18) && !next(root.body, cursor, field)) return false;
    if (field.tag != 0x30) return false; // SubjectAlgorithm.
    Element algorithm_oid;
    std::size_t algorithm_cursor = 0;
    if (!next(field.body, algorithm_cursor, algorithm_oid)) return false;
    const auto algorithm = oid(algorithm_oid);
    const bool microsoft = microsoft_list && absent_or_null(field.body, algorithm_cursor);
    const bool legacy_tags = microsoft && algorithm == "1.3.6.1.4.1.311.12.1.2";
    if (probe) {
        if (microsoft && algorithm == "1.3.6.1.4.1.311.12.1.3") probe->result.algorithm = "SHA-256";
        else if (legacy_tags && probe->options.catalog_member_kind == CatalogMemberKind::pe &&
                 probe->options.catalog_member_sha1.size() == 20) probe->result.algorithm = "SHA-1";
    }
    // Microsoft catalogs use catalog-list-member algorithms, rather than a
    // hash OID. Their entries may mix SHA-1 and SHA-256 subject identifiers.
    const bool catalog_algorithm = algorithm == "1.3.6.1.4.1.311.12.1.2" ||
                                   algorithm == "1.3.6.1.4.1.311.12.1.3";
    const std::size_t expected = algorithm == "1.3.14.3.2.26" ? 20 :
        algorithm == "2.16.840.1.101.3.4.2.1" ? 32 :
        algorithm == "2.16.840.1.101.3.4.2.2" ? 48 :
        algorithm == "2.16.840.1.101.3.4.2.3" ? 64 : 0;
    if (!catalog_algorithm && !expected) return false;
    if (!next(root.body, cursor, field) || field.tag != 0x30) return false; // CTLEntries.
    if (cursor < root.body.size) {
        Element extensions;
        if (!next(root.body, cursor, extensions) || extensions.tag != 0xa0 || cursor != root.body.size) return false;
        if (probe) probe->extensions = extensions.body;
    }
    std::size_t entries_cursor = 0, entries = 0;
    while (entries_cursor < field.body.size) {
        Element entry, identifier, attributes;
        if (++entries > 100000 || !next(field.body, entries_cursor, entry) || entry.tag != 0x30) return false;
        std::size_t entry_cursor = 0;
        if (!next(entry.body, entry_cursor, identifier) || identifier.tag != 4) return false;
        if (entry_cursor < entry.body.size &&
            (!next(entry.body, entry_cursor, attributes) || attributes.tag != 0x31 ||
             entry_cursor != entry.body.size)) return false;
        const auto size = identifier.body.size;
        if (probe) {
            if (!probe->result.algorithm.empty())
                probe_member(*probe, entry.encoded, identifier.body, attributes.body, legacy_tags);
            continue;
        }
        if (size == 82 && legacy_tags) {
            const auto hash = indirect_member(attributes.body, CatalogMemberKind::pe, false);
            if (legacy_tag_matches(identifier.body, hash)) visit(hash.data, hash.size);
            continue;
        }
        if (size != 20 && size != 32 && size != 48 && size != 64) continue;
        if (catalog_algorithm || size == expected) visit(identifier.body.data, size);
    }
    return true;
}
} // namespace

// A standalone catalog includes the signed member list. Before decoding a
// large PKCS#7 object, exempt only the CTL in SignedData.encapContentInfo
// from the signature budget. This check confers no validity or membership.
bool catalog_within_limits(const std::vector<std::uint8_t>& bytes) {
    if (bytes.size() <= max_table_bytes) return true;
    if (bytes.size() > max_catalog_bytes) return false;
    const auto single = [](View view, unsigned tag, Element& out) {
        std::size_t pos = 0;
        return next(view, pos, out) && out.tag == tag && pos == view.size;
    };
    Element outer, type, wrapper, signed_data, field, content_info, ctl;
    std::size_t pos = 0;
    if (!next({bytes.data(), bytes.size()}, pos, outer) || outer.tag != 0x30 ||
        bytes.size() - pos > 7 || !pair_fields(outer.body, type, wrapper) ||
        oid(type) != "1.2.840.113549.1.7.2" || wrapper.tag != 0xa0 ||
        !single(wrapper.body, 0x30, signed_data)) return false;
    pos = 0;
    if (!next(signed_data.body, pos, field) || field.tag != 2 ||
        !next(signed_data.body, pos, field) || field.tag != 0x31 ||
        !next(signed_data.body, pos, content_info) || content_info.tag != 0x30 ||
        !pair_fields(content_info.body, type, wrapper) ||
        oid(type) != "1.3.6.1.4.1.311.10.1" || wrapper.tag != 0xa0) return false;
    pos = 0;
    return next(wrapper.body, pos, ctl) && pos == wrapper.body.size &&
           (ctl.tag == 0x30 || ctl.tag == 4) && bytes.size() - ctl.encoded.size <= max_table_bytes;
}

std::string embedded_pe_image_check(const std::uint8_t* data, std::size_t size,
                                    const AnalysisContext& options, const std::vector<std::uint8_t>& pe) {
    PeMemberLayout layout;
    const auto digest = indirect_data({data, size}, CatalogMemberKind::pe, true, &layout);
    if (!digest.data) return "unsupported";
    const auto& measured = options.digest(pe, sha256_oid);
    if (!same_bytes(digest, {measured.data(), measured.size()})) return "digest_mismatch";
    // The embedded SIP profile uses an empty flags BIT STRING. Do not
    // accept that encoding as a catalog member or ignore an unknown link.
    static constexpr std::uint8_t plain[] = {0x30,0x09,0x03,0x01,0x00,0xa0,0x04,0xa2,0x02,0x80,0x00};
    if (same_bytes(layout.image, {plain, sizeof(plain)})) return "plain";
    const auto table = page_table(layout.image, ImageSource::embedded);
    if (!table.data) return "unsupported";
    return verified_table(options, pe, table) ? "verified_pages" : "page_mismatch";
}

bool catalog_content_valid(const std::uint8_t* data, std::size_t size) {
    return visit_members({data, size}, [](const std::uint8_t*, std::size_t) {});
}

CatalogMembership catalog_membership(const std::uint8_t* data, std::size_t size,
                                     const AnalysisContext& options, const std::vector<std::uint8_t>& pe) {
    MemberProbe probe{options, pe, {}, {}, {}};
    auto& result = probe.result;
    if (!visit_members({data, size}, {}, &probe)) result.status = "malformed_ctl";
    else if (result.algorithm.empty()) result.status = "unsupported_profile";
    else if (!result.identifiers) result.status = "missing";
    else if (result.identifiers > 1) {
        result.status = "duplicate_conflicting";
        if (probe.identical) result.status = "duplicate_identical";
        else if (result.matching_indirect_data == result.identifiers) {
            if (!probe.same_image) result.status = "duplicate_pe_metadata";
            else if (probe.name_only)
                result.status = probe.first_layout.name == MemberName::file ? "duplicate_file_only" : "duplicate_hint_only";
        }
        if (result.duplicate_check) {
            auto& check = *result.duplicate_check;
            check.kind = result.status;
            if (result.status != "duplicate_conflicting" &&
                result.matching_indirect_data == result.identifiers && check.consistent_metadata &&
                check.supported_images == result.identifiers &&
                check.verified_page_hash_entries == check.page_hash_entries)
                result.status = "verified_duplicates";
        }
    } else if (!result.matching_indirect_data) result.status = "indirect_mismatch";
    else result.status = result.algorithm == "SHA-256" ? "verified" : "legacy_sha1_only";
    if (options.strict_timestamps && result.status == "verified" &&
        options.catalog_member_kind == CatalogMemberKind::pe) {
        const auto image = probe.first_layout.image;
        if (plain_image(image)) result.pe_image_check = "plain";
        else if (const auto table = page_table(image); table.data)
            result.pe_image_check = verified_table(options, pe, table) ? "verified_pages" : "page_mismatch";
        else result.pe_image_check = "unsupported";
    }
    return result;
}

bool catalog_content_contains(const std::uint8_t* data, std::size_t size,
                              const std::vector<std::uint8_t>& digest) {
    bool found = false;
    const bool valid = visit_members({data, size}, [&](const std::uint8_t* bytes, std::size_t length) {
        if (length == digest.size() && std::equal(digest.begin(), digest.end(), bytes)) found = true;
    });
    return valid && found;
}

namespace {
void prepare_catalog_member(const std::vector<std::uint8_t>& bytes, AnalysisContext& options) {
    if (options.subject == "pe" && !options.allow_overlap) {
        options.catalog_member_kind = CatalogMemberKind::pe;
        options.catalog_member_sha256 = options.digest(bytes, sha256_oid);
        try {
            options.catalog_member_sha1 = options.digest(bytes, "1.3.14.3.2.26");
        } catch (const ParseError&) {
            // Legacy diagnostics may be disabled by the active provider.
        }
    } else if (options.subject == "cab" && options.cab_end >= 60 && options.cab_end <= bytes.size()) {
        options.catalog_member_kind = CatalogMemberKind::cab;
        options.catalog_member_sha256 = options.digest(bytes, sha256_oid);
    } else if (options.subject == "script" || options.subject == "catalog" || options.subject == "installer") {
        // Flat entries authenticate the original bytes, including embedded signatures.
        options.catalog_member_kind = CatalogMemberKind::flat;
        options.catalog_member_sha256 = formats::hash(EVP_sha256(), bytes);
    } else {
        throw ParseError("Catalog evidence unavailable for this subject or layout");
    }
}

// This additional gate can only veto the result. Preserve every failure
// (including parser limits and secondary signer failures) from summarize().
void require_membership(Analysis& catalog) {
    for (std::size_t i = 0; i < catalog.signatures.size(); ++i) {
        auto& signature = catalog.signatures[i];
        if (!signature.catalog_membership) {
            catalog.verification.overall = "invalid";
            continue;
        }
        const auto& member = *signature.catalog_membership;
        if (member.status == "verified" || member.status == "verified_duplicates") continue;
        Issue issue;
        issue.signature_index = static_cast<int>(i);
        issue.code = "catalog_member_" + member.status;
        issue.status = "invalid";
        if (member.status == "legacy_sha1_only") {
            issue.status = "unsupported";
            issue.reason = "Legacy v1 PE SHA-1 member matches (diagnostic only, SHA-256 binding required)";
        } else if (member.status.compare(0, 10, "duplicate_") == 0) {
            issue.status = "error";
            const auto description = member.status == "duplicate_identical" ? " (identical DER)" :
                member.status == "duplicate_hint_only" ? " (only signed Hint paths differ, unique identifier required)" :
                member.status == "duplicate_file_only" ? " (only signed File names differ, unique identifier required)" :
                member.status == "duplicate_pe_metadata" ? " (matching digests but different SpcPeImageData)" :
                " (different DER)";
            issue.reason = "Duplicate " + member.algorithm + " catalog member entries: " +
                std::to_string(member.identifiers) + description;
            if (member.duplicate_check) {
                const auto& check = *member.duplicate_check;
                if (member.matching_indirect_data != member.identifiers)
                    issue.reason += ". Missing, ambiguous or mismatched indirect data";
                if (!check.consistent_metadata)
                    issue.reason += ". Unsupported or inconsistent signed member attributes";
                if (check.pe_trust_profile == "unsupported")
                    issue.reason += ". Incomplete or inconsistent PETrusted, File, Hint or catalog PE profile";
                if (check.supported_images != member.identifiers)
                    issue.reason += ". Unsupported or malformed SpcPeImageData";
                if (check.page_hash_entries != check.verified_page_hash_entries)
                    issue.reason += ". PE page hash verification failed";
            }
        } else if (member.status == "indirect_mismatch") {
            issue.reason = "Catalog identifier found without unique matching typed indirect data in the same entry";
        } else if (member.status == "unsupported_profile") {
            issue.reason = "Unsupported catalog member profile";
        } else if (member.status == "malformed_ctl") {
            issue.reason = "Malformed catalog member list";
        } else {
            issue.reason = "Catalog lacks a matching member identifier";
        }
        const auto reject = [&](Verification& v) {
            v.content_digest = issue.status;
            v.overall = "invalid";
            v.details.insert(v.details.begin(), issue.reason);
        };
        for (auto& signer : signature.signers) reject(signer.verification);
        reject(signature.verification);
        if (signature.status == "valid") signature.status = issue.status == "unsupported" ? "unsupported" : "invalid";
        if (i == 0) reject(catalog.verification);
        catalog.verification.overall = "invalid";
        catalog.issues.push_back(std::move(issue));
    }
}

CatalogEvidence compare_catalog(const std::vector<std::uint8_t>& bytes, const AnalysisContext& options,
                                const std::filesystem::path& path) {
    CatalogEvidence evidence;
    evidence.file = utf8(path);
    evidence.digest_kind = options.catalog_member_kind == CatalogMemberKind::pe ? "authenticode" :
                           options.catalog_member_kind == CatalogMemberKind::cab ? "cab" : "flat";
    evidence.member_sha256 = hex_bytes(options.catalog_member_sha256);
    Analysis catalog;
    catalog.subject = "catalog";
    try {
        const auto payload = read_file(path, max_catalog_bytes);
        evidence.catalog_size = payload.size();
        evidence.catalog_sha256 = hex_bytes(formats::hash(EVP_sha256(), payload));
        if (!catalog_within_limits(payload)) throw ParseError("Catalog exceeds signature limits");
        parse_pkcs7(payload.data(), payload.size(), 0, catalog, &options);
        if (!catalog.signatures.empty())
            verify_pkcs7(payload.data(), payload.size(), 0, bytes, options, catalog, true);
    } catch (const ParseError& error) {
        catalog.errors.push_back(error.what());
    }
    summarize(catalog, true);
    evidence.catalog_verification = catalog.verification.overall;
    require_membership(catalog);
    if (!catalog.signatures.empty() && catalog.signatures.front().catalog_membership &&
        catalog.signatures.front().catalog_membership->status == "legacy_sha1_only")
        evidence.legacy_member_sha1 = hex_bytes(options.catalog_member_sha1);
    evidence.verification = std::move(catalog.verification);
    evidence.signatures = std::move(catalog.signatures);
    evidence.issues = std::move(catalog.issues);
    evidence.warnings = std::move(catalog.warnings);
    evidence.errors = std::move(catalog.errors);
    return evidence;
}

void collect_evidence(const std::vector<std::uint8_t>& bytes, const std::filesystem::path& file,
                      AnalysisContext& options, Analysis& result) {
    if (!options.catalog_evidence.empty()) {
        try {
            prepare_catalog_member(bytes, options);
            result.catalog_evidence = compare_catalog(bytes, options, options.catalog_evidence);
        } catch (const ParseError& error) {
            auto& evidence = result.catalog_evidence.emplace();
            evidence.file = utf8(options.catalog_evidence);
            evidence.verification.overall = "invalid";
            evidence.errors.push_back(error.what());
        }
        return;
    }
    if (!options.discover_catalog_evidence) return;
    auto& discovery = result.catalog_discovery.emplace();
    discovery.source = options.catalog_directories.empty() ? "windows" : "directories";
    if (options.windows_signature_source)
        discovery.windows_source = windows_signature_source(file, bytes);
    try {
        prepare_catalog_member(bytes, options);
    } catch (const ParseError& error) {
        discovery.status = "unsupported";
        discovery.warnings.push_back(error.what());
        return;
    }
    SystemCatalogs paths;
    if (options.catalog_directories.empty()) {
        paths = system_catalogs(options, discovery);
    } else {
        std::vector<std::vector<std::uint8_t>> digests{options.catalog_member_sha256};
        if (!options.catalog_member_sha1.empty()) digests.push_back(options.catalog_member_sha1);
        scan_directories(options.catalog_directories, digests, discovery.warnings, discovery.warnings, true,
            [&](const auto& path, auto&&) {
                if (paths.size() >= max_catalog_candidates) {
                    discovery.warnings.push_back("Catalog candidate limit reached");
                    return false;
                }
                paths.try_emplace(path);
                return true;
            });
        if (!discovery.warnings.empty()) discovery.status = "partial";
    }
    // Reload each candidate and recheck membership in the exact signed bytes.
    // Never trust a prefix hit, a cached match or a Windows database entry.
    for (const auto& [path, ranks] : paths) {
        auto evidence = compare_catalog(bytes, options, path);
        evidence.windows_sha256_rank = ranks.sha256;
        evidence.windows_sha1_rank = ranks.sha1;
        discovery.candidates.push_back(std::move(evidence));
    }
    if (discovery.status.empty()) discovery.status = paths.empty() ? "no_match" : "complete";
    if (discovery.windows_source) {
        match_windows_source(*discovery.windows_source, discovery);
        if (options.strict_timestamps) {
            discovery.strict_selection = select_strict_catalog(discovery, options);
            result.strict_signature_selection = select_strict_signature(result, options);
        }
    }
}
} // namespace

Analysis analyze_with_options(const std::vector<std::uint8_t>& bytes,
    const std::filesystem::path& file, const Options& settings) {
    AnalysisContext options(settings);
    if (options.windows_signature_source) {
        if (!options.catalog_directories.empty() || !options.offline_roots.empty())
            throw ParseError("windows_signature_source conflicts with catalog_directories and offline_roots");
        options.discover_catalog_evidence = true;
    }
    if (options.verify_duplicate_members && !options.discover_catalog_evidence && options.catalog_evidence.empty())
        throw ParseError("verify_duplicate_members requires independent catalog evidence");
    if (options.discover_catalog_evidence) {
        if (options.embedded_only || !options.catalog.empty() || !options.catalog_evidence.empty())
            throw ParseError("discover_catalog_evidence conflicts with embedded_only, catalog and catalog_evidence");
        options.verify = true;
    } else if (!options.catalog_evidence.empty()) {
        if (options.embedded_only || !options.catalog.empty() || !options.catalog_directories.empty())
            throw ParseError("catalog_evidence conflicts with embedded_only and catalog fallback");
        options.embedded_only = true;
        options.verify = true;
    }
    if (options.embedded_only && (!options.catalog.empty() || !options.catalog_directories.empty()))
        throw ParseError("embedded_only conflicts with catalog options");
    if (options.network_timeout_seconds == 0 || options.network_timeout_seconds > 300)
        throw ParseError("Network timeout must be between 1 and 300 seconds");
    configure_trust(options);
    Analysis result;
    const bool verify = options.verify || options.strict_timestamps || options.revocation != RevocationMode::none;
    const auto finish = [&] {
        summarize(result, verify);
        collect_evidence(bytes, file, options, result);
    };
    if (analyze_subject(bytes, file.empty() ? options.filename_hint : utf8(file), options, result, verify, true)) {
        result.file = utf8(file);
        finish();
        return result;
    }
    result = parse_pe_metadata(bytes, &options);
    result.file = utf8(file);
    options.allow_overlap = std::any_of(result.issues.begin(), result.issues.end(),
        [](const Issue& issue) { return issue.code == "pe_section_raw_overlap"; });
    if (verify && !options.allow_overlap)
        result.authentihash_sha256 = hex_bytes(options.digest(bytes, sha256_oid));
    if (!result.signatures.empty()) {
        result.signature_type = "embedded";
        if (verify) {
            for (std::size_t i = 0; i < result.certificate_records.size(); ++i) {
                const auto& record = result.certificate_records[i];
                if (record.type == 2 && (record.revision == 0x0100 || record.revision == 0x0200))
                    verify_pkcs7(bytes.data() + static_cast<std::size_t>(record.offset) + 8,
                        record.length - 8, i, bytes, options, result, false);
            }
        }
    } else if (result.errors.empty() && result.issues.empty() && !options.embedded_only &&
               !options.discover_catalog_evidence) {
        auto catalog = options.catalog;
        std::vector<std::uint8_t> payload;
        if (catalog.empty()) catalog = discover(bytes, options, !file.empty(), result, payload);
        else {
            payload = read_file(catalog, max_catalog_bytes);
            if (!contains_digest(payload, candidate_digests(bytes, options))) {
                result.errors.push_back("Input file is not a member of the specified catalog: " + utf8(catalog));
                if (verify) {
                    result.verification.content_digest = "invalid";
                    result.verification.overall = "invalid";
                }
                result.status = "invalid";
                return result;
            }
        }
        if (!catalog.empty()) {
            result.catalog_file = utf8(catalog);
            parse_pkcs7(payload.data(), payload.size(), 0, result, &options);
            if (!result.signatures.empty()) {
                result.signature_type = "cataloged";
                if (verify) verify_pkcs7(payload.data(), payload.size(), 0, bytes, options, result, true);
            }
        }
    }
    finish();
    return result;
}
} // namespace pesign::detail
