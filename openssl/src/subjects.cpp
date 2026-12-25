#include "verification_internal.h"
#include "formats.h"
#include "shared/pe_layout.h"

#include <openssl/evp.h>
#include <openssl/objects.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string_view>

namespace pesign::detail {
namespace {

using Bytes = std::vector<std::uint8_t>;
constexpr std::size_t wim_header = 208;

bool starts(const Bytes& bytes, std::string_view magic) {
    return bytes.size() >= magic.size() && !std::memcmp(bytes.data(), magic.data(), magic.size());
}

std::string identify(const Bytes& bytes, const std::string& ext) {
    if (starts(bytes, "MZ")) return "pe";
    if (starts(bytes, std::string_view("MSWIM\0\0\0", 8))) return "wim";
    if (starts(bytes, "MSCF")) return "cab";
    if (starts(bytes, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") &&
        (ext == "msi" || ext == "msp" || ext == "mst")) return "installer";
    if (ext == "cat" && starts(bytes, "\x30")) return "catalog";
    if (starts(bytes, "PK\x03\x04") && (ext == "appx" || ext == "msix" ||
        ext == "appxbundle" || ext == "msixbundle" ||
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()).find(
            "AppxBlockMap.xml") != std::string_view::npos)) return "app_package";
    if (ext == "rdp") return "remote_desktop";
    for (const auto* suffix : {"ps1", "psd1", "psm1", "ps1xml", "psc1", "cdxml", "mof",
                               "js", "jse", "vbs", "vbe", "wsf"})
        if (ext == suffix) return "script";
    return "pe";
}

Bytes cabinet(const Bytes& b, std::size_t& end) {
    using namespace formats;
    check(u32(b, 4) == 0, "Invalid CAB header");
    const auto flags = u16(b, 30);
    if (flags & 1) throw Error("Multipart CAB is unsupported", "unsupported");
    if (!(flags & 4)) throw Error("No CAB signature", "unsigned");
    if (u32(b, 36) != 20 || u32(b, 40) != 0x100000)
        throw Error("Unsupported CAB reserve block", "unsupported");
    end = u32(b, 44);
    const auto size = u32(b, 48);
    if (!end && !size) throw Error("No CAB signature", "unsigned");
    check(end >= 60 && end <= b.size() && size && size == b.size() - end, "Invalid CAB signature extent");
    limit(size <= max_table_bytes);
    std::size_t p = 60;
    if (flags & 2) {
        for (unsigned i = 0; i < 2; ++i) {
            while (p < end && b[p]) ++p;
            check(p < end, "Invalid CAB continuation name");
            ++p;
        }
    }
    check(p + 8ull * u16(b, 26) == u32(b, 16) && u32(b, 16) <= end, "Invalid CAB folder table");
    return Bytes(b.begin() + end, b.end());
}

} // namespace

bool analyze_subject(const Bytes& bytes, const std::string& filename, AnalysisContext& options,
                     Analysis& result, bool verify, bool resolve_chains) {
    const auto dot = filename.find_last_of('.');
    auto ext = dot == std::string::npos ? std::string() : filename.substr(dot + 1);
    std::transform(ext.begin(), ext.end(), ext.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    options.subject = identify(bytes, ext);
    if (options.subject == "pe") return false;
    result.subject = options.subject;
    const auto fail = [&](const std::string& status, const std::string& reason) {
        if (status == "resource_exhausted") limit_exceeded(result, reason);
        else {
            result.status = status;
            if (status != "unsigned") result.errors.push_back(reason);
        }
        return true;
    };
    if (!options.catalog.empty() || (!options.catalog_directories.empty() && !options.discover_catalog_evidence))
        return fail("unsupported", "Catalog membership lookup requires a PE input");
    const auto* data = bytes.data();
    auto size = bytes.size();
    Bytes payload;
    if (result.subject == "wim") {
        const pesign_image::Layout<ParseError> header(data, size);
        if (size < wim_header) return fail("malformed", "Truncated WIM header");
        if (header.u32(8) != wim_header) return fail("unsupported", "Unsupported WIM header");
        size = header.u32(180);
        if (!size) return fail("unsigned", {});
        options.wim_end = header.u32(188);
        if (header.u32(192) || options.wim_end < wim_header || options.wim_end > bytes.size() ||
            size != bytes.size() - options.wim_end)
            return fail("malformed", "Invalid WIM signature extent");
        data += options.wim_end;
    } else if (result.subject != "catalog") {
        try {
            if (result.subject == "cab") payload = cabinet(bytes, options.cab_end);
            else if (result.subject == "script") payload = formats::script(bytes, ext, options.format);
            else if (result.subject == "remote_desktop")
                payload = formats::rdp(bytes, options.detached, result.signed_scope);
            else if (result.subject == "installer") payload = formats::installer(bytes, options.format);
            else if (result.subject == "app_package") payload = formats::package(bytes, options, verify);
            else return fail("unsupported", "Unsupported signed format");
        } catch (const formats::Error& error) {
            return fail(error.status, error.what());
        }
        if (payload.empty()) return fail("malformed", "Empty signature");
        data = payload.data();
        size = payload.size();
    }
    if (result.subject == "catalog") {
        if (!catalog_within_limits(bytes))
            return fail("resource_exhausted", "Catalog exceeds 64 MiB or cannot fit its non-CTL data within 8 MiB");
    } else if (size > max_table_bytes) {
        return fail("resource_exhausted", "Signature exceeds 8 MiB");
    }
    parse_pkcs7(data, size, 0, result, resolve_chains ? &options : nullptr);
    if (verify && !result.signatures.empty()) verify_pkcs7(data, size, 0, bytes, options, result);
    return true;
}

void AnalysisContext::compute_subject_digest(const Bytes& bytes, const std::string& oid) const {
    const auto* md = EVP_get_digestbynid(OBJ_txt2nid(oid.c_str()));
    if (!md) throw ParseError("Unsupported subject hash algorithm");
    const int nid = EVP_MD_get_type(md);
    if (nid != NID_sha1 && nid != NID_sha256 && nid != NID_sha384 && nid != NID_sha512 &&
        !(subject == "wim" && nid == NID_sha224)) throw ParseError("Unsupported subject hash algorithm");
    Bytes digest(static_cast<std::size_t>(EVP_MD_get_size(md)));
    if (subject == "wim") {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        const std::uint8_t zeros[8]{};
        if (!ctx || EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 ||
            EVP_DigestUpdate(ctx.get(), bytes.data(), 180) != 1 ||
            EVP_DigestUpdate(ctx.get(), zeros, sizeof(zeros)) != 1 ||
            EVP_DigestUpdate(ctx.get(), bytes.data() + 188, wim_end - 188) != 1 ||
            EVP_DigestFinal_ex(ctx.get(), digest.data(), nullptr) != 1)
            throw ParseError("Could not hash WIM data");
    } else if (subject == "cab") {
        formats::Hash hash(md);
        hash.update(bytes.data(), 4);
        hash.update(bytes.data() + 8, 26);
        hash.update(bytes.data() + 56, cab_end - 56);
        digest = hash.finish();
    } else if (subject == "script") {
        if (!format.binding_error.empty()) throw ParseError(format.binding_error);
        digest = formats::hash(md, format.content);
        if (!format.legacy_content.empty())
            digests.emplace("ansi:" + oid, formats::hash(md, format.legacy_content));
    } else if (subject == "installer") {
        if (format.enhanced && formats::hash(md, format.metadata) != format.metadata_hash) {
            digests.emplace(oid, Bytes{});
            return;
        }
        digest = formats::hash(md, format.content);
    } else throw ParseError("Unsupported subject digest");
    digests.emplace(oid, std::move(digest));
}

} // namespace pesign::detail
