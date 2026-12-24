#include "verification_internal.h"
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

#ifdef PESIGN_EXTENDED_FORMATS
// All views borrow memory from the opaque Rust allocation until pesign_release.
struct View { const std::uint8_t* data; std::size_t size; };
struct Fields { View signature, digest, detached, scope; bool legacy_script; };
extern "C" {
    void* pesign_extract(View subject, View extension, View input, bool verify, Fields* fields, int* status);
    void pesign_release(void* owner);
    bool pesign_format_digest(View subject, View input, std::uint8_t* out, std::size_t size);
}
View view(const std::string& text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}
#endif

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
    if (!options.catalog.empty() || !options.catalog_directories.empty())
        return fail("unsupported", "Catalog membership lookup requires a PE input");
    const auto* data = bytes.data();
    auto size = bytes.size();
#ifdef PESIGN_EXTENDED_FORMATS
    std::unique_ptr<void, decltype(&pesign_release)> owner(nullptr, pesign_release);
#endif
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
#ifdef PESIGN_EXTENDED_FORMATS
        Fields fields{};
        int status = 0;
        owner.reset(pesign_extract(view(result.subject), view(ext), {data, size}, verify, &fields, &status));
        if (!owner) {
            if (status == 1) return fail("unsigned", {});
            if (status == 2) return fail("resource_exhausted", "Format extraction exceeds resource limits");
            if (status == 3) return fail("unsupported", "Unsupported signed format");
            return fail("malformed", "Malformed " + result.subject + " signature or container");
        }
        data = fields.signature.data;
        size = fields.signature.size;
        if (fields.legacy_script)
            result.warnings.push_back("BOM-less script digest matches Windows-1252 decoding");
        if (fields.detached.size)
            options.detached.assign(fields.detached.data, fields.detached.data + fields.detached.size);
        if (fields.scope.size)
            result.signed_scope.assign(reinterpret_cast<const char*>(fields.scope.data), fields.scope.size);
        if (fields.digest.size)
            options.digests["format"].assign(fields.digest.data, fields.digest.data + fields.digest.size);
#else
        (void)verify;
        return fail("unsupported", "Rebuild with PESIGN_EXTENDED_FORMATS for " + result.subject);
#endif
    }
    if (size > max_table_bytes) return fail("resource_exhausted", "Signature exceeds 8 MiB");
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
#ifdef PESIGN_EXTENDED_FORMATS
    } else if (subject == "script") {
        const auto found = digests.find("format");
        if (found == digests.end() || found->second.size() != digest.size())
            throw ParseError("Script signature does not match the script content");
        digest = found->second;
    } else if (subject == "installer" || subject == "cab") {
        if (!pesign_format_digest(view(subject), {bytes.data(), bytes.size()}, digest.data(), digest.size()))
            digest.clear();
#endif
    } else throw ParseError("Unsupported subject digest");
    digests.emplace(oid, std::move(digest));
}

} // namespace pesign::detail
