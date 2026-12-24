#include "package_zip.h"

#include <expat.h>

#include <charconv>
#include <exception>

namespace pesign::detail::formats {
namespace appx {
namespace {

using Attrs = const XML_Char**;

std::string attribute(Attrs attrs, const char* key, bool required = true) {
    for (; *attrs; attrs += 2)
        if (!std::strcmp(attrs[0], key)) return attrs[1];
    check(!required, "Missing package XML attribute");
    return {};
}

std::uint64_t decimal(const std::string& s) {
    std::uint64_t value = 0;
    auto parsed = std::from_chars(s.data(), s.data() + s.size(), value);
    check(parsed.ec == std::errc{} && parsed.ptr == s.data() + s.size(), "Invalid package XML number");
    return value;
}

// Validate the XML as a stream. No DTDs, external entities or document tree.
class Metadata {
    const Archive& zip;
    XML_Parser parser = nullptr;
    std::exception_ptr error;
    unsigned depth = 0;
    bool block_map = false, file_hash = false;
    const Part* file = nullptr;
    std::size_t offset = 0;
    std::set<std::string> mapped;
    std::map<std::string, std::string> defaults, overrides;

    void start(std::string_view name, Attrs attrs) {
        ++depth;
        if (!block_map) {
            if (depth == 1) {
                check(name == "Types", "Missing content types root");
                return;
            }
            limit(defaults.size() + overrides.size() < max_entries);
            const auto mime = lower_ascii(attribute(attrs, "ContentType"));
            check(depth == 2 && !mime.empty(), "Invalid content type");
            if (name == "Default") {
                auto ext = lower_ascii(attribute(attrs, "Extension"));
                check(!ext.empty() && defaults.emplace(ext, mime).second, "Duplicate content extension");
            } else {
                auto path = attribute(attrs, "PartName");
                check(name == "Override" && path.size() > 1 && path.front() == '/' &&
                      overrides.emplace(part_name(path.substr(1), true), mime).second, "Invalid content override");
            }
        } else if (depth == 1) {
            check(name == "BlockMap", "Missing block map root");
            const auto method = attribute(attrs, "HashMethod");
            if (method == "http://www.w3.org/2001/04/xmlenc#sha256") {
                md = EVP_sha256();
                oid = sha256_oid;
            } else if (method == "http://www.w3.org/2001/04/xmldsig-more#sha384") {
                md = EVP_sha384();
                oid = "2.16.840.1.101.3.4.2.2";
            } else if (method == "http://www.w3.org/2001/04/xmlenc#sha512") {
                md = EVP_sha512();
                oid = "2.16.840.1.101.3.4.2.3";
            } else throw Error("Unsupported block map hash method");
        } else if (depth == 2) {
            check(name == "File", "Unexpected block map element");
            file = &zip.get(part_name(attribute(attrs, "Name"), false));
            check(!file->directory() && file->name != blocks && file->name != types &&
                  file->name != signature && mapped.insert(file->name).second, "Invalid block map part");
            check(decimal(attribute(attrs, "Size")) == file->data.size(), "Block map size mismatch");
            const auto header = attribute(attrs, "LfhSize", false);
            check(header.empty() || decimal(header) == file->start - file->local, "Local header size mismatch");
            offset = 0;
            file_hash = false;
        } else {
            check(depth == 3 && file, "Invalid block map depth");
            auto expected = decode_base64(attribute(attrs, "Hash"));
            if (name == "Block") {
                const auto size = attribute(attrs, "Size", false);
                check((size.empty() || decimal(size)) && offset < file->data.size(), "Invalid block size");
                const auto n = std::min<std::size_t>(65536, file->data.size() - offset);
                Hash h(md);
                h.update(file->data.data() + offset, n);
                check(h.finish() == expected, "Package block hash mismatch");
                offset += n;
            } else {
                check(name == "FileHash" && !file_hash && hash(md, file->data) == expected,
                      "Invalid package file hash");
                file_hash = true;
            }
        }
    }

    void finish() {
        if (block_map && depth == 2) {
            check(file && offset == file->data.size(), "Incomplete package block coverage");
            file = nullptr;
        }
        --depth;
    }

    template<class Fn>
    static void callback(void* context, Fn fn) noexcept {
        auto& self = *static_cast<Metadata*>(context);
        if (self.error) return;
        try { fn(self); }
        catch (...) {
            self.error = std::current_exception();
            XML_StopParser(self.parser, XML_FALSE);
        }
    }

    static void XMLCALL open(void* context, const XML_Char* tag, Attrs attrs) {
        callback(context, [&](Metadata& self) {
            std::string_view name(tag);
            auto prefix = name.rfind('|');
            if (prefix != name.npos) name.remove_prefix(prefix + 1);
            self.start(name, attrs);
        });
    }
    static void XMLCALL close(void* context, const XML_Char*) {
        callback(context, [](Metadata& self) { self.finish(); });
    }
    static void XMLCALL doctype(void* context, const XML_Char*, const XML_Char*, const XML_Char*, int) {
        XML_StopParser(static_cast<Metadata*>(context)->parser, XML_FALSE);
    }
    static void XMLCALL characters(void* context, const XML_Char* data, int n) {
        for (int i = 0; i < n; ++i)
            if (data[i] != ' ' && data[i] != '\t' && data[i] != '\n' && data[i] != '\r') {
                XML_StopParser(static_cast<Metadata*>(context)->parser, XML_FALSE);
                break;
            }
    }

    void read(const Bytes& xml) {
        limit(xml.size() <= max_table_bytes);
        parser = XML_ParserCreateNS(nullptr, '|');
        check(parser != nullptr, "Failed to allocate XML parser");
        XML_SetUserData(parser, this);
        XML_SetElementHandler(parser, open, close);
        XML_SetStartDoctypeDeclHandler(parser, doctype);
        XML_SetCharacterDataHandler(parser, characters);
        const auto result = XML_Parse(parser, reinterpret_cast<const char*>(xml.data()),
                                      static_cast<int>(xml.size()), XML_TRUE);
        XML_ParserFree(parser);
        parser = nullptr;
        if (error) std::rethrow_exception(error);
        check(result == XML_STATUS_OK && depth == 0, "Malformed package XML");
    }

    void require_type(const std::string& name, const char* type) const {
        const auto found = overrides.find(name);
        const auto ext = defaults.find(lower_ascii(name.substr(name.rfind('.') + 1)));
        check(found != overrides.end() ? found->second == type :
              ext != defaults.end() && ext->second == type, "Incorrect package content type");
    }

public:
    const EVP_MD* md = nullptr;
    std::string oid;

    bool full_coverage = true;

    explicit Metadata(const Archive& archive) : zip(archive) {
        read(zip.get(types).data);
        require_type(signature, "application/vnd.ms-appx.signature");
        require_type(blocks, "application/vnd.ms-appx.blockmap+xml");
        if (zip.index.count(catalog)) require_type(catalog, "application/vnd.ms-pkiseccat");
        const bool is_bundle = zip.index.count(bundle) != 0;
        if (is_bundle) require_type(bundle, "application/vnd.ms-appx.bundlemanifest+xml");
        else require_type(manifest, "application/vnd.ms-appx.manifest+xml");
        block_map = true;
        read(zip.get(blocks).data);
        for (const auto& part : zip.parts) {
            if (part.directory() || part.name == types || part.name == blocks ||
                part.name == signature || part.name == catalog) continue;
            if (is_bundle && child(part.name) && !mapped.count(part.name)) {
                full_coverage = false;
                continue;
            }
            check(mapped.count(part.name) != 0, "Package part missing from block map");
        }
    }

    static bool child(const std::string& name) {
        auto ext = lower_ascii(name.substr(name.rfind('.') + 1));
        return ext == "appx" || ext == "msix" || ext == "appxbundle" || ext == "msixbundle";
    }
};

Bytes extract(const Bytes& input, AnalysisContext& options, bool verify, Budget& budget, unsigned depth) {
    limit(depth <= max_depth);
    Archive zip(input, budget);
    // Discovery is case-insensitive. Digest verification also checks canonical part names.
    const Part* sig_part = nullptr;
    bool is_bundle = false, is_flat = false;
    for (const auto& part : zip.parts) {
        auto name = lower_ascii(part.name);
        if (name == "appxsignature.p7x") sig_part = &part;
        if (name == "appxmetadata/appxbundlemanifest.xml") is_bundle = true;
        if (name == "appxmanifest.xml") is_flat = true;
    }
    if (!is_bundle && !is_flat) throw Error("No application manifest", "unsupported");
    if (!sig_part) throw Error("No package signature", "unsigned");
    const auto& sig = sig_part->data;
    check(sig.size() > 4 && !std::memcmp(sig.data(), "PKCX", 4), "Invalid package signature header");
    Bytes der(sig.begin() + 4, sig.end());
    try {
        if (is_bundle) {
            check(!is_flat, "Ambiguous package manifest");
            for (const auto& part : zip.parts) {
                if (!Metadata::child(part.name)) continue;
                AnalysisContext child(Options{});
                auto data = extract(part.data, child, verify, budget, depth + 1);
                if (verify) {
                    Analysis parsed;
                    parsed.subject = "app_package";
                    parse_pkcs7(data.data(), data.size(), 0, parsed);
                    check(parsed.errors.empty() && !parsed.signatures.empty(), "Invalid bundle child signature");
                    for (auto& item : parsed.signatures)
                        check(package_digest(child, item), "Bundle child package digest mismatch");
                }
            }
        }
        if (verify) {
            check(sig_part->name == signature && zip.index.count(is_bundle ? bundle : manifest),
                  "Noncanonical application package part name");
            const Metadata metadata(zip);
            if (metadata.full_coverage)
                options.format.package_hash_size = static_cast<std::size_t>(EVP_MD_get_size(metadata.md));
            options.digests.emplace(metadata.oid, zip.digest(metadata.md));
        }
    } catch (const Error& e) {
        // Keep the outer signer available even when a signed part fails validation.
        if (depth || std::string_view(e.status) == "resource_exhausted") throw;
        options.format.binding_error = e.what();
    }
    return der;
}

} // namespace
} // namespace appx

Bytes package(const Bytes& input, AnalysisContext& options, bool verify) {
    appx::Budget budget;
    return appx::extract(input, options, verify, budget, 0);
}

bool package_digest(const AnalysisContext& options, Signature& item) {
    const auto found = options.digests.find(item.digest_algorithm.oid);
    if (found == options.digests.end()) return false;
    auto digest = found->second;
    // For packages signed in block-map-only mode AXPC is a fixed identifier.
    // Use that representation only after checking every payload block, including
    // bundle children, and still compare all signed directory and metadata hashes.
    constexpr std::uint8_t block_mode[] = {
        0x43,0xda,0x04,0xfa,0xfe,0xa9,0x5d,0xf4,0x29,0xd0,0xf9,0xfe,0x86,0x59,0x75,0xd8,
        0x37,0x51,0xe4,0x93,0x03,0x25,0x4a,0xe9,0x99,0x9d,0x89,0x5b,0xe2,0x6f,0xf4,0x18
    };
    const auto n = options.format.package_hash_size;
    if (n && digest.size() >= 8 + n && item.embedded_digest.size() == digest.size() * 2) {
        Bytes marker(n);
        for (std::size_t i = 0; i < n; ++i) marker[i] = block_mode[i % sizeof(block_mode)];
        if (item.embedded_digest.compare(16, n * 2, hex_bytes(marker)) == 0)
            std::copy(marker.begin(), marker.end(), digest.begin() + 8);
    }
    item.computed_digest = hex_bytes(digest);
    return !item.computed_digest.empty() && item.computed_digest == item.embedded_digest;
}

} // namespace pesign::detail::formats
