#include "pesign/analyzer.h"
#include "verification_internal.h"
#include "verification_fixtures.h"
#include "timing_fixtures.h"
#include "catalog_page_fixtures.h"

#include <functional>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <utility>

namespace {

using namespace verification_fixture;
constexpr std::time_t verification_time = 1800000000; // January 2027, independent of the host clock.

void free_cert_stack(STACK_OF(X509)* certs) {
    sk_X509_free(certs);
}

void critical_extension(X509* cert, const char* id, const Bytes& value) {
    auto object = own<ASN1_OBJECT, ASN1_OBJECT_free>(OBJ_txt2obj(id, 1), "extension OID");
    auto data = own<ASN1_OCTET_STRING, ASN1_OCTET_STRING_free>(ASN1_OCTET_STRING_new(), "extension data");
    ssl_check(ASN1_OCTET_STRING_set(data.get(), value.data(), static_cast<int>(value.size())) == 1,
              "extension bytes");
    auto ext = own<X509_EXTENSION, X509_EXTENSION_free>(
        X509_EXTENSION_create_by_OBJ(nullptr, object.get(), 1, data.get()), "critical extension");
    ssl_check(X509_add_ext(cert, ext.get(), -1) == 1, "append critical extension");
}

Bytes signed_cab(const Fixtures& f, std::optional<TimingCase> timing = std::nullopt) {
    Bytes cab(80, 0);
    std::copy_n("MSCF", 4, cab.begin());
    put32(cab, 8, 80);
    put32(cab, 16, 60);
    put16(cab, 30, 4);
    put32(cab, 36, 20);
    put32(cab, 40, 0x100000);
    put32(cab, 44, 80);
    Bytes stream(cab.begin(), cab.begin() + 4);
    stream.insert(stream.end(), cab.begin() + 8, cab.begin() + 34);
    stream.insert(stream.end(), cab.begin() + 56, cab.end());
    const auto content = indirect_data(hash(stream), NID_sha256, "1.3.6.1.4.1.311.2.1.25");
    auto p7 = signed_data(content);
    signer(p7.get(), timing ? f.expired.get() : f.code.get(), f.signer_key.get(), content_bytes(content));
    ssl_check(PKCS7_add_certificate(p7.get(), f.intermediate.get()) == 1, "issuer");
    if (timing) attach_timing(p7.get(), f, *timing);
    const auto signature = der(p7.get(), i2d_PKCS7);
    put32(cab, 48, static_cast<std::uint32_t>(signature.size()));
    return concat(cab, signature);
}

pesign::Options options(const Fixtures& fixtures) {
    pesign::Options result;
    result.verify = true;
    result.use_system_roots = false;
    result.ca_file = fixtures.directory / "root.pem";
    result.verification_time = verification_time;
    return result;
}
const pesign::Verification& first(const pesign::Analysis& result) {
    require(result.errors.empty(), result.errors.empty() ? "analysis errors" : result.errors.front());
    require(!result.signatures.empty(), "missing parsed signature");
    require(!result.signatures.front().signers.empty(), "missing parsed signer");
    return result.signatures.front().signers.front().verification;
}
void valid(const pesign::Analysis& result, const char* context) {
    const auto& verification = first(result);
    require(verification.cms_signature == "valid", std::string(context) + ": CMS signature " + verification.cms_signature);
    require(verification.content_digest == "valid", std::string(context) + ": content digest " + verification.content_digest);
    require(verification.certificate_chain == "trusted", std::string(context) + ": chain " + verification.certificate_chain);
    require(verification.overall == "valid", std::string(context) + ": overall " + verification.overall);
}
pesign::Options metadata_options(const Fixtures& fixtures) {
    auto result = options(fixtures);
    result.verify = false;
    return result;
}
std::string thumbprint(X509* certificate, const EVP_MD* algorithm) {
    constexpr char digits[] = "0123456789ABCDEF";
    const auto digest = hash(der(certificate, i2d_X509), algorithm);
    std::string result;
    for (auto byte : digest) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}
void complete_metadata_chain(const pesign::Signer& signer, const Fixtures& fixtures, const char* context) {
    const auto& chain = signer.certificate_chain;
    require(chain.status == "built", std::string(context) + ": metadata chain " + chain.status);
    require(chain.certificates.size() == 3, std::string(context) + ": missing issuer or root certificate");
    require(chain.certificates.front().serial == signer.serial,
            std::string(context) + ": chain does not start with this signer's certificate");
    require(chain.certificates[1].serial == "02", std::string(context) + ": intermediate order");
    const auto& root = chain.certificates.back();
    require(root.subject == "CN=Offline test root" && root.issuer == root.subject,
            std::string(context) + ": wrong root subject or issuer");
    require(root.version == 3 && root.serial == "01", std::string(context) + ": root identity metadata");
    require(root.sha1_thumbprint == thumbprint(fixtures.root.get(), EVP_sha1()) &&
                root.sha256_thumbprint == thumbprint(fixtures.root.get(), EVP_sha256()),
            std::string(context) + ": root thumbprints differ from the CA certificate");
    require(root.not_before == "2020-01-01T00:00:00Z" && root.not_after == "2040-01-01T00:00:00Z",
            std::string(context) + ": root validity metadata missing");
    require(root.signature_algorithm.name == "sha256WithRSAEncryption",
            std::string(context) + ": root signature algorithm missing");
    require(root.crl_distribution_points == std::vector<std::string>{"http://127.0.0.1:1/offline.crl"},
            std::string(context) + ": root CRL metadata missing");
}
std::string base64(const Bytes& bytes) {
    std::string text(4 * ((bytes.size() + 2) / 3) + 1, '\0');
    const auto length = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&text[0]), bytes.data(),
                                        static_cast<int>(bytes.size()));
    text.resize(static_cast<std::size_t>(length));
    return text;
}
Bytes utf16(const std::string& ascii) {
    Bytes bytes;
    for (char c : ascii) {
        bytes.push_back(static_cast<std::uint8_t>(c));
        bytes.push_back(0);
    }
    return bytes;
}
Bytes ctl(const Bytes& digest, bool include_attributes = true) {
    const auto usage = tlv(0x30, oid("1.3.6.1.4.1.311.12.1.1"));
    const auto time = tlv(0x17, Bytes{'2','6','0','1','0','2','0','3','0','4','0','5','Z'});
    const auto algorithm = tlv(0x30, concat(oid("2.16.840.1.101.3.4.2.1"), Bytes{0x05,0x00}));
    const auto member = tlv(0x30, concat(tlv(0x04, digest), include_attributes ? tlv(0x31, {}) : Bytes{}));
    return tlv(0x30, concat(concat(concat(usage, time), algorithm), tlv(0x30, member)));
}
P7 catalog(const Fixtures& fixtures, const Bytes& member) {
    constexpr const char* catalog_oid = "1.3.6.1.4.1.311.10.1";
    const auto content = ctl(member);
    auto p7 = signed_data(content, catalog_oid);
    signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content), catalog_oid);
    ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "catalog intermediate");
    return p7;
}
Bytes microsoft_ctl_entries(const Bytes& entries, bool v2, const Bytes& extensions = {}) {
    const auto usage = tlv(0x30, oid("1.3.6.1.4.1.311.12.1.1"));
    const auto list_identifier = tlv(0x04, Bytes(16, 0x37));
    const Bytes sequence_number{0x02,0x01,0x01};
    const auto time = tlv(0x17, Bytes{'2','6','0','1','0','2','0','3','0','4','0','5','Z'});
    const auto algorithm = tlv(0x30, concat(oid(v2 ? "1.3.6.1.4.1.311.12.1.3" : "1.3.6.1.4.1.311.12.1.2"),
                                           Bytes{0x05,0x00}));
    return tlv(0x30, concat(concat(concat(concat(concat(usage, list_identifier), sequence_number), time), algorithm),
                           concat(tlv(0x30, entries), extensions)));
}
Bytes microsoft_ctl_entry(const Bytes& member, const Bytes& attributes) {
    return tlv(0x30, concat(tlv(0x04, member), tlv(0x31, attributes)));
}
Bytes microsoft_ctl(const std::vector<Bytes>& members, bool v2, const Bytes& attributes = {}) {
    Bytes entries;
    for (const auto& member : members)
        entries = concat(std::move(entries), microsoft_ctl_entry(member, attributes));
    return microsoft_ctl_entries(entries, v2);
}
P7 signed_catalog(const Fixtures& fixtures, const Bytes& content) {
    constexpr const char* catalog_oid = "1.3.6.1.4.1.311.10.1";
    auto p7 = signed_data(content, catalog_oid);
    signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content), catalog_oid);
    ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "Microsoft catalog intermediate");
    return p7;
}
void attach_timestamp(PKCS7* p7, const Fixtures& fixtures, X509* tsa = nullptr,
                      bool mismatch = false, bool key_id = false,
                      const char* time = "20260102030405Z") {
    auto* primary = sk_PKCS7_SIGNER_INFO_value(p7->d.sign->signer_info, 0);
    auto signature_value = signature_bytes(primary);
    if (mismatch) signature_value.front() ^= 1;
    const auto token = timestamp(tsa ? tsa : fixtures.tsa.get(), fixtures.tsa_key.get(),
                                  fixtures.intermediate.get(), signature_value, time, key_id);
    unsigned_attribute(primary, timestamp_oid, token);
}
// Reproduce the Windows CRYPT_NOHASHOID encoding using OpenSSL's PKCS#1 padding.
void sign_attribute_digest(PKCS7_SIGNER_INFO* info, EVP_PKEY* key, const EVP_MD* md) {
    const auto* attrs = reinterpret_cast<const ASN1_VALUE*>(info->auth_attr);
    const int size = ASN1_item_i2d(attrs, nullptr, ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
    require(size > 0, "encode countersignature attributes");
    Bytes encoded(size);
    auto* cursor = encoded.data();
    require(ASN1_item_i2d(attrs, &cursor, ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY)) == size, "encode SET OF");
    const auto digest = hash(encoded, md);
    auto ctx = own<EVP_PKEY_CTX, EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new(key, nullptr), "counter signature");
    ssl_check(EVP_PKEY_sign_init(ctx.get()) == 1 &&
              EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) == 1, "PKCS1 padding");
    std::size_t n = EVP_PKEY_get_size(key);
    Bytes signature(n);
    ssl_check(EVP_PKEY_sign(ctx.get(), signature.data(), &n, digest.data(), digest.size()) == 1 &&
              ASN1_OCTET_STRING_set(info->enc_digest, signature.data(), static_cast<int>(n)) == 1,
              "sign attribute hash");
}
void attach_counter(PKCS7* p7, const Fixtures& fixtures, bool mismatch = false, X509* tsa = nullptr,
                     const char* content_type = nullptr, const EVP_MD* legacy_md = nullptr, bool corrupt = false,
                     const EVP_MD* standard_md = EVP_sha256()) {
    auto* primary = sk_PKCS7_SIGNER_INFO_value(p7->d.sign->signer_info, 0);
    auto value = signature_bytes(primary);
    if (mismatch) value.front() ^= 1;
    auto temporary = signed_data({0x30, 0x00});
    X509* certificate = tsa ? tsa : fixtures.tsa.get();
    auto* counter = signer(temporary.get(), certificate, fixtures.tsa_key.get(), value, content_type,
                           "260102030405Z", legacy_md ? legacy_md : standard_md);
    if (legacy_md) sign_attribute_digest(counter, fixtures.tsa_key.get(), legacy_md);
    if (corrupt) counter->enc_digest->data[0] ^= 1;
    unsigned_attribute(primary, "1.2.840.113549.1.9.6", der(counter, i2d_PKCS7_SIGNER_INFO));
    ssl_check(PKCS7_add_certificate(p7, certificate) == 1, "counter TSA certificate");
}
void export_online(const std::filesystem::path& directory, const std::string& base_url) {
    Fixtures fixtures;
    std::filesystem::create_directories(directory);
    auto intermediate = certificate(fixtures.intermediate_key.get(), 20, "Online intermediate",
        fixtures.root.get(), fixtures.root_key.get(), nullptr, true, "20200101000000Z", "20400101000000Z",
        base_url + "/root.crl", base_url + "/ocsp/root");
    auto leaf = certificate(fixtures.signer_key.get(), 21, "Online code signer", intermediate.get(),
        fixtures.intermediate_key.get(), "codeSigning", false, "20200101000000Z", "20400101000000Z",
        base_url + "/issuer.crl", base_url + "/ocsp/issuer", base_url + "/intermediate.der");
    const auto content = indirect_data(image_hash(image()));
    auto p7 = signed_data(content);
    signer(p7.get(), leaf.get(), fixtures.signer_key.get(), content_bytes(content));
    write(directory / "missing-issuer.exe", attach(image(), p7.get()));
    ssl_check(PKCS7_add_certificate(p7.get(), intermediate.get()) == 1, "online intermediate");
    pem(directory / "root.pem", fixtures.root.get());
    write(directory / "signed.exe", attach(image(), p7.get()));
    write(directory / "intermediate.der", der(intermediate.get(), i2d_X509));
    auto wrong_issuer = own<X509, X509_free>(X509_dup(intermediate.get()), "wrong cached AIA issuer");
    // Retain the issuer DN and SKI matching the child's AKI, but replace only
    // its public key. DN/AKI matching alone cannot detect this forged binding.
    ssl_check(X509_set_pubkey(wrong_issuer.get(), fixtures.tsa_key.get()) == 1, "wrong AIA public key");
    ssl_check(X509_sign(wrong_issuer.get(), fixtures.root_key.get(), EVP_sha256()) > 0, "sign wrong AIA issuer");
    write(directory / "wrong-intermediate.der", der(wrong_issuer.get(), i2d_X509));
    write(directory / "root.crl", crl(fixtures.root.get(), fixtures.root_key.get()));
    write(directory / "issuer.crl", crl(intermediate.get(), fixtures.intermediate_key.get()));
    write(directory / "revoked.crl", crl(intermediate.get(), fixtures.intermediate_key.get(), leaf.get()));
    write(directory / "root.ocsp", ocsp(intermediate.get(), fixtures.root.get(), fixtures.root_key.get()));
    write(directory / "issuer.ocsp", ocsp(leaf.get(), intermediate.get(), fixtures.intermediate_key.get()));
    write(directory / "revoked.ocsp", ocsp(leaf.get(), intermediate.get(), fixtures.intermediate_key.get(),
                                           V_OCSP_CERTSTATUS_REVOKED));
}

} // namespace

template <typename Char>
int run(int argc, Char** argv) {
    try {
        if (argc == 4 && std::filesystem::path(argv[1]).u8string() == "--export-online") {
            export_online(std::filesystem::path(argv[2]), std::filesystem::path(argv[3]).u8string());
            return 0;
        }
        if (argc == 3 && std::filesystem::path(argv[1]).u8string() == "--export-regression") {
            const std::filesystem::path dir(argv[2]);
            std::filesystem::create_directories(dir);
            Fixtures fixtures;
            const Bytes suffix{'o','v','e','r','l','a','y','!'};
            const auto pe = image();
            const auto content = indirect_data(image_hash(concat(pe, suffix)));
            auto message = signed_data(content);
            signer(message.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
            ssl_check(PKCS7_add_certificate(message.get(), fixtures.intermediate.get()) == 1, "issuer");
            write(dir / "signed-overlay.pe", concat(attach(pe, message.get()), suffix));
            write(dir / "unsigned.pe", pe);
            auto member = signed_catalog(fixtures, ctl(image_hash(pe)));
            write(dir / "member.cat", der(member.get(), i2d_PKCS7));
            pem(dir / "root.pem", fixtures.root.get());
            return 0;
        }
        require(argc == 1, "unsupported verification test arguments");
        Fixtures fixtures;
        const std::vector<std::pair<const char*, std::function<void()>>> tests{
            {"overlap retains independent evidence but never a strict fingerprint or verdict", [&] {
                auto pe = image();
                put16(pe, 0x86, 2);
                constexpr std::size_t second = 0x98 + 224 + 40;
                put32(pe, second + 16, 0x80);
                put32(pe, second + 20, 0x280);
                const auto content = indirect_data(image_hash(pe));
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "issuer");
                auto bytes = attach(pe, p7.get());
                const auto result = pesign::analyze_bytes(bytes, options(fixtures));
                require(result.status == "malformed" && result.trust == "trusted" &&
                        result.authentihash_sha256.empty() && result.verification.overall == "invalid",
                        "overlap promoted to trusted file");
                const auto& issue = result.issues.at(0);
                require(issue.code == "pe_section_raw_overlap" && issue.first_section_index == 0 &&
                        issue.second_section_index == 1 && issue.overlap_start == 0x280 && issue.overlap_end == 0x300,
                        "overlap range");
                const auto& sig = result.signatures.at(0);
                require(sig.status == "valid" && sig.verification.overall == "valid" &&
                        sig.computed_digest == sig.embedded_digest, "lost overlap signer evidence");
                bool refused = false;
                try { pesign::authenticode_digest(bytes, "2.16.840.1.101.3.4.2.1"); }
                catch (const pesign::ParseError&) { refused = true; }
                require(refused, "strict digest accepted overlapping image");
                bytes[0x290] ^= 1;
                const auto bad = pesign::analyze_bytes(bytes, options(fixtures));
                require(bad.signatures.at(0).verification.content_digest == "invalid" &&
                        bad.issues.at(1).code == "image_digest_mismatch", "missing secondary issue");
            }},
            {"stop at damaged certificate record and keep earlier signatures", [&] {
                auto message = fixtures.signature();
                auto bytes = attach(image(), message.get());
                bytes.resize(bytes.size() + 8);
                put32(bytes, security(false) + 4, static_cast<std::uint32_t>(bytes.size() - 0x400));
                const auto result = pesign::analyze_bytes(bytes, options(fixtures));
                require(result.status == "malformed" && result.signatures.at(0).status == "valid" &&
                        result.issues.at(0).code == "pe_certificate_table_malformed" &&
                        result.verification.overall == "invalid", "partial table wrongly trusted or discarded");
            }},
            {"mixed nested results do not inherit a valid primary verdict", [&] {
                auto outer = fixtures.signature();
                auto child = fixtures.signature();
                sk_PKCS7_SIGNER_INFO_value(child->d.sign->signer_info, 0)->enc_digest->data[0] ^= 1;
                unsigned_attribute(sk_PKCS7_SIGNER_INFO_value(outer->d.sign->signer_info, 0),
                    "1.3.6.1.4.1.311.2.4.1", der(child.get(), i2d_PKCS7));
                const auto result = pesign::analyze_bytes(attach(image(), outer.get()), options(fixtures));
                require(first(result).overall == "valid" && result.status == "valid" && result.trust == "trusted" &&
                        result.verification.overall == "invalid", "nested signer ignored by file verdict");
                const auto& issue = result.issues.at(0);
                require(issue.code == "signature_value_failure" && issue.signature_index == 1 &&
                        issue.signer_index == 0, "missing nested signer index");
            }},
            {"additional signatures need their own complete trusted chain", [&] {
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                auto self = certificate(fixtures.signer_key.get(), 77, "Test only", nullptr, nullptr, "codeSigning");
                for (auto* cert : {self.get(), fixtures.code.get()}) {
                    auto outer = fixtures.signature();
                    auto child = fixtures.signature(cert, false, false);
                    unsigned_attribute(sk_PKCS7_SIGNER_INFO_value(outer->d.sign->signer_info, 0),
                        "1.3.6.1.4.1.311.2.4.1", der(child.get(), i2d_PKCS7));
                    const auto result = pesign::analyze_bytes(attach(image(), outer.get()), opts);
                    const auto& v = result.signatures.at(1).signers.at(0).verification;
                    require(first(result).overall == "valid" && v.cms_signature == "valid" &&
                            v.certificate_chain == "untrusted" && result.verification.overall == "invalid",
                            "primary signer supplied trust to an independent signature");
                    const auto& issue = result.issues.at(0);
                    require(issue.code == "certificate_chain_untrusted" && issue.signature_index == 1 &&
                            issue.signer_index == 0 && !issue.reason.empty(), "missing additional chain evidence");
                    const std::string name = cert == self.get() ? "Test only" : "Offline test intermediate";
                    require(std::any_of(v.details.begin(), v.details.end(), [&](const auto& message) {
                        return message.find(name) != std::string::npos;
                    }), "missing identity of untrusted signer or missing issuer");
                }
            }},
            {"A SignedData verdict covers all SignerInfos in either order", [&] {
                for (const auto* name : {"Short", "A longer self-signed certificate than the trusted issuer"}) {
                    auto self = certificate(fixtures.signer_key.get(), 77, name, nullptr, nullptr, "codeSigning");
                    auto p7 = fixtures.signature();
                    const auto content = indirect_data(image_hash(image()));
                    signer(p7.get(), self.get(), fixtures.signer_key.get(), content_bytes(content));
                    const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                    const auto& sig = result.signatures.at(0);
                    require(sig.signers.size() == 2 && sig.status == "valid" &&
                            sig.verification.overall == "invalid" && result.verification.overall == "invalid",
                            "a valid SignerInfo masked an untrusted signer in the same SignedData");
                    const auto& issue = result.issues.at(0);
                    require(issue.signature_index == 0 && issue.signer_index >= 0 && issue.signer_index < 2 &&
                            sig.signers.at(issue.signer_index).verification.certificate_chain == "untrusted" &&
                            sig.signers.at(1 - issue.signer_index).verification.overall == "valid" &&
                            issue.reason.find(name) != std::string::npos, "untrusted signer not identified");
                }
            }},
            {"nonzero PKCS7 tail inside WIN_CERTIFICATE is not alignment padding", [&] {
                auto p7 = fixtures.signature();
                auto bytes = attach(image(), p7.get());
                const auto record = image().size();
                const auto length = der(p7.get(), i2d_PKCS7).size() + 9;
                bytes.resize(record + ((length + 7) & ~std::size_t{7}), 0);
                put32(bytes, security(false) + 4, static_cast<std::uint32_t>(bytes.size() - record));
                put32(bytes, record, static_cast<std::uint32_t>(length));
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                valid(pesign::analyze_bytes(bytes, opts), "single zero inside record");
                bytes[record + length - 1] = 1;
                const auto result = pesign::analyze_bytes(bytes, opts);
                require(result.status == "malformed" && result.verification.overall == "invalid" &&
                        result.errors.at(0).find("nonzero byte at payload offset " + std::to_string(length - 9))
                            != std::string::npos, "nonzero PKCS7 tail accepted or not located");
                const auto meta = pesign::analyze_bytes(bytes);
                require(meta.status == "malformed" && meta.signatures.size() == 1 &&
                        meta.signatures.at(0).signers.at(0).common_name == "Offline code signer" &&
                        meta.verification.overall == "not_performed" &&
                        meta.errors.at(0).find("file offset " + std::to_string(record + length - 1)) != std::string::npos,
                        "bounded malformed record lost its metadata or file offset");
                for (bool strict : {false, true}) {
                    opts.strict_timestamps = strict;
                    const auto check = pesign::analyze_bytes(bytes, opts);
                    const auto& sig = check.signatures.at(0);
                    require(check.status == "malformed" && check.verification.overall == "invalid" &&
                            check.trust == "not_checked" && sig.status == "malformed" &&
                            sig.signers.at(0).verification.overall == "invalid" &&
                            sig.signers.at(0).verification.cms_signature == "not_checked" &&
                            check.issues.at(0).reason.find("0x01") != std::string::npos,
                            "malformed wrapper was treated as a verified signature");
                }
                auto mixed = bytes;
                const auto second = attach(image(), p7.get());
                mixed.insert(mixed.end(), second.begin() + record, second.end());
                put32(mixed, security(false) + 4, static_cast<std::uint32_t>(mixed.size() - record));
                const auto both = pesign::analyze_bytes(mixed, opts);
                require(both.signatures.size() == 2 && both.signatures[0].verification.overall == "invalid" &&
                        both.signatures[1].verification.overall == "valid" && both.status == "malformed" &&
                        both.verification.overall == "invalid", "another record masked nonzero padding");
                bytes.resize(record + ((length + 14) & ~std::size_t{7}), 0);
                put32(bytes, record, static_cast<std::uint32_t>(length + 7));
                put32(bytes, security(false) + 4, static_cast<std::uint32_t>(bytes.size() - record));
                const auto oversized = pesign::analyze_bytes(bytes, opts);
                require(oversized.signatures.empty() && oversized.verification.overall == "invalid",
                        "oversized trailing data was parsed as bounded PE padding");
            }},
            {"signer identity, isolated roots and local fingerprint revocation", [&] {
                auto opts = options(fixtures);
                opts.verify = false;
                opts.offline_roots = opts.ca_file;
                opts.ca_file.clear();
                auto message = fixtures.signature();
                auto bytes = attach(image(), message.get());
                const auto result = pesign::analyze_bytes(bytes, opts);
                valid(result, "isolated root");
                const auto& leaf = result.signatures.at(0).signers.at(0);
                require(leaf.common_name == "Offline code signer" && leaf.issuer_common_name == "Offline test intermediate" &&
                    leaf.certificate_sha1 == thumbprint(fixtures.code.get(), EVP_sha1()) &&
                    leaf.certificate_sha256 == thumbprint(fixtures.code.get(), EVP_sha256()) &&
                    !leaf.timestamp_present && result.status == "valid" && result.trust == "trusted",
                    "identity not derived from actual signer");
                require(result.authentihash_sha256 == result.signatures.at(0).embedded_digest,
                    "strict fingerprint differs from embedded digest");
                opts.revoked_certificates = fixtures.directory / "denied.txt";
                auto list = thumbprint(fixtures.intermediate.get(), EVP_sha256());
                write(opts.revoked_certificates, Bytes(list.begin(), list.end()));
                valid(pesign::analyze_bytes(bytes, opts), "unrelated certificate on local list");
                list = "# test\n" + leaf.certificate_sha1 + "\n";
                write(opts.revoked_certificates, Bytes(list.begin(), list.end()));
                const auto denied = pesign::analyze_bytes(bytes, opts);
                require(first(denied).revocation == "revoked" && denied.verification.overall == "invalid",
                        "denied certificate accepted");
                opts.revoked_certificates.clear();
                auto no_eku = certificate(fixtures.signer_key.get(), 61, "No EKU", fixtures.intermediate.get(),
                                          fixtures.intermediate_key.get());
                auto no_eku_message = fixtures.signature(no_eku.get());
                require(first(pesign::analyze_bytes(attach(image(), no_eku_message.get()), opts)).certificate_chain
                        == "untrusted", "missing code signing EKU accepted in isolated mode");
                opts.offline_roots = fixtures.directory / "nonroot.pem";
                pem(opts.offline_roots, fixtures.intermediate.get());
                bool rejected = false;
                try { pesign::analyze_bytes(bytes, opts); } catch (const pesign::ParseError&) { rejected = true; }
                require(rejected, "intermediate accepted as offline root");
            }},
            {"standalone catalog authenticates its CTL without a PE member", [&] {
                auto p7 = catalog(fixtures, image_hash(image()));
                auto opts = options(fixtures);
                opts.filename_hint = "test.CAT";
                const auto result = pesign::analyze_bytes(der(p7.get(), i2d_PKCS7), opts);
                valid(result, "standalone catalog");
                require(result.subject == "catalog" && result.catalog_file.empty(), "CAT subject");
            }},
            {"standalone CAT budgets the CTL separately from its signature", [&] {
                auto opts = options(fixtures);
                opts.filename_hint = "large.cat";
                opts.strict_timestamps = true;
                const auto attr = tlv(0x30, concat(oid("1.2.3.4"), tlv(0x31,
                    tlv(4, Bytes(pesign::detail::max_table_bytes, 0x44)))));
                auto p7 = signed_catalog(fixtures, microsoft_ctl({image_hash(image())}, true, attr));
                auto bytes = der(p7.get(), i2d_PKCS7);
                valid(pesign::analyze_bytes(bytes, opts), "large signed CTL");
                bytes[bytes.size() / 2] ^= 1;
                const auto changed = pesign::analyze_bytes(bytes, opts);
                require(first(changed).signed_content == "invalid" && changed.verification.overall == "invalid",
                        "large CTL modification accepted");
                auto small = catalog(fixtures, image_hash(image()));
                unsigned_attribute(sk_PKCS7_SIGNER_INFO_value(small->d.sign->signer_info, 0),
                                   "1.2.3.4", tlv(0x30, attr));
                require(pesign::analyze_bytes(der(small.get(), i2d_PKCS7), opts).status == "resource_exhausted",
                        "large unsigned attribute counted as signed CTL");
                bytes.assign(pesign::detail::max_table_bytes + 1, 0x30);
                require(pesign::analyze_bytes(bytes, opts).status == "resource_exhausted",
                        "file extension bypassed signature limit");
                bytes.resize(64u * 1024u * 1024u + 1);
                require(pesign::analyze_bytes(bytes, opts).status == "resource_exhausted",
                        "unbounded standalone catalog");
            }},
            {"WIM signature extent and digest", [&] {
                Bytes wim(256, 0);
                std::copy_n("MSWIM", 5, wim.begin());
                put32(wim, 8, 208);
                put32(wim, 188, 256);
                const auto content = indirect_data(hash(wim), NID_sha256, "1.3.6.1.4.1.311.2.1.30");
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "issuer");
                const auto signature = der(p7.get(), i2d_PKCS7);
                put32(wim, 180, static_cast<std::uint32_t>(signature.size()));
                auto bytes = concat(wim, signature);
                valid(pesign::analyze_bytes(bytes, options(fixtures)), "WIM");
                bytes[210] ^= 1;
                const auto bad = pesign::analyze_bytes(bytes, options(fixtures));
                require(bad.subject == "wim" && first(bad).content_digest == "invalid" &&
                        first(bad).signature_value == "valid", "WIM content change");
                bytes.push_back(0);
                require(pesign::analyze_bytes(bytes, options(fixtures)).status == "malformed", "WIM trailing data");
            }},
            {"CAB reserve area and content binding", [&] {
                auto bytes = signed_cab(fixtures);
                valid(pesign::analyze_bytes(bytes, options(fixtures)), "CAB");
                bytes[74] ^= 1;
                const auto bad = pesign::analyze_bytes(bytes, options(fixtures));
                require(bad.status == "invalid" && first(bad).signature_value == "valid", "CAB content change");
            }},
            {"script content and recovery of signer identity", [&] {
                auto opts = options(fixtures);
                opts.filename_hint = "example.ps1";
                const std::string body = "Write-Output 'hello'";
                const auto signature = signed_digest(fixtures, hash(utf16(body)), "1.3.6.1.4.1.311.2.1.30");
                auto text = body + "\r\n# SIG # Begin signature block\r\n# " + base64(signature) +
                    "\r\n# SIG # End signature block\r\n";
                const auto result = pesign::analyze_bytes(Bytes(text.begin(), text.end()), opts);
                valid(result, "PowerShell");
                const std::string legacy = "# \xc2\xb2";
                const auto ansi_signature = signed_digest(fixtures, hash(utf16(legacy)), "1.3.6.1.4.1.311.2.1.30");
                const auto ansi = legacy + "\r\n# SIG # Begin signature block\r\n# " + base64(ansi_signature) +
                    "\r\n# SIG # End signature block\r\n";
                const auto legacy_result = pesign::analyze_bytes(Bytes(ansi.begin(), ansi.end()), opts);
                valid(legacy_result, "Windows-1252 script");
                require(!legacy_result.warnings.empty(), "undisclosed legacy encoding fallback");
                text[15] = 'X';
                const auto bad = pesign::analyze_bytes(Bytes(text.begin(), text.end()), opts);
                require(bad.status == "invalid" && first(bad).cms_signature == "valid" &&
                    !bad.signatures.at(0).signers.at(0).certificate_sha256.empty(), "script evidence lost");
            }},
            {"WSH MD5 evidence distinguishes a mismatch from an unsupported match", [&] {
                auto opts = options(fixtures);
                opts.filename_hint = "example.vbs";
                auto body = utf16("' test");
                body.insert(body.end(), {0x2d, 0x4e}); // One more UTF-16 code unit.
                auto digest = [](Bytes text, const EVP_MD* md) {
                    const auto length = text.size();
                    text.resize(length + 4);
                    put32(text, length, static_cast<std::uint32_t>(length / 2));
                    return hash(text, md);
                };
                const auto script = [&](const Bytes& claim, int nid) {
                    const auto sig = signed_digest(fixtures, claim, "1.3.6.1.4.1.311.2.1.30", nid);
                    return concat(concat(Bytes{0xff, 0xfe}, body), utf16(
                        "\r\n'' SIG '' Begin signature block\r\n'' SIG '' " + base64(sig) +
                        "\r\n'' SIG '' End signature block\r\n"));
                };
                valid(pesign::analyze_bytes(script(digest(body, EVP_sha256()), NID_sha256), opts), "WSH SHA256");
                const auto md5 = digest(body, EVP_md5());
                const auto bytes = script(md5, NID_md5);
                for (bool strict : {false, true}) {
                    opts.strict_timestamps = strict;
                    const auto match = pesign::analyze_bytes(bytes, opts);
                    require(first(match).content_digest == "unsupported" && first(match).cms_signature == "valid" &&
                            match.verification.overall == "invalid" &&
                            match.signatures.at(0).computed_digest == pesign::detail::hex_bytes(md5) &&
                            match.issues.at(0).code == "signature_verification_incomplete", "WSH MD5 match trusted or misreported");
                    auto changed = bytes;
                    changed[6] ^= 1;
                    auto edited = body;
                    edited[4] ^= 1;
                    const auto bad = pesign::analyze_bytes(changed, opts);
                    require(first(bad).content_digest == "invalid" && first(bad).cms_signature == "valid" &&
                            bad.verification.overall == "invalid" && bad.issues.at(0).code == "image_digest_mismatch" &&
                            bad.signatures.at(0).embedded_digest == pesign::detail::hex_bytes(md5) &&
                            bad.signatures.at(0).computed_digest == pesign::detail::hex_bytes(digest(edited, EVP_md5())),
                            "WSH MD5 mismatch lacks measured evidence");
                }
                auto truncated = bytes;
                truncated.resize(truncated.size() - 4);
                const auto broken = pesign::analyze_bytes(truncated, opts);
                require(first(broken).content_digest == "error" && broken.signatures.at(0).computed_digest.empty() &&
                        broken.verification.overall == "invalid", "WSH missing CRLF reported as MD5 mismatch");
            }},
            {"detached RDP signs only the declared settings", [&] {
                auto opts = options(fixtures);
                opts.filename_hint = "test.rdp";
                const std::string settings = "Full Address:s:host\r\nSignScope:s:Full Address\r\n";
                auto p7 = own<PKCS7, PKCS7_free>(PKCS7_new(), "RDP");
                ssl_check(PKCS7_set_type(p7.get(), NID_pkcs7_signed) == 1 &&
                    PKCS7_content_new(p7.get(), NID_pkcs7_data) == 1 &&
                    PKCS7_set_detached(p7.get(), 1) == 1, "RDP detached content");
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(),
                    utf16(settings + '\0'), "1.2.840.113549.1.7.1");
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "issuer");
                const auto signature = der(p7.get(), i2d_PKCS7);
                Bytes header(12, 0);
                put32(header, 0, 0x10001);
                put32(header, 4, 1);
                put32(header, 8, static_cast<std::uint32_t>(signature.size()));
                auto text = settings + "other:i:1\r\nSignature:s:" + base64(concat(header, signature)) + "\r\n";
                const auto good = pesign::analyze_bytes(Bytes(text.begin(), text.end()), opts);
                valid(good, "RDP");
                require(good.signed_scope == "Full Address", "RDP scope not reported");
                text[15] = 'X';
                const auto changed = pesign::analyze_bytes(Bytes(text.begin(), text.end()), opts);
                require(first(changed).signed_content == "invalid" && first(changed).signature_value == "valid",
                        "RDP protected setting change");
                text += "Full Address:s:duplicate\r\n";
                require(pesign::analyze_bytes(Bytes(text.begin(), text.end()), opts).status == "malformed",
                        "ambiguous RDP record");
            }},
            {"independent Authenticode digests for PE32 and PE32+", [&] {
                for (bool plus : {false, true}) {
                    const auto bytes = image(plus);
                    require(pesign::authenticode_digest(bytes, "2.16.840.1.101.3.4.2.1") == image_hash(bytes, plus),
                            "independent SHA256 image digest mismatch");
                    require(pesign::authenticode_digest(bytes, "1.3.14.3.2.26") == image_hash(bytes, plus, EVP_sha1()),
                            "independent SHA1 image digest mismatch");
                    auto p7 = fixtures.signature(nullptr, plus);
                    const auto signed_bytes = attach(bytes, p7.get(), plus);
                    require(pesign::authenticode_digest(signed_bytes, "2.16.840.1.101.3.4.2.1") == image_hash(bytes, plus),
                            "certificate table must be excluded from image digest");
                    require(pesign::analyze_bytes(signed_bytes).signature_type == "embedded", "byte API type");
                    valid(pesign::analyze_bytes(signed_bytes, options(fixtures)), "real signed PE");
                }
            }},
            {"checksum exclusion and authenticated section tamper", [&] {
                auto p7 = fixtures.signature();
                auto bytes = attach(image(), p7.get());
                bytes[0x98 + 64] ^= 0x43;
                valid(pesign::analyze_bytes(bytes, options(fixtures)), "checksum mutation");
                bytes[0x225] ^= 1;
                const auto result = pesign::analyze_bytes(bytes, options(fixtures));
                require(first(result).content_digest != "valid" && first(result).overall != "valid",
                        "modified section was accepted");
            }},
            {"section gaps and reversed section headers are authenticated in file order", [&] {
                auto bytes = image();
                bytes.resize(0x900);
                for (std::size_t i = 0x200; i < bytes.size(); ++i)
                    bytes[i] = static_cast<std::uint8_t>(i * 71 + 13);
                put16(bytes, 0x86, 2);
                constexpr std::size_t first_section = 0x98 + 224;
                put32(bytes, first_section + 16, 0x100);
                put32(bytes, first_section + 20, 0x700); // Later raw section appears first in the section table.
                put32(bytes, first_section + 40 + 16, 0x100);
                put32(bytes, first_section + 40 + 20, 0x300);
                // Independent original Windows/osslsigncode hash stream: preserve file
                // order, excluding only checksum, security directory and certificate data.
                Bytes stream(bytes.begin(), bytes.begin() + 0xd8);
                stream.insert(stream.end(), bytes.begin() + 0xdc, bytes.begin() + 0x118);
                stream.insert(stream.end(), bytes.begin() + 0x120, bytes.begin() + 0x200);
                stream.insert(stream.end(), bytes.begin() + 0x200, bytes.end());
                const auto expected = hash(stream);
                require(pesign::authenticode_digest(bytes, "2.16.840.1.101.3.4.2.1") == expected,
                        "gapped/reversed section hash differed from independent range concatenation");
                const auto content = indirect_data(expected);
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "gapped PE intermediate");
                auto signed_bytes = attach(bytes, p7.get());
                valid(pesign::analyze_bytes(signed_bytes, options(fixtures)), "gapped and reversed signed PE");
                signed_bytes[0x250] ^= 1;
                const auto gap_tamper = pesign::analyze_bytes(signed_bytes, options(fixtures));
                require(first(gap_tamper).content_digest != "valid" && first(gap_tamper).overall != "valid",
                        "raw-section gap tamper was accepted");
            }},
            {"data after the certificate table remains authenticated", [&] {
                const Bytes postfix{0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89};
                const auto unsigned_with_postfix = concat(image(), postfix);
                const auto content = indirect_data(image_hash(unsigned_with_postfix));
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "post-certificate intermediate");
                auto bytes = concat(attach(image(), p7.get()), postfix);
                require(pesign::authenticode_digest(bytes, "2.16.840.1.101.3.4.2.1") == image_hash(unsigned_with_postfix),
                        "post-certificate overlay missing from hash");
                valid(pesign::analyze_bytes(bytes, options(fixtures)), "post-certificate overlay");
                bytes.back() ^= 1;
                const auto modified = pesign::analyze_bytes(bytes, options(fixtures));
                require(first(modified).content_digest != "valid" && first(modified).overall != "valid",
                        "post-certificate overlay tamper was accepted");
            }},
            {"legacy MD5 image digest remains supported", [&] {
                const auto expected = image_hash(image(), false, EVP_md5());
                require(pesign::authenticode_digest(image(), "1.2.840.113549.2.5") == expected,
                        "independent MD5 image digest mismatch");
                const auto content = indirect_data(expected, NID_md5);
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "MD5 intermediate");
                valid(pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures)), "legacy MD5 image digest");
                auto md5_signer = signed_data(content);
                signer(md5_signer.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content),
                       spc_oid, "260102030405Z", EVP_md5());
                ssl_check(PKCS7_add_certificate(md5_signer.get(), fixtures.intermediate.get()) == 1, "MD5 signer intermediate");
                valid(pesign::analyze_bytes(attach(image(), md5_signer.get()), options(fixtures)), "legacy MD5 signed attributes");
            }},
            {"FileAlignment padding of an unaligned raw section remains authenticated", [&] {
                auto bytes = image();
                bytes.resize(0x600);
                for (std::size_t i = 0x400; i < bytes.size(); ++i)
                    bytes[i] = static_cast<std::uint8_t>(i * 43 + 7);
                put32(bytes, 0x98 + 36, 0x200); // FileAlignment.
                put16(bytes, 0x86, 2);
                put32(bytes, 0x98 + 224 + 16, 0x18f); // Raw bytes plus alignment padding occupy 0x200 bytes.
                put32(bytes, 0x98 + 224 + 40 + 16, 0x1a9);
                put32(bytes, 0x98 + 224 + 40 + 20, 0x400); // Git-style next section follows the padding gap.
                const auto expected = image_hash(bytes);
                require(pesign::authenticode_digest(bytes, "2.16.840.1.101.3.4.2.1") == expected,
                        "unaligned SizeOfRawData did not include its FileAlignment padding");
                const auto content = indirect_data(expected);
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "unaligned PE intermediate");
                auto signed_bytes = attach(bytes, p7.get());
                valid(pesign::analyze_bytes(signed_bytes, options(fixtures)), "unaligned raw section");
                signed_bytes[0x3f0] ^= 1; // Within raw padding, beyond the declared 0x18f section length.
                const auto altered = pesign::analyze_bytes(signed_bytes, options(fixtures));
                require(first(altered).content_digest != "valid" && first(altered).overall != "valid",
                        "FileAlignment padding tamper was accepted");
            }},
            {"cryptographic signature tamper", [&] {
                auto p7 = fixtures.signature();
                auto* primary = sk_PKCS7_SIGNER_INFO_value(p7->d.sign->signer_info, 0);
                primary->enc_digest->data[0] ^= 1;
                const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                require(first(result).signed_content == "valid" && first(result).signature_value == "invalid" &&
                        first(result).cms_signature != "valid" && first(result).overall != "valid",
                        "modified RSA signature was accepted");
            }},
            {"SPC authenticated digest excludes its DER wrapper", [&] {
                const auto content = indirect_data(image_hash(image()));
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content);
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "intermediate");
                const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                require(first(result).cms_signature != "valid" && first(result).signed_content == "invalid" &&
                        first(result).signature_value == "valid", "attribute mismatch masked an intact signature value");
            }},
            {"signed attributes require unique messageDigest and matching contentType", [&] {
                auto duplicate = fixtures.signature();
                auto* primary = sk_PKCS7_SIGNER_INFO_value(duplicate->d.sign->signer_info, 0);
                auto duplicate_digest = own<X509_ATTRIBUTE, X509_ATTRIBUTE_free>(
                    X509_ATTRIBUTE_dup(sk_X509_ATTRIBUTE_value(primary->auth_attr,
                        X509at_get_attr_by_NID(primary->auth_attr, NID_pkcs9_messageDigest, -1))), "duplicate attr");
                ssl_check(sk_X509_ATTRIBUTE_push(primary->auth_attr, duplicate_digest.get()) > 0, "duplicate attr push");
                duplicate_digest.release();
                ssl_check(PKCS7_SIGNER_INFO_sign(primary) == 1, "sign duplicate attrs");
                require(first(pesign::analyze_bytes(attach(image(), duplicate.get()), options(fixtures))).cms_signature != "valid",
                        "duplicate authenticated messageDigest accepted");
                auto wrong_type = fixtures.signature();
                auto* wrong_signer = sk_PKCS7_SIGNER_INFO_value(wrong_type->d.sign->signer_info, 0);
                auto object = own<ASN1_OBJECT, ASN1_OBJECT_free>(OBJ_txt2obj("1.2.840.113549.1.7.1", 1), "wrong content OID");
                ssl_check(PKCS7_add_signed_attribute(wrong_signer, NID_pkcs9_contentType,
                    V_ASN1_OBJECT, object.get()) == 1, "wrong contentType attr");
                object.release();
                ssl_check(PKCS7_SIGNER_INFO_sign(wrong_signer) == 1, "sign wrong contentType");
                require(first(pesign::analyze_bytes(attach(image(), wrong_type.get()), options(fixtures))).cms_signature != "valid",
                        "authenticated contentType mismatch accepted");
            }},
            {"historical CA compatibility needs the actual trusted root and a valid chain at signing time", [&] {
                // Public, expired certificates only. The PEM is never loaded as a trust bundle.
                const auto chain = pesign::detail::read_file(std::filesystem::u8path(__FILE__).parent_path() /
                                                             "historical-chain.pem");
                auto input = own<BIO, BIO_free_all>(BIO_new_mem_buf(chain.data(), static_cast<int>(chain.size())),
                                                   "historical certificates");
                const auto read_cert = [&] {
                    return own<X509, X509_free>(PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr), "read chain");
                };
                auto leaf = read_cert(), issuer = read_cert(), root = read_cert();
                auto bag = own<STACK_OF(X509), free_cert_stack>(sk_X509_new_null(), "historical certificate stack");
                ssl_check(sk_X509_push(bag.get(), issuer.get()) && sk_X509_push(bag.get(), root.get()), "chain bag");
                auto opts = options(fixtures);
                constexpr std::time_t when = 1262304000; // 2010-01-01 UTC
                const auto verify = [&](std::time_t time) {
                    pesign::detail::AnalysisContext context(opts);
                    return pesign::detail::verify_chain(leaf.get(), bag.get(), context, time, false);
                };
                require(verify(when).status == "untrusted", "embedded historical root acquired trust");
                opts.ca_file = fixtures.directory / "historical-root.pem";
                pem(opts.ca_file, root.get());
                const auto good = verify(when);
                require(good.status == "trusted" && good.chain.size() == 3 && good.error_code == X509_V_OK,
                        "historical chain at signing time");
                require(verify(verification_time).error_code == X509_V_ERR_CERT_HAS_EXPIRED,
                        "expired historical chain accepted");
                auto isolated = opts;
                isolated.offline_roots = opts.ca_file;
                isolated.ca_file.clear();
                bool rejected = false;
                try {
                    pesign::detail::AnalysisContext context(isolated);
                    pesign::detail::configure_trust(context);
                } catch (const pesign::ParseError&) { rejected = true; }
                require(rejected, "historical certificate admitted to isolated CA bundle");
                ssl_check(X509_sign(leaf.get(), fixtures.signer_key.get(), EVP_sha256()) > 0, "incorrect issuer key");
                require(verify(when).error_code == X509_V_ERR_CERT_SIGNATURE_FAILURE,
                        "historical anchor skipped certificate signature check");
            }},
            {"other roots without CA constraints remain invalid", [&] {
                auto root = certificate(fixtures.root_key.get(), 1, "Offline test root", nullptr, nullptr, nullptr, true);
                for (int nid : {NID_basic_constraints, NID_key_usage})
                    X509_EXTENSION_free(X509_delete_ext(root.get(), X509_get_ext_by_NID(root.get(), nid, -1)));
                ssl_check(X509_sign(root.get(), fixtures.root_key.get(), EVP_sha256()) > 0, "sign non-CA");
                auto opts = options(fixtures);
                opts.ca_file = fixtures.directory / "missing-constraints.pem";
                pem(opts.ca_file, root.get());
                auto message = fixtures.signature();
                const auto bad = pesign::analyze_bytes(attach(image(), message.get()), opts);
                require(first(bad).error_code == X509_V_ERR_INVALID_CA && bad.verification.overall == "invalid",
                        "unrelated CA restriction skipped");
            }},
            {"critical Microsoft Application Policies must mirror explicit code signing EKUs", [&] {
                constexpr auto policies = "1.3.6.1.4.1.311.21.10";
                const auto code = tlv(0x30, oid("1.3.6.1.5.5.7.3.3"));
                const auto extra = tlv(0x30, oid("1.3.6.1.4.1.311.76.3.1"));
                const auto both = tlv(0x30, concat(extra, code));
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                const auto check = [&](const Bytes& data, bool expected, const char* other = nullptr,
                                       const char* eku = "codeSigning,1.3.6.1.4.1.311.76.3.1") {
                    auto leaf = certificate(fixtures.signer_key.get(), 99, "App", fixtures.intermediate.get(),
                                            fixtures.intermediate_key.get(), eku);
                    critical_extension(leaf.get(), policies, data);
                    if (other) critical_extension(leaf.get(), other, both);
                    ssl_check(X509_sign(leaf.get(), fixtures.intermediate_key.get(), EVP_sha256()) > 0, "sign leaf");
                    auto message = fixtures.signature(leaf.get());
                    const auto bytes = attach(image(), message.get());
                    const auto result = pesign::analyze_bytes(bytes, opts);
                    require((first(result).certificate_chain == "trusted") == expected &&
                            (result.verification.overall == "valid") == expected, "application policy mismatch");
                    if (expected) {
                        auto late = opts;
                        late.verification_time = 2210000000LL;
                        require(first(pesign::analyze_bytes(bytes, late)).certificate_chain != "trusted",
                                "extension handling skipped expiry");
                    }
                };
                check(both, true);
                check(tlv(0x30, code), false);
                check(tlv(0x30, extra), false);
                check(tlv(0x30, concat(code, code)), false);
                check(tlv(0x30, concat(code, tlv(0x30, concat(oid("1.3.6.1.4.1.311.76.3.1"),
                    tlv(0x30, {}))))), false);
                check(concat(both, {0}), false);
                check({}, false);
                check(both, false, "1.2.3.4.777");
                check(both, false, policies);
                check(both, false, nullptr, nullptr);
                check(tlv(0x30, extra), false, nullptr, "1.3.6.1.4.1.311.76.3.1");
            }},
            {"untrusted root and missing intermediate", [&] {
                auto p7 = fixtures.signature();
                auto untrusted = options(fixtures);
                untrusted.ca_file.clear();
                require(first(pesign::analyze_bytes(attach(image(), p7.get()), untrusted)).certificate_chain != "trusted",
                        "untrusted embedded root accepted");
                auto missing = fixtures.signature(nullptr, false, false);
                require(first(pesign::analyze_bytes(attach(image(), missing.get()), options(fixtures))).certificate_chain != "trusted",
                        "missing intermediate was accepted");
            }},
            {"code signing EKU and certificate expiry", [&] {
                auto wrong = fixtures.signature(fixtures.wrong_purpose.get());
                require(first(pesign::analyze_bytes(attach(image(), wrong.get()), options(fixtures))).overall != "valid",
                        "serverAuth-only signer accepted as code signer");
                auto expired = fixtures.signature(fixtures.expired.get());
                const auto result = pesign::analyze_bytes(attach(image(), expired.get()), options(fixtures));
                require(first(result).certificate_chain != "trusted" && first(result).overall != "valid",
                        "expired code signer accepted");
            }},
            {"self-asserted signingTime cannot rescue expired signer", [&] {
                auto p7 = fixtures.signature(fixtures.expired.get(), false, true, "260102030405Z");
                const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                require(first(result).overall != "valid", "untrusted signingTime changed certificate validation time");
            }},
            {"trusted RFC3161 timestamp rescues historical signer", [&] {
                for (bool key_id : {false, true}) {
                    auto p7 = fixtures.signature(fixtures.expired.get());
                    attach_timestamp(p7.get(), fixtures, nullptr, false, key_id);
                    const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                    valid(result, "timestamped expired signer");
                    require(first(result).timestamp == "valid", "RFC3161 timestamp was not trusted");
                }
            }},
            {"RFC3161 must bind the primary signature and TSA purpose", [&] {
                auto wrong_imprint = fixtures.signature(fixtures.expired.get());
                attach_timestamp(wrong_imprint.get(), fixtures, nullptr, true);
                const auto mismatch = pesign::analyze_bytes(attach(image(), wrong_imprint.get()), options(fixtures));
                require(first(mismatch).timestamp != "valid" && first(mismatch).overall != "valid",
                        "unbound timestamp was accepted");
                auto wrong_tsa = fixtures.signature(fixtures.expired.get());
                attach_timestamp(wrong_tsa.get(), fixtures, fixtures.bad_tsa.get());
                const auto purpose = pesign::analyze_bytes(attach(image(), wrong_tsa.get()), options(fixtures));
                require(first(purpose).timestamp != "valid" && first(purpose).overall != "valid",
                        "non-TSA certificate accepted for timestamp");
            }},
            {"RFC3161 rejects wrong ESS identity, untrusted TSA and future time", [&] {
                auto wrong_ess = fixtures.signature(fixtures.expired.get());
                auto* primary = sk_PKCS7_SIGNER_INFO_value(wrong_ess->d.sign->signer_info, 0);
                const auto token = timestamp(fixtures.tsa.get(), fixtures.tsa_key.get(), fixtures.intermediate.get(),
                    signature_bytes(primary), "20260102030405Z", false, fixtures.code.get());
                unsigned_attribute(primary, timestamp_oid, token);
                require(first(pesign::analyze_bytes(attach(image(), wrong_ess.get()), options(fixtures))).timestamp != "valid",
                        "wrong ESS signer identity accepted");
                auto rogue_tsa = certificate(fixtures.tsa_key.get(), 90, "Untrusted timestamp authority",
                                             nullptr, nullptr, "timeStamping");
                auto untrusted = fixtures.signature(fixtures.expired.get());
                attach_timestamp(untrusted.get(), fixtures, rogue_tsa.get());
                require(first(pesign::analyze_bytes(attach(image(), untrusted.get()), options(fixtures))).overall != "valid",
                        "untrusted TSA rescued expired code signer");
                auto future = fixtures.signature(fixtures.expired.get());
                attach_timestamp(future.get(), fixtures, nullptr, false, false, "20300101000000Z");
                require(first(pesign::analyze_bytes(attach(image(), future.get()), options(fixtures))).timestamp != "valid",
                        "future timestamp accepted");
            }},
            {"Strict ESS checks for Authenticode timing attribute certificates", [&] {
                auto strict = options(fixtures);
                strict.strict_timestamps = true;
                for (const auto test : {TimingCase::valid, TimingCase::mixed, TimingCase::sha384}) {
                    const auto bytes = timing_sample(fixtures, test);
                    const auto result = pesign::analyze_bytes(bytes, strict);
                    valid(result, "TSA-signed timing metadata");
                    const auto& verification = first(result);
                    require(verification.timestamp == "valid" &&
                        std::any_of(verification.details.begin(), verification.details.end(), [](const auto& line) {
                            return line.find("Verified signed ESSCertIDv2 timing") != std::string::npos;
                        }), "timing reference unresolved");
                    auto untrusted = strict;
                    untrusted.ca_file.clear();
                    require(first(pesign::analyze_bytes(bytes, untrusted)).timestamp != "valid",
                            "timing reference replaced TSA trust");
                }
                for (const auto test : {TimingCase::missing, TimingCase::duplicate, TimingCase::changed,
                         TimingCase::wrong_holder, TimingCase::wrong_name, TimingCase::wrong_issuer,
                         TimingCase::wrong_serial, TimingCase::wrong_reference_issuer, TimingCase::expired,
                         TimingCase::not_yet_valid, TimingCase::unknown_attribute, TimingCase::unknown_policy,
                         TimingCase::wrong_path, TimingCase::wrong_first, TimingCase::wrong_imprint,
                         TimingCase::standard, TimingCase::wrong_tag, TimingCase::weak_id,
                         TimingCase::fractional_expiry, TimingCase::malformed_bits}) {
                    const auto result = pesign::analyze_bytes(timing_sample(fixtures, test), strict);
                    require(first(result).timestamp == "invalid" && first(result).overall == "invalid",
                            "accepted invalid timing reference case " + std::to_string(static_cast<int>(test)));
                }
            }},
            {"Simultaneous ESS v1 and v2 must bind the same verified timing certificate", [&] {
                auto strict = options(fixtures);
                strict.strict_timestamps = true;
                for (const auto test : {TimingCase::dual, TimingCase::dual_path})
                    valid(pesign::analyze_bytes(timing_sample(fixtures, test), strict), "dual ESS binding");
                for (const auto test : {TimingCase::dual_wrong_path, TimingCase::dual_wrong_first,
                        TimingCase::dual_wrong_serial, TimingCase::dual_changed, TimingCase::dual_duplicate,
                        TimingCase::dual_wrong_v2, TimingCase::dual_weak_v2, TimingCase::dual_v1_only}) {
                    const auto result = pesign::analyze_bytes(timing_sample(fixtures, test), strict);
                    require(first(result).timestamp == "invalid" && result.verification.overall == "invalid",
                            "inconsistent simultaneous ESS references accepted");
                }
            }},
            {"Timing diagnostics distinguish an independent clock from the TSA issuer", [&] {
                auto strict = options(fixtures);
                strict.strict_timestamps = true;
                const auto check = [&](TimingCase test, std::initializer_list<const char*> reasons) {
                    const auto result = pesign::analyze_bytes(timing_sample(fixtures, test), strict);
                    const auto& v = first(result);
                    require(v.timestamp == "invalid" && v.overall == "invalid", "invalid timing metadata accepted");
                    for (const auto* reason : reasons)
                        require(std::count_if(v.details.begin(), v.details.end(), [&](const auto& line) {
                            return line.find(reason) != std::string::npos;
                        }) == 1, std::string("missing or duplicate timing diagnostic: ") + reason);
                };
                const char* other = "attribute issuer differs from TSA issuer";
                const char* weak = "sha1WithRSAEncryption";
                const char* legacy = "Unsupported legacy timing clock policy 1.3.6.1.4.1.601.10.3.1";
                check(TimingCase::legacy_clock_only, {legacy});
                check(TimingCase::other_clock, {other, legacy, weak, "before notBefore", "Timing certificate ESS digest mismatch"});
                check(TimingCase::v1_legacy, {other, legacy, weak, "ESS v1 SHA-1 digest matches", "SHA-2"});
                check(TimingCase::v1_shifted, {other, legacy, weak, "before notBefore", "ESS v1 SHA-1 digest mismatch",
                                               "signed=", "attachedDER=", "genTime=", "notBefore=", "notAfter="});
                check(TimingCase::v1_wrong_serial, {"ESS issuerSerial mismatch"});
                check(TimingCase::fractional_expiry, {"after notAfter"});
                check(TimingCase::shifted_legacy, {"128 bytes", weak, "before notBefore", "ESS digest mismatch",
                                                   "signed=", "attachedDER=", "genTime=", "notBefore=", "notAfter="});
                check(TimingCase::shifted_inside_legacy, {"128 bytes", weak, "ESS digest mismatch", "signed=",
                    "attachedDER=", "genTime within attached validity interval", "genTime=20260102030405",
                    "notBefore=20260102020000Z", "notAfter=20260103020000Z"});
                check(TimingCase::changed, {"ESS digest mismatch", "genTime within attached validity interval"});
                check(TimingCase::v1_changed, {"ESS v1 SHA-1 digest mismatch", "genTime within attached validity interval"});
            }},
            {"Strict CAB timestamps report timing validity and ESS digest failures independently", [&] {
                auto strict = options(fixtures);
                strict.strict_timestamps = true;
                const auto check = [&](TimingCase test, std::initializer_list<const char*> errors) {
                    const auto bytes = signed_cab(fixtures, test);
                    const auto result = pesign::analyze_bytes(bytes, strict);
                    const auto& v = first(result);
                    const std::string expected = errors.size() ? "invalid" : "valid";
                    require(result.subject == "cab" && v.content_digest == "valid" && v.cms_signature == "valid" &&
                            v.timestamp == expected && v.overall == expected && result.verification.overall == expected,
                            "unexpected strict CAB verdict");
                    require(v.details == result.verification.details, "CAB summary lost signer diagnostics");
                    const auto count = [&](const char* text) {
                        return std::count_if(v.details.begin(), v.details.end(), [&](const auto& line) {
                            return line.find(text) != std::string::npos;
                        });
                    };
                    for (const char* error : errors)
                        require(count(error) == 1, std::string("expected one diagnostic for ") + error);
                    require(static_cast<std::size_t>(count("Timestamp 0: Strict RFC3161 ESS")) == errors.size() &&
                            !count("ignored"), "expected separate strict timestamp diagnostics");
                    if (test == TimingCase::shifted_legacy || test == TimingCase::shifted_inside_legacy) {
                        const auto compatible = pesign::analyze_bytes(bytes, options(fixtures));
                        valid(compatible, "CAB compatibility policy");
                        const auto& warning = first(compatible);
                        require(warning.timestamp == "valid" &&
                                std::any_of(warning.details.begin(), warning.details.end(),
                                    [](const auto& s) { return s.find("ignored") != std::string::npos; }),
                                "CAB compatibility warning missing");
                    }
                };
                const auto validity = "Timestamp outside timing certificate validity";
                const auto digest = "Timing certificate ESS digest mismatch";
                const auto signature = "Unsupported timing certificate signature";
                check(TimingCase::valid, {});
                check(TimingCase::not_yet_valid, {validity});
                check(TimingCase::expired, {validity});
                check(TimingCase::fractional_expiry, {validity});
                check(TimingCase::changed, {digest});
                check(TimingCase::sha1_signature, {signature});
                check(TimingCase::short_signature, {signature});
                check(TimingCase::malformed_bits, {"Malformed timing certificate signature fields"});
                check(TimingCase::malformed_changed, {"Malformed timing certificate signature fields", digest});
                check(TimingCase::shifted_validity, {validity, digest});
                check(TimingCase::shifted_legacy, {validity, digest, signature});
                check(TimingCase::shifted_inside_legacy, {digest, signature});
            }},
            {"Timing certificate comparisons describe evidence independently of timestamp policy", [&] {
                auto opts = options(fixtures);
                for (const auto test : {TimingCase::shifted_legacy, TimingCase::shifted_inside_legacy}) {
                    const auto bytes = timing_sample(fixtures, test);
                    for (const bool strict : {false, true}) {
                        opts.strict_timestamps = strict;
                        const auto result = pesign::analyze_bytes(bytes, opts);
                        const auto& v = first(result);
                        const auto& c = v.timing_certificates.at(0);
                        const bool early = test == TimingCase::shifted_legacy;
                        require(v.timestamp == (strict ? "invalid" : "valid") &&
                                result.verification.overall == v.timestamp &&
                                v.timing_certificates.size() == 1 && c.timestamp_index == 0 &&
                                c.ess_version == "v2" && c.hash_algorithm == "SHA256" &&
                                c.signed_digest.size() == 64 && c.attached_digest.size() == 64 &&
                                c.signed_digest != c.attached_digest && c.gen_time == "20260102030405Z" &&
                                c.not_before == (early ? "20260102080000Z" : "20260102020000Z") &&
                                c.not_after == (early ? "20260103080000Z" : "20260103020000Z") &&
                                c.validity == (early ? "not_yet_valid" : "within_interval") &&
                                c.signature_profile == "unsupported" && c.signature_bytes == 128 &&
                                c.signature_algorithm == "sha1WithRSAEncryption", "timing evidence lost or substituted");
                        const auto json = pesign::to_json(result);
                        require(json.find("\"timingCertificates\":[{\"timestampIndex\":0") != std::string::npos &&
                                json.find("\"digestMatch\":false") != std::string::npos &&
                                json.find("\"signatureProfile\":\"unsupported\"") != std::string::npos,
                                "missing structured timing comparison");
                    }
                }
                opts.strict_timestamps = true;
                const auto inspect = [&](TimingCase test) {
                    return first(pesign::analyze_bytes(timing_sample(fixtures, test), opts));
                };
                const auto fractional = inspect(TimingCase::fractional_expiry);
                const auto& expired = fractional.timing_certificates.at(0);
                require(expired.gen_time == "20260102030405.001Z" && expired.validity == "expired" &&
                        expired.signed_digest == expired.attached_digest && expired.signature_profile == "supported" &&
                        fractional.timestamp == "invalid", "fractional expiry hidden by matching digest");
                const auto malformed = inspect(TimingCase::malformed_changed);
                require(malformed.timing_certificates.at(0).signature_profile == "malformed" &&
                        malformed.timestamp == "invalid", "malformed signature masked digest check");
                const auto weak = inspect(TimingCase::v1_match);
                require(weak.timing_certificates.at(0).ess_version == "v1" &&
                        weak.timing_certificates.at(0).signed_digest.size() == 40 && weak.timestamp == "invalid",
                        "SHA-1 metadata granted trust");
                for (const auto test : {TimingCase::wrong_first, TimingCase::wrong_imprint,
                                        TimingCase::missing, TimingCase::mixed})
                    require(inspect(test).timing_certificates.empty(), "misattributed ESS comparison");
            }},
            {"Microsoft additional ESS references distinguish compatibility and strict policy", [&] {
                auto ms = fixtures.signature(fixtures.expired.get());
                auto* primary = sk_PKCS7_SIGNER_INFO_value(ms->d.sign->signer_info, 0);
                const auto token = timestamp(fixtures.tsa.get(), fixtures.tsa_key.get(), fixtures.intermediate.get(),
                    signature_bytes(primary), "20260102030405Z", false, nullptr, fixtures.code.get());
                unsigned_attribute(primary, timestamp_oid, token);
                const auto bytes = attach(image(), ms.get());
                const auto compatible = pesign::analyze_bytes(bytes, options(fixtures));
                valid(compatible, "Microsoft first ESS identity with unrelated additional reference");
                require(first(compatible).timestamp == "valid", "Microsoft compatibility timestamp not accepted");
                require(!first(compatible).details.empty(), "unresolved additional ESS reference lacks diagnostics");
                auto strict = options(fixtures);
                strict.strict_timestamps = true;
                const auto rejected = pesign::analyze_bytes(bytes, strict);
                require(first(rejected).timestamp != "valid" && first(rejected).overall != "valid",
                        "strict policy ignored an unresolved additional ESS reference");
                auto standard = fixtures.signature(fixtures.expired.get());
                auto* standard_primary = sk_PKCS7_SIGNER_INFO_value(standard->d.sign->signer_info, 0);
                const auto standard_token = timestamp(fixtures.tsa.get(), fixtures.tsa_key.get(), fixtures.intermediate.get(),
                    signature_bytes(standard_primary), "20260102030405Z", false, nullptr, fixtures.code.get());
                unsigned_attribute(standard_primary, "1.2.840.113549.1.9.16.2.14", standard_token);
                const auto standard_result = pesign::analyze_bytes(attach(image(), standard.get()), options(fixtures));
                require(first(standard_result).timestamp != "valid" && first(standard_result).overall != "valid",
                        "standard RFC3161 OID bypassed complete ESS reference validation");
                for (bool enabled : {false, true}) {
                    auto bad_first = fixtures.signature(fixtures.expired.get());
                    auto* bad_primary = sk_PKCS7_SIGNER_INFO_value(bad_first->d.sign->signer_info, 0);
                    const auto bad_token = timestamp(fixtures.tsa.get(), fixtures.tsa_key.get(), fixtures.intermediate.get(),
                        signature_bytes(bad_primary), "20260102030405Z", false, fixtures.code.get());
                    unsigned_attribute(bad_primary, timestamp_oid, bad_token);
                    auto opts = options(fixtures);
                    opts.strict_timestamps = enabled;
                    const auto bad = pesign::analyze_bytes(attach(image(), bad_first.get()), opts);
                    require(first(bad).timestamp != "valid" && first(bad).overall != "valid",
                            "first ESS signer binding was weakened by Microsoft compatibility");
                    auto bad_serial = fixtures.signature(fixtures.expired.get());
                    auto* serial_primary = sk_PKCS7_SIGNER_INFO_value(bad_serial->d.sign->signer_info, 0);
                    const auto serial_token = timestamp(fixtures.tsa.get(), fixtures.tsa_key.get(), fixtures.intermediate.get(),
                        signature_bytes(serial_primary), "20260102030405Z", false, nullptr, nullptr, true);
                    unsigned_attribute(serial_primary, timestamp_oid, serial_token);
                    const auto serial_result = pesign::analyze_bytes(attach(image(), bad_serial.get()), opts);
                    require(first(serial_result).timestamp != "valid" && first(serial_result).overall != "valid",
                            "ESS issuerSerial mismatch bypassed a correct first certificate hash");
                }
            }},
            {"ESS v1 timing diagnostics never authorize a SHA-1 attribute reference", [&] {
                auto strict = options(fixtures);
                strict.strict_timestamps = true;
                const auto check = [&](TimingCase test, const char* reason) {
                    const auto bytes = timing_sample(fixtures, test);
                    const auto result = pesign::analyze_bytes(bytes, strict);
                    const auto& v = first(result);
                    require(v.timestamp == "invalid" && v.overall == "invalid", "ESS v1 timing reference accepted");
                    require(std::count_if(v.details.begin(), v.details.end(), [&](const auto& d) {
                        return d.find(reason) != std::string::npos;
                    }) == 1, std::string("missing diagnostic for ") + reason);
                    const auto normal = pesign::analyze_bytes(bytes, options(fixtures));
                    require((first(normal).overall == "valid") == (test != TimingCase::v1_wrong_first),
                            "ESS v1 compatibility changed");
                    const auto& details = first(normal).details;
                    require(std::any_of(details.begin(), details.end(), [&](const auto& d) {
                        return d.find(reason) != std::string::npos;
                    }), "ESS v1 compatibility lost the reference diagnostic");
                };
                check(TimingCase::v1_match, "ESS v1 SHA-1 digest matches");
                check(TimingCase::v1_changed, "ESS v1 SHA-1 digest mismatch");
                check(TimingCase::v1_legacy, "ESS v1 SHA-1 digest matches");
                check(TimingCase::v1_shifted, "ESS v1 SHA-1 digest mismatch");
                check(TimingCase::v1_missing, "ESS v1: Missing timestamp attribute certificate");
                check(TimingCase::v1_wrong_first, "first ESS certificate binding");
            }},
            {"PKCS9 countersignature trust and binding", [&] {
                auto p7 = fixtures.signature(fixtures.expired.get());
                attach_counter(p7.get(), fixtures);
                const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                valid(result, "PKCS9 timestamp");
                require(first(result).timestamp == "valid", "PKCS9 countersignature not trusted");
                auto forged = fixtures.signature(fixtures.expired.get());
                attach_counter(forged.get(), fixtures, true);
                require(first(pesign::analyze_bytes(attach(image(), forged.get()), options(fixtures))).overall != "valid",
                        "unbound countersignature was accepted");
            }},
            {"Windows legacy PKCS9 encoding is confined to authenticated countersignatures", [&] {
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                const auto check = [&](const EVP_MD* md, bool mismatch, bool corrupt, X509* tsa, bool expected) {
                    auto p7 = fixtures.signature(fixtures.expired.get());
                    attach_counter(p7.get(), fixtures, mismatch, tsa, "1.2.840.113549.1.7.1", md, corrupt);
                    const auto result = pesign::analyze_bytes(attach(image(), p7.get()), opts);
                    const auto& v = first(result);
                    require((v.timestamp == "valid") == expected && (v.overall == "valid") == expected,
                            "incorrect legacy timestamp verdict");
                    if (expected) require(std::any_of(v.details.begin(), v.details.end(), [](const auto& line) {
                        return line.find("CRYPT_NOHASHOID") != std::string::npos;
                    }), "missing legacy encoding notice");
                };
                check(EVP_sha1(), false, false, nullptr, true);
                check(EVP_sha1(), true, false, nullptr, false);
                check(EVP_sha1(), false, true, nullptr, false);
                check(EVP_sha1(), false, false, fixtures.bad_tsa.get(), false);
                check(EVP_md5(), false, false, nullptr, false);
                check(EVP_sha256(), false, false, nullptr, false);
                const auto content = indirect_data(image_hash(image()));
                auto main = signed_data(content);
                auto* primary = signer(main.get(), fixtures.code.get(), fixtures.signer_key.get(),
                                       content_bytes(content), spc_oid, "260102030405Z", EVP_sha1());
                sign_attribute_digest(primary, fixtures.signer_key.get(), EVP_sha1());
                const auto result = pesign::analyze_bytes(attach(image(), main.get()), opts);
                require(first(result).signature_value == "invalid", "legacy encoding accepted on primary signer");
            }},
            {"PKCS9 MD5 cannot provide historical time with either signature encoding", [&] {
                for (bool strict : {false, true}) {
                    auto opts = options(fixtures);
                    opts.strict_timestamps = strict;
                    for (bool legacy : {false, true}) {
                        auto p7 = fixtures.signature(fixtures.expired.get());
                        attach_counter(p7.get(), fixtures, false, nullptr, legacy ? "1.2.840.113549.1.7.1" : nullptr,
                                       legacy ? EVP_md5() : nullptr, false, EVP_md5());
                        const auto result = pesign::analyze_bytes(attach(image(), p7.get()), opts);
                        const auto& v = first(result);
                        require(v.timestamp == "invalid" && v.error_code == X509_V_ERR_CERT_HAS_EXPIRED &&
                                v.verification_time != "2026-01-02T03:04:05Z" && v.overall == "invalid",
                                "MD5 supplied a trusted signing time");
                        require(std::any_of(v.details.begin(), v.details.end(), [](const auto& line) {
                            return line.find("MD5") != std::string::npos &&
                                   line.find("2026-01-02T03:04:05Z") != std::string::npos;
                        }), "untrusted MD5 signingTime not distinguished from the verification time");
                        require(std::any_of(result.issues.begin(), result.issues.end(), [](const auto& issue) {
                            return issue.code == "timestamp_invalid" && issue.signature_index == 0 &&
                                   issue.signer_index == 0;
                        }), "missing timestamp issue alongside certificate expiry");

                        auto mismatched = fixtures.signature();
                        attach_counter(mismatched.get(), fixtures, true, nullptr,
                                       legacy ? "1.2.840.113549.1.7.1" : nullptr,
                                       legacy ? EVP_md5() : nullptr, false, EVP_md5());
                        const auto bad = pesign::analyze_bytes(attach(image(), mismatched.get()), opts);
                        const auto& rejected = first(bad);
                        require(rejected.timestamp == "invalid" && rejected.certificate_chain == "trusted" &&
                                rejected.overall == "invalid" &&
                                std::none_of(rejected.details.begin(), rejected.details.end(), [](const auto& line) {
                                    return line.find("matches the parent signature") != std::string::npos;
                                }), "a mismatched MD5 countersignature was reported as bound");
                    }
                }
            }},
            {"Authenticode noncritical sole timestamp EKU compatibility", [&] {
                auto noncritical = own<X509, X509_free>(X509_dup(fixtures.tsa.get()), "duplicate noncritical TSA");
                const auto index = X509_get_ext_by_NID(noncritical.get(), NID_ext_key_usage, -1);
                require(index >= 0, "TSA EKU missing");
                ssl_check(X509_EXTENSION_set_critical(X509_get_ext(noncritical.get(), index), 0) == 1, "set noncritical TSA EKU");
                ssl_check(X509_sign(noncritical.get(), fixtures.intermediate_key.get(), EVP_sha256()) > 0, "resign noncritical TSA");
                for (bool rfc : {false, true}) {
                    auto p7 = fixtures.signature(fixtures.expired.get());
                    if (rfc) attach_timestamp(p7.get(), fixtures, noncritical.get());
                    else attach_counter(p7.get(), fixtures, false, noncritical.get());
                    const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                    valid(result, rfc ? "noncritical RFC3161 EKU" : "noncritical PKCS9 EKU");
                    require(first(result).timestamp == "valid", "compatible noncritical timestamp not trusted");
                }
                auto ambiguous = certificate(fixtures.tsa_key.get(), 91, "Ambiguous timestamp purpose",
                    fixtures.intermediate.get(), fixtures.intermediate_key.get(), "timeStamping,codeSigning");
                for (X509* cert : {fixtures.bad_tsa.get(), ambiguous.get()}) {
                    for (bool rfc : {false, true}) {
                        auto p7 = fixtures.signature(fixtures.expired.get());
                        if (rfc) attach_timestamp(p7.get(), fixtures, cert);
                        else attach_counter(p7.get(), fixtures, false, cert);
                        const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                        if (cert == ambiguous.get() && !rfc) {
                            valid(result, "legacy EKU collection containing timestamp purpose");
                        } else {
                            require(first(result).timestamp != "valid" && first(result).overall != "valid",
                                    "wrong or ambiguous RFC timestamp EKU accepted");
                        }
                    }
                }
                auto data_counter = fixtures.signature(fixtures.expired.get());
                attach_counter(data_counter.get(), fixtures, false, noncritical.get(), "1.2.840.113549.1.7.1");
                valid(pesign::analyze_bytes(attach(image(), data_counter.get()), options(fixtures)), "legacy pkcs7-data contentType");
                auto wrong_key_usage = own<X509, X509_free>(X509_dup(noncritical.get()), "wrong KU TSA");
                auto old_usage = own<X509_EXTENSION, X509_EXTENSION_free>(
                    X509_delete_ext(wrong_key_usage.get(), X509_get_ext_by_NID(wrong_key_usage.get(), NID_key_usage, -1)),
                    "remove original TSA KU");
                extension(wrong_key_usage.get(), fixtures.intermediate.get(), NID_key_usage, "critical,keyEncipherment");
                ssl_check(X509_sign(wrong_key_usage.get(), fixtures.intermediate_key.get(), EVP_sha256()) > 0, "resign wrong KU TSA");
                auto bad_counter = fixtures.signature(fixtures.expired.get());
                attach_counter(bad_counter.get(), fixtures, false, wrong_key_usage.get());
                require(first(pesign::analyze_bytes(attach(image(), bad_counter.get()), options(fixtures))).timestamp != "valid",
                        "legacy TSA lacking signing key usage was accepted");
            }},
            {"parse-only default performs no validation", [&] {
                auto p7 = fixtures.signature();
                const auto result = pesign::analyze_bytes(attach(image(), p7.get()));
                require(first(result).overall == "not_performed", "default parse unexpectedly trusts a signature");
                require(result.signatures.front().signers.front().certificate_chain.status == "not_built",
                        "bytes-only overload unexpectedly constructs an external certificate chain");
            }},
            {"metadata parsing resolves a nonembedded root without verification", [&] {
                auto p7 = fixtures.signature();
                const auto bytes = attach(image(), p7.get());
                const auto opts = metadata_options(fixtures);
                const auto result = pesign::analyze_bytes(bytes, opts);
                require(first(result).overall == "not_performed" && result.verification.overall == "not_performed",
                        "metadata chain construction unexpectedly enables signature validation");
                require(result.signatures.front().certificates.size() == 2,
                        "external root incorrectly merged into the embedded certificate bag");
                complete_metadata_chain(result.signatures.front().signers.front(), fixtures, "metadata parse");
                require(first(result).certificate_chain == "not_checked" && first(result).revocation == "not_checked",
                        "metadata chain construction changes trust or revocation verdicts");
                write(fixtures.directory / "metadata-chain.exe", bytes);
                const auto from_file = pesign::analyze_file(fixtures.directory / "metadata-chain.exe", opts);
                complete_metadata_chain(from_file.signatures.front().signers.front(), fixtures, "metadata file parse");
                require(first(from_file).overall == "not_performed", "file metadata parsing validates a signature");
                const auto root_thumbprint = thumbprint(fixtures.root.get(), EVP_sha1());
                const auto json = pesign::to_json(result);
                const auto text = pesign::to_text(result);
                require(json.find("\"certificateChain\":{\"status\":\"built\",\"certificates\":[") != std::string::npos &&
                            json.find(root_thumbprint) != std::string::npos,
                        "JSON omits the nonembedded root certificate metadata");
                require(text.find("certificateChain.status: built") != std::string::npos &&
                            text.find("certificateChain.certificate[2] (chain metadata):") != std::string::npos &&
                            text.find(root_thumbprint) != std::string::npos,
                        "text omits the nonembedded root certificate metadata");
            }},
            {"expired and wrong-purpose signers still expose metadata chains", [&] {
                for (X509* certificate : {fixtures.expired.get(), fixtures.wrong_purpose.get()}) {
                    auto p7 = fixtures.signature(certificate);
                    const auto result = pesign::analyze_bytes(attach(image(), p7.get()), metadata_options(fixtures));
                    require(first(result).overall == "not_performed", "metadata parse validates an invalid signer");
                    complete_metadata_chain(result.signatures.front().signers.front(), fixtures,
                                            "invalid signer metadata parse");
                }
            }},
            {"metadata chain remains partial when an issuer is absent or forged", [&] {
                auto p7 = fixtures.signature();
                const auto bytes = attach(image(), p7.get());
                auto opts = metadata_options(fixtures);
                opts.ca_file.clear();
                const auto missing = pesign::analyze_bytes(bytes, opts);
                const auto& partial = missing.signatures.front().signers.front().certificate_chain;
                require(partial.status == "partial" && partial.certificates.size() == 2,
                        "missing root does not yield the available partial chain");
                require(partial.certificates.back().subject == "CN=Offline test intermediate",
                        "missing root replaced by fabricated self-signed metadata");
                require(first(missing).overall == "not_performed", "partial metadata chain enables validation");

                auto forged_root = own<X509, X509_free>(X509_dup(fixtures.root.get()), "forged metadata root");
                ssl_check(X509_set_pubkey(forged_root.get(), fixtures.tsa_key.get()) == 1, "forged root public key");
                ssl_check(X509_sign(forged_root.get(), fixtures.tsa_key.get(), EVP_sha256()) > 0, "forged root self-signature");
                opts.ca_file = fixtures.directory / "forged-metadata-root.pem";
                pem(opts.ca_file, forged_root.get());
                const auto forged = pesign::analyze_bytes(bytes, opts);
                const auto& forged_chain = forged.signatures.front().signers.front().certificate_chain;
                require(forged_chain.status == "partial" && forged_chain.certificates.size() == 2,
                        "issuer DN/AKI match without a valid certificate signature completes the metadata chain");
            }},
            {"metadata chain reports an unavailable signer certificate", [&] {
                auto p7 = fixtures.signature();
                auto* certificates = p7->d.sign->cert;
                for (int index = sk_X509_num(certificates) - 1; index >= 0; --index) {
                    if (X509_cmp(sk_X509_value(certificates, index), fixtures.code.get()) == 0)
                        X509_free(sk_X509_delete(certificates, index));
                }
                const auto result = pesign::analyze_bytes(attach(image(), p7.get()), metadata_options(fixtures));
                const auto& signer_info = result.signatures.front().signers.front();
                require(signer_info.certificate_index == -1 && signer_info.certificate_chain.status == "unavailable" &&
                            signer_info.certificate_chain.certificates.empty(),
                        "unrelated intermediate is reported as the missing signer's certificate");
                require(first(result).overall == "not_performed", "missing signer metadata enables validation");
            }},
            {"metadata chains read existing AIA issuer cache without verification", [&] {
                constexpr const char* issuer_url = "http://127.0.0.1:1/metadata-intermediate.der";
                auto leaf = certificate(fixtures.signer_key.get(), 22, "Cached issuer code signer",
                    fixtures.intermediate.get(), fixtures.intermediate_key.get(), "codeSigning", false,
                    "20200101000000Z", "20400101000000Z", "", "", issuer_url);
                auto p7 = fixtures.signature(leaf.get(), false, false);
                const auto bytes = attach(image(), p7.get());
                auto opts = metadata_options(fixtures);
                opts.revocation_cache = fixtures.directory / "metadata-aia-cache";
                std::filesystem::create_directory(opts.revocation_cache);
                const auto missing = pesign::analyze_bytes(bytes, opts);
                require(missing.signatures.front().signers.front().certificate_chain.status == "partial" &&
                            missing.signatures.front().signers.front().certificate_chain.certificates.size() == 1,
                        "uncached AIA issuer unexpectedly resolves without online verification");

                const auto identity = std::string("issuer:") + issuer_url;
                const auto cache_file = opts.revocation_cache /
                    (hex(hash(Bytes(identity.begin(), identity.end()))) + ".cer");
                auto poisoned = own<X509, X509_free>(X509_dup(fixtures.intermediate.get()), "poisoned metadata cache issuer");
                ssl_check(X509_set_pubkey(poisoned.get(), fixtures.tsa_key.get()) == 1, "poisoned issuer public key");
                ssl_check(X509_sign(poisoned.get(), fixtures.root_key.get(), EVP_sha256()) > 0, "poisoned issuer signature");
                write(cache_file, der(poisoned.get(), i2d_X509));
                const auto invalid = pesign::analyze_bytes(bytes, opts);
                require(invalid.signatures.front().signers.front().certificate_chain.status == "partial" &&
                            invalid.signatures.front().signers.front().certificate_chain.certificates.size() == 1,
                        "cached issuer DN/AKI match bypasses the child's actual signature");

                write(cache_file, der(fixtures.intermediate.get(), i2d_X509));
                const auto cached = pesign::analyze_bytes(bytes, opts);
                complete_metadata_chain(cached.signatures.front().signers.front(), fixtures, "cached AIA metadata chain");
                require(first(cached).overall == "not_performed" && first(cached).revocation == "not_checked",
                        "metadata issuer cache retrieval enables signature or revocation validation");
            }},
            {"multiple and nested signers have individual metadata chains", [&] {
                auto outer = fixtures.signature();
                const auto content = indirect_data(image_hash(image()));
                signer(outer.get(), fixtures.wrong_purpose.get(), fixtures.signer_key.get(), content_bytes(content));
                auto nested = fixtures.signature(fixtures.expired.get());
                auto* primary = sk_PKCS7_SIGNER_INFO_value(outer->d.sign->signer_info, 0);
                unsigned_attribute(primary, "1.3.6.1.4.1.311.2.4.1", der(nested.get(), i2d_PKCS7));
                const auto result = pesign::analyze_bytes(attach(image(), outer.get()), metadata_options(fixtures));
                require(result.signatures.size() == 2 && result.signatures.front().signers.size() == 2,
                        "multiple or nested signer fixture not parsed");
                // SignerInfos is a SET OF: DER ordering may move the original
                // code signer after the wrong-purpose signer during encoding.
                int nested_parent_signer = -1;
                for (std::size_t index = 0; index < result.signatures.front().signers.size(); ++index) {
                    if (result.signatures.front().signers[index].serial == "03") {
                        require(nested_parent_signer < 0, "ambiguous nested parent signer fixture");
                        nested_parent_signer = static_cast<int>(index);
                    }
                }
                require(nested_parent_signer >= 0 && result.signatures[1].parent_signature == 0 &&
                            result.signatures[1].parent_signer == nested_parent_signer &&
                            result.signatures[1].signers.size() == 1 &&
                            result.signatures[1].signers.front().serial == "05",
                        "nested metadata signer provenance missing");
                for (const auto& signature : result.signatures) {
                    for (const auto& signer_info : signature.signers) {
                        complete_metadata_chain(signer_info, fixtures, "individual signer metadata chain");
                        require(signer_info.verification.overall == "not_performed",
                                "individual metadata chain enables validation");
                    }
                }
            }},
            {"verified signatures retain both root metadata and trust verdicts", [&] {
                auto p7 = fixtures.signature();
                const auto result = pesign::analyze_bytes(attach(image(), p7.get()), options(fixtures));
                valid(result, "verified metadata chain");
                complete_metadata_chain(result.signatures.front().signers.front(), fixtures, "verified metadata chain");
                const auto& verified_chain = first(result).chain;
                require(verified_chain.size() == 3 &&
                            verified_chain.back().sha1_thumbprint == thumbprint(fixtures.root.get(), EVP_sha1()),
                        "validated chain loses its actual root certificate");
                const auto root_thumbprint = thumbprint(fixtures.root.get(), EVP_sha1());
                require(pesign::to_json(result).find(root_thumbprint) != std::string::npos &&
                            pesign::to_text(result).find(root_thumbprint) != std::string::npos,
                        "verified reports omit full root certificate metadata");
            }},
            {"multiple certificate records and nested signatures validate independently", [&] {
                auto outer = fixtures.signature();
                auto nested = fixtures.signature();
                auto* primary = sk_PKCS7_SIGNER_INFO_value(outer->d.sign->signer_info, 0);
                unsigned_attribute(primary, "1.3.6.1.4.1.311.2.4.1", der(nested.get(), i2d_PKCS7));
                auto bytes = attach(image(), outer.get());
                const auto first_table_size = bytes.size() - 0x400;
                auto second = fixtures.signature();
                const auto second_only = attach(image(), second.get());
                bytes.insert(bytes.end(), second_only.begin() + 0x400, second_only.end());
                put32(bytes, security(false) + 4, static_cast<std::uint32_t>(first_table_size + second_only.size() - 0x400));
                const auto result = pesign::analyze_bytes(bytes, options(fixtures));
                require(result.certificate_records.size() == 2 && result.signatures.size() == 3,
                        "multiple certificate or nested signature not parsed");
                for (const auto& signature : result.signatures) {
                    require(signature.verification.overall == "valid", "independent signature not verified");
                    require(signature.signers.front().verification.overall == "valid", "independent signer not verified");
                }
                require(result.signatures[1].parent_signature == 0, "nested parent provenance lost");
            }},
            {"offline CRL good, revoked, unknown and stale", [&] {
                auto opts = options(fixtures);
                opts.revocation = pesign::RevocationMode::cache;
                opts.crl_directory = fixtures.directory / "crls";
                std::filesystem::create_directory(opts.crl_directory);
                write(opts.crl_directory / "root.crl", crl(fixtures.root.get(), fixtures.root_key.get()));
                write(opts.crl_directory / "issuer.crl", crl(fixtures.intermediate.get(), fixtures.intermediate_key.get()));
                auto p7 = fixtures.signature();
                const auto bytes = attach(image(), p7.get());
                const auto good = pesign::analyze_bytes(bytes, opts);
                valid(good, "offline good CRL");
                require(first(good).revocation == "good", "good CRL status " + first(good).revocation);
                write(opts.crl_directory / "issuer.crl", crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), fixtures.code.get()));
                const auto revoked = pesign::analyze_bytes(bytes, opts);
                require(first(revoked).revocation == "revoked" && first(revoked).overall != "valid", "revoked cert accepted");
                write(opts.crl_directory / "issuer.crl", crl(fixtures.intermediate.get(), fixtures.intermediate_key.get()));
                write(opts.crl_directory / "root.crl", crl(fixtures.root.get(), fixtures.root_key.get(), fixtures.intermediate.get()));
                const auto revoked_intermediate = pesign::analyze_bytes(bytes, opts);
                require(first(revoked_intermediate).revocation == "revoked" && first(revoked_intermediate).overall != "valid",
                        "revoked intermediate was accepted");
                write(opts.crl_directory / "root.crl", crl(fixtures.root.get(), fixtures.root_key.get()));
                std::filesystem::remove(opts.crl_directory / "issuer.crl");
                const auto unknown = pesign::analyze_bytes(bytes, opts);
                require(first(unknown).revocation == "unknown" && first(unknown).overall != "valid", "missing CRL accepted");
                write(opts.crl_directory / "issuer.crl", crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), nullptr,
                                                           "20200101000000Z", "20210101000000Z"));
                const auto stale = pesign::analyze_bytes(bytes, opts);
                require(first(stale).revocation == "unknown" && first(stale).overall != "valid", "stale CRL accepted");
                write(opts.crl_directory / "issuer.crl", crl(fixtures.intermediate.get(), fixtures.root_key.get()));
                const auto forged = pesign::analyze_bytes(bytes, opts);
                require(first(forged).revocation == "unknown" && first(forged).overall != "valid", "forged CRL accepted");
                write(opts.crl_directory / "issuer.crl", crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(),
                    nullptr, "20200101000000Z", "20400101000000Z", "http://127.0.0.1:1/offline.crl"));
                const auto scoped = pesign::analyze_bytes(bytes, opts);
                valid(scoped, "direct issuingDistributionPoint CRL");
                require(first(scoped).revocation == "good", "matching direct scoped CRL not accepted");
                write(opts.crl_directory / "issuer.crl", crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(),
                    nullptr, "20200101000000Z", "20400101000000Z", "http://127.0.0.1:1/wrong-scope.crl"));
                const auto wrong_scope = pesign::analyze_bytes(bytes, opts);
                require(first(wrong_scope).revocation == "unknown" && first(wrong_scope).overall != "valid",
                        "CRL for another distribution point was accepted");
            }},
            {"catalog membership is authenticated and required", [&] {
                auto opts = options(fixtures);
                opts.catalog = fixtures.directory / "member.cat";
                const auto unsigned_image = image();
                auto p7 = catalog(fixtures, image_hash(unsigned_image));
                write(opts.catalog, der(p7.get(), i2d_PKCS7));
                auto metadata = opts;
                metadata.verify = false;
                require(pesign::analyze_bytes(unsigned_image, metadata).signature_type == "cataloged",
                        "explicit member missing in metadata");
                const auto member = pesign::analyze_bytes(unsigned_image, opts);
                valid(member, "catalog member");
                require(member.signature_type == "cataloged", "catalog source not recorded");
                auto other = image_hash(unsigned_image);
                other.front() ^= 1;
                auto wrong = catalog(fixtures, other);
                write(opts.catalog, der(wrong.get(), i2d_PKCS7));
                const auto unmatched = pesign::analyze_bytes(unsigned_image, metadata);
                require(unmatched.signature_type == "none" && unmatched.signatures.empty() && !unmatched.errors.empty(),
                        "unrelated catalog supplied metadata");
                const auto missing = pesign::analyze_bytes(unsigned_image, opts);
                require(missing.verification.overall != "valid", "catalog without image membership was accepted");
                auto* primary = sk_PKCS7_SIGNER_INFO_value(p7->d.sign->signer_info, 0);
                primary->enc_digest->data[0] ^= 1;
                write(opts.catalog, der(p7.get(), i2d_PKCS7));
                const auto bad_signature = pesign::analyze_bytes(unsigned_image, opts);
                require(bad_signature.verification.overall != "valid", "tampered catalog signature accepted");
                // An image hash in listIdentifier is catalog metadata, not a member.
                const auto genuine_member = ctl(other);
                const auto fields = content_bytes(genuine_member);
                const auto usage = tlv(0x30, oid("1.3.6.1.4.1.311.12.1.1"));
                const auto decoy_ctl = tlv(0x30, concat(concat(usage, tlv(0x04, image_hash(unsigned_image))),
                    Bytes(fields.begin() + static_cast<std::ptrdiff_t>(usage.size()), fields.end())));
                auto decoy = signed_data(decoy_ctl, "1.3.6.1.4.1.311.10.1");
                signer(decoy.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(decoy_ctl),
                       "1.3.6.1.4.1.311.10.1");
                ssl_check(PKCS7_add_certificate(decoy.get(), fixtures.intermediate.get()) == 1, "decoy intermediate");
                write(opts.catalog, der(decoy.get(), i2d_PKCS7));
                require(pesign::analyze_bytes(unsigned_image, opts).verification.overall != "valid",
                        "catalog metadata was confused with membership");
            }},
            {"compatible direct delta CRLs require their complete base", [&] {
                auto opts = options(fixtures);
                opts.revocation = pesign::RevocationMode::cache;
                opts.crl_directory = fixtures.directory / "delta-crls";
                std::filesystem::create_directory(opts.crl_directory);
                write(opts.crl_directory / "root.crl", crl(fixtures.root.get(), fixtures.root_key.get()));
                const auto base_file = opts.crl_directory / "base.crl";
                const auto delta_file = opts.crl_directory / "delta.crl";
                const auto complete_base = crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(),
                    nullptr, "20200101000000Z", "20400101000000Z", "", 10);
                write(base_file, complete_base);
                write(delta_file, crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), fixtures.code.get(),
                    "20260101000000Z", "20400101000000Z", "", 11, 10, CRL_REASON_KEY_COMPROMISE));
                auto p7 = fixtures.signature();
                const auto bytes = attach(image(), p7.get());
                const auto revoked = pesign::analyze_bytes(bytes, opts);
                require(first(revoked).revocation == "revoked" && first(revoked).overall != "valid",
                        "compatible delta revocation was ignored");
                write(delta_file, crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), nullptr,
                    "20260101000000Z", "20400101000000Z", "", 11, 10));
                valid(pesign::analyze_bytes(bytes, opts), "complete base and good delta");
                std::filesystem::remove(base_file);
                const auto no_base = pesign::analyze_bytes(bytes, opts);
                require(first(no_base).revocation == "unknown" && first(no_base).overall != "valid",
                        "standalone delta CRL was accepted");
                write(base_file, crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(),
                    nullptr, "20200101000000Z", "20400101000000Z", "", 9));
                const auto wrong_base = pesign::analyze_bytes(bytes, opts);
                require(first(wrong_base).revocation == "unknown" && first(wrong_base).overall != "valid",
                        "delta accepted an incompatible base CRL number");
                write(base_file, complete_base);
                write(delta_file, crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), fixtures.code.get(),
                    "20260101000000Z", "20400101000000Z", "http://127.0.0.1:1/wrong-scope.crl", 11, 10));
                const auto wrong_scope = pesign::analyze_bytes(bytes, opts);
                valid(wrong_scope, "complete base with unrelated scoped delta");
                require(first(wrong_scope).revocation == "good",
                        "delta for another distribution point incorrectly revoked this certificate");
                write(base_file, crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), fixtures.code.get(),
                    "20200101000000Z", "20400101000000Z", "", 10, -1, CRL_REASON_CERTIFICATE_HOLD));
                write(delta_file, crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), fixtures.code.get(),
                    "20260101000000Z", "20400101000000Z", "", 11, 10, CRL_REASON_REMOVE_FROM_CRL));
                valid(pesign::analyze_bytes(bytes, opts), "delta removeFromCRL releases certificateHold");
                write(base_file, crl(fixtures.intermediate.get(), fixtures.intermediate_key.get(), fixtures.code.get(),
                    "20200101000000Z", "20400101000000Z", "", 10, -1, CRL_REASON_KEY_COMPROMISE));
                const auto unsafe_release = pesign::analyze_bytes(bytes, opts);
                require(first(unsafe_release).revocation == "unknown" && first(unsafe_release).overall != "valid",
                        "removeFromCRL erased a permanent key-compromise revocation");
            }},
            {"offline OCSP good, revoked, unknown and signature rejection", [&] {
                auto opts = options(fixtures);
                opts.verification_time = std::time(nullptr); // Matches OpenSSL's generated producedAt.
                opts.revocation = pesign::RevocationMode::cache;
                opts.revocation_cache = fixtures.directory / "ocsp-cache";
                std::filesystem::create_directory(opts.revocation_cache);
                const auto root_response = ocsp_cache_path(opts.revocation_cache, fixtures.intermediate.get(), fixtures.root.get());
                const auto leaf_response = ocsp_cache_path(opts.revocation_cache, fixtures.code.get(), fixtures.intermediate.get());
                write(root_response, ocsp(fixtures.intermediate.get(), fixtures.root.get(), fixtures.root_key.get()));
                write(leaf_response, ocsp(fixtures.code.get(), fixtures.intermediate.get(), fixtures.intermediate_key.get()));
                auto p7 = fixtures.signature();
                const auto bytes = attach(image(), p7.get());
                const auto good = pesign::analyze_bytes(bytes, opts);
                valid(good, "offline OCSP good");
                require(first(good).revocation == "good", "OCSP good status " + first(good).revocation);
                write(leaf_response, ocsp(fixtures.code.get(), fixtures.intermediate.get(), fixtures.intermediate_key.get(),
                                          V_OCSP_CERTSTATUS_REVOKED));
                const auto revoked = pesign::analyze_bytes(bytes, opts);
                require(first(revoked).revocation == "revoked" && first(revoked).overall != "valid", "OCSP revoked accepted");
                write(leaf_response, ocsp(fixtures.code.get(), fixtures.intermediate.get(), fixtures.intermediate_key.get(),
                                          V_OCSP_CERTSTATUS_UNKNOWN));
                const auto unknown = pesign::analyze_bytes(bytes, opts);
                require(first(unknown).revocation == "unknown" && first(unknown).overall != "valid", "OCSP unknown accepted");
                // Alter only the response signature, retaining its valid ASN.1 shape.
                write(leaf_response, ocsp(fixtures.code.get(), fixtures.intermediate.get(), fixtures.intermediate_key.get(),
                                          V_OCSP_CERTSTATUS_GOOD, true));
                const auto forged = pesign::analyze_bytes(bytes, opts);
                require(first(forged).revocation == "unknown" && first(forged).overall != "valid", "forged OCSP accepted");
            }},
            {"Microsoft catalog v1 and mixed SHA1 SHA256 v2 members", [&] {
                auto opts = options(fixtures);
                opts.catalog = fixtures.directory / "microsoft.cat";
                const auto sha1_member = image_hash(image(), false, EVP_sha1());
                const auto sha256_member = image_hash(image());
                auto without_attributes = signed_catalog(fixtures, ctl(sha256_member, false));
                write(opts.catalog, der(without_attributes.get(), i2d_PKCS7));
                valid(pesign::analyze_bytes(image(), opts), "catalog member with omitted attributes");
                auto v1 = signed_catalog(fixtures, microsoft_ctl({sha1_member}, false));
                write(opts.catalog, der(v1.get(), i2d_PKCS7));
                valid(pesign::analyze_bytes(image(), opts), "Microsoft v1 catalog");
                auto v2 = signed_catalog(fixtures, microsoft_ctl({Bytes(20, 0x11), sha256_member}, true));
                write(opts.catalog, der(v2.get(), i2d_PKCS7));
                valid(pesign::analyze_bytes(image(), opts), "Microsoft v2 mixed member catalog");
                auto v2_sha1 = signed_catalog(fixtures, microsoft_ctl({sha1_member, Bytes(32, 0x22)}, true));
                write(opts.catalog, der(v2_sha1.get(), i2d_PKCS7));
                valid(pesign::analyze_bytes(image(), opts), "Microsoft v2 SHA1 member catalog");
                const auto attribute = tlv(0x30, concat(oid("1.2.3.4.777"), tlv(0x31, tlv(0x04, sha256_member))));
                auto decoy = signed_catalog(fixtures, microsoft_ctl({Bytes(32, 0x44)}, true, attribute));
                write(opts.catalog, der(decoy.get(), i2d_PKCS7));
                const auto not_member = pesign::analyze_bytes(image(), opts);
                require(not_member.verification.overall != "valid", "catalog attribute OCTET STRING satisfied membership");
            }},
            {"Independent catalog evidence never substitutes for embedded verification", [&] {
                auto opts = options(fixtures);
                opts.verify = false; // Explicit comparison implies verification.
                opts.catalog_evidence = fixtures.directory / "compare.cat";
                auto primary = fixtures.signature();
                const auto good = attach(image(), primary.get());
                sk_PKCS7_SIGNER_INFO_value(primary->d.sign->signer_info, 0)->enc_digest->data[0] ^= 1;
                const auto bad = attach(image(), primary.get());
                const auto digest = image_hash(image());
                const auto attr = [](const Bytes& indirect) {
                    return tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.4"), tlv(0x31, indirect)));
                };
                const auto pe_attr = attr(indirect_data(digest));
                const auto save = [&](const std::vector<Bytes>& members, const Bytes& fields, bool damage = false) {
                    auto cat = signed_catalog(fixtures, microsoft_ctl(members, true, fields));
                    if (damage) sk_PKCS7_SIGNER_INFO_value(cat->d.sign->signer_info, 0)->enc_digest->data[0] ^= 1;
                    write(opts.catalog_evidence, der(cat.get(), i2d_PKCS7));
                };
                save({digest}, pe_attr);
                const auto r = pesign::analyze_bytes(bad, opts);
                require(r.verification.overall == "invalid" && first(r).signature_value == "invalid" &&
                        r.signature_type == "embedded" && r.catalog_file.empty() && r.signatures.size() == 1 &&
                        r.catalog_evidence && r.catalog_evidence->verification.overall == "valid" &&
                        r.catalog_evidence->member_sha256 == r.authentihash_sha256 &&
                        r.catalog_evidence->digest_kind == "authenticode", "catalog rescued a bad embedded signature");
                require(pesign::to_json(r).find("\"catalogEvidence\":{") != std::string::npos &&
                        pesign::to_text(r).find("Independent catalog evidence") != std::string::npos,
                        "missing supplemental evidence");
                const auto plain = pesign::analyze_bytes(bad, options(fixtures));
                require(!plain.catalog_evidence && pesign::to_json(plain).find("catalogEvidence") == std::string::npos,
                        "unsolicited catalog comparison");
                opts.strict_timestamps = true;
                const auto reject = [&](const std::string& expected = "indirect_mismatch") {
                    const auto report = pesign::analyze_bytes(good, opts);
                    require(report.verification.overall == "valid" && report.catalog_evidence &&
                            report.catalog_evidence->verification.overall == "invalid", "unbound catalog member accepted");
                    const auto& c = *report.catalog_evidence;
                    if (expected.empty()) {
                        require(c.catalog_verification == "invalid", "unverifiable catalog reported valid");
                        return;
                    }
                    const auto& binding = c.signatures.at(0).catalog_membership.value();
                    require(c.catalog_verification == "valid" && binding.status == expected &&
                            c.issues.size() == 1 && c.issues.front().code == "catalog_member_" + expected &&
                            c.issues.front().signature_index == 0 &&
                            c.signatures.front().signers.at(0).verification.overall == "invalid",
                            "catalog trust and member failure conflated");
                };
                const Bytes other(32, 7);
                save({other}, pe_attr); reject("missing");
                save({digest}, {}); reject();
                save({digest}, attr(indirect_data(other))); reject();
                save({digest}, attr(indirect_data(digest, NID_sha1))); reject();
                save({digest}, concat(pe_attr, pe_attr)); reject();
                save({digest, digest}, pe_attr); reject("duplicate_identical");
                save({digest}, pe_attr, true); reject("");
                opts.filename_hint = "example.vbs";
                auto script = concat(Bytes{0xff, 0xfe}, utf16("' test\r\n"));
                const auto flat = hash(script);
                const auto subject = tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.25"), Bytes{0xa2, 2, 0x80, 0}));
                const auto algorithm = tlv(0x30, concat(oid("2.16.840.1.101.3.4.2.1"), Bytes{5, 0}));
                const auto flat_attr = attr(tlv(0x30, concat(subject, tlv(0x30, concat(algorithm, tlv(4, flat))))));
                save({flat}, attr(indirect_data(flat)));
                require(pesign::analyze_bytes(script, opts).catalog_evidence->verification.overall == "invalid",
                        "script matched a PE subject");
                save({flat}, flat_attr);
                const auto unsigned_script = pesign::analyze_bytes(script, opts);
                require(unsigned_script.status == "unsigned" && unsigned_script.catalog_evidence &&
                        unsigned_script.catalog_evidence->verification.overall == "valid" &&
                        unsigned_script.catalog_evidence->digest_kind == "flat", "flat catalog changed script status");
                script[0] ^= 1;
                require(pesign::analyze_bytes(script, opts).catalog_evidence->verification.overall == "invalid",
                        "flat catalog skipped BOM bytes");
                opts.catalog_evidence = fixtures.directory / "missing.cat";
                reject("");
            }},
            {"Independent catalog discovery retains all candidates and isolates verdicts", [&] {
                auto opts = options(fixtures);
                opts.verify = false;
                opts.discover_catalog_evidence = true;
                const auto dir = fixtures.directory / "evidence";
                std::filesystem::create_directories(dir / "sub");
                opts.catalog_directories = {dir, dir};
                auto bad = fixtures.signature();
                sk_PKCS7_SIGNER_INFO_value(bad->d.sign->signer_info, 0)->enc_digest->data[0] ^= 1;
                const auto file = attach(image(), bad.get());
                const auto digest = image_hash(image());
                const auto attr = tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.4"),
                                                    tlv(0x31, indirect_data(digest))));
                const auto save = [&](const char* name, std::vector<Bytes> ids, bool corrupt = false) {
                    auto cat = signed_catalog(fixtures, microsoft_ctl(ids, true, attr));
                    if (corrupt) sk_PKCS7_SIGNER_INFO_value(cat->d.sign->signer_info, 0)->enc_digest->data[0] ^= 1;
                    write(dir / name, der(cat.get(), i2d_PKCS7));
                };
                auto near = digest;
                near.back() ^= 1; // Same index prefix, different full identifier.
                save("unrelated.cat", {near});
                require(pesign::analyze_bytes(file, opts).catalog_discovery.value().status == "no_match",
                        "prefix hit returned a nonmember");
                save("a.cat", {digest}, true);
                save("b.cat", {digest, digest, digest});
                save("sub/c.CAT", {digest});
                for (bool strict : {false, true}) {
                    opts.strict_timestamps = strict;
                    const auto r = pesign::analyze_bytes(file, opts);
                    require(first(r).signature_value == "invalid" && r.verification.overall == "invalid" &&
                            r.signature_type == "embedded" && r.catalog_file.empty() && !r.catalog_evidence,
                            "catalog result replaced the primary signature");
                    const auto& d = r.catalog_discovery.value();
                    require(d.source == "directories" && d.status == "complete" && d.candidates.size() == 3,
                            "incomplete or duplicate discovery");
                    const auto& duplicate = d.candidates.at(1).verification;
                    const auto& m = d.candidates.at(1).signatures.at(0).catalog_membership.value();
                    require(d.candidates.at(0).catalog_verification == "invalid" &&
                            d.candidates.at(0).signatures.at(0).catalog_membership->status == "verified" &&
                            d.candidates.at(1).catalog_verification == "valid" && m.status == "duplicate_identical" &&
                            m.identifiers == 3 && m.matching_indirect_data == 3 && m.algorithm == "SHA-256" &&
                            d.candidates.at(2).catalog_verification == "valid", "catalog binding evidence lost");
                    require(d.candidates.at(0).verification.signature_value == "invalid" &&
                            duplicate.overall == "invalid" && duplicate.content_digest == "error" &&
                            !duplicate.details.empty() && duplicate.details.front().find("entries: 3") != std::string::npos &&
                            d.candidates.at(2).verification.overall == "valid", "candidates not verified independently");
                    require(pesign::to_json(r).find("\"catalogDiscovery\":{") != std::string::npos &&
                            pesign::to_text(r).find("candidates: 3") != std::string::npos, "discovery output missing");
                    require(!d.windows_source && pesign::to_json(r).find("\"windowsSource\"") == std::string::npos,
                            "unsolicited native source lookup");
                }
                const auto bare = pesign::analyze_bytes(image(), opts);
                require(bare.status == "unsigned" && bare.signatures.empty() &&
                        bare.catalog_discovery.value().candidates.size() == 3, "unexpected unsigned PE fallback");
                save("sub/c.CAT", {near});
                opts.catalog_directories.push_back(dir / "missing");
                const auto partial = pesign::analyze_bytes(file, opts);
                require(partial.catalog_discovery.value().status == "partial" &&
                        partial.catalog_discovery->candidates.size() == 2, "stale candidate or unreported scan error");
            }},
            {"Catalog subjects require typed flat or cabinet member binding", [&] {
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                opts.catalog_evidence = fixtures.directory / "outer.cat";
                const auto save = [&](const Bytes& digest, const char* type, const Bytes& link) {
                    const auto subject = tlv(0x30, concat(oid(type), link));
                    const auto alg = tlv(0x30, concat(oid("2.16.840.1.101.3.4.2.1"), Bytes{5, 0}));
                    const auto info = tlv(0x30, concat(alg, tlv(4, digest)));
                    const auto attr = tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.4"),
                        tlv(0x31, tlv(0x30, concat(subject, info)))));
                    auto cat = signed_catalog(fixtures, microsoft_ctl({digest}, true, attr));
                    write(opts.catalog_evidence, der(cat.get(), i2d_PKCS7));
                };
                const auto flat = "1.3.6.1.4.1.311.2.1.25";
                const auto cabinet = "1.3.6.1.4.1.311.2.1.28";
                const Bytes link{0xa2, 2, 0x80, 0};
                opts.filename_hint = "nested.cat";
                const auto inner = der(signed_catalog(fixtures, microsoft_ctl({image_hash(image())}, true)).get(), i2d_PKCS7);
                save(hash(inner), flat, link);
                const auto nested = pesign::analyze_bytes(inner, opts);
                require(nested.verification.overall == "valid" &&
                        nested.catalog_evidence.value().verification.overall == "valid", "flat catalog member");
                save(Bytes(32, 9), flat, link);
                require(pesign::analyze_bytes(inner, opts).catalog_evidence.value().verification.overall == "invalid",
                        "standalone CTL verification bypassed membership");
                const auto cab = signed_cab(fixtures);
                const auto digest = pesign::analyze_bytes(cab, options(fixtures)).signatures.at(0).computed_digest;
                Bytes stream(cab.begin(), cab.begin() + 4);
                stream.insert(stream.end(), cab.begin() + 8, cab.begin() + 34);
                stream.insert(stream.end(), cab.begin() + 56, cab.begin() + 80);
                const auto moniker = tlv(0xa1, concat(tlv(4, Bytes(16, 1)), tlv(4, Bytes{1, 2})));
                save(hash(stream), cabinet, moniker);
                const auto r = pesign::analyze_bytes(cab, opts);
                require(r.catalog_evidence.value().verification.overall == "valid" &&
                        r.catalog_evidence->member_sha256 == digest && r.catalog_evidence->digest_kind == "cab",
                        "cabinet did not use the verified CAB layout");
                save(hash(stream), flat, link);
                require(pesign::analyze_bytes(cab, opts).catalog_evidence.value().verification.overall == "invalid",
                        "CAB accepted a flat subject");
                save(hash(stream), cabinet, tlv(0xa1, Bytes{}));
                require(pesign::analyze_bytes(cab, opts).catalog_evidence.value().verification.overall == "invalid",
                        "CAB accepted a malformed subject link");
            }},
            {"Strict PE selection independently verifies embedded signers and retains the failed native pair", [&] {
                const auto pe = catalog_pe::sample();
                const auto digest = image_hash(pe);
                const auto weak = image_hash(pe, false, EVP_sha1());
                const Bytes plain{0x30,9,3,1,0,0xa0,4,0xa2,2,0x80,0};
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                opts.windows_signature_source = true;
                pesign::detail::AnalysisContext policy(opts);
                policy.catalog_member_sha256 = digest;
                policy.catalog_member_sha1 = weak;
                const auto sign = [&](const Bytes& content) {
                    auto message = signed_data(content);
                    signer(message.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content));
                    ssl_check(PKCS7_add_certificate(message.get(), fixtures.intermediate.get()) == 1, "issuer");
                    return message;
                };
                const auto nested = [&](const Bytes& data, bool broken = false) {
                    auto outer = sign(indirect_data(digest));
                    auto child = sign(data);
                    attach_timestamp(child.get(), fixtures);
                    auto* parent = sk_PKCS7_SIGNER_INFO_value(outer->d.sign->signer_info, 0);
                    unsigned_attribute(parent, "1.3.6.1.4.1.311.2.4.1", der(child.get(), i2d_PKCS7));
                    if (broken) parent->enc_digest->data[0] ^= 1;
                    return attach(pe, outer.get());
                };
                const auto bytes = nested(catalog_pe::spc(digest, plain));
                const auto dir = fixtures.directory / "embedded-source";
                std::filesystem::create_directories(dir);
                const auto catalog_for = [&](bool legacy, bool failed) {
                    const auto fields = legacy ?
                        catalog_pe::attr(spc_oid, indirect_data(weak, NID_sha1)) :
                        catalog_pe::indirect(digest, catalog_pe::plain());
                    const auto tag = legacy ? utf16(pesign::detail::hex_bytes(weak) + '\0') : digest;
                    auto ctl = signed_catalog(fixtures, microsoft_ctl({tag}, !legacy, fields));
                    attach_timing(ctl.get(), fixtures, failed ? TimingCase::shifted_legacy : TimingCase::valid);
                    write(dir / "observed.cat", der(ctl.get(), i2d_PKCS7));
                    auto directory = opts;
                    directory.windows_signature_source = false;
                    directory.discover_catalog_evidence = true;
                    directory.catalog_directories = {dir};
                    auto actual = pesign::analyze_bytes(bytes, directory);
                    require(!actual.strict_signature_selection && !actual.catalog_discovery->strict_selection,
                            "inferred native selection from directory discovery");
                    auto d = *actual.catalog_discovery;
                    // Only the database ranks and native provider observation are simulated.
                    d.source = "windows";
                    auto& c = d.candidates.at(0);
                    if (legacy) c.windows_sha1_rank = 1;
                    else c.windows_sha256_rank = 1;
                    const auto& observed = c.signatures.at(0).signers.at(0);
                    auto& source = d.windows_source.emplace();
                    source.kind = "catalog";
                    source.signer_sha256 = observed.certificate_sha256;
                    source.signature_value_sha256 = observed.signature_value_sha256;
                    source.observed_member_tag = pesign::detail::hex_bytes(legacy ? weak : digest);
                    pesign::detail::match_windows_source(source, d);
                    return d;
                };
                const auto choose = [&](pesign::Analysis& a) {
                    auto& d = *a.catalog_discovery;
                    d.strict_selection = pesign::detail::select_strict_catalog(d, policy);
                    a.strict_signature_selection = pesign::detail::select_strict_signature(a, policy);
                    return *a.strict_signature_selection;
                };
                auto a = pesign::analyze_bytes(bytes, opts);
                a.catalog_discovery = catalog_for(false, true);
                auto picked = choose(a);
                const auto& d = *a.catalog_discovery;
                require(picked.source == "embedded" && picked.signature_index == 1 && picked.signer_index == 0 &&
                        !picked.candidate_index && picked.reason == "same_certificate" &&
                        d.strict_selection->status == "no_alternative" && d.windows_source->matching_candidates ==
                        std::vector<std::size_t>{0} && d.candidates[0].verification.timestamp == "invalid" &&
                        !d.candidates[0].issues.empty() && a.verification.timestamp == "absent" &&
                        a.signatures.at(1).pe_image_check == "plain" && a.verification.overall == "valid" &&
                        pesign::to_json(a).find("\"signatureIndex\":1,\"signerIndex\":0") != std::string::npos &&
                        pesign::to_text(a).find("strictSignatureSelection: ") != std::string::npos,
                        "lost the native failure or selected a different SignerInfo");
                const auto reject = [&](auto mutate) {
                    auto trial = a;
                    auto& sig = trial.signatures.at(1);
                    mutate(trial, sig, sig.signers.at(0));
                    const auto r = choose(trial);
                    require(r.source == "none" && !r.candidate_index && !r.signature_index && !r.signer_index,
                            "ineligible embedded evidence selected");
                };
                reject([](auto& t, auto&, auto&) { t.catalog_discovery->status = "partial"; });
                reject([](auto& t, auto&, auto&) { t.catalog_discovery->windows_source->status = "ambiguous"; });
                reject([](auto& t, auto&, auto&) { t.catalog_discovery->candidates[0].issues.emplace_back(); });
                reject([](auto& t, auto&, auto&) { t.issues.emplace_back(); });
                reject([](auto& t, auto&, auto&) { t.authentihash_sha256[0] ^= 1; });
                reject([](auto&, auto& s, auto&) { s.parent_signer = 2; });
                reject([](auto&, auto& s, auto&) { s.embedded_digest[0] ^= 1; });
                reject([](auto&, auto& s, auto&) { s.digest_algorithm.oid = "1.3.14.3.2.26"; });
                reject([](auto&, auto&, auto& l) { l.digest_algorithm.oid = "1.3.14.3.2.26"; });
                reject([](auto&, auto&, auto& l) { l.timestamps[0].type = "pkcs9"; });
                reject([](auto&, auto&, auto& l) { l.timestamps[0].digest_algorithm.oid = "1.3.14.3.2.26"; });
                reject([](auto&, auto&, auto& l) { l.verification.cms_signature = "invalid"; });
                reject([](auto&, auto&, auto& l) { l.verification.content_digest = "invalid"; });
                reject([](auto&, auto&, auto& l) { l.verification.certificate_chain = "untrusted"; });
                reject([](auto&, auto&, auto& l) { l.verification.timestamp = "absent"; });
                reject([](auto&, auto&, auto& l) { l.verification.revocation = "unknown"; });
                reject([](auto&, auto&, auto& l) { l.verification.revocation = "revoked"; });
                reject([](auto&, auto&, auto& l) { l.verification.chain.back().sha256_thumbprint[0] ^= 1; });
                reject([](auto&, auto&, auto& l) { l.subject_der_sha256[0] ^= 1; });
                reject([](auto& t, auto&, auto& l) {
                    l.signature_value_sha256 = t.catalog_discovery->windows_source->signature_value_sha256;
                });
                reject([](auto& t, auto& s, auto&) { t.signatures.push_back(s); });
                policy.strict_timestamps = false;
                reject([](auto&, auto&, auto&) {});
                policy.strict_timestamps = true;
                auto regular = opts;
                regular.strict_timestamps = false;
                const auto ordinary = pesign::analyze_bytes(bytes, regular);
                require(!ordinary.strict_signature_selection && ordinary.signatures.at(1).pe_image_check.empty() &&
                        pesign::to_json(ordinary).find("strictSignatureSelection") == std::string::npos,
                        "regular mode claimed a strict selection");

                const auto check_image = [&](const Bytes& data, const char* check, const char* expected) {
                    auto trial = pesign::analyze_bytes(nested(data), opts);
                    trial.catalog_discovery = d;
                    require(trial.verification.overall == "valid" && trial.signatures.at(1).pe_image_check == check &&
                            choose(trial).source == expected, "embedded image profile or digest gate");
                };
                auto table = catalog_pe::pages(pe);
                const auto paged = [&](const Bytes& value) {
                    return catalog_pe::spc(digest, catalog_pe::paged(value, "1.3.6.1.4.1.311.2.3.2", {0}));
                };
                check_image(paged(table), "verified_pages", "embedded");
                table.back() ^= 1;
                check_image(paged(table), "page_mismatch", "none");
                table.pop_back();
                check_image(paged(table), "unsupported", "none");
                check_image(catalog_pe::spc(digest, catalog_pe::plain()), "unsupported", "none");
                check_image(indirect_data(weak, NID_sha1), "", "none");
                auto broken = pesign::analyze_bytes(nested(catalog_pe::spc(digest, plain), true), opts);
                broken.catalog_discovery = d;
                require(broken.signatures.at(1).verification.overall == "valid" &&
                        broken.verification.overall == "invalid" && choose(broken).source == "none",
                        "valid child masked a broken parent");
                auto single = sign(catalog_pe::spc(digest, plain));
                attach_timestamp(single.get(), fixtures);
                auto top = pesign::analyze_bytes(attach(pe, single.get()), opts);
                top.catalog_discovery = d;
                require(choose(top).signature_index == 0 &&
                        pesign::to_json(top).find("\"signatureIndex\":0,\"signerIndex\":0") != std::string::npos,
                        "zero based embedded reference omitted");
                // A different, verified catalog still has priority over a valid embedded signer.
                auto alternative = signed_catalog(fixtures, microsoft_ctl({digest, Bytes(32, 8)}, true,
                    catalog_pe::indirect(digest, catalog_pe::plain())));
                attach_timing(alternative.get(), fixtures, TimingCase::valid);
                auto explicit_pair = options(fixtures);
                explicit_pair.strict_timestamps = true;
                explicit_pair.catalog_evidence = fixtures.directory / "embedded-alternative.cat";
                write(explicit_pair.catalog_evidence, der(alternative.get(), i2d_PKCS7));
                auto other = pesign::analyze_bytes(bytes, explicit_pair).catalog_evidence.value();
                other.windows_sha256_rank = 2;
                top.catalog_discovery->candidates.push_back(other);
                require(choose(top).source == "alternative_catalog" && top.strict_signature_selection->candidate_index == 1 &&
                        !top.strict_signature_selection->signature_index, "embedded displaced eligible alternative");
                top.catalog_discovery = d;
                auto& leaf = top.signatures[0].signers[0];
                leaf.certificate_sha256 = leaf.verification.chain.front().sha256_thumbprint = std::string(64, '1');
                require(choose(top).reason == "same_subject_and_chain_end", "renewed certificate mislabeled");
                a.catalog_discovery = catalog_for(true, false);
                require(choose(a).source == "embedded" && d.strict_selection->status == "ineligible" &&
                        d.candidates[0].verification.overall == "invalid" &&
                        d.candidates[0].issues.at(0).code == "catalog_member_legacy_sha1_only",
                        "legacy tag supplied trust or lost its diagnostic");
                reject([](auto& t, auto&, auto&) { t.catalog_discovery->windows_source->observed_member_tag.clear(); });
                top.catalog_discovery = d;
                require(choose(top).source == "none", "legacy binding allowed a different leaf");
                a.catalog_discovery = catalog_for(false, false);
                require(choose(a).source == "windows_catalog" && a.strict_signature_selection->candidate_index == 0 &&
                        !a.strict_signature_selection->signature_index, "embedded displaced verified Windows pair");
            }},
            {"MUI resource metadata never transfers a module's catalog trust", [&] {
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                opts.windows_signature_source = true;
                const auto pe = catalog_pe::sample();
                auto module = pe;
                module.back() ^= 1;
                const auto own_hash = image_hash(pe);
                const auto module_hash = image_hash(module);
                const auto content = indirect_data(image_hash(pe, false, EVP_sha1()), NID_sha1);
                auto p7 = signed_data(content);
                signer(p7.get(), fixtures.code.get(), fixtures.signer_key.get(), content_bytes(content),
                       spc_oid, "260102030405Z", EVP_sha1());
                ssl_check(PKCS7_add_certificate(p7.get(), fixtures.intermediate.get()) == 1, "issuer");
                attach_counter(p7.get(), fixtures, false, nullptr, nullptr, nullptr, false, EVP_sha1());
                const auto bytes = attach(pe, p7.get());
                auto a = pesign::analyze_bytes(bytes, opts);
                a.file = "zh-CN/component.dll.mui";
                const auto& leaf = a.signatures.at(0).signers.at(0);
                require(a.verification.overall == "valid" && leaf.verification.timestamp == "valid" &&
                        leaf.timestamps.at(0).type == "pkcs9" && leaf.digest_algorithm.oid == "1.3.14.3.2.26",
                        "legacy resource fixture should pass primary verification");
                const auto catalog_path = fixtures.directory / "resource-pair.cat";
                const auto save = [&](const Bytes& digest, TimingCase timing) {
                    auto ctl = signed_catalog(fixtures, microsoft_ctl({digest}, true,
                        catalog_pe::indirect(digest, catalog_pe::plain())));
                    attach_timing(ctl.get(), fixtures, timing);
                    write(catalog_path, der(ctl.get(), i2d_PKCS7));
                };
                auto explicit_pair = options(fixtures);
                explicit_pair.strict_timestamps = true;
                explicit_pair.catalog_evidence = catalog_path;
                const auto pair = [&](const Bytes& input) {
                    auto c = pesign::analyze_bytes(input, explicit_pair).catalog_evidence.value();
                    c.windows_sha256_rank = 1;
                    return c;
                };
                save(module_hash, TimingCase::valid);
                const auto trusted_module = pair(module);
                const auto wrong_member = pair(bytes);
                require(trusted_module.verification.overall == "valid" &&
                        wrong_member.catalog_verification == "valid" && wrong_member.verification.overall == "invalid" &&
                        wrong_member.signatures.at(0).catalog_membership->status == "missing",
                        "resource incorrectly inherited membership in the module catalog");
                save(own_hash, TimingCase::shifted_legacy);
                const auto failed = pair(bytes);
                require(failed.verification.timestamp == "invalid" && !failed.issues.empty(),
                        "resource timestamp failure missing");

                pesign::detail::AnalysisContext policy(opts);
                policy.catalog_member_sha256 = own_hash;
                auto& d = a.catalog_discovery.emplace();
                d.source = "windows";
                d.status = "complete";
                auto& source = d.windows_source.emplace();
                source.kind = "catalog";
                source.mui_resource = pesign::WindowsMuiResource{"language_specific", "zh-CN",
                    std::string(32, 'A'), std::string(32, 'B')};
                const auto select = [&] {
                    const auto& s = d.candidates.at(0).signatures.at(0).signers.at(0);
                    source.signer_sha256 = s.certificate_sha256;
                    source.signature_value_sha256 = s.signature_value_sha256;
                    pesign::detail::match_windows_source(source, d);
                    d.strict_selection = pesign::detail::select_strict_catalog(d, policy);
                    a.strict_signature_selection = pesign::detail::select_strict_signature(a, policy);
                    return a.strict_signature_selection->source;
                };
                // Simulate an otherwise trusted pair from another analysis, even
                // with the same signer, path, language and resource checksums.
                d.candidates = {trusted_module};
                require(select() == "none" && d.strict_selection->reason == "different_catalog_member",
                        "verified module pair was reused as native resource evidence");
                d.candidates = {failed, trusted_module};
                require(select() == "none" && d.strict_selection->status == "no_alternative" &&
                        a.strict_signature_selection->reason == "sha256_embedded_required" &&
                        d.candidates[0].verification.timestamp == "invalid" && a.verification.overall == "valid" &&
                        source.matching_candidates == std::vector<std::size_t>{0},
                        "legacy embedded or unrelated catalog displaced failed resource evidence");
                const auto json = pesign::to_json(a);
                require(json.find("\"muiResource\":{\"type\":\"language_specific\",\"language\":\"zh-CN\"") !=
                        std::string::npos && json.find("\"serviceChecksum\":\"" + std::string(32, 'B') + "\"") !=
                        std::string::npos && pesign::to_text(a).find("\"muiResource\"") != std::string::npos,
                        "missing resource metadata");
                source.mui_resource.reset();
                require(select() == "none" && pesign::to_json(a).find("muiResource") == std::string::npos,
                        "missing resource metadata changed verification");
                save(own_hash, TimingCase::valid);
                d.candidates = {pair(bytes)};
                require(select() == "windows_catalog" && a.strict_signature_selection->candidate_index == 0,
                        "valid resource-specific SHA-256 catalog was ignored");
            }},
            {"Native source correlation preserves invalid timestamps and duplicate catalog paths", [&] {
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                opts.discover_catalog_evidence = true;
                const auto dir = fixtures.directory / "source";
                std::filesystem::create_directories(dir);
                opts.catalog_directories = {dir};
                const auto digest = image_hash(image());
                const auto fields = catalog_pe::indirect(digest, catalog_pe::plain());
                auto alternate = signed_catalog(fixtures, microsoft_ctl({digest}, true, fields));
                auto observed = signed_catalog(fixtures, microsoft_ctl({digest, Bytes(32, 7)}, true, fields));
                attach_timing(alternate.get(), fixtures, TimingCase::valid);
                attach_timing(observed.get(), fixtures, TimingCase::shifted_legacy);
                write(dir / "a.cat", der(alternate.get(), i2d_PKCS7));
                const auto catalog = der(observed.get(), i2d_PKCS7);
                write(dir / "b.cat", catalog);
                auto result = pesign::analyze_bytes(image(), opts);
                auto& d = result.catalog_discovery.value();
                const auto& s = d.candidates.at(1).signatures.at(0).signers.at(0);
                require(d.candidates.at(0).verification.overall == "valid" &&
                        s.certificate_sha256 == d.candidates[0].signatures[0].signers[0].certificate_sha256 &&
                        d.candidates[1].verification.timestamp == "invalid" &&
                        d.candidates[1].catalog_size == catalog.size() &&
                        d.candidates[1].catalog_sha256 == pesign::detail::hex_bytes(hash(catalog)) &&
                        s.signature_value_sha256 == pesign::detail::hex_bytes(hash(signature_bytes(
                            sk_PKCS7_SIGNER_INFO_value(observed->d.sign->signer_info, 0)))),
                        "catalog identity or strict failure lost");
                auto& source = d.windows_source.emplace();
                const Bytes tag_digest(20, 0xab);
                const std::wstring tag = L"abababababababababababababababababababab";
                source.observed_member_tag = pesign::detail::observed_catalog_tag(
                    tag.c_str(), tag_digest.data(), tag_digest.size());
                require(source.observed_member_tag == pesign::detail::hex_bytes(tag_digest),
                        "native SHA-1 tag was not normalized");
                const Bytes strong(32,0xcd);
                const auto strong_tag = pesign::detail::hex_bytes(strong);
                require(pesign::detail::observed_catalog_tag(std::wstring(strong_tag.begin(),strong_tag.end()).c_str(),
                        strong.data(),strong.size()) == strong_tag, "native SHA-256 tag lost");
                for (const auto& bad : {tag.substr(1), tag + L"0", L"00" + tag.substr(2), L"xy" + tag.substr(2)})
                    require(pesign::detail::observed_catalog_tag(bad.c_str(),tag_digest.data(),20).empty(),
                            "unconfirmed member tag exported");
                require(pesign::detail::observed_catalog_tag(nullptr,tag_digest.data(),20).empty() &&
                        pesign::detail::observed_catalog_tag(tag.c_str(),nullptr,20).empty() &&
                        pesign::detail::observed_catalog_tag(tag.c_str(),tag_digest.data(),19).empty(),
                        "unsupported member tag exported");
                source.kind = "catalog";
                source.signer_sha256 = s.certificate_sha256;
                source.signature_value_sha256 = s.signature_value_sha256;
                const auto check = [&](const char* state, std::vector<std::size_t> matches) {
                    pesign::detail::match_windows_source(source, d);
                    require(source.status == state && source.matching_candidates == matches &&
                            result.status == "unsigned" && d.candidates[1].verification.overall == "invalid" &&
                            d.candidates[0].verification.overall == "valid", "native source changed independent trust");
                };
                check("unique", {1});
                require(!d.strict_selection, "directory discovery inferred a Windows selection");
                // Simulate only Windows provenance. Both CTLs, timestamps,
                // chains and PE bindings above went through the real verifier.
                pesign::detail::AnalysisContext policy(opts);
                policy.catalog_member_sha256 = digest;
                d.source = "windows";
                d.candidates[0].windows_sha256_rank = 2;
                d.candidates[1].windows_sha256_rank = 1;
                const auto choose = [&] { return pesign::detail::select_strict_catalog(d, policy); };
                d.strict_selection = choose();
                const auto& picked = *d.strict_selection;
                require(picked.status == "alternative" && picked.candidate_index == 0 &&
                        picked.reason == "same_certificate" && picked.eligible_candidates == std::vector<std::size_t>{0} &&
                        source.matching_candidates == std::vector<std::size_t>{1} &&
                        d.candidates[1].verification.timestamp == "invalid" && result.status == "unsigned" &&
                        pesign::to_json(result).find("\"strictSelection\":{\"status\":\"alternative\"") != std::string::npos &&
                        pesign::to_json(result).find("\"candidateIndex\":0") != std::string::npos &&
                        pesign::to_text(result).find("strictSelection: ") != std::string::npos,
                        "alternative missing or original observation overwritten");
                d.strict_selection.reset();
                const auto reject = [&](auto mutate, std::size_t target = 0) {
                    auto trial = d;
                    auto& c = trial.candidates[target];
                    mutate(c, c.signatures.front().signers.front());
                    const auto choice = pesign::detail::select_strict_catalog(trial, policy);
                    require(!choice.candidate_index && choice.eligible_candidates.empty(),
                            "rejected or unrelated evidence was selected");
                };
                reject([](auto& c, auto&) { c.catalog_verification = "invalid"; });
                reject([](auto& c, auto&) { c.verification.overall = "indeterminate"; });
                reject([](auto& c, auto&) { c.member_sha256[0] ^= 1; });
                reject([](auto& c, auto&) { c.windows_sha256_rank = 0; });
                reject([](auto& c, auto&) { c.legacy_member_sha1 = std::string(40, 'F'); });
                reject([](auto& c, auto&) { c.signatures[0].catalog_membership->status = "legacy_sha1_only"; }, 1);
                reject([](auto& c, auto&) { c.signatures[0].catalog_membership->matching_indirect_data = 0; });
                reject([](auto& c, auto&) { c.signatures[0].catalog_membership->identifiers = 2; });
                reject([](auto& c, auto&) { c.signatures[0].catalog_membership->pe_image_check = "page_mismatch"; });
                reject([](auto& c, auto&) { c.signatures[0].catalog_membership->pe_image_check = "unsupported"; }, 1);
                reject([](auto& c, auto&) { c.signatures[0].parent_signature = 0; });
                reject([](auto& c, auto&) { c.signatures[0].signers.emplace_back(); });
                reject([](auto&, auto& signer) { signer.subject_der_sha256[0] ^= 1; });
                reject([](auto&, auto& signer) { signer.verification.chain.back().sha256_thumbprint[0] ^= 1; });
                reject([](auto&, auto& signer) { signer.verification.revocation = "revoked"; });
                reject([](auto&, auto& signer) { signer.verification.revocation = "unknown"; }, 1);
                reject([](auto&, auto& signer) { signer.verification.timestamp = "absent"; });
                reject([](auto&, auto& signer) { signer.verification.cms_signature = "invalid"; });
                reject([](auto&, auto& signer) { signer.verification.timing_certificates.clear(); }, 1);
                reject([](auto&, auto& signer) { signer.verification.timing_certificates.front().tsa_chain_accepted = false; }, 1);
                reject([](auto&, auto& signer) { signer.verification.certificate_chain = "untrusted"; }, 1);
                reject([&](auto&, auto& signer) { signer.signature_value_sha256 = source.signature_value_sha256; });
                policy.revocation = pesign::RevocationMode::cache;
                require(!choose().candidate_index, "unchecked revocation ignored");
                policy.revocation = pesign::RevocationMode::none;
                policy.strict_timestamps = false;
                require(!choose().candidate_index, "compatibility verification used as strict evidence");
                policy.strict_timestamps = true;
                auto renewed = d.candidates[0];
                auto& renewed_signer = renewed.signatures[0].signers[0];
                renewed_signer.certificate_sha256 = std::string(64, 'A');
                renewed_signer.verification.chain.front().sha256_thumbprint = renewed_signer.certificate_sha256;
                renewed.catalog_sha256 = std::string(64, '0');
                renewed.file = "renewed.cat";
                d.candidates.push_back(renewed);
                require(choose().eligible_candidates == std::vector<std::size_t>({0, 2}),
                        "certificate continuity must precede content ordering");
                std::swap(d.candidates[0], d.candidates[2]);
                require(choose().candidate_index == 2, "candidate enumeration order changed choice");
                d.candidates[2].verification.overall = "invalid";
                require(choose().candidate_index == 0 && choose().reason == "same_subject_and_chain_end",
                        "renewal lost or mislabeled as same certificate");
                d.candidates[2].verification.overall = "valid";
                std::swap(d.candidates[0], d.candidates[2]);
                d.candidates.pop_back();
                const auto original_source = source;
                source.signature_value_sha256 = d.candidates[0].signatures[0].signers[0].signature_value_sha256;
                pesign::detail::match_windows_source(source, d);
                require(choose().status == "windows" && choose().candidate_index == 0, "valid native pair displaced");
                source = original_source;
                require(pesign::to_json(result).find("\"matchingCandidates\":[1]") != std::string::npos &&
                        pesign::to_json(result).find("\"observedMemberTag\":\"" + source.observed_member_tag + "\"")
                            != std::string::npos &&
                        pesign::to_text(result).find("windowsSource: ") != std::string::npos, "source evidence missing");
                auto copy = d.candidates[1];
                copy.file = "duplicate.cat";
                d.candidates.push_back(copy);
                check("identical_copies", {1, 2});
                require(choose().candidate_index == 0, "identical native copies prevented independent choice");
                d.candidates[2].catalog_sha256 = std::string(64, '0');
                check("ambiguous", {1, 2});
                require(!choose().candidate_index, "ambiguous native source permitted an alternative");
                d.candidates[2].signatures[0].signers[0].verification.cms_signature = "invalid";
                check("unique", {1});
                d.status = "partial";
                check("incomplete", {1});
                require(!choose().candidate_index, "partial discovery permitted an alternative");
                d.status = "complete";
                source.signer_sha256 = std::string(64, '0');
                check("unmatched", {});
                require(!choose().candidate_index, "unmatched native source permitted an alternative");
                source.signer_sha256 = copy.signatures[0].signers[0].certificate_sha256;
                source.signature_value_sha256 = std::string(64, '0');
                check("unmatched", {});
                source.signature_value_sha256 = copy.signatures[0].signers[0].signature_value_sha256;
                d.candidates[1].signatures[0].parent_signature = 0;
                check("unmatched", {});
            }},
            {"Duplicate PE entries distinguish names from image data without granting trust", [&] {
                auto opts = options(fixtures);
                opts.catalog_evidence = fixtures.directory / "hints.cat";
                const auto digest = image_hash(image());
                const auto attr = tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.4"), tlv(0x31, indirect_data(digest))));
                const auto named = [](const std::string& key, const Bytes& value, unsigned char flag = 1) {
                    Bytes bmp;
                    for (const unsigned char unit : key) bmp.insert(bmp.end(), {0, unit});
                    const auto field = tlv(0x30, join({tlv(0x1e, bmp), tlv(2, {0x10,1,0,flag}), tlv(4, value)}));
                    return tlv(0x30, concat(oid("1.3.6.1.4.1.311.12.2.1"), tlv(0x31, field)));
                };
                const auto hint = [&](const Bytes& path) { return named("Hint", path); };
                const auto a = hint({'a',0,0,0});
                const auto b = hint({'b',0,'c',0,0,0});
                const auto file_a = named("File", {'a',0,0,0});
                const auto file_b = named("File", {'b',0,'c',0,0,0});
                const auto os = named("OSAttr", {'2',0,':',0,'1',0,'0',0,0,0});
                const auto entry = [&](const Bytes& metadata) {
                    return microsoft_ctl_entry(digest, concat(attr, metadata));
                };
                const auto driver = [&](const Bytes& file) {
                    return microsoft_ctl_entry(digest, join({os, file, attr}));
                };
                const auto check = [&](const Bytes& entries, const std::string& status, std::size_t count = 2) {
                    auto cat = signed_catalog(fixtures, microsoft_ctl_entries(entries, true));
                    write(opts.catalog_evidence, der(cat.get(), i2d_PKCS7));
                    const auto result = pesign::analyze_bytes(image(), opts);
                    const auto& evidence = result.catalog_evidence.value();
                    const auto& member = evidence.signatures.at(0).catalog_membership.value();
                    require(result.status == "unsigned" && evidence.catalog_verification == "valid" &&
                            evidence.verification.content_digest == "error" && evidence.verification.overall == "invalid" &&
                            member.status == status && member.identifiers == count && member.matching_indirect_data == count &&
                            evidence.issues.at(0).code == "catalog_member_" + status &&
                            pesign::to_json(result).find("catalog_member_" + status) != std::string::npos,
                            "duplicate PE classification: " + status);
                };
                for (bool strict : {false, true}) {
                    opts.strict_timestamps = strict;
                    check(join({entry(a), entry(b)}), "duplicate_hint_only");
                    check(join({entry(b), entry(a), entry(b)}), "duplicate_hint_only", 3);
                    check(join({entry(a), entry(a)}), "duplicate_identical");
                    check(join({driver(file_a), driver(file_b)}), "duplicate_file_only");
                    check(join({driver(file_b), driver(file_a), driver(file_b), driver(file_a)}), "duplicate_file_only", 4);
                    check(join({entry(file_a), entry(file_b)}), "duplicate_file_only");
                    check(join({driver(file_a), driver(file_a)}), "duplicate_identical");
                }
                for (const auto& other : {hint({'b',0}), hint({'b',0,0}), hint({0,0,'b',0,0,0}),
                         hint({0,0xd8,0,0}), hint({0,0xdc,0,0}), named("HinT", {'b',0,0,0}),
                         named("Hint", {'b',0,0,0}, 2), concat(a,b), Bytes{}, file_a})
                    check(join({entry(a), entry(other)}), "duplicate_conflicting");
                for (const auto& other : {named("File", {'b',0}), named("File", {'b',0,0,0}, 2),
                         named("file", {'b',0,0,0}), concat(file_a,file_b), concat(os,file_b), concat(a,file_b)})
                    check(join({driver(file_a), driver(other)}), "duplicate_conflicting");
                const auto os2 = named("OSAttr", {'2',0,':',0,'1',0,'1',0,0,0});
                const auto other_os = microsoft_ctl_entry(digest, join({os2, file_b, attr}));
                check(join({driver(file_a), driver(file_b), other_os}), "duplicate_conflicting", 3);
                check(join({driver(concat(a, file_a)), driver(concat(a, file_b))}), "duplicate_conflicting");
                check(join({driver(concat(os, file_a)), driver(concat(os, file_b))}), "duplicate_conflicting");
                const auto extra = tlv(0x30, concat(oid("1.2.3.4"), tlv(0x31, tlv(4, {1}))));
                check(join({entry(a), entry(b), entry(concat(b, extra))}), "duplicate_conflicting", 3);
                check(join({entry(a), entry(concat(extra, b))}), "duplicate_conflicting");
                check(join({entry(concat(a, b)), entry(concat(b, b))}), "duplicate_conflicting");
                // The SHA-256 digest alone cannot prove that the complete PE subject is identical.
                const auto changed = indirect_data(digest, NID_sha256, "1.3.6.1.4.1.311.2.1.15", {7, 0x80});
                const auto alternate = tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.4"), tlv(0x31, changed)));
                const auto changed_image = microsoft_ctl_entry(digest, concat(alternate, b));
                check(join({entry(a), changed_image}), "duplicate_pe_metadata");
                check(join({changed_image, entry(b)}), "duplicate_pe_metadata");
                check(join({driver(file_a), driver(file_b), changed_image}), "duplicate_pe_metadata", 3);
            }},
            {"PE page tables bind the header, raw section pages and the terminal offset", [&] {
                for (bool plus : {false, true}) {
                    auto pe = catalog_pe::sample(plus);
                    const auto expected = catalog_pe::pages(pe, plus);
                    require(pesign::detail::compute_pe_page_hashes(pe) == expected, "wrong PE page table");
                    put32(pe, 0x98 + 64, 9);
                    require(pesign::detail::compute_pe_page_hashes(pe) == expected, "checksum included in page hash");
                    pe[0x50] ^= 1;
                    require(pesign::detail::compute_pe_page_hashes(pe) != expected, "header modification missed");
                    pe[0x50] ^= 1;
                    pe.back() ^= 1;
                    require(pesign::detail::compute_pe_page_hashes(pe) != expected, "partial page modification missed");
                }
                auto pe = catalog_pe::sample();
                pe.resize(0x1400, 0x55);
                put32(pe, 0x98 + 224 + 16, 0x1200);
                auto table = pesign::detail::compute_pe_page_hashes(pe);
                const auto full = hash(Bytes(pe.begin() + 512, pe.begin() + 4608), EVP_sha256());
                const auto tail = hash(concat(Bytes(512, 0x55), Bytes(3584)), EVP_sha256());
                require(table.size() == 144 && table[73] == 0x12 && table[109] == 0x14 &&
                        std::equal(full.begin(), full.end(), table.begin() + 40) &&
                        std::equal(tail.begin(), tail.end(), table.begin() + 76), "incorrect full or partial page");
                for (const auto& invalid : {image(), Bytes(64), Bytes{}}) {
                    bool rejected = false;
                    try { (void)pesign::detail::compute_pe_page_hashes(invalid); }
                    catch (const pesign::ParseError&) { rejected = true; }
                    require(rejected, "unsupported page hash layout accepted");
                }
            }},
            {"Every duplicate must independently bind the PE and all declared page hashes", [&] {
                using namespace catalog_pe;
                const auto pe = sample();
                const auto digest = image_hash(pe);
                const auto table = pages(pe);
                const auto simple = indirect(digest, plain());
                const auto with_pages = indirect(digest, paged(table));
                const auto entry = [&](std::vector<Bytes> fields) {
                    return microsoft_ctl_entry(digest, attributes(std::move(fields)));
                };
                const auto a = entry({info(), simple});
                const auto b = entry({info(), with_pages});
                const auto dir = fixtures.directory / "duplicate-policy";
                std::filesystem::create_directories(dir);
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                opts.catalog_evidence = dir / "all.cat";
                const auto analyze = [&](PKCS7* cat) {
                    write(opts.catalog_evidence, der(cat, i2d_PKCS7));
                    const auto r = pesign::analyze_bytes(pe, opts);
                    require(r.status == "unsigned" && r.catalog_evidence.has_value(), "catalog changed primary status");
                    return *r.catalog_evidence;
                };
                const auto sign = [&](const Bytes& entries) {
                    return signed_catalog(fixtures, microsoft_ctl_entries(entries, true));
                };
                const auto image_check = [&](const Bytes& record) {
                    const auto e = analyze(sign(record).get());
                    return e.signatures.at(0).catalog_membership.value().pe_image_check;
                };
                auto changed_table = table;
                changed_table.at(4) ^= 1;
                require(image_check(a) == "plain" && image_check(b) == "verified_pages" &&
                        image_check(entry({info(), indirect(digest, paged(changed_table))})) == "page_mismatch" &&
                        image_check(entry({info(), indirect(digest, paged(Bytes{1}))})) == "unsupported",
                        "strict selection cannot distinguish missing, corrupt and verified PE page hashes");
                const auto unique = analyze(sign(join({a,a})).get());
                require(unique.verification.overall == "invalid" &&
                        !unique.signatures[0].catalog_membership->duplicate_check, "default uniqueness rule changed");
                opts.verify_duplicate_members = true;
                const auto check = [&](const Bytes& entries, bool pass) {
                    const auto e = analyze(sign(entries).get());
                    const auto& m = e.signatures.at(0).catalog_membership.value();
                    require(e.catalog_verification == "valid" && e.verification.overall == (pass ? "valid" : "invalid") &&
                            e.verification.content_digest == (pass ? "valid" : "error") &&
                            (m.status == "verified_duplicates") == pass && m.duplicate_check.has_value(),
                            "unexpected duplicate verdict: " + m.status);
                    return *m.duplicate_check;
                };
                check(join({a,a}), true);
                const auto both = check(join({b,b}), true);
                require(both.page_hash_entries == 2 && both.verified_page_hash_entries == 2, "identical claims not checked");
                const auto mixed = check(join({a,b,a}), true);
                require(mixed.supported_images == 3 && mixed.page_hash_entries == 1 &&
                        mixed.verified_page_hash_entries == 1, "lost page claim in mixed records");
                const auto hint = [&](const char* value) { return entry({info(), simple, named("Hint",value)}); };
                check(join({hint("one"),hint("two")}), true);
                const auto driver = [&](const char* file, const char* os) {
                    return entry({info(), simple, named("File",file), named("OSAttr",os)});
                };
                check(join({driver("a","2:10.0"),driver("b","2:10.0")}), true);
                require(!check(join({driver("a","2:10.0"),driver("b","2:11.0")}), false).consistent_metadata,
                        "changed OS constraint ignored");
                const auto trusted = entry({info(),with_pages,named("PETrusted","1"),named("Hint","other")});
                const auto policy = check(join({trusted,hint("one")}), false);
                require(!policy.consistent_metadata && policy.verified_page_hash_entries == 1,
                        "valid page hashes masked policy metadata");
                const auto unknown = entry({info(),simple,attr("1.2.3.4",tlv(4,{1}))});
                check(join({unknown,unknown}), false);
                auto wrong_class = paged(table);
                const auto cls = std::find(wrong_class.begin(), wrong_class.end(), 0xa6);
                require(cls != wrong_class.end(), "missing page moniker fixture");
                *cls ^= 1;
                auto wrong_flags = plain();
                wrong_flags[5] ^= 0x20;
                auto wrong_info = info();
                wrong_info[wrong_info.size() - 2] = 0x81;
                for (const auto& invalid : {entry({simple}), entry({info(),info(),simple}),
                     entry({wrong_info,simple}), entry({info(),indirect(digest,wrong_class)}),
                     entry({info(),indirect(digest,wrong_flags)}),
                     entry({info(),simple,simple}), entry({info(),indirect(Bytes(32),plain())}),
                     entry({info(),indirect(digest,plain(),"1.2.3.4")}),
                     entry({info(),indirect(digest,paged(table,"1.3.6.1.4.1.311.2.3.1"))}),
                     entry({info(),indirect(digest,paged({}))}),
                     entry({info(),indirect(digest,paged(concat(table,{0})))}),
                     entry({info(),indirect(digest,paged(concat(table,Bytes(36))))}),
                     entry({info(),indirect(digest,paged(Bytes(table.begin(),table.end()-36)))}),
                     microsoft_ctl_entry(digest,concat(simple,info()))}) {
                    check(join({a,invalid,b}), false);
                }
                // Mutate offsets, header/section hashes, and the final zero digest.
                for (std::size_t pos : {0u,4u,36u,40u,72u,76u,107u}) {
                    auto bad = table;
                    bad[pos] ^= 1;
                    const auto invalid = entry({info(),indirect(digest,paged(bad))});
                    const auto failure = check(join({invalid,invalid}), false);
                    require(failure.page_hash_entries == 2 && !failure.verified_page_hash_entries,
                            "identical wrong page tables accepted");
                    check(join({b,a,invalid}), false);
                    check(join({invalid,b}), false);
                }
                auto broken = sign(join({a,b}));
                sk_PKCS7_SIGNER_INFO_value(broken->d.sign->signer_info,0)->enc_digest->data[0] ^= 1;
                const auto bad_cms = analyze(broken.get());
                require(bad_cms.catalog_verification == "invalid" && bad_cms.verification.overall == "invalid",
                        "all-member check replaced CMS verification");
                auto timed = sign(join({a,b}));
                attach_timing(timed.get(), fixtures, TimingCase::changed);
                const auto bad_time = analyze(timed.get());
                require(bad_time.verification.timestamp == "invalid" && bad_time.verification.overall == "invalid",
                        "all-member check replaced strict timestamp policy");
                opts.strict_timestamps = false;
                check(join({a,b}), true);
                check(join({a,unknown}), false);
                opts.strict_timestamps = true;
                auto outer = sign(join({a,b}));
                auto inner = sign(join({unknown,unknown}));
                unsigned_attribute(sk_PKCS7_SIGNER_INFO_value(outer->d.sign->signer_info,0),
                                   "1.3.6.1.4.1.311.2.4.1",der(inner.get(),i2d_PKCS7));
                const auto nested = analyze(outer.get());
                require(nested.catalog_verification == "valid" && nested.verification.overall == "invalid" &&
                        nested.issues.at(0).signature_index == 1, "nested duplicate ignored");
                write(opts.catalog_evidence, der(sign(join({a,b})).get(), i2d_PKCS7));
                opts.catalog_evidence.clear();
                opts.discover_catalog_evidence = true;
                opts.catalog_directories = {dir};
                const auto result = pesign::analyze_bytes(pe, opts);
                require(result.catalog_discovery->candidates.at(0).verification.overall == "valid" &&
                        pesign::to_json(result).find("\"verifiedPageHashEntries\":1") != std::string::npos,
                        "independent discovery lost verified evidence");
            }},
            {"PETrusted annotations require a complete ordinary binding and an independently verified page table", [&] {
                using namespace catalog_pe;
                const auto pe = sample(true);
                const auto digest = image_hash(pe, true);
                const auto plain_data = indirect(digest, plain());
                const auto table = pages(pe, true);
                const auto page_data = indirect(digest, paged(table));
                const auto entry = [&](std::vector<Bytes> fields) {
                    return microsoft_ctl_entry(digest, attributes(std::move(fields)));
                };
                const Bytes flags{1,0,1};
                const auto marker = named("PETrusted", "1");
                const auto file = named("File", "test.exe", flags);
                const auto hint1 = named("Hint", "component.one\\test.exe");
                const auto hint2 = named("Hint", "component.two\\test.exe");
                const auto ordinary = entry({info(), plain_data, hint1});
                const auto extra = entry({info(), page_data, marker, file, hint2});
                const auto pair = concat(ordinary, extra);
                const auto trusted = extension("PE","TRUSTED");
                const auto global = join({trusted, extension("PackageName","example"), extension("OSAttr","2:10.0")});
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                opts.catalog_evidence = fixtures.directory / "protected.cat";
                const auto sign = [&](const Bytes& records, const Bytes& attrs) {
                    const auto ext = attrs.empty() ? Bytes{} : tlv(0xa0, tlv(0x30, attrs));
                    return signed_catalog(fixtures, microsoft_ctl_entries(records, true, ext));
                };
                const auto analyze = [&](PKCS7* cat) {
                    write(opts.catalog_evidence, der(cat, i2d_PKCS7));
                    return pesign::analyze_bytes(pe, opts);
                };
                const auto check = [&](const Bytes& entries, const Bytes& extensions, bool pass) {
                    const auto r = analyze(sign(entries, extensions).get());
                    const auto& e = r.catalog_evidence.value();
                    const auto& m = e.signatures.at(0).catalog_membership.value();
                    require(r.status == "unsigned" && e.catalog_verification == "valid" &&
                            e.verification.overall == (pass ? "valid" : "invalid") &&
                            (m.status == "verified_duplicates") == pass &&
                            m.duplicate_check.has_value() == opts.verify_duplicate_members, "PETrusted pair verdict");
                    if (pass) {
                        const auto& d = *m.duplicate_check;
                        require(m.identifiers == 2 && m.matching_indirect_data == 2 && d.consistent_metadata &&
                                d.supported_images == 2 && d.page_hash_entries == 1 && d.verified_page_hash_entries == 1 &&
                                d.kind == "duplicate_pe_metadata" && d.pe_trust_profile == "metadata_only" &&
                                pesign::to_json(r).find("\"peTrustProfile\":\"metadata_only\"") != std::string::npos,
                                "PETrusted scope or binding checks lost");
                    }
                };
                check(pair, global, false);
                opts.verify_duplicate_members = true;
                check(pair, global, true);
                check(concat(extra, ordinary), trusted, true);
                for (const auto& attrs : {Bytes{}, extension("PE","UNTRUSTED"), extension("PE","TRUSTED",{0x10,1,0,1}),
                     concat(global, trusted), concat(global, extension("PE","0")), concat(global, extension("Other","1")),
                     concat(global, extension("OSAttr","2:6.1")), concat(global, {0})})
                    check(pair, attrs, false);
                auto bad_pages = table;
                bad_pages[4] ^= 1;
                for (const auto& invalid : {entry({info(),page_data,marker,hint2}),
                     entry({info(),page_data,file,hint2}), entry({info(),page_data,marker,file}),
                     entry({info(),plain_data,marker,file,hint2}), entry({info(),page_data,marker,file,hint1}),
                     entry({info(),page_data,marker,file,hint2,marker}), entry({info(),page_data,marker,file,hint2,file}),
                     entry({info(),page_data,marker,file,hint2,hint1}), entry({info(),page_data,marker,file,hint2,named("OSAttr","2:6.1")}),
                     entry({info(),indirect(digest,paged(bad_pages)),marker,file,hint2}),
                     entry({info(),indirect(Bytes(32),paged(table)),marker,file,hint2})}) {
                    check(concat(ordinary, invalid), global, false);
                }
                for (const auto& bad : {named("PETrusted","0"), named("PETrusted","01"), named("PETrusted","1",flags),
                     named("PETrusted","1",{0x20,1,0,1}), named("PETrusted","1",{0x10,5,0,1})})
                    check(concat(ordinary, entry({info(),page_data,bad,file,hint2})), global, false);
                for (const auto& bad : {named("File","test.exe"), named("File","test.exe",{0x20,1,0,1}),
                     named("File","test.exe",{0,1,0,1}), named("File","other.exe",flags), named("File","..\\test.exe",flags)})
                    check(concat(ordinary, entry({info(),page_data,marker,bad,hint2})), global, false);
                for (const auto& bad : {named("Hint","dir\\test.exe",flags), named("Hint","dir\\other.exe"),
                     named("Hint","..\\test.exe"), named("Hint","dir\\sub\\test.exe"), named("Hint","test.exe")})
                    check(concat(entry({info(),plain_data,bad}),extra), global, false);
                check(concat(entry({info(),page_data,hint1}), extra), global, false);
                check(concat(entry({info(),page_data,hint1}),entry({info(),plain_data,marker,file,hint2})), global, false);
                check(concat(entry({info(),indirect(Bytes(32),plain()),hint1}),extra), global, false);
                check(concat(extra, extra), global, false);
                check(concat(pair, ordinary), global, false);
                check(concat(ordinary, pair), global, false);
                // Vary only a signed package label, leaving the two bindings and PE marker intact.
                auto encoded = der(sign(pair, global).get(), i2d_PKCS7);
                const auto label = extension("PackageName","example");
                auto pos = std::search(encoded.begin(), encoded.end(), label.begin(), label.end());
                require(pos != encoded.end(), "missing signed extension");
                pos[label.size() - 4] ^= 1;
                write(opts.catalog_evidence, encoded);
                const auto tampered = pesign::analyze_bytes(pe, opts).catalog_evidence.value();
                require(tampered.catalog_verification == "invalid" && tampered.verification.overall == "invalid",
                        "CTL extension change escaped CMS verification");
                auto nested = sign(pair, global);
                auto missing = sign(pair, {});
                unsigned_attribute(sk_PKCS7_SIGNER_INFO_value(nested->d.sign->signer_info,0),
                                   "1.3.6.1.4.1.311.2.4.1", der(missing.get(), i2d_PKCS7));
                const auto rejected = analyze(nested.get()).catalog_evidence.value();
                require(rejected.verification.overall == "invalid" && rejected.issues.at(0).signature_index == 1,
                        "PE extension borrowed across signed CTLs");
                auto broken = sign(pair, global);
                sk_PKCS7_SIGNER_INFO_value(broken->d.sign->signer_info,0)->enc_digest->data[0] ^= 1;
                require(analyze(broken.get()).catalog_evidence->verification.overall == "invalid", "PE bypassed CMS");
                auto timed = sign(pair, global);
                attach_timing(timed.get(), fixtures, TimingCase::changed);
                require(analyze(timed.get()).catalog_evidence->verification.overall == "invalid", "PE bypassed timestamp");
                opts.strict_timestamps = false;
                check(pair, global, true);
                check(pair, {}, false);
            }},
            {"Catalog evidence counts conflicting identifiers and checks every signed CTL", [&] {
                auto opts = options(fixtures);
                opts.catalog_evidence = fixtures.directory / "conflicts.cat";
                opts.strict_timestamps = true;
                const auto digest = image_hash(image());
                const auto attr = tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.4"), tlv(0x31, indirect_data(digest))));
                const auto check = [&](PKCS7* p7) {
                    write(opts.catalog_evidence, der(p7, i2d_PKCS7));
                    const auto result = pesign::analyze_bytes(image(), opts);
                    require(result.status == "unsigned" && result.catalog_evidence.value().verification.overall == "invalid",
                            "failed catalog granted trust");
                    return *result.catalog_evidence;
                };
                auto ctl_bytes = microsoft_ctl({digest, digest, digest, digest}, true, attr);
                require(std::equal(digest.rbegin(), digest.rend(), ctl_bytes.rbegin()), "unexpected indirect digest");
                ctl_bytes.back() ^= 1;
                const auto conflict = check(signed_catalog(fixtures, ctl_bytes).get());
                const auto& m = conflict.signatures.at(0).catalog_membership.value();
                require(conflict.catalog_verification == "valid" && m.identifiers == 4 && m.matching_indirect_data == 3 &&
                        m.status == "duplicate_conflicting" && conflict.issues.at(0).code == "catalog_member_duplicate_conflicting",
                        "conflicting identifier lost or classified as identical");
                auto outer = signed_catalog(fixtures, microsoft_ctl({digest}, true, attr));
                auto inner = signed_catalog(fixtures, microsoft_ctl({digest, digest}, true, attr));
                unsigned_attribute(sk_PKCS7_SIGNER_INFO_value(outer->d.sign->signer_info, 0),
                                   "1.3.6.1.4.1.311.2.4.1", der(inner.get(), i2d_PKCS7));
                const auto nested = check(outer.get());
                require(nested.catalog_verification == "valid" && nested.signatures.size() == 2 &&
                        nested.signatures[0].verification.overall == "valid" &&
                        nested.signatures[1].verification.overall == "invalid" &&
                        nested.issues.at(0).signature_index == 1, "nested member failure hidden by outer CTL");
                auto broken = signed_catalog(fixtures, microsoft_ctl({digest, digest}, true, attr));
                sk_PKCS7_SIGNER_INFO_value(broken->d.sign->signer_info, 0)->enc_digest->data[0] ^= 1;
                const auto damaged = check(broken.get());
                require(damaged.catalog_verification == "invalid" && damaged.verification.signature_value == "invalid" &&
                        damaged.signatures.at(0).catalog_membership->status == "duplicate_identical",
                        "duplicate hid the invalid CMS signature");
                const auto malformed = check(signed_catalog(fixtures, tlv(0x30, Bytes{0x30, 0x00})).get());
                require(malformed.catalog_verification == "invalid" &&
                        malformed.signatures.at(0).catalog_membership->status == "malformed_ctl",
                        "malformed CTL treated as a valid signed catalog");
            }},
            {"Legacy catalog members require matching UTF-16 tag and signed PE indirect data", [&] {
                auto opts = options(fixtures);
                opts.strict_timestamps = true;
                opts.catalog = fixtures.directory / "legacy.cat";
                const auto digest = image_hash(image(), false, EVP_sha1());
                std::string hex;
                for (auto byte : digest) {
                    constexpr char digits[] = "0123456789ABCDEF";
                    hex += digits[byte >> 4];
                    hex += digits[byte & 15];
                }
                const auto tag = utf16(hex + '\0');
                const auto indirect = [](const Bytes& value) {
                    return tlv(0x30, concat(oid("1.3.6.1.4.1.311.2.1.4"), tlv(0x31, value)));
                };
                const auto attr = indirect(indirect_data(digest, NID_sha1));
                const auto check = [&](const Bytes& name, const Bytes& fields, bool expected) {
                    auto p7 = signed_catalog(fixtures, microsoft_ctl({name}, false, fields));
                    write(opts.catalog, der(p7.get(), i2d_PKCS7));
                    const auto r = pesign::analyze_bytes(image(), opts);
                    require((r.verification.overall == "valid") == expected, "legacy catalog binding");
                    if (expected) {
                        require(r.signature_type == "cataloged", "missing legacy catalog signature");
                        auto altered = image();
                        altered.back() ^= 1;
                        require(pesign::analyze_bytes(altered, opts).verification.overall != "valid",
                                "legacy member content not checked");
                        auto discovery = opts;
                        discovery.catalog.clear();
                        discovery.catalog_directories = {fixtures.directory / "legacy-dir"};
                        std::filesystem::create_directories(discovery.catalog_directories.front());
                        write(discovery.catalog_directories.front() / "old.cat", der(p7.get(), i2d_PKCS7));
                        valid(pesign::analyze_bytes(image(), discovery), "legacy catalog discovery");
                        discovery.discover_catalog_evidence = true;
                        const auto report = pesign::analyze_bytes(image(), discovery);
                        const auto& candidate = report.catalog_discovery.value().candidates.at(0);
                        require(report.status == "unsigned" && candidate.legacy_member_sha1 == hex &&
                                candidate.catalog_verification == "valid" &&
                                candidate.signatures.at(0).catalog_membership.value().status == "legacy_sha1_only" &&
                                candidate.verification.cms_signature == "valid" &&
                                candidate.verification.content_digest == "unsupported" &&
                                candidate.verification.overall == "invalid", "legacy member granted independent trust");
                    }
                };
                check(tag, attr, true);
                auto independent = opts;
                independent.catalog_evidence = independent.catalog;
                independent.catalog.clear();
                auto shifted = signed_catalog(fixtures, microsoft_ctl({tag}, false, attr));
                attach_timing(shifted.get(), fixtures, TimingCase::shifted_legacy);
                write(opts.catalog, der(shifted.get(), i2d_PKCS7));
                for (bool strict : {false, true}) {
                    independent.strict_timestamps = strict;
                    const auto report = pesign::analyze_bytes(image(), independent);
                    const auto& c = report.catalog_evidence.value();
                    require(c.catalog_verification == (strict ? "invalid" : "valid") &&
                            c.verification.overall == "invalid" && c.verification.timestamp == (strict ? "invalid" : "valid") &&
                            c.legacy_member_sha1 == hex && c.verification.content_digest == "unsupported" &&
                            c.issues.back().code == "catalog_member_legacy_sha1_only" &&
                            pesign::to_json(report).find("\"catalogMembership\":{") != std::string::npos &&
                            pesign::to_text(report).find("catalogVerification: ") != std::string::npos,
                            "timestamp and legacy membership findings must coexist");
                    if (strict) {
                        const auto text = pesign::to_text(report);
                        const auto& timing = c.verification.timing_certificates.at(0);
                        require(timing.validity == "not_yet_valid" && timing.signature_profile == "unsupported" &&
                                timing.signed_digest != timing.attached_digest &&
                                c.verification.content_digest == "unsupported" &&
                                std::any_of(c.issues.begin(), c.issues.end(), [](const auto& issue) {
                                    return issue.code == "timestamp_invalid" && !issue.reason.empty();
                                }), "independent timestamp and weak member evidence lost");
                        require(text.find("before notBefore") != std::string::npos &&
                                text.find("attachedDER=") != std::string::npos, "catalog timestamp evidence lost");
                    }
                }
                auto other = digest;
                other.back() ^= 1;
                check(tag, indirect(indirect_data(other, NID_sha1)), false);
                const auto mismatch = pesign::analyze_bytes(image(), independent).catalog_evidence.value();
                require(mismatch.catalog_verification == "valid" && mismatch.legacy_member_sha1.empty() &&
                        mismatch.signatures.at(0).catalog_membership.value().status == "indirect_mismatch" &&
                        mismatch.verification.overall == "invalid", "unbound legacy identifier reported as a match");
                check(tag, indirect(indirect_data(digest, NID_sha256)), false);
                check(tag, indirect(indirect_data(digest, NID_sha1, "1.3.6.1.4.1.311.2.1.25")), false);
                check(tag, {}, false);
                check(tag, concat(attr, attr), false);
                check(tag, indirect(tlv(4, digest)), false);
                auto invalid = tag;
                invalid[1] = 1;
                check(invalid, attr, false);
                check(utf16(hex), attr, false);
                invalid = tag;
                invalid[0] = invalid[0] == 'A' ? 'B' : 'A';
                check(invalid, attr, false);
            }},
            {"catalog directory discovery and embedded-only control", [&] {
                const auto directory = fixtures.directory / "catalogs";
                std::filesystem::create_directory(directory);
                const auto image_file = fixtures.directory / "unsigned.exe";
                write(image_file, image());
                auto p7 = catalog(fixtures, image_hash(image()));
                write(directory / "matching.cat", der(p7.get(), i2d_PKCS7));
                auto opts = options(fixtures);
                opts.catalog_directories.push_back(directory);
                const auto result = pesign::analyze_file(image_file, opts);
                valid(result, "catalog discovery");
                require(!result.catalog_file.empty(), "discovered catalog path not reported");
                const auto path = directory / "matching.cat";
                const auto modified = std::filesystem::last_write_time(path);
                const auto replace_catalog = [&](PKCS7* replacement) {
                    const auto pending = directory / "pending.tmp";
                    write(pending, der(replacement, i2d_PKCS7));
                    std::filesystem::last_write_time(pending, modified);
                    std::filesystem::remove(path);
                    std::filesystem::rename(pending, path);
                };
                auto unrelated = catalog(fixtures, Bytes(32, 0x44));
                replace_catalog(unrelated.get());
                const auto missing = pesign::analyze_bytes(image(), opts);
                require(missing.signatures.empty() && missing.catalog_file.empty(),
                        "replaced catalog retained its previous membership");
                replace_catalog(p7.get());
                valid(pesign::analyze_bytes(image(), opts), "cached miss after same-path catalog replacement");
                opts.embedded_only = true;
                bool conflict_rejected = false;
                try {
                    static_cast<void>(pesign::analyze_file(image_file, opts));
                } catch (const pesign::ParseError&) {
                    conflict_rejected = true;
                }
                require(conflict_rejected, "embedded-only and explicit catalog search options must conflict");
                opts.catalog_directories.clear();
                const auto only = pesign::analyze_file(image_file, opts);
                require(only.signatures.empty() && only.verification.overall != "valid", "embedded-only inspected catalog");
            }},
        };
        std::size_t failures = 0;
        for (const auto& test : tests) {
            try {
                test.second();
                std::cout << "PASS " << test.first << '\n';
            } catch (const std::exception& error) {
                ++failures;
                std::cerr << "FAIL " << test.first << ": " << error.what() << '\n';
            }
        }
        if (failures) return 1;
        std::cout << tests.size() << " verification scenarios passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "verification fixture setup: " << error.what() << '\n';
        return 1;
    }
}

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) { return run(argc, argv); }
#else
int main(int argc, char** argv) { return run(argc, argv); }
#endif
