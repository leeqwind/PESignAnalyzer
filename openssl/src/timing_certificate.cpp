#include "timing_certificate.h"
#include "internal.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <memory>
#include <utility>

namespace pesign::detail {
namespace {

using asn1::Bytes;
using asn1::DerValue;
using Buffer = std::vector<unsigned char>;

void require(bool ok, const char* message = "Malformed timestamp attribute certificate") {
    if (!ok) throw ParseError(message);
}

bool equal(Bytes a, Bytes b) {
    return a.size == b.size && a.size && !CRYPTO_memcmp(a.data, b.data, a.size);
}

struct Reader {
    Bytes input;
    std::size_t pos = 0;

    bool more() const { return pos < input.size; }
    void finish() const { require(!more()); }
    bool at(unsigned tag) const { return more() && input.data[pos] == tag; }
    DerValue take(unsigned tag) {
        DerValue field;
        require(at(tag) && asn1::read_der(input, pos, field));
        return field;
    }
    Reader enter(unsigned tag = 0x30) { return {take(tag).content}; }
    Reader single(unsigned tag = 0x30) {
        auto item = enter(tag);
        finish();
        return item;
    }

    Bytes integer() {
        const auto n = take(2).content;
        require(n.size && n.size <= 20);
        if (n.size > 1) {
            require(n.data[0] != 0 || (n.data[1] & 0x80));
            require(n.data[0] != 0xff || !(n.data[1] & 0x80));
        }
        return n;
    }
};

template<class T, auto Decode, auto Free>
auto decode(Bytes value) {
    const auto* cursor = value.data;
    std::unique_ptr<T, decltype(Free)> result(Decode(nullptr, &cursor, static_cast<long>(value.size)), Free);
    require(result && cursor == value.data + value.size);
    return result;
}

bool is_oid(const ASN1_OBJECT* obj, const char* text) {
    std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> expected(OBJ_txt2obj(text, 1), ASN1_OBJECT_free);
    return obj && expected && OBJ_cmp(obj, expected.get()) == 0;
}

void identifier(Reader& reader, const char* oid) {
    auto value = decode<ASN1_OBJECT, d2i_ASN1_OBJECT, ASN1_OBJECT_free>(reader.take(6).encoded);
    require(is_oid(value.get(), oid), "Unsupported timing attribute");
}

int algorithm(Bytes encoded) {
    auto alg = decode<X509_ALGOR, d2i_X509_ALGOR, X509_ALGOR_free>(encoded);
    int type = V_ASN1_UNDEF;
    const ASN1_OBJECT* object = nullptr;
    X509_ALGOR_get0(&object, &type, nullptr, alg.get());
    require(object && (type == V_ASN1_UNDEF || type == V_ASN1_NULL));
    return OBJ_obj2nid(object);
}

const EVP_MD* digest(int nid) {
    switch (nid) {
    case NID_sha256: return EVP_sha256();
    case NID_sha384: return EVP_sha384();
    case NID_sha512: return EVP_sha512();
    default: throw ParseError("Unsupported timing ESSCertIDv2 hash algorithm");
    }
}

bool matches(const EVP_MD* md, const Buffer& data, Bytes expected, TimingCertificateCheck* check) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    require(EVP_Digest(data.data(), data.size(), hash, &n, md, nullptr) == 1);
    if (check) {
        check->hash_algorithm = EVP_MD_get0_name(md);
        check->signed_digest = hex_bytes({expected.data, expected.data + expected.size});
        check->attached_digest = hex_bytes({hash, hash + n});
    }
    return equal({hash, n}, expected);
}

std::string comparison(const TimingCertificateCheck& check) {
    return " (" + check.hash_algorithm + ", signed=" + check.signed_digest +
           ", attachedDER=" + check.attached_digest + ")";
}

// CMS_get1_certs exposes X.509 public-key certificates only. Walk the actual
// CertificateSet of this token, never the parent signature or arbitrary bytes.
Buffer timing_certificate(Bytes token) {
    auto content = Reader{token}.single();
    content.take(6); // SignedData and TSTInfo OIDs already checked by the CMS verifier.
    auto signed_data = content.single(0xa0).single();
    signed_data.take(2);
    signed_data.take(0x31);
    signed_data.take(0x30);
    auto choices = signed_data.enter(0xa0);
    Buffer result;
    int count = 0;
    while (choices.more()) {
        require(++count <= max_certificates, "Timestamp certificate limit exceeded");
        if (choices.at(0x30)) {
            choices.take(0x30);
            continue;
        }
        // The Authenticode timing profile uses the legacy [1] choice for
        // the version 2 body. Also recognize the standard [2] choice.
        require(result.empty() && (choices.at(0xa1) || choices.at(0xa2)),
                "Ambiguous or unsupported timestamp certificate choice");
        auto cert = choices.take(choices.at(0xa1) ? 0xa1 : 0xa2);
        require(cert.encoded.size <= max_signed_metadata);
        // ESS hashes the complete DER certificate with its SEQUENCE tag,
        // including the signature, not the implicit CertificateChoices tag.
        result = asn1::wrap_sequence(cert.content);
    }
    require(!result.empty(), "Missing timestamp attribute certificate. Additional ESS reference unresolved, target type unknown.");
    return result;
}

bool directory_name_matches(Reader names, X509_NAME* expected) {
    auto directory = names.single(0xa4);
    auto name = decode<X509_NAME, d2i_X509_NAME, X509_NAME_free>(directory.input);
    return expected && X509_NAME_cmp(name.get(), expected) == 0;
}

void holder(Reader id, X509* tsa, std::vector<std::string>& failures) {
    if (!directory_name_matches(id.enter(0xa1), X509_get_subject_name(tsa)))
        failures.emplace_back("Timing certificate name mismatch (holder differs from TSA subject)");
    auto object = id.single(0xa2);
    auto type = object.take(10).content;
    require(type.size == 1 && type.data[0] == 1); // publicKeyCert
    const auto nid = algorithm(object.take(0x30).encoded);
    // Legacy timing hardware uses SHA-1 only for this secondary holder ID.
    // Both the full AC and the TSA certificate must have SHA-2 ESS bindings.
    const auto* md = nid == NID_sha1 ? EVP_sha1() : digest(nid);
    auto bits = object.take(3).content;
    object.finish();
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    require(bits.size > 1 && bits.data[0] == 0 && X509_digest(tsa, md, hash, &n) == 1);
    if (!equal({bits.data + 1, bits.size - 1}, {hash, n}))
        failures.emplace_back("Timing certificate holder digest mismatch");
}

std::string check_validity(Reader span, const ASN1_GENERALIZEDTIME* generated,
                           TimingCertificateCheck& check, std::vector<std::string>& failures) {
    const auto read_time = [&]() {
        auto time = span.take(0x18);
        require(time.content.size == 15 && time.content.data[14] == 'Z');
        auto t = decode<ASN1_GENERALIZEDTIME, d2i_ASN1_GENERALIZEDTIME, ASN1_GENERALIZEDTIME_free>(time.encoded);
        require(ASN1_GENERALIZEDTIME_check(t.get()) == 1);
        return t;
    };
    auto start = read_time(), end = read_time();
    span.finish();
    const int after_start = ASN1_TIME_compare(generated, start.get());
    const int before_end = ASN1_TIME_compare(generated, end.get());
    // OpenSSL compares whole seconds. Preserve a non-zero fractional genTime
    // when testing the inclusive upper bound.
    const auto* raw = ASN1_STRING_get0_data(generated);
    const int length = ASN1_STRING_length(generated);
    const bool fraction = length > 15 && std::any_of(raw + 15, raw + length - 1,
        [](unsigned char c) { return c != '0'; });
    const auto utc = [](const ASN1_TIME* t) {
        const int n = ASN1_STRING_length(t);
        return n > 0 && n <= 64 ?
            std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(t)), n) : std::string("unavailable");
    };
    check.gen_time = utc(generated);
    check.not_before = utc(start.get());
    check.not_after = utc(end.get());
    const auto interval = " genTime=" + check.gen_time + ", notBefore=" + check.not_before +
                          ", notAfter=" + check.not_after;
    if (ASN1_TIME_compare(start.get(), end.get()) != -1 || after_start == -2 || before_end == -2) {
        check.validity = "invalid_interval";
        failures.emplace_back("Invalid timing certificate validity interval" + interval);
        return {};
    }
    if (after_start < 0 || before_end > 0 || (before_end == 0 && fraction)) {
        check.validity = after_start < 0 ? "not_yet_valid" : "expired";
        failures.emplace_back(std::string("Timestamp outside timing certificate validity (genTime ") +
            (after_start < 0 ? "before notBefore)" : "after notAfter)") + interval);
        return {};
    }
    // Context for an independent ESS failure. Never adjust the encoded time
    // fields or use the interval to resolve a certificate reference.
    check.validity = "within_interval";
    return " (genTime within attached validity interval)" + interval;
}

// Only timing measurements are supported. This is NOT an attribute authority
// trust decision. Never consume authorization claims or AC extensions here.
void timing_attributes(Reader attributes, Bytes serial, std::vector<std::string>& failures) {
    auto metrics = attributes.enter();
    identifier(metrics, "1.3.6.1.4.1.601.10.4.1");
    auto values = metrics.single(0x31).single();
    for (int i = 0; i < 4; ++i) {
        auto pair = values.enter();
        const auto seconds = pair.integer();
        if (!i) require(equal(seconds, serial), "Timing serial and measurement disagree");
        pair.integer();
        if ((i == 1 || i == 2) && pair.more()) pair.integer();
        pair.finish();
    }
    values.finish();
    auto policy = attributes.single();
    identifier(policy, "1.3.6.1.4.1.601.10.4.2");
    auto fields = policy.single(0x31).single();
    auto clock = fields.enter();
    auto clock_id = decode<ASN1_OBJECT, d2i_ASN1_OBJECT, ASN1_OBJECT_free>(clock.take(6).encoded);
    clock.finish();
    // Older clocks repeat the token policy OID inside their measurements.
    // Decode the intervals for diagnostics without accepting that profile.
    if (is_oid(clock_id.get(), "1.3.6.1.4.1.601.10.3.1"))
        failures.emplace_back("Unsupported legacy timing clock policy 1.3.6.1.4.1.601.10.3.1");
    else
        require(is_oid(clock_id.get(), "1.3.6.1.4.1.601.10.3.2"), "Unsupported timing clock policy");
    for (unsigned tag : {0xa0, 0xa1}) {
        auto interval = fields.enter(tag).single();
        interval.integer();
        interval.integer();
        interval.finish();
    }
    fields.finish();
}

struct Identity {
    Bytes names;
    Bytes serial;
    std::string validity_context;
};

void check_signature_fields(Reader certificate, Bytes inner, TimingCertificateCheck& check,
                            std::vector<std::string>& failures) {
    // The entire AC is already delimited. Malformed signature fields must
    // fail the profile but cannot prevent a comparison of the original DER.
    check.signature_profile = "malformed";
    const auto outer = certificate.take(0x30).encoded;
    const auto signature = certificate.take(3).content;
    certificate.finish();
    require(equal(inner, outer) && signature.size > 1 && signature.data[0] == 0 &&
            std::any_of(signature.data + 1, signature.data + signature.size, [](unsigned char v) { return v != 0; }),
            "Malformed timing certificate signature fields");
    // A well-formed but unsupported signature still permits an independent ESS digest check.
    const int nid = algorithm(outer);
    const auto* name = OBJ_nid2ln(nid);
    check.signature_algorithm = name ? name : "unknown algorithm";
    check.signature_bytes = signature.size - 1;
    if (nid != NID_sha256WithRSAEncryption || signature.size < 257 || signature.size > 1025) {
        check.signature_profile = "unsupported";
        failures.emplace_back(std::string("Unsupported timing certificate signature (requires sha256WithRSAEncryption "
            "and 256-1024 bytes), found ") + check.signature_algorithm + " and " +
            std::to_string(check.signature_bytes) + " bytes");
    } else check.signature_profile = "supported";
}

Identity check_timing_certificate(const Buffer& der, X509* tsa, X509* issuer, TS_TST_INFO* info,
                                  TimingCertificateCheck& check,
                                  std::vector<std::string>& failures) {
    auto certificate = Reader{{der.data(), der.size()}}.single();
    auto fields = certificate.enter();
    const auto ac_version = fields.integer();
    require(ac_version.size == 1 && ac_version.data[0] == 1);
    holder(fields.enter(), tsa, failures);
    const auto names = fields.enter(0xa0).single();
    if (!directory_name_matches(names, X509_get_issuer_name(tsa)) ||
        !directory_name_matches(names, X509_get_subject_name(issuer)))
        failures.emplace_back("Timing certificate name mismatch (attribute issuer differs from TSA issuer, "
                              "independent attribute authorities are outside the supported timing profile)");
    const auto inner = fields.take(0x30).encoded;
    const auto serial = fields.integer();
    require(!(serial.data[0] & 0x80) && (serial.size > 1 || serial.data[0] != 0));
    const auto validity = check_validity(fields.enter(), TS_TST_INFO_get_time(info), check, failures);
    // The attributes are length-delimited. An unsupported measurement does
    // not prevent checking the outer signature fields or the full DER digest.
    const auto attributes = fields.single();
    try {
        timing_attributes(attributes, serial, failures);
    } catch (const ParseError& error) {
        failures.emplace_back(error.what());
    }
    try {
        check_signature_fields(certificate, inner, check, failures);
    } catch (const ParseError& error) {
        failures.emplace_back(error.what());
    }
    return {names.input, serial, validity};
}

const EVP_MD* reference_digest(Reader& id) {
    return id.at(0x30) ? digest(algorithm(id.take(0x30).encoded)) : EVP_sha256();
}

// A projection is used only after the complete original attribute and its
// first TSA reference were checked by OpenSSL. Keep all X.509 constraints
// and policies byte-for-byte, including the first reference.
struct Projection {
    Buffer encoded;
    int count = 0;
    bool matched = false;
};

Projection project(Bytes attribute, bool v1, const Buffer& ac, const Identity& identity,
                   std::vector<std::string>& failures, TimingCertificateCheck* check = nullptr) {
    require(attribute.size <= max_signed_metadata, "Timing ESS metadata limit exceeded");
    auto signing = Reader{attribute}.single();
    auto ids = signing.enter();
    Projection result;
    Buffer retained;
    while (ids.more()) {
        require(++result.count <= max_certificates, "Too many ESS certificate references");
        const auto field = ids.take(0x30);
        Reader id{field.content};
        const auto* md = v1 ? EVP_sha1() : reference_digest(id);
        const auto hash = id.take(4).content;
        require(hash.size == static_cast<std::size_t>(EVP_MD_get_size(md)), "Invalid ESS certificate digest length");
        if (result.count == 1 || !matches(md, ac, hash, result.count == 2 && !ids.more() ? check : nullptr)) {
            retained.insert(retained.end(), field.encoded.data, field.encoded.data + field.encoded.size);
            continue;
        }
        require(!result.matched, "Duplicate timing certificate reference");
        if (id.more()) {
            auto pair = id.single();
            const auto names = pair.take(0x30).content;
            const auto serial = pair.integer();
            pair.finish();
            if (!equal(names, identity.names) || !equal(serial, identity.serial))
                failures.emplace_back("Timing certificate ESS issuerSerial mismatch");
        }
        result.matched = true;
    }
    require(!retained.empty(), "Missing first ESS certificate reference");
    auto certs = asn1::wrap_sequence({retained.data(), retained.size()});
    if (signing.more()) {
        const auto policies = signing.take(0x30).encoded;
        certs.insert(certs.end(), policies.data, policies.data + policies.size);
        signing.finish();
    }
    result.encoded = asn1::wrap_sequence({certs.data(), certs.size()});
    return result;
}

} // namespace

bool resolve_timing_references(Bytes token, TS_TST_INFO* info, X509* tsa, X509* issuer,
                               Bytes v1, Bytes v2, TimingReferences& remaining,
                               std::vector<std::string>& failures) {
    if (!is_oid(TS_TST_INFO_get_policy_id(info), "1.3.6.1.4.1.601.10.3.1")) return false;
    try {
        const auto ac = timing_certificate(token);
        auto& check = remaining.check.emplace();
        check.ess_version = v2.data ? "v2" : "v1";
        const auto identity = check_timing_certificate(ac, tsa, issuer, info, check, failures);
        if (!v2.data) {
            const auto legacy = project(v1, true, ac, identity, failures, &check);
            if (legacy.matched)
                failures.emplace_back("ESS v1 SHA-1 digest matches the attached timing attribute certificate. "
                                      "SHA-2 ESSCertIDv2 binding is required for timing metadata.");
            else if (legacy.count == 2)
                failures.emplace_back("ESS v1 SHA-1 digest mismatch with the attached timing attribute certificate" +
                                      comparison(check) + identity.validity_context);
            else
                failures.emplace_back("ESS v1: Multiple additional references could not all be resolved");
            return false;
        }

        auto strong = project(v2, false, ac, identity, failures, &check);
        if (!strong.matched) {
            if (strong.count == 1)
                failures.emplace_back("Missing SHA-2 ESSCertIDv2 binding for timing metadata");
            else if (strong.count == 2)
                failures.emplace_back("Timing certificate ESS digest mismatch" + comparison(check) +
                                      identity.validity_context);
            else
                failures.emplace_back("ESS v2: Multiple additional references could not all be resolved");
        }
        if (!failures.empty()) return false;

        // RFC 5816 permits both attributes. A SHA-1 reference may only
        // corroborate the exact AC already bound by the signed SHA-2 ID.
        if (v1.data) {
            auto legacy = project(v1, true, ac, identity, failures);
            if (!failures.empty()) return false;
            remaining.v1 = std::move(legacy.encoded);
        }
        remaining.v2 = std::move(strong.encoded);
        return true;
    } catch (const ParseError& error) {
        failures.emplace_back(std::string(v2.data ? "" : "ESS v1: ") + error.what());
        return false;
    }
}

} // namespace pesign::detail
