#include "timing_certificate.h"
#include "internal.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <memory>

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

bool matches(const EVP_MD* md, const Buffer& data, Bytes expected) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    require(EVP_Digest(data.data(), data.size(), hash, &n, md, nullptr) == 1);
    return equal({hash, n}, expected);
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
    require(!result.empty(), "Missing timestamp attribute certificate");
    return result;
}

void directory_name(Reader names, X509_NAME* expected) {
    auto directory = names.single(0xa4);
    auto name = decode<X509_NAME, d2i_X509_NAME, X509_NAME_free>(directory.input);
    require(expected && X509_NAME_cmp(name.get(), expected) == 0, "Timing certificate name mismatch");
}

void holder(Reader id, X509* tsa) {
    directory_name(id.enter(0xa1), X509_get_subject_name(tsa));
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
    require(bits.size > 1 && bits.data[0] == 0 && X509_digest(tsa, md, hash, &n) == 1 &&
            equal({bits.data + 1, bits.size - 1}, {hash, n}), "Timing certificate holder digest mismatch");
}

bool valid_at_gen_time(Reader span, const ASN1_GENERALIZEDTIME* generated) {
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
    return ASN1_TIME_compare(start.get(), end.get()) == -1 && after_start >= 0 &&
           (before_end == -1 || (before_end == 0 && !fraction));
}

// Only timing measurements are supported. This is NOT an attribute authority
// trust decision. Never consume authorization claims or AC extensions here.
void timing_attributes(Reader attributes, Bytes serial) {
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
    identifier(clock, "1.3.6.1.4.1.601.10.3.2");
    clock.finish();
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
};

Identity check_timing_certificate(const Buffer& der, X509* tsa, X509* issuer, TS_TST_INFO* info,
                                  std::vector<std::string>& failures) {
    auto certificate = Reader{{der.data(), der.size()}}.single();
    auto fields = certificate.enter();
    const auto ac_version = fields.integer();
    require(ac_version.size == 1 && ac_version.data[0] == 1);
    holder(fields.enter(), tsa);
    const auto names = fields.enter(0xa0).single();
    directory_name(names, X509_get_issuer_name(tsa));
    directory_name(names, X509_get_subject_name(issuer));
    const auto inner = fields.take(0x30).encoded;
    const auto serial = fields.integer();
    require(!(serial.data[0] & 0x80) && (serial.size > 1 || serial.data[0] != 0));
    if (!valid_at_gen_time(fields.enter(), TS_TST_INFO_get_time(info)))
        failures.emplace_back("Timestamp outside timing certificate validity");
    timing_attributes(fields.single(), serial);
    const auto outer = certificate.take(0x30).encoded;
    const auto signature = certificate.take(3).content;
    certificate.finish();
    require(equal(inner, outer) && signature.size > 1 && signature.data[0] == 0 &&
            std::any_of(signature.data + 1, signature.data + signature.size, [](unsigned char v) { return v != 0; }),
            "Malformed timing certificate signature fields");
    // A well-formed but unsupported signature still permits an independent ESS digest check.
    if (algorithm(outer) != NID_sha256WithRSAEncryption || signature.size < 257 || signature.size > 1025)
        failures.emplace_back("Unsupported timing certificate signature (requires sha256WithRSAEncryption and 256-1024 bytes)");
    return {names.input, serial};
}

const EVP_MD* reference_digest(Reader& id) {
    return id.at(0x30) ? digest(algorithm(id.take(0x30).encoded)) : EVP_sha256();
}

} // namespace

void diagnose_timing_v1(Bytes token, TS_TST_INFO* info, Bytes signing_certificate,
                        std::vector<std::string>& failures) {
    if (!is_oid(TS_TST_INFO_get_policy_id(info), "1.3.6.1.4.1.601.10.3.1")) return;
    try {
        require(signing_certificate.size <= max_signed_metadata, "Timing ESS metadata limit exceeded");
        // OpenSSL has already decoded the attribute and checked the first TSA ID.
        // With several additional IDs we cannot attribute a failure to one AC.
        auto ids = Reader{signing_certificate}.single().enter();
        ids.take(0x30);
        if (!ids.more()) return;
        auto ref = ids.enter();
        if (ids.more()) {
            failures.emplace_back("ESS v1: Multiple additional references could not all be resolved");
            return;
        }
        const auto expected = ref.take(4).content;
        require(expected.size == 20, "Invalid SHA-1 digest length");
        const auto ac = timing_certificate(token);
        if (matches(EVP_sha1(), ac, expected))
            failures.emplace_back("ESS v1 SHA-1 digest matches the attached timing attribute certificate. "
                                  "SHA-2 ESSCertIDv2 binding is required for timing metadata.");
        else
            failures.emplace_back("ESS v1 SHA-1 digest mismatch with the attached timing attribute certificate");
    } catch (const ParseError& error) {
        failures.emplace_back(std::string("ESS v1: ") + error.what());
    }
}

bool resolve_timing_reference(Bytes token, TS_TST_INFO* info, X509* tsa, X509* issuer,
                              Bytes signing_certificate_v2, Buffer& x509_references,
                              std::vector<std::string>& failures) {
    if (!is_oid(TS_TST_INFO_get_policy_id(info), "1.3.6.1.4.1.601.10.3.1")) return false;
    try {
        const auto ac = timing_certificate(token);
        require(signing_certificate_v2.size <= max_signed_metadata, "Timing ESS metadata limit exceeded");
        const auto identity = check_timing_certificate(ac, tsa, issuer, info, failures);
        auto signing = Reader{signing_certificate_v2}.single();
        auto ids = signing.enter();
        Buffer retained;
        bool matched = false;
        int count = 0;
        while (ids.more()) {
            require(++count <= max_certificates, "Too many ESSCertIDv2 references");
            auto field = ids.take(0x30);
            Reader id{field.content};
            const auto* md = reference_digest(id);
            const auto hash = id.take(4).content;
            // The first entry is always the TSA. Every non-AC entry stays
            // in the list for full OpenSSL hash and issuerSerial checking.
            if (count == 1 || !matches(md, ac, hash)) {
                retained.insert(retained.end(), field.encoded.data, field.encoded.data + field.encoded.size);
                continue;
            }
            require(!matched, "Duplicate timing certificate reference");
            if (id.more()) {
                auto pair = id.single();
                require(equal(pair.take(0x30).content, identity.names) && equal(pair.integer(), identity.serial),
                        "Timing certificate ESS issuerSerial mismatch");
                pair.finish();
            }
            matched = true;
        }
        if (!matched || retained.empty()) failures.emplace_back("Timing certificate ESS digest mismatch");
        // Never remove a reference from OpenSSL's checks if any timing constraint failed.
        if (!failures.empty()) return false;
        auto certs = asn1::wrap_sequence({retained.data(), retained.size()});
        if (signing.more()) {
            const auto policies = signing.take(0x30).encoded;
            certs.insert(certs.end(), policies.data, policies.data + policies.size);
            signing.finish();
        }
        x509_references = asn1::wrap_sequence({certs.data(), certs.size()});
        return true;
    } catch (const ParseError& error) {
        failures.emplace_back(error.what());
        return false;
    }
}

} // namespace pesign::detail
