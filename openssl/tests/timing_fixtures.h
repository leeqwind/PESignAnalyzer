#pragma once

#include "verification_fixtures.h"

namespace verification_fixture {

enum class TimingCase {
    valid, mixed, sha384, weak_id, missing, duplicate, changed, wrong_holder, wrong_name, wrong_issuer, wrong_serial,
    wrong_reference_issuer, expired, not_yet_valid, shifted_validity, sha1_signature, short_signature, shifted_legacy,
    shifted_inside_legacy, unknown_attribute, unknown_policy, wrong_path,
    wrong_first, wrong_imprint, standard, wrong_tag, fractional_expiry, malformed_bits, malformed_changed,
    v1_match, v1_changed, v1_missing, v1_wrong_first, v1_wrong_serial, v1_legacy, v1_shifted,
    other_clock, legacy_clock_only, dual, dual_path, dual_wrong_path, dual_wrong_first, dual_wrong_serial,
    dual_changed, dual_duplicate, dual_wrong_v2, dual_weak_v2, dual_v1_only
};

inline Bytes join(std::initializer_list<Bytes> fields) {
    Bytes result;
    for (const auto& field : fields) result.insert(result.end(), field.begin(), field.end());
    return result;
}

// Attach the implicitly tagged certificate to this timestamp's own CertificateSet.
inline Bytes add_timing_certificate(const Bytes& cms, const Bytes& choice) {
    const auto take = [](Bytes& input) {
        const unsigned char* cursor = input.data();
        long length = 0;
        int tag = 0, cls = 0;
        const int flags = ASN1_get_object(&cursor, &length, &tag, &cls, static_cast<long>(input.size()));
        require(!(flags & 0x81) && length >= 0 && length <= input.data() + input.size() - cursor,
                "timing CMS fixture");
        const auto n = cursor - input.data() + length;
        Bytes value(input.begin(), input.begin() + n);
        input.erase(input.begin(), input.begin() + n);
        return value;
    };
    auto outer = content_bytes(cms);
    const auto type = take(outer);
    auto inner = content_bytes(content_bytes(outer));
    const auto header = join({take(inner), take(inner), take(inner)});
    const auto certificates = take(inner);
    require(certificates.front() == 0xa0, "missing timestamp certificate bag");
    const auto updated = tlv(0xa0, concat(content_bytes(certificates), choice));
    return tlv(0x30, concat(type, tlv(0xa0, tlv(0x30, join({header, updated, inner})))));
}

inline void attach_timing(PKCS7* p7, const Fixtures& f, TimingCase test) {
    const auto name = [](X509_NAME* dn) { return tlv(0xa4, der(dn, i2d_X509_NAME)); };
    const auto holder_name = name(X509_get_subject_name(test == TimingCase::wrong_name ? f.code.get() : f.tsa.get()));
    const bool other_clock = test == TimingCase::other_clock || test == TimingCase::v1_shifted ||
                             test == TimingCase::v1_legacy;
    const auto issuer_name = name(X509_get_subject_name(test == TimingCase::wrong_issuer || other_clock ?
                                                        f.root.get() : f.intermediate.get()));
    auto holder_hash = hash(der(f.tsa.get(), i2d_X509), EVP_sha1());
    if (test == TimingCase::wrong_holder) holder_hash.back() ^= 1;
    const auto digest_info = tlv(0xa2, join({{10,1,1}, tlv(0x30, oid("1.3.14.3.2.26")),
                                            tlv(3, concat({0}, holder_hash))}));
    const auto holder = tlv(0x30, concat(tlv(0xa1, holder_name), digest_info));
    const bool legacy_signature = test == TimingCase::shifted_legacy || test == TimingCase::shifted_inside_legacy;
    const bool sha1 = test == TimingCase::sha1_signature || legacy_signature || other_clock;
    const bool shifted = test == TimingCase::shifted_validity || legacy_signature ||
                         test == TimingCase::other_clock || test == TimingCase::v1_shifted;
    const auto alg = tlv(0x30, concat(oid(sha1 ? "1.2.840.113549.1.1.5" : "1.2.840.113549.1.1.11"), {5,0}));
    const auto when = [](std::string s) { return tlv(0x18, Bytes(s.begin(), s.end())); };
    const auto start = when(test == TimingCase::not_yet_valid ? "20260102040000Z" : "20260102000000Z");
    const auto end = when(test == TimingCase::expired ? "20260102010000Z" :
                          test == TimingCase::fractional_expiry ? "20260102030405Z" : "20260103000000Z");
    const Bytes serial{2,1,7};
    const auto pair = tlv(0x30, concat(serial, {2,1,0}));
    const auto metric = tlv(0x30, concat(oid(test == TimingCase::unknown_attribute ? "1.2.3.9" :
        "1.3.6.1.4.1.601.10.4.1"), tlv(0x31, tlv(0x30, join({pair, pair, pair, pair})))));
    const auto clock = tlv(0x30, oid(other_clock || test == TimingCase::legacy_clock_only ?
                                     "1.3.6.1.4.1.601.10.3.1" : "1.3.6.1.4.1.601.10.3.2"));
    const auto policy = tlv(0x30, concat(oid("1.3.6.1.4.1.601.10.4.2"),
        tlv(0x31, tlv(0x30, join({clock, tlv(0xa0, pair), tlv(0xa1, pair)})))));
    const auto make_info = [&](const Bytes& from, const Bytes& to) {
        return tlv(0x30, join({{2,1,1}, holder, tlv(0xa0, tlv(0x30, issuer_name)), alg, serial,
                               tlv(0x30, concat(from, to)), tlv(0x30, concat(metric, policy))}));
    };
    const auto info = make_info(start, end);
    auto ctx = own<EVP_MD_CTX, EVP_MD_CTX_free>(EVP_MD_CTX_new(), "timing fixture signing context");
    ssl_check(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, f.intermediate_key.get()) == 1,
              "timing fixture signing key");
    std::size_t length = 0;
    ssl_check(EVP_DigestSign(ctx.get(), nullptr, &length, info.data(), info.size()) == 1, "timing signature size");
    Bytes signature(length);
    ssl_check(EVP_DigestSign(ctx.get(), signature.data(), &length, info.data(), info.size()) == 1, "timing signature");
    // Model the unsupported signature fields without generating a weak signing key.
    if (test == TimingCase::short_signature || legacy_signature) signature.resize(128);
    if (test == TimingCase::malformed_bits || test == TimingCase::malformed_changed) signature.clear();
    const auto bits = tlv(3, concat({0}, signature));
    const auto ac = tlv(0x30, join({info, alg, bits}));
    // Shift only the attached validity period. The signed ESS digest still binds the original DER.
    const auto attached = test == TimingCase::shifted_inside_legacy ?
        make_info(when("20260102020000Z"), when("20260103020000Z")) :
        shifted ? make_info(when("20260102080000Z"), when("20260103080000Z")) : info;
    auto choice = tlv(0xa1, join({attached, alg, bits}));
    const bool v1 = test == TimingCase::v1_match || test == TimingCase::v1_changed ||
                    test == TimingCase::v1_missing || test == TimingCase::v1_wrong_first ||
                    test == TimingCase::v1_wrong_serial || test == TimingCase::v1_shifted ||
                    test == TimingCase::v1_legacy;
    if (test == TimingCase::changed || test == TimingCase::v1_changed) choice.back() ^= 1;
    auto reference = tlv(4, hash(test == TimingCase::wrong_tag ? choice : ac, v1 ? EVP_sha1() : EVP_sha256()));
    if (test == TimingCase::dual_wrong_v2 || test == TimingCase::malformed_changed) reference.back() ^= 1;
    if (test == TimingCase::sha384 || test == TimingCase::weak_id || test == TimingCase::dual_weak_v2) {
        const auto* md = test == TimingCase::sha384 ? EVP_sha384() : EVP_sha1();
        const auto alg_id = tlv(0x30, der(OBJ_nid2obj(EVP_MD_get_type(md)), i2d_ASN1_OBJECT));
        reference = concat(alg_id, tlv(4, hash(ac, md)));
    }
    if (test != TimingCase::valid && !shifted) {
        auto ref_name = test == TimingCase::wrong_reference_issuer ? holder_name : issuer_name;
        auto ref_serial = test == TimingCase::wrong_serial || test == TimingCase::v1_wrong_serial ? Bytes{2,1,8} : serial;
        reference = concat(reference, tlv(0x30, concat(tlv(0x30, ref_name), ref_serial)));
    }
    auto ids = tlv(0x30, reference);
    if (test == TimingCase::duplicate) ids = concat(ids, ids);
    Bytes additional_v1;
    if (test >= TimingCase::dual) {
        auto ess = own<ESS_SIGNING_CERT, ESS_SIGNING_CERT_free>(
            OSSL_ESS_signing_cert_new_init(test == TimingCase::dual_wrong_first ? f.code.get() : f.tsa.get(),
                                           nullptr, 1), "simultaneous ESS v1");
        auto entries = content_bytes(content_bytes(der(ess.get(), i2d_ESS_SIGNING_CERT)));
        auto hash1 = hash(ac, EVP_sha1());
        if (test == TimingCase::dual_changed) hash1.front() ^= 1;
        const auto number = test == TimingCase::dual_wrong_serial ? Bytes{2,1,9} : serial;
        const auto entry = tlv(0x30, concat(tlv(4, hash1), tlv(0x30, concat(tlv(0x30, issuer_name), number))));
        entries = concat(entries, entry);
        if (test == TimingCase::dual_duplicate) entries = concat(entries, entry);
        if (test == TimingCase::dual_path || test == TimingCase::dual_wrong_path) {
            auto* ca = test == TimingCase::dual_path ? f.intermediate.get() : f.code.get();
            entries = concat(entries, tlv(0x30, tlv(4, hash(der(ca, i2d_X509), EVP_sha1()))));
        }
        if (test == TimingCase::dual_v1_only) ids.clear();
        additional_v1 = tlv(0x30, tlv(0x30, entries));
    }
    auto* primary = sk_PKCS7_SIGNER_INFO_value(p7->d.sign->signer_info, 0);
    auto value = signature_bytes(primary);
    if (test == TimingCase::wrong_imprint) value.front() ^= 1;
    auto token = timestamp(f.tsa.get(), f.tsa_key.get(), f.intermediate.get(), value,
        test == TimingCase::fractional_expiry ? "20260102030405.001Z" : "20260102030405Z",
        false, test == TimingCase::wrong_first || test == TimingCase::v1_wrong_first ? f.code.get() : nullptr,
        test == TimingCase::mixed ? f.intermediate.get() : test == TimingCase::wrong_path ? f.code.get() : nullptr,
        false, ids, test == TimingCase::unknown_policy ? "1.2.3.4.5" : "1.3.6.1.4.1.601.10.3.1", v1, additional_v1);
    if (test != TimingCase::missing && test != TimingCase::v1_missing) token = add_timing_certificate(token, choice);
    unsigned_attribute(primary, test == TimingCase::standard ? "1.2.840.113549.1.9.16.2.14" : timestamp_oid, token);
}

inline Bytes timing_sample(const Fixtures& f, TimingCase test) {
    auto p7 = f.signature(f.expired.get());
    attach_timing(p7.get(), f, test);
    return attach(image(), p7.get());
}

} // namespace verification_fixture
