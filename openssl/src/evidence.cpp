#include "internal.h"

namespace pesign::detail {

std::string hex_bytes(const std::vector<std::uint8_t>& bytes) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (auto byte : bytes) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 15]);
    }
    return out;
}

void limit_exceeded(Analysis& result, const std::string& message) {
    if (result.status == "resource_exhausted") return;
    if (result.status != "malformed") result.status = "resource_exhausted";
    result.errors.push_back(message);
    Issue issue;
    issue.code = "signature_limit_exceeded";
    issue.status = "resource_exhausted";
    issue.reason = message;
    result.issues.push_back(issue);
}

void summarize(Analysis& result, bool verify) {
    if (result.signatures.empty()) {
        if (result.status == "not_checked")
            result.status = result.errors.empty() ? "unsigned" : "malformed";
        if (verify && result.status != "unsigned") result.verification.overall = "invalid";
        return;
    }
    if (!verify) return;
    result.verification = result.signatures.front().verification;
    bool any_valid = false, any_trusted = false, any_untrusted = false;
    bool invalid = !result.errors.empty() || result.status != "not_checked";
    bool indeterminate = false;
    for (std::size_t i = 0; i < result.signatures.size(); ++i) {
        auto& signature = result.signatures[i];
        if (signature.status == "malformed") {
            // The parser retained metadata but rejected the enclosing record.
            // Do not attribute a CMS or trust failure to unchecked signers.
            signature.verification.overall = "invalid";
            for (auto& signer : signature.signers) signer.verification.overall = "invalid";
            invalid = true;
            continue;
        }
        const auto issue = [&](const std::string& code, const std::string& status,
                               int signer = -1, const std::string& reason = {}) {
            Issue entry;
            entry.code = code;
            entry.status = status;
            entry.reason = reason;
            entry.signature_index = static_cast<int>(i);
            entry.signer_index = signer;
            result.issues.push_back(entry);
        };
        const auto& image = signature.verification.content_digest;
        // The independent catalog gate reports malformed CTLs separately.
        if (!signature.catalog_membership) {
            if (image == "invalid") issue("image_digest_mismatch", image);
            else if (image != "valid") issue("signature_verification_incomplete", image);
        }
        bool intact = false;
        bool signer_invalid = signature.signers.empty(), signer_indeterminate = false;
        if (signature.signers.empty()) {
            issue("signature_malformed", "malformed");
        }
        for (std::size_t j = 0; j < signature.signers.size(); ++j) {
            const int index = static_cast<int>(j);
            const auto& v = signature.signers[j].verification;
            if (v.signed_content != "valid") issue("signed_content_failure", v.signed_content, index);
            if (v.signature_value != "valid") issue("signature_value_failure", v.signature_value, index);
            if (v.certificate_chain == "trusted") any_trusted = true;
            else if (v.certificate_chain != "not_checked") {
                any_untrusted = true;
                issue("certificate_chain_untrusted", v.certificate_chain, index, v.certificate_chain_error);
            } else if (!v.certificate_chain_error.empty()) {
                issue("certificate_chain_not_checked", v.certificate_chain, index, v.certificate_chain_error);
            }
            if (v.revocation == "revoked") issue("certificate_revoked", v.revocation, index);
            if (v.timestamp == "invalid" || v.timestamp == "untrusted")
                issue("timestamp_invalid", v.timestamp, index,
                      "No trusted timestamp available for the signer certificate chain");
            intact |= v.content_digest == "valid" && v.signed_content == "valid" && v.signature_value == "valid";
            if (v.overall == "indeterminate") signer_indeterminate = true;
            else if (v.overall != "valid") signer_invalid = true;
        }
        // Keep the first signer's individual fields, but never report a
        // SignedData object as verified if a different SignerInfo failed.
        signature.verification.overall = signer_invalid ? "invalid" :
            signer_indeterminate ? "indeterminate" : "valid";
        invalid |= signer_invalid;
        indeterminate |= signer_indeterminate;
        signature.status = intact ? "valid" : signature.signers.empty() ? "malformed" :
            image == "error" ? "malformed" : image == "unsupported" ? "unsupported" : "invalid";
        any_valid |= intact;
    }
    if (result.status == "not_checked")
        result.status = any_valid ? "valid" : result.signatures.front().status;
    result.trust = any_trusted ? "trusted" : any_untrusted ? "untrusted" : "not_checked";
    // Never combine independent integrity and chain findings into a trust decision.
    result.verification.overall = invalid ? "invalid" : indeterminate ? "indeterminate" : "valid";
}

} // namespace pesign::detail
