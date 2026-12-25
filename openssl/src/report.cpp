#include "pesign/analyzer.h"

#include <iomanip>
#include <sstream>

namespace pesign {
namespace {
std::size_t utf8_sequence_size(const std::string& value, std::size_t offset) {
    const auto lead = static_cast<unsigned char>(value[offset]);
    const std::size_t length = lead >= 0xc2 && lead <= 0xdf ? 2 :
        lead >= 0xe0 && lead <= 0xef ? 3 : lead >= 0xf0 && lead <= 0xf4 ? 4 : 0;
    if (!length || length > value.size() - offset) return 0;
    for (std::size_t index = 1; index < length; ++index) {
        const auto byte = static_cast<unsigned char>(value[offset + index]);
        if (byte < 0x80 || byte > 0xbf) return 0;
    }
    const auto second = static_cast<unsigned char>(value[offset + 1]);
    if ((lead == 0xe0 && second < 0xa0) || // Overlong encoding.
        (lead == 0xed && second > 0x9f) || // UTF-16 surrogate.
        (lead == 0xf0 && second < 0x90) || // Overlong encoding.
        (lead == 0xf4 && second > 0x8f)) return 0; // Beyond U+10FFFF.
    return length;
}

std::string quote(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (std::size_t index = 0; index < value.size(); ++index) {
        const auto c = static_cast<unsigned char>(value[index]);
        if (c >= 0x80) {
            const auto length = utf8_sequence_size(value, index);
            if (length) {
                out.write(value.data() + index, static_cast<std::streamsize>(length));
                index += length - 1;
            } else out << "\\ufffd";
            continue;
        }
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 0x20) out << "\\u" << std::hex << std::setw(4)
                              << std::setfill('0') << static_cast<unsigned>(c);
            else out << c;
        }
    }
    out << '"';
    return out.str();
}

template <typename T, typename F>
std::string array(const std::vector<T>& values, F encode) {
    std::string out = "[";
    bool first = true;
    for (const auto& value : values) {
        if (!first) out += ',';
        first = false;
        out += encode(value);
    }
    return out + "]";
}

std::string algorithm(const Algorithm& a) {
    return "{\"oid\":" + quote(a.oid) + ",\"name\":" + quote(a.name) + "}";
}

std::string certificate(const Certificate& c) {
    return "{\"version\":" + std::to_string(c.version)
        + ",\"subject\":" + quote(c.subject) + ",\"issuer\":" + quote(c.issuer)
        + ",\"commonName\":" + quote(c.common_name)
        + ",\"issuerCommonName\":" + quote(c.issuer_common_name)
        + ",\"country\":" + quote(c.country)
        + ",\"locality\":" + quote(c.locality)
        + ",\"organization\":" + quote(c.organization)
        + ",\"email\":" + quote(c.email)
        + ",\"fullName\":" + quote(c.full_name)
        + ",\"serial\":" + quote(c.serial)
        + ",\"sha1Thumbprint\":" + quote(c.sha1_thumbprint)
        + ",\"sha256Thumbprint\":" + quote(c.sha256_thumbprint)
        + ",\"notBefore\":" + quote(c.not_before)
        + ",\"notAfter\":" + quote(c.not_after)
        + ",\"signatureAlgorithm\":" + algorithm(c.signature_algorithm)
        + ",\"crlDistributionPoints\":" + array(c.crl_distribution_points, quote) + "}";
}

std::string timestamp(const Timestamp& t) {
    return "{\"type\":" + quote(t.type) + ",\"time\":" + quote(t.time)
        + ",\"digestAlgorithm\":" + algorithm(t.digest_algorithm)
        + ",\"messageImprint\":" + quote(t.message_imprint)
        + ",\"signerSubject\":" + quote(t.signer_subject)
        + ",\"certificates\":" + array(t.certificates, certificate) + "}";
}

std::string timing_check(const TimingCertificateCheck& c) {
    return "{\"timestampIndex\":" + std::to_string(c.timestamp_index)
        + ",\"essVersion\":" + quote(c.ess_version)
        + ",\"hashAlgorithm\":" + quote(c.hash_algorithm)
        + ",\"signedDigest\":" + quote(c.signed_digest)
        + ",\"attachedDigest\":" + quote(c.attached_digest)
        + ",\"digestMatch\":" + (c.signed_digest == c.attached_digest ? "true" : "false")
        + ",\"genTime\":" + quote(c.gen_time)
        + ",\"notBefore\":" + quote(c.not_before)
        + ",\"notAfter\":" + quote(c.not_after)
        + ",\"validity\":" + quote(c.validity)
        + ",\"signatureAlgorithm\":" + quote(c.signature_algorithm)
        + ",\"signatureBytes\":" + std::to_string(c.signature_bytes)
        + ",\"tsaChainAccepted\":" + (c.tsa_chain_accepted ? "true" : "false")
        + ",\"signatureProfile\":" + quote(c.signature_profile) + "}";
}

std::string verification(const Verification& v) {
    return "{\"contentDigest\":" + quote(v.content_digest)
        + ",\"signedContent\":" + quote(v.signed_content)
        + ",\"signatureValue\":" + quote(v.signature_value)
        + ",\"certificateChainError\":" + quote(v.certificate_chain_error)
        + ",\"cmsSignature\":" + quote(v.cms_signature)
        + ",\"certificateChain\":" + quote(v.certificate_chain)
        + ",\"timestamp\":" + quote(v.timestamp)
        + (v.timing_certificates.empty() ? "" : ",\"timingCertificates\":" + array(v.timing_certificates, timing_check))
        + ",\"revocation\":" + quote(v.revocation)
        + ",\"overall\":" + quote(v.overall)
        + ",\"errorCode\":" + std::to_string(v.error_code)
        + ",\"verificationTime\":" + quote(v.verification_time)
        + ",\"chain\":" + array(v.chain, certificate)
        + ",\"details\":" + array(v.details, quote) + "}";
}

std::string certificate_chain(const CertificateChain& chain) {
    return "{\"status\":" + quote(chain.status)
        + ",\"certificates\":" + array(chain.certificates, certificate)
        + ",\"details\":" + array(chain.details, quote) + "}";
}

std::string signer(const Signer& s) {
    return "{\"version\":" + std::to_string(s.version)
        + ",\"digestAlgorithm\":" + algorithm(s.digest_algorithm)
        + ",\"signatureAlgorithm\":" + algorithm(s.signature_algorithm)
        + ",\"issuer\":" + quote(s.issuer) + ",\"serial\":" + quote(s.serial)
        + ",\"signingTime\":" + quote(s.signing_time)
        + ",\"timestampPresent\":" + (s.timestamp_present ? "true" : "false")
        + ",\"commonName\":" + quote(s.common_name)
        + ",\"issuerCommonName\":" + quote(s.issuer_common_name)
        + ",\"certificateSha1\":" + quote(s.certificate_sha1)
        + ",\"certificateSha256\":" + quote(s.certificate_sha256)
        + (s.signature_value_sha256.empty() ? "" : ",\"signatureValueSha256\":" + quote(s.signature_value_sha256))
        + (s.subject_der_sha256.empty() ? "" : ",\"subjectDerSha256\":" + quote(s.subject_der_sha256))
        + ",\"certificateIndex\":" + std::to_string(s.certificate_index)
        + ",\"timestamps\":" + array(s.timestamps, timestamp)
        + ",\"certificateChain\":" + certificate_chain(s.certificate_chain)
        + ",\"verification\":" + verification(s.verification) + "}";
}

std::string membership(const CatalogMembership& m) {
    auto text = "{\"status\":" + quote(m.status)
        + ",\"algorithm\":" + quote(m.algorithm)
        + ",\"identifiers\":" + std::to_string(m.identifiers)
        + ",\"matchingIndirectData\":" + std::to_string(m.matching_indirect_data);
    if (!m.pe_image_check.empty()) text += ",\"peImageCheck\":" + quote(m.pe_image_check);
    if (m.duplicate_check) {
        const auto& d = *m.duplicate_check;
        text += ",\"duplicateCheck\":{\"kind\":" + quote(d.kind)
            + ",\"consistentMetadata\":" + (d.consistent_metadata ? "true" : "false")
            + ",\"supportedImages\":" + std::to_string(d.supported_images)
            + ",\"pageHashEntries\":" + std::to_string(d.page_hash_entries)
            + ",\"verifiedPageHashEntries\":" + std::to_string(d.verified_page_hash_entries);
        if (!d.pe_trust_profile.empty()) text += ",\"peTrustProfile\":" + quote(d.pe_trust_profile);
        text += "}";
    }
    return text + "}";
}

std::string signature(const Signature& s) {
    return "{\"certificateRecord\":" + std::to_string(s.certificate_record)
        + ",\"parentSignature\":" + std::to_string(s.parent_signature)
        + ",\"parentSigner\":" + std::to_string(s.parent_signer)
        + ",\"version\":" + std::to_string(s.version)
        + ",\"contentType\":" + quote(s.content_type)
        + ",\"digestAlgorithm\":" + algorithm(s.digest_algorithm)
        + ",\"status\":" + quote(s.status)
        + ",\"computedDigest\":" + quote(s.computed_digest)
        + (s.pe_image_check.empty() ? "" : ",\"peImageCheck\":" + quote(s.pe_image_check))
        + (s.catalog_membership ? ",\"catalogMembership\":" + membership(*s.catalog_membership) : "")
        + ",\"embeddedDigest\":" + quote(s.embedded_digest)
        + ",\"certificates\":" + array(s.certificates, certificate)
        + ",\"signers\":" + array(s.signers, signer)
        + ",\"verification\":" + verification(s.verification) + "}";
}

std::string issue(const Issue& i) {
    std::string out = "{\"code\":" + quote(i.code);
    if (!i.status.empty()) out += ",\"status\":" + quote(i.status);
    if (!i.reason.empty()) out += ",\"reason\":" + quote(i.reason);
    if (i.signature_index >= 0) out += ",\"signatureIndex\":" + std::to_string(i.signature_index);
    if (i.signer_index >= 0) out += ",\"signerIndex\":" + std::to_string(i.signer_index);
    if (i.first_section_index >= 0) {
        out += ",\"firstSectionIndex\":" + std::to_string(i.first_section_index)
             + ",\"secondSectionIndex\":" + std::to_string(i.second_section_index)
             + ",\"overlapStart\":" + std::to_string(i.overlap_start)
             + ",\"overlapEnd\":" + std::to_string(i.overlap_end);
    }
    return out + "}";
}

std::string record(const CertificateRecord& r) {
    return "{\"offset\":" + std::to_string(r.offset)
        + ",\"length\":" + std::to_string(r.length)
        + ",\"revision\":" + std::to_string(r.revision)
        + ",\"type\":" + std::to_string(r.type) + "}";
}

void certificate_text(std::ostringstream& out, const Certificate& c, const char* indent) {
    out << indent << "subject: " << c.subject << '\n'
        << indent << "issuer: " << c.issuer << '\n'
        << indent << "version: " << c.version << '\n'
        << indent << "serial: " << c.serial << '\n'
        << indent << "sha1Thumbprint: " << c.sha1_thumbprint << '\n'
        << indent << "sha256Thumbprint: " << c.sha256_thumbprint << '\n'
        << indent << "notBefore: " << c.not_before << '\n'
        << indent << "notAfter: " << c.not_after << '\n'
        << indent << "signatureAlgorithm: " << c.signature_algorithm.name << '\n';
    for (const auto& uri : c.crl_distribution_points)
        out << indent << "crlDistributionPoint: " << uri << '\n';
}
} // namespace

static std::string catalog_json(const CatalogEvidence& c) {
    return "{\"file\":" + quote(c.file) + ",\"digestKind\":" + quote(c.digest_kind)
        + ",\"memberSha256\":" + quote(c.member_sha256)
        + ",\"catalogVerification\":" + quote(c.catalog_verification)
        + ",\"catalogSha256\":" + quote(c.catalog_sha256)
        + ",\"catalogSize\":" + std::to_string(c.catalog_size)
        + (c.windows_sha256_rank ? ",\"windowsSha256Rank\":" + std::to_string(c.windows_sha256_rank) : "")
        + (c.windows_sha1_rank ? ",\"windowsSha1Rank\":" + std::to_string(c.windows_sha1_rank) : "")
        + (c.legacy_member_sha1.empty() ? "" : ",\"legacyMemberSha1\":" + quote(c.legacy_member_sha1))
        + ",\"verification\":" + quote(c.verification.overall)
        + ",\"verificationResult\":" + verification(c.verification)
        + ",\"signatures\":" + array(c.signatures, signature)
        + ",\"issues\":" + array(c.issues, issue)
        + ",\"warnings\":" + array(c.warnings, quote)
        + ",\"errors\":" + array(c.errors, quote) + "}";
}

static std::string mui_json(const WindowsMuiResource& m) {
    return "{\"type\":" + quote(m.type) + ",\"language\":" + quote(m.language)
        + ",\"checksum\":" + quote(m.checksum) + ",\"serviceChecksum\":" + quote(m.service_checksum) + "}";
}

static std::string source_json(const WindowsSignatureSource& s) {
    return "{\"kind\":" + quote(s.kind) + ",\"status\":" + quote(s.status)
        + ",\"signerSha256\":" + quote(s.signer_sha256)
        + ",\"signatureValueSha256\":" + quote(s.signature_value_sha256)
        + (s.observed_member_tag.empty() ? "" : ",\"observedMemberTag\":" + quote(s.observed_member_tag))
        + (s.mui_resource ? ",\"muiResource\":" + mui_json(*s.mui_resource) : "")
        + ",\"matchingCandidates\":" + array(s.matching_candidates, [](std::size_t i) { return std::to_string(i); })
        + ",\"diagnostic\":" + quote(s.diagnostic) + "}";
}

static std::string selection_json(const StrictCatalogSelection& s) {
    return "{\"status\":" + quote(s.status) + ",\"reason\":" + quote(s.reason)
        + (s.candidate_index ? ",\"candidateIndex\":" + std::to_string(*s.candidate_index) : "")
        + ",\"eligibleCandidates\":" + array(s.eligible_candidates, [](std::size_t i) { return std::to_string(i); })
        + "}";
}

static std::string selection_json(const StrictSignatureSelection& s) {
    return "{\"source\":" + quote(s.source) + ",\"reason\":" + quote(s.reason)
        + (s.candidate_index ? ",\"candidateIndex\":" + std::to_string(*s.candidate_index) : "")
        + (s.signature_index ? ",\"signatureIndex\":" + std::to_string(*s.signature_index) : "")
        + (s.signer_index ? ",\"signerIndex\":" + std::to_string(*s.signer_index) : "")
        + "}";
}

static std::string discovery_json(const CatalogDiscovery& d) {
    return "{\"source\":" + quote(d.source) + ",\"status\":" + quote(d.status)
        + (d.windows_source ? ",\"windowsSource\":" + source_json(*d.windows_source) : "")
        + (d.strict_selection ? ",\"strictSelection\":" + selection_json(*d.strict_selection) : "")
        + ",\"candidates\":" + array(d.candidates, catalog_json)
        + ",\"warnings\":" + array(d.warnings, quote) + "}";
}

std::string to_json(const Analysis& a) {
    return "{\"schemaVersion\":2,\"toolVersion\":" + quote(version)
        + ",\"file\":" + quote(a.file) + ",\"peFormat\":" + quote(a.pe_format)
        + ",\"machine\":" + std::to_string(a.machine)
        + ",\"subject\":" + quote(a.subject)
        + ",\"signedScope\":" + quote(a.signed_scope)
        + ",\"status\":" + quote(a.status)
        + ",\"trust\":" + quote(a.trust)
        + ",\"authentihashSha256\":" + (a.authentihash_sha256.empty() ? "null" : quote(a.authentihash_sha256))
        + ",\"issues\":" + array(a.issues, issue)
        + ",\"signatureType\":" + quote(a.signature_type)
        + ",\"catalogFile\":" + quote(a.catalog_file)
        + (a.catalog_evidence ? ",\"catalogEvidence\":" + catalog_json(*a.catalog_evidence) : "")
        + (a.catalog_discovery ? ",\"catalogDiscovery\":" + discovery_json(*a.catalog_discovery) : "")
        + (a.strict_signature_selection ? ",\"strictSignatureSelection\":" + selection_json(*a.strict_signature_selection) : "")
        + ",\"verification\":" + quote(a.verification.overall)
        + ",\"verificationResult\":" + verification(a.verification)
        + ",\"parseStatus\":" + quote(a.errors.empty() ? "ok" : a.signature_type == "unknown" ? "error" : "partial")
        + ",\"certificateTableOffset\":" + std::to_string(a.certificate_table_offset)
        + ",\"certificateTableSize\":" + std::to_string(a.certificate_table_size)
        + ",\"certificateRecords\":" + array(a.certificate_records, record)
        + ",\"signatures\":" + array(a.signatures, signature)
        + ",\"warnings\":" + array(a.warnings, quote)
        + ",\"errors\":" + array(a.errors, quote) + "}";
}

std::string to_text(const Analysis& a) {
    std::ostringstream out;
    out << "file: " << a.file << "\npeFormat: " << a.pe_format
        << "\nmachine: 0x" << std::hex << a.machine << std::dec
        << "\nsubject: " << a.subject << "\nstatus: " << a.status << "\ntrust: " << a.trust
        << "\nsignedScope: " << a.signed_scope << "\nauthentihashSha256: " << a.authentihash_sha256
        << "\nsignatureType: " << (a.signature_type)
        << "\ncatalogFile: " << a.catalog_file
        << "\nverification: " << a.verification.overall << "\nparseStatus: "
        << (a.errors.empty() ? "ok" : a.signature_type == "unknown" ? "error" : "partial") << '\n';
    for (std::size_t i = 0; i < a.signatures.size(); ++i) {
        const auto& s = a.signatures[i];
        out << "\n[Signature " << i << "] record=" << s.certificate_record
            << " parent=" << s.parent_signature << " parentSigner=" << s.parent_signer
            << "\ncontentType: " << s.content_type
            << "\nstatus: " << s.status << "\ncomputedDigest: " << s.computed_digest
            << "\nversion: " << s.version << '\n';
        if (!s.pe_image_check.empty()) out << "peImageCheck: " << s.pe_image_check << '\n';
        if (s.content_type != "1.3.6.1.4.1.311.10.1") {
            out << "imageDigestAlgorithm: " << s.digest_algorithm.name
                << " (" << s.digest_algorithm.oid << ")"
                << "\nembeddedDigest: " << s.embedded_digest << '\n';
        }
        for (std::size_t j = 0; j < s.signers.size(); ++j) {
            const auto& signer = s.signers[j];
            out << "  signer[" << j << "]: issuer=" << signer.issuer
                << " serial=" << signer.serial
                << " certificateIndex=" << signer.certificate_index
                << "\n    digestAlgorithm: " << signer.digest_algorithm.name
                << " (" << signer.digest_algorithm.oid << ")"
                << "\n    signatureAlgorithm: " << signer.signature_algorithm.name
                << " (" << signer.signature_algorithm.oid << ")"
                << "\n    commonName: " << signer.common_name
                << "\n    issuerCommonName: " << signer.issuer_common_name
                << "\n    certificateSha1: " << signer.certificate_sha1
                << "\n    certificateSha256: " << signer.certificate_sha256
                << "\n    timestampPresent: " << (signer.timestamp_present ? "true" : "false")
                << "\n    signingTime (claimed): " << signer.signing_time << '\n';
            if (signer.verification.overall != "not_performed") {
                const auto& v = signer.verification;
                out << "    verification.contentDigest: " << v.content_digest
                    << "\n    verification.signedContent: " << v.signed_content
                    << "\n    verification.signatureValue: " << v.signature_value
                    << "\n    verification.cmsSignature: " << v.cms_signature
                    << "\n    verification.certificateChain: " << v.certificate_chain
                    << "\n    verification.timestamp: " << v.timestamp
                    << "\n    verification.revocation: " << v.revocation
                    << "\n    verification.overall: " << v.overall
                    << "\n    verification.time: " << v.verification_time << '\n';
                for (const auto& certificate : v.chain)
                    out << "    chain: " << certificate.subject << '\n';
                for (const auto& detail : v.details) out << "    verification.detail: " << detail << '\n';
            }
            if (signer.certificate_chain.status != "not_built") {
                const auto& chain = signer.certificate_chain;
                out << "    certificateChain.status: " << chain.status << '\n';
                for (std::size_t k = 0; k < chain.certificates.size(); ++k) {
                    out << "    certificateChain.certificate[" << k << "] (chain metadata):\n";
                    certificate_text(out, chain.certificates[k], "      ");
                }
                for (const auto& detail : chain.details) out << "    certificateChain.detail: " << detail << '\n';
            }
            for (const auto& t : signer.timestamps)
                out << "    timestamp (" << t.type << "): " << t.time
                    << " signer=" << t.signer_subject << '\n';
        }
        for (std::size_t j = 0; j < s.certificates.size(); ++j) {
            out << "  certificate[" << j << "] (embedded, unverified):\n";
            certificate_text(out, s.certificates[j], "    ");
        }
    }
    for (const auto& item : a.issues) out << "issue: " << issue(item) << '\n';
    for (const auto& warning : a.warnings) out << "warning: " << warning << '\n';
    for (const auto& error : a.errors) out << "error: " << error << '\n';
    const auto print_catalog = [&](const CatalogEvidence& c) {
        out << "\n[Independent catalog evidence]\nfile: " << c.file
            << "\ndigestKind: " << c.digest_kind << "\nmemberSha256: " << c.member_sha256
            << "\ncatalogVerification: " << c.catalog_verification
            << "\ncatalogSha256: " << c.catalog_sha256 << "\ncatalogSize: " << c.catalog_size
            << "\nverification: " << c.verification.overall << '\n';
        if (c.windows_sha256_rank) out << "windowsSha256Rank: " << c.windows_sha256_rank << '\n';
        if (c.windows_sha1_rank) out << "windowsSha1Rank: " << c.windows_sha1_rank << '\n';
        for (std::size_t i = 0; i < c.signatures.size(); ++i)
            if (c.signatures[i].catalog_membership)
                out << "signature[" << i << "].catalogMembership: " << membership(*c.signatures[i].catalog_membership) << '\n';
        if (!c.legacy_member_sha1.empty()) out << "legacyMemberSha1: " << c.legacy_member_sha1 << '\n';
        for (const auto& item : c.issues) out << "catalog issue: " << issue(item) << '\n';
        for (const auto& warning : c.warnings) out << "catalog warning: " << warning << '\n';
        for (const auto& error : c.errors) out << "catalog error: " << error << '\n';
        for (const auto& message : c.verification.details) out << "catalog detail: " << message << '\n';
    };
    if (a.catalog_evidence) print_catalog(*a.catalog_evidence);
    if (a.catalog_discovery) {
        const auto& d = *a.catalog_discovery;
        out << "\ncatalogDiscovery: " << d.status << "\nsource: " << d.source
            << "\ncandidates: " << d.candidates.size() << '\n';
        for (const auto& warning : d.warnings) out << "discovery warning: " << warning << '\n';
        if (d.windows_source) out << "windowsSource: " << source_json(*d.windows_source) << '\n';
        if (d.strict_selection) out << "strictSelection: " << selection_json(*d.strict_selection) << '\n';
        if (a.strict_signature_selection)
            out << "strictSignatureSelection: " << selection_json(*a.strict_signature_selection) << '\n';
        for (std::size_t i = 0; i < d.candidates.size(); ++i) {
            out << "candidate[" << i << "]\n";
            print_catalog(d.candidates[i]);
        }
    }
    return out.str();
}
} // namespace pesign
