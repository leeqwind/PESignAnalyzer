#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace pesign {

inline constexpr const char* version = "0.4.0";

class ParseError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
    ParseError(const char* message, const char* code) : std::runtime_error(message), issue_code(code) {}
    std::string issue_code;
};

struct Algorithm {
    std::string oid;
    std::string name;
};

struct Certificate {
    int version = 0;
    std::string subject;
    std::string issuer;
    std::string serial;
    std::string sha1_thumbprint;
    std::string sha256_thumbprint;
    std::string not_before;
    std::string not_after;
    Algorithm signature_algorithm;
    std::vector<std::string> crl_distribution_points;
    std::string common_name;
    std::string issuer_common_name;
    std::string country;
    std::string locality;
    std::string organization;
    std::string email;
    std::string full_name;
};

enum class RevocationMode { none, cache, online };

struct Options {
    bool verify = false;
    bool embedded_only = false;
    bool use_system_roots = true;
    bool strict_timestamps = false; // Enforce additional Microsoft ESS path constraints.
    RevocationMode revocation = RevocationMode::none;
    std::filesystem::path catalog;
    std::vector<std::filesystem::path> catalog_directories;
    std::filesystem::path ca_file;
    std::filesystem::path ca_directory;
    std::filesystem::path crl_file;
    std::filesystem::path crl_directory;
    std::filesystem::path revocation_cache;
    unsigned network_timeout_seconds = 10;
    std::time_t verification_time = 0; // 0 means current time; library/test override.
    std::filesystem::path offline_roots; // Exclusive strict PEM root bundle, implies verification.
    std::filesystem::path revoked_certificates; // Local signer SHA-1/SHA-256 list.
    std::string filename_hint; // Extension hint for analyze_bytes (e.g. "sample.msi").
    std::filesystem::path catalog_evidence; // Compare independently with a signed SHA-256 catalog member.
    bool discover_catalog_evidence = false; // Enumerate independently, using catalog_directories or Windows.
    bool windows_signature_source = false; // Opt in to a separate native catalog-first observation.
    bool verify_duplicate_members = false; // Independent evidence only. Require every duplicate PE binding.
};

// Per Microsoft timestamp. Only an unambiguous, single additional ESS ID
// is compared here. Neither the digest nor the signature profile grants trust.
struct TimingCertificateCheck {
    std::size_t timestamp_index = 0;
    std::string ess_version;
    std::string hash_algorithm;
    std::string signed_digest;
    std::string attached_digest;
    std::string gen_time, not_before, not_after;
    std::string validity = "not_checked";
    std::string signature_algorithm;
    std::size_t signature_bytes = 0;
    std::string signature_profile = "not_checked";
    bool tsa_chain_accepted = false; // Separate from the ESS check and the timestamp verdict.
};

struct Verification {
    std::string content_digest = "not_checked";
    std::string cms_signature = "not_checked";
    std::string certificate_chain = "not_checked";
    std::string timestamp = "not_checked";
    std::string revocation = "not_checked";
    std::string overall = "not_performed";
    int error_code = 0;
    std::string verification_time;
    std::vector<Certificate> chain;
    std::vector<std::string> details;
    std::string signed_content = "not_checked";
    std::string signature_value = "not_checked";
    std::string certificate_chain_error;
    std::vector<TimingCertificateCheck> timing_certificates;
};

struct Timestamp {
    std::string type; // pkcs9 or rfc3161; parsed metadata, never a trust verdict.
    std::string time;
    Algorithm digest_algorithm;
    std::string message_imprint;
    std::string signer_subject;
    std::vector<Certificate> certificates;
};

struct CertificateChain {
    std::string status = "not_built"; // built, partial, unavailable; never a trust verdict.
    std::vector<Certificate> certificates; // Signer first, root last when available.
    std::vector<std::string> details;
};

struct Signer {
    int version = 0;
    Algorithm digest_algorithm;
    Algorithm signature_algorithm;
    std::string issuer;
    std::string serial;
    std::string signing_time;
    int certificate_index = -1; // Index in Signature::certificates; -1 if absent.
    std::vector<Timestamp> timestamps;
    CertificateChain certificate_chain; // Locally resolved metadata, separate from verification.
    Verification verification;
    bool timestamp_present = false;
    std::string common_name;
    std::string issuer_common_name;
    std::string certificate_sha1;
    std::string certificate_sha256;
    std::string signature_value_sha256; // CMS signature octets, for independent comparisons.
    std::string subject_der_sha256; // Full X.509 Name of the verified signer.
};

// Per signed CTL. Identifier hits alone never establish membership or trust.
struct CatalogDuplicateCheck {
    std::string kind; // Original duplicate classification, including on success.
    bool consistent_metadata = true;
    std::size_t supported_images = 0;
    std::size_t page_hash_entries = 0;
    std::size_t verified_page_hash_entries = 0;
    // Optional signed attribute profile. Never a Protected Environment authorization.
    std::string pe_trust_profile;
};

struct CatalogMembership {
    std::string status = "not_checked";
    std::string algorithm;
    std::size_t identifiers = 0;
    std::size_t matching_indirect_data = 0;
    std::optional<CatalogDuplicateCheck> duplicate_check;
    std::string pe_image_check; // Strict single-member selection gate, separate from the pair verdict.
};

struct Signature {
    std::size_t certificate_record = 0;
    int parent_signature = -1; // Index in Analysis::signatures; -1 for top level.
    int parent_signer = -1;
    int version = 0;
    std::string content_type;
    Algorithm digest_algorithm; // SpcIndirectDataContent image digest algorithm.
    std::string embedded_digest; // Claimed image digest, not recomputed/verified.
    std::vector<Certificate> certificates; // Embedded bag, not a verified chain.
    std::vector<Signer> signers;
    Verification verification;
    std::string computed_digest;
    std::string status = "not_checked"; // Content integrity, independent of trust.
    std::optional<CatalogMembership> catalog_membership; // Independent evidence only.
    std::string pe_image_check; // Embedded SHA-256 PE selection gate, separate from the primary verdict.
};

struct CertificateRecord {
    std::uint64_t offset = 0;
    std::uint32_t length = 0;
    std::uint16_t revision = 0;
    std::uint16_t type = 0;
};

struct Issue {
    std::string code;
    std::string status;
    std::string reason;
    int signature_index = -1;
    int signer_index = -1;
    int first_section_index = -1;
    int second_section_index = -1;
    std::uint64_t overlap_start = 0;
    std::uint64_t overlap_end = 0;
};

// Supplemental evidence never supplies trust, a timestamp or a signer to the input.
struct CatalogEvidence {
    std::string file;
    std::string digest_kind;
    std::string member_sha256;
    Verification verification;
    std::vector<Signature> signatures;
    std::vector<Issue> issues;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
    std::string legacy_member_sha1; // Validated v1 reference, diagnostic only.
    std::string catalog_verification = "not_performed"; // Signed CTL alone, before the member requirement.
    std::string catalog_sha256; // Complete file, including unsigned metadata.
    std::size_t catalog_size = 0;
    std::size_t windows_sha256_rank = 0; // One-based database positions. Zero means no observation.
    std::size_t windows_sha1_rank = 0;
};

// Windows resource configuration of the input itself. These checksums
// describe resource compatibility and never bind a file to a signature.
struct WindowsMuiResource {
    std::string type; // main or language_specific
    std::string language;
    std::string checksum;
    std::string service_checksum;
};

// Diagnostic only. Neither a native decision nor a different candidate can
// substitute for verification of the input or any individual catalog pair.
struct WindowsSignatureSource {
    std::string kind = "unknown"; // catalog, embedded or unknown
    std::string status = "unavailable";
    std::string signer_sha256;
    std::string signature_value_sha256;
    std::vector<std::size_t> matching_candidates; // Zero-based indexes in CatalogDiscovery::candidates.
    std::string diagnostic;
    // Native SIP observation, independent of the project's SHA-256 membership gate.
    std::string observed_member_tag;
    std::optional<WindowsMuiResource> mui_resource;
};

// A reference into the independently verified evidence, never a replacement
// for either the native observation or the primary file verification.
struct StrictCatalogSelection {
    std::string status = "unavailable"; // windows, alternative, no_alternative, ineligible, unavailable
    std::optional<std::size_t> candidate_index;
    std::vector<std::size_t> eligible_candidates; // In preference order, including identical copies.
    std::string reason;
};

struct CatalogDiscovery {
    std::string source; // windows or directories
    std::string status; // complete, no_match, partial, unavailable or unsupported
    std::vector<CatalogEvidence> candidates;
    std::vector<std::string> warnings;
    std::optional<WindowsSignatureSource> windows_source;
    std::optional<StrictCatalogSelection> strict_selection;
};

// References one complete verification. Catalog and embedded indexes are mutually exclusive.
struct StrictSignatureSelection {
    std::string source; // windows_catalog, alternative_catalog, embedded or none
    std::string reason;
    std::optional<std::size_t> candidate_index; // CatalogDiscovery::candidates
    std::optional<std::size_t> signature_index; // Analysis::signatures
    std::optional<std::size_t> signer_index; // Signature::signers
};

struct Analysis {
    std::string file;
    std::string pe_format;
    std::uint16_t machine = 0;
    std::uint64_t certificate_table_offset = 0;
    std::uint32_t certificate_table_size = 0;
    std::vector<CertificateRecord> certificate_records;
    std::vector<Signature> signatures;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
    std::string signature_type = "none";
    std::string catalog_file;
    Verification verification; // Primary signer details with an all-signers overall verdict.
    std::string subject = "pe";
    std::string signed_scope; // RDP settings only.
    std::string status = "not_checked"; // Integrity of at least one signature, subject to layout checks.
    std::string trust = "not_checked";
    std::string authentihash_sha256; // Strict PE layout only, including unsigned images.
    std::vector<Issue> issues;
    std::optional<CatalogEvidence> catalog_evidence;
    std::optional<CatalogDiscovery> catalog_discovery;
    std::optional<StrictSignatureSelection> strict_signature_selection;
};

// Metadata fields are declarations; verification verdicts are separate and
// populated on verification (also implied by offline_roots and revoked_certificates).
// Unsafe PE layouts throw ParseError. Recoverable table errors and section overlaps
// retain signer evidence in a malformed report. File and Options overloads resolve a local
// certificate chain without network or trust validation; analyze_bytes without
// Options only parses embedded metadata.
Analysis analyze_file(const std::filesystem::path& file);
Analysis analyze_bytes(const std::vector<std::uint8_t>& bytes);
Analysis analyze_file(const std::filesystem::path& file, const Options& options);
Analysis analyze_bytes(const std::vector<std::uint8_t>& bytes, const Options& options);
std::vector<std::uint8_t> authenticode_digest(
    const std::vector<std::uint8_t>& bytes, const std::string& algorithm_oid);
std::string to_json(const Analysis& analysis);
std::string to_text(const Analysis& analysis);

} // namespace pesign
