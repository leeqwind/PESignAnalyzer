#pragma once

#include "pesign/analyzer.h"
#include <array>
#include <map>
#include <memory>
#include <set>

namespace pesign::detail {

struct TrustSources;
constexpr std::size_t max_table_bytes = 8u * 1024u * 1024u;
constexpr std::size_t max_catalog_bytes = 64u * 1024u * 1024u;
constexpr std::size_t max_signatures = 16;
constexpr unsigned max_depth = 4;
constexpr int max_signers = 8;
constexpr int max_certificates = 64;
constexpr int max_attributes = 128;
constexpr std::size_t max_signed_metadata = 256u * 1024u;
constexpr const char* sha256_oid = "2.16.840.1.101.3.4.2.1";
std::string hex_bytes(const std::vector<std::uint8_t>& bytes);
void summarize(Analysis& result, bool verify);
void limit_exceeded(Analysis& result, const std::string& message);
using ImageDigests = std::map<std::string, std::vector<std::uint8_t>>;
void compute_image_digests(const std::vector<std::uint8_t>& bytes,
                          const std::vector<std::string>& algorithms, ImageDigests& output,
                          bool allow_overlap = false);
struct SubjectData {
    std::vector<std::uint8_t> content, legacy_content, metadata, metadata_hash;
    bool enhanced = false;
    bool legacy_only = false;
    std::string binding_error;
    std::size_t package_hash_size = 0;
};
enum class CatalogMemberKind { pe, flat, cab };

struct AnalysisContext : Options {
    explicit AnalysisContext(const Options& options) : Options(options) {}
    mutable std::array<std::shared_ptr<TrustSources>, 3> trust;
    mutable ImageDigests digests;
    // Per analyzed PE, shared by its catalog candidates and nested CTLs.
    // Empty after a failed computation. Never cache bytes supplied by a CTL.
    mutable std::optional<std::vector<std::uint8_t>> pe_page_hashes;
    bool allow_overlap = false;
    std::set<std::string> revoked;
    std::vector<std::uint8_t> detached;
    std::vector<std::uint8_t> catalog_member_sha256;
    std::vector<std::uint8_t> catalog_member_sha1;
    CatalogMemberKind catalog_member_kind = CatalogMemberKind::pe;
    SubjectData format;
    std::string subject = "pe";
    std::size_t wim_end = 0, cab_end = 0;
    const std::vector<std::uint8_t>& digest(const std::vector<std::uint8_t>& pe,
                                            const std::string& oid) const {
        const auto found = digests.find(oid);
        if (found != digests.end()) return found->second;
        if (subject == "pe") compute_image_digests(pe, {oid}, digests, allow_overlap);
        else compute_subject_digest(pe, oid);
        return digests.at(oid);
    }
    void compute_subject_digest(const std::vector<std::uint8_t>& bytes, const std::string& oid) const;
};

bool analyze_subject(const std::vector<std::uint8_t>& bytes, const std::string& filename,
                     AnalysisContext& options, Analysis& result, bool verify, bool resolve_chains);
void configure_trust(AnalysisContext& options);

// Accepts the WIN_CERTIFICATE payload (zero alignment padding is allowed).
// Appends the outer signature and nested signatures; errors are kept in result.
void parse_pkcs7(const std::uint8_t* data, std::size_t size,
                 std::size_t certificate_record, Analysis& result,
                 const AnalysisContext* chain_options = nullptr, std::size_t* remaining_input = nullptr);

Analysis parse_pe_metadata(const std::vector<std::uint8_t>& bytes,
                           const AnalysisContext* chain_options);

} // namespace pesign::detail
