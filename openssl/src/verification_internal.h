#pragma once

#include "internal.h"

#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <optional>

namespace pesign::detail {

struct ChainResult {
    std::string status = "untrusted";
    std::string revocation = "not_checked";
    int error_code = 0;
    std::vector<Certificate> chain;
    std::vector<std::vector<std::uint8_t>> encoded_chain;
    std::vector<std::string> details;
};

struct HttpResponse {
    bool success = false;
    long status_code = 0;
    std::vector<std::uint8_t> body;
    std::string error;
};

std::vector<std::uint8_t> read_file(const std::filesystem::path& file,
    std::size_t maximum_bytes = 1024u * 1024u * 1024u);

// GET when request_body is empty, POST otherwise. HTTP/HTTPS only, bounded.
HttpResponse http_request(const std::string& url,
    const std::vector<std::uint8_t>& request_body = {},
    const std::string& content_type = {}, unsigned timeout_seconds = 10,
    std::size_t maximum_bytes = 16u * 1024u * 1024u);

ChainResult verify_chain(X509* signer, STACK_OF(X509)* untrusted,
    const AnalysisContext& options, std::optional<std::time_t> signing_time, bool timestamp,
    STACK_OF(X509_CRL)* embedded_crls = nullptr, bool rfc3161 = true);

// Offline metadata only: ordered issuer signatures are checked, but validity,
// purpose, trust and revocation are not. Status is built, partial or unavailable.
ChainResult build_certificate_chain(X509* signer, STACK_OF(X509)* untrusted,
    const AnalysisContext& options);

Certificate certificate_metadata(X509* certificate);

// PKCS#7 metadata must already have been appended for this certificate record.
// Verifies each parsed signer, including nested signatures, in place.
void verify_pkcs7(const std::uint8_t* data, std::size_t size,
    std::size_t certificate_record, const std::vector<std::uint8_t>& pe,
    const AnalysisContext& options, Analysis& result, bool catalog = false);

bool catalog_within_limits(const std::vector<std::uint8_t>& bytes);
bool catalog_content_valid(const std::uint8_t* data, std::size_t size);
std::string embedded_pe_image_check(const std::uint8_t* data, std::size_t size,
                                    const AnalysisContext& options, const std::vector<std::uint8_t>& pe);
CatalogMembership catalog_membership(const std::uint8_t* data, std::size_t size,
                                     const AnalysisContext& options, const std::vector<std::uint8_t>& pe);
std::vector<std::uint8_t> compute_pe_page_hashes(const std::vector<std::uint8_t>& pe);
constexpr std::size_t max_catalog_candidates = 64;
struct CatalogRanks {
    std::size_t sha256 = 0;
    std::size_t sha1 = 0;
};
using SystemCatalogs = std::map<std::filesystem::path, CatalogRanks>;
SystemCatalogs system_catalogs(const AnalysisContext& options, CatalogDiscovery& discovery);
WindowsSignatureSource windows_signature_source(const std::filesystem::path& file,
                                               const std::vector<std::uint8_t>& bytes);
std::string observed_catalog_tag(const wchar_t* tag, const std::uint8_t* digest, std::size_t size);
void match_windows_source(WindowsSignatureSource& source, const CatalogDiscovery& discovery);
StrictCatalogSelection select_strict_catalog(const CatalogDiscovery& discovery, const AnalysisContext& options);
StrictSignatureSelection select_strict_signature(const Analysis& analysis, const AnalysisContext& options);
bool catalog_content_contains(const std::uint8_t* data, std::size_t size,
    const std::vector<std::uint8_t>& digest);

// Root orchestration: catalog metadata, discovery, verification and summary.
Analysis analyze_with_options(const std::vector<std::uint8_t>& bytes,
    const std::filesystem::path& file, const Options& options);

} // namespace pesign::detail
