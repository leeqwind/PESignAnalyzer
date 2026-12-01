#pragma once

#include "pesign/analyzer.h"
#include <array>
#include <map>
#include <memory>

namespace pesign::detail {

struct TrustSources;
using ImageDigests = std::map<std::string, std::vector<std::uint8_t>>;
void compute_image_digests(const std::vector<std::uint8_t>& bytes,
                          const std::vector<std::string>& algorithms, ImageDigests& output);
struct AnalysisContext : Options {
    explicit AnalysisContext(const Options& options) : Options(options) {}
    mutable std::array<std::shared_ptr<TrustSources>, 3> trust;
    mutable ImageDigests digests;
    const std::vector<std::uint8_t>& digest(const std::vector<std::uint8_t>& pe,
                                            const std::string& oid) const {
        const auto found = digests.find(oid);
        if (found != digests.end()) return found->second;
        compute_image_digests(pe, {oid}, digests);
        return digests.at(oid);
    }
};

// Accepts the WIN_CERTIFICATE payload (zero alignment padding is allowed).
// Appends the outer signature and nested signatures; errors are kept in result.
void parse_pkcs7(const std::uint8_t* data, std::size_t size,
                 std::size_t certificate_record, Analysis& result,
                 const AnalysisContext* chain_options = nullptr);

Analysis parse_pe_metadata(const std::vector<std::uint8_t>& bytes,
                           const AnalysisContext* chain_options);

} // namespace pesign::detail
