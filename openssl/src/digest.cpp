#include "verification_internal.h"

#include <openssl/evp.h>
#include <openssl/objects.h>

#include <algorithm>
#include <memory>
#include <utility>

#include "shared/pe_layout.h"

namespace pesign::detail {
void compute_image_digests(const std::vector<std::uint8_t>& bytes,
                          const std::vector<std::string>& algorithms, ImageDigests& output,
                          bool allow_overlap) {
    using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    std::map<std::string, Context> active;
    for (const auto& oid : algorithms) {
        if (output.count(oid) || active.count(oid)) continue;
        std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> object(
            OBJ_txt2obj(oid.c_str(), 0), ASN1_OBJECT_free);
        const EVP_MD* algorithm = object ? EVP_get_digestbyobj(object.get()) : nullptr;
        const int size = algorithm ? EVP_MD_get_size(algorithm) : 0;
        if (size <= 0 || size > EVP_MAX_MD_SIZE || (EVP_MD_get_flags(algorithm) & EVP_MD_FLAG_XOF))
            throw ParseError("Unsupported image digest algorithm: " + oid);
        Context context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!context || EVP_DigestInit_ex(context.get(), algorithm, nullptr) != 1)
            throw ParseError("Cannot initialize Authenticode digest");
        active.emplace(oid, std::move(context));
    }
    if (active.empty()) return;
    pesign_image::SectionOverlap evidence;
    const auto layout = pesign_image::hash_layout<ParseError>(
        bytes.data(), bytes.size(), allow_overlap ? &evidence : nullptr);
    for (const auto& range : layout.ranges) {
        for (std::size_t pos = range.first; pos < range.second; ) {
            const auto length = (std::min)(range.second - pos, std::size_t(65536));
            for (const auto& item : active)
                if (EVP_DigestUpdate(item.second.get(), bytes.data() + pos, length) != 1)
                    throw ParseError("Cannot update Authenticode digest");
            pos += length;
        }
    }
    for (const auto& item : active) {
        unsigned size = 0;
        std::uint8_t digest[EVP_MAX_MD_SIZE];
        if (EVP_DigestFinal_ex(item.second.get(), digest, &size) != 1)
            throw ParseError("Cannot finalize Authenticode digest");
        output[item.first].assign(digest, digest + size);
    }
}
} // namespace pesign::detail

namespace pesign {
std::vector<std::uint8_t> authenticode_digest(
    const std::vector<std::uint8_t>& bytes, const std::string& algorithm_oid) {
    detail::ImageDigests result;
    detail::compute_image_digests(bytes, {algorithm_oid}, result);
    return std::move(result.at(algorithm_oid));
}
} // namespace pesign
