#include "verification_internal.h"

#include <openssl/evp.h>
#include <openssl/objects.h>

#include <algorithm>
#include <memory>
#include <utility>

#include "shared/pe_layout.h"

namespace pesign::detail {
// SPC_PE_IMAGE_PAGE_HASHES_V2, restricted to the 4 KiB PE profile.
// The Authenticode digest still covers the complete image, including gaps
// and overlays. This independent table covers headers and raw section pages.
std::vector<std::uint8_t> compute_pe_page_hashes(const std::vector<std::uint8_t>& pe) {
    constexpr std::size_t page_size = 4096, record_size = 4 + 32;
    const auto layout = pesign_image::hash_layout<ParseError>(pe.data(), pe.size());
    const pesign_image::Layout<ParseError> view(pe.data(), pe.size());
    const std::size_t nt = view.u32(60), optional = nt + 24;
    const std::size_t count = view.u16(nt + 6), sections = optional + view.u16(nt + 20);
    const std::size_t headers = view.u32(optional + 60);
    if (layout.ranges.size() < 3 || !count || count > 96 || headers > page_size ||
        view.u32(optional + 32) != page_size || pe.size() > UINT32_MAX)
        throw ParseError("Unsupported PE layout for catalog page hashes");

    std::vector<std::uint8_t> table;
    std::array<std::uint8_t, page_size> page{};
    auto append = [&](std::size_t offset, std::size_t length) {
        if (table.size() > max_table_bytes - record_size)
            throw ParseError("PE page hash table exceeds limit");
        const auto pos = table.size();
        table.resize(pos + record_size);
        for (unsigned i = 0; i < 4; ++i)
            table[pos + i] = static_cast<std::uint8_t>(offset >> (8 * i));
        // A terminal record has an all-zero digest, not a hash of empty input.
        if (length && EVP_Digest(page.data(), length, table.data() + pos + 4, nullptr, EVP_sha256(), nullptr) != 1)
            throw ParseError("Cannot compute PE page hash");
    };

    // Omit CheckSum and the security directory. The padding length is
    // determined by SizeOfHeaders before those 12 bytes are omitted.
    std::size_t used = 0;
    for (std::size_t i = 0; i < 3; ++i) {
        const auto& range = layout.ranges[i];
        const auto end = (std::min)(range.second, headers);
        if (range.first > end || end - range.first > page.size() - used)
            throw ParseError("Invalid PE page hash header");
        std::copy_n(pe.data() + range.first, end - range.first, page.data() + used);
        used += end - range.first;
    }
    append(0, used + (page_size - headers));
    std::size_t last = headers;
    for (std::size_t i = 0; i < count; ++i) {
        const auto section = sections + i * 40;
        const std::size_t size = view.u32(section + 16), start = view.u32(section + 20);
        if (!size) continue;
        // hash_layout has checked file bounds, certificate placement and overlaps.
        if (start < last) throw ParseError("Unordered PE sections in page hash profile");
        last = start + size;
        for (std::size_t pos = start; pos < last; ) {
            const auto length = (std::min)(page_size, last - pos);
            std::copy_n(pe.data() + pos, length, page.data());
            std::fill(page.begin() + length, page.end(), 0);
            append(pos, page_size);
            pos += length;
        }
    }
    if (last == headers) throw ParseError("Missing raw sections in PE page hash profile");
    append(last, 0);
    return table;
}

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
