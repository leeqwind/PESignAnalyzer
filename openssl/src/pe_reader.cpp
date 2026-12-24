#include "verification_internal.h"
#include "shared/pe_layout.h"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <utility>

namespace pesign {
namespace {

constexpr std::uint64_t max_file_size = 1024ULL * 1024ULL * 1024ULL;
constexpr std::size_t max_certificate_records = 32;

std::string hex16(std::uint16_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << std::setfill('0') << std::setw(4) << value;
    return out.str();
}

std::string record_label(std::size_t index) {
    return "Certificate record " + std::to_string(index);
}

} // namespace

Analysis detail::parse_pe_metadata(const std::vector<std::uint8_t>& bytes,
                                  const AnalysisContext* chain_options) {
    pesign_image::SectionOverlap overlap;
    pesign_image::HashLayout layout;
    try {
        layout = pesign_image::hash_layout<ParseError>(bytes.data(), bytes.size(), &overlap);
    } catch (const ParseError& error) {
        throw ParseError(error.what(), "pe_layout_malformed");
    }
    const pesign_image::Layout<ParseError> reader(bytes.data(), bytes.size());
    const std::size_t pe_offset = reader.u32(0x3c);
    Analysis result;
    result.machine = reader.u16(pe_offset + 4);
    result.pe_format = reader.u16(pe_offset + 24) == 0x10b ? "PE32" : "PE32+";
    if (overlap.end) {
        Issue issue;
        issue.code = "pe_section_raw_overlap";
        issue.first_section_index = static_cast<int>(overlap.first);
        issue.second_section_index = static_cast<int>(overlap.second);
        issue.overlap_start = overlap.start;
        issue.overlap_end = overlap.end;
        result.issues.push_back(issue);
        result.status = "malformed";
        result.errors.push_back("Overlapping PE sections; signature evidence only");
    }

    const auto table_offset = layout.certificate_offset;
    const auto table_size = layout.certificate_size;
    result.certificate_table_offset = table_offset;
    result.certificate_table_size = static_cast<std::uint32_t>(table_size);
    if (!table_size) return result;
    if (table_size > max_table_bytes) {
        limit_exceeded(result, "Certificate table exceeds 8 MiB");
        return result;
    }
    const std::size_t table_end = table_offset + table_size;
    const auto bad_record = [&](const char* reason) {
        if (result.signatures.empty()) throw ParseError(reason, "pe_certificate_table_malformed");
        result.status = "malformed";
        result.errors.push_back(reason);
        Issue issue;
        issue.code = "pe_certificate_table_malformed";
        issue.reason = reason;
        result.issues.push_back(issue);
    };
    std::size_t remaining_input = 2 * max_table_bytes;
    std::size_t cursor = table_offset;
    while (cursor < table_end) {
        if (result.certificate_records.size() >= max_certificate_records) {
            if (result.signatures.empty())
                throw ParseError("Certificate table exceeds 32 records", "signature_limit_exceeded");
            limit_exceeded(result, "Certificate table exceeds 32 records");
            break;
        }
        if (table_end - cursor < 8) {
            bad_record("Truncated WIN_CERTIFICATE header");
            break;
        }
        const std::size_t length = reader.u32(cursor);
        if (length < 8) {
            bad_record("WIN_CERTIFICATE length is smaller than its header");
            break;
        }
        if (length > table_end - cursor) {
            bad_record("WIN_CERTIFICATE extends beyond the certificate table");
            break;
        }
        // Round using the remaining length, without length + 7 overflow.
        const std::size_t padding = (8 - (length & 7U)) & 7U;
        if (padding > table_end - cursor - length) {
            bad_record("WIN_CERTIFICATE alignment padding exceeds the certificate table");
            break;
        }
        if (!std::all_of(bytes.begin() + static_cast<std::ptrdiff_t>(cursor + length),
                         bytes.begin() + static_cast<std::ptrdiff_t>(cursor + length + padding),
                         [](std::uint8_t byte) { return byte == 0; })) {
            bad_record("WIN_CERTIFICATE alignment padding is not zero");
            break;
        }

        CertificateRecord record;
        record.offset = cursor;
        record.length = static_cast<std::uint32_t>(length);
        record.revision = reader.u16(cursor + 4);
        record.type = reader.u16(cursor + 6);
        const std::size_t index = result.certificate_records.size();
        result.certificate_records.push_back(record);
        if (record.revision != 0x0100 && record.revision != 0x0200) {
            result.warnings.push_back(record_label(index) + " has unknown revision " +
                                      hex16(record.revision));
        }
        if (record.type != 2 || (record.revision != 0x0100 && record.revision != 0x0200)) {
            Issue issue;
            issue.code = "pe_certificate_table_incomplete";
            issue.status = "unsupported";
            issue.reason = record_label(index);
            result.issues.push_back(issue);
            if (result.status == "not_checked") result.status = "unsupported";
        }
        if (record.type == 2 && (record.revision == 0x0100 || record.revision == 0x0200)) {
            detail::parse_pkcs7(bytes.data() + cursor + 8, length - 8, index, result, chain_options, &remaining_input);
        } else if (record.type != 2) {
            result.warnings.push_back(record_label(index) + " has unsupported type " +
                                      hex16(record.type) + "; payload was not parsed");
        }
        cursor += length + padding;
    }
    return result;
}

Analysis analyze_bytes(const std::vector<std::uint8_t>& bytes) {
    detail::AnalysisContext options(Options{});
    Analysis result;
    if (!detail::analyze_subject(bytes, {}, options, result, false, false))
        result = detail::parse_pe_metadata(bytes, nullptr);
    detail::summarize(result, false);
    return result;
}

namespace detail {
std::vector<std::uint8_t> read_file(const std::filesystem::path& file, std::size_t maximum_bytes) {
    // The filesystem path overload preserves native Unicode paths on Windows.
    std::ifstream input(file, std::ios::binary | std::ios::ate);
    if (!input) {
        throw ParseError("Cannot open input file: " + file.u8string());
    }
    const std::streamoff file_size = input.tellg();
    if (file_size < 0) {
        throw ParseError("Cannot determine input-file size");
    }
    const auto size = static_cast<std::uint64_t>(file_size);
    if (size > max_file_size || size > maximum_bytes || size > std::numeric_limits<std::size_t>::max() ||
        size > static_cast<std::uint64_t>(std::numeric_limits<std::streamsize>::max())) {
        throw ParseError("Input file exceeds the configured size limit");
    }
    input.seekg(0, std::ios::beg);
    if (!input) {
        throw ParseError("Cannot seek input file");
    }
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    if (!bytes.empty()) {
        input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size));
        if (!input || input.gcount() != static_cast<std::streamsize>(size)) {
            throw ParseError("Cannot read the complete input file");
        }
    }
    // Detect concurrent growth instead of silently analyzing an incomplete file.
    if (input.peek() != std::ifstream::traits_type::eof()) {
        throw ParseError("Input file changed while it was being read");
    }
    if (input.bad()) {
        throw ParseError("Cannot finish reading input file");
    }
    return bytes;
}
} // namespace detail

Analysis analyze_file(const std::filesystem::path& file) {
    return analyze_file(file, Options{});
}

Analysis analyze_file(const std::filesystem::path& file, const Options& options) {
    return detail::analyze_with_options(detail::read_file(file), file, options);
}

Analysis analyze_bytes(const std::vector<std::uint8_t>& bytes, const Options& options) {
    return detail::analyze_with_options(bytes, {}, options);
}

} // namespace pesign
