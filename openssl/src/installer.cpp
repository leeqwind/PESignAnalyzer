#include "formats.h"

namespace pesign::detail::formats {
namespace {

constexpr std::uint32_t end_chain = 0xfffffffe, free_sector = 0xffffffff;
constexpr std::size_t mini_cutoff = 4096, mini_size = 64, entry_size = 128;

struct Entry {
    std::size_t offset;
    Bytes name; // UTF-16LE without the terminator
    bool stream;
};

// MSISIP compares raw name bytes, putting the longer name first on a shared prefix.
bool before(const Entry& a, const Entry& b) {
    const int order = std::memcmp(a.name.data(), b.name.data(), std::min(a.name.size(), b.name.size()));
    return order ? order < 0 : a.name.size() > b.name.size();
}

bool named(const Entry& e, std::u16string_view value) {
    if (e.name.size() != value.size() * 2) return false;
    for (std::size_t i = 0; i < value.size(); ++i)
        if (u16(e.name, i * 2) != value[i]) return false;
    return true;
}

class CompoundFile {
    const Bytes& file;
    SubjectData& data;
    std::size_t sector_size, sector_count, remaining = max_expanded;
    std::vector<std::size_t> fat_sectors;
    std::vector<bool> sectors, minis, entries;
    Bytes directory, mini_fat, mini_stream, signature;

    std::size_t claim(std::uint32_t sector) {
        check(sector < sector_count && !sectors[sector], "Invalid or repeated CFB sector");
        sectors[sector] = true;
        return (static_cast<std::size_t>(sector) + 1) * sector_size;
    }

    void load_fat() {
        const auto count = u32(file, 44);
        check(count && count <= sector_count, "Invalid CFB FAT count");
        const auto collect = [&](std::size_t pos, std::size_t length) {
            for (std::size_t i = 0; i < length && fat_sectors.size() < count; ++i)
                fat_sectors.push_back(claim(u32(file, pos + 4 * i)));
        };
        collect(76, 109);
        auto sector = u32(file, 68);
        const auto difat_count = u32(file, 72);
        check(difat_count <= sector_count, "Invalid CFB DIFAT count");
        for (std::uint32_t i = 0; i < difat_count; ++i) {
            const auto pos = claim(sector);
            collect(pos, sector_size / 4 - 1);
            sector = u32(file, pos + sector_size - 4);
        }
        check(fat_sectors.size() == count && (sector == end_chain || !difat_count), "Incomplete CFB DIFAT");
    }

    std::uint32_t next(std::uint32_t index) const {
        const auto per_sector = sector_size / 4;
        check(index / per_sector < fat_sectors.size(), "Incomplete CFB allocation table");
        return u32(file, fat_sectors[index / per_sector] + (index % per_sector) * 4);
    }

    void read_stream(std::size_t entry, bool root, Bytes& out) {
        auto sector = u32(directory, entry + 116);
        const std::uint64_t size = sector_size == 512 ? u32(directory, entry + 120) : u64(directory, entry + 120);
        limit(size <= remaining && (&out != &signature || size <= max_table_bytes));
        if (!root) remaining -= static_cast<std::size_t>(size);
        const bool mini = !root && size < mini_cutoff;
        const auto width = mini ? mini_size : sector_size;
        for (std::size_t n = static_cast<std::size_t>(size); n;) {
            const auto take = std::min(width, n);
            if (mini) {
                check(sector < minis.size() && !minis[sector], "Invalid or repeated CFB mini sector");
                minis[sector] = true;
                append(out, mini_stream, sector * mini_size, take);
                sector = u32(mini_fat, sector * 4);
            } else {
                append(out, file, claim(sector), take);
                sector = next(sector);
            }
            n -= take;
        }
        check(!size || sector == end_chain, "CFB chain exceeds declared length");
    }

    void load_directory() {
        for (auto sector = u32(file, 48); sector != end_chain; sector = next(sector)) {
            limit(directory.size() < entry_size * max_entries);
            append(directory, file, claim(sector), sector_size);
        }
        check(!directory.empty() && directory[66] == 5, "Missing CFB root");
        entries.resize(directory.size() / entry_size);
        entries[0] = true;
    }

    void load_minis() {
        auto sector = u32(file, 60);
        const auto count = u32(file, 64);
        limit(count <= (max_expanded / mini_size * 4) / sector_size);
        for (std::uint32_t i = 0; i < count; ++i) {
            append(mini_fat, file, claim(sector), sector_size);
            sector = next(sector);
        }
        check(!count || sector == end_chain, "Incorrect CFB mini FAT size");
        read_stream(0, true, mini_stream);
        minis.resize((mini_stream.size() + mini_size - 1) / mini_size);
    }

    std::vector<Entry> children(std::size_t parent) {
        std::vector<std::uint32_t> pending{u32(directory, parent + 76)};
        std::vector<Entry> result;
        while (!pending.empty()) {
            const auto id = pending.back();
            pending.pop_back();
            if (id == free_sector) continue;
            limit(id < max_entries);
            check(id < entries.size() && !entries[id], "Invalid CFB directory tree");
            entries[id] = true;
            const auto p = id * entry_size;
            const auto type = directory[p + 66];
            const auto len = u16(directory, p + 64);
            check((type == 1 || type == 2) && len >= 4 && len <= 64 && !(len % 2) &&
                  u16(directory, p + len - 2) == 0, "Invalid CFB entry");
            for (std::size_t j = 0; j + 2 < len; j += 2)
                check(u16(directory, p + j) != 0, "Embedded NUL in CFB name");
            result.push_back({p, Bytes(directory.begin() + p, directory.begin() + p + len - 2), type == 2});
            pending.push_back(u32(directory, p + 68));
            pending.push_back(u32(directory, p + 72));
        }
        std::sort(result.begin(), result.end(), before);
        for (std::size_t i = 1; i < result.size(); ++i)
            check(result[i - 1].name != result[i].name, "Duplicate CFB name");
        return result;
    }

    void storage(std::size_t p, unsigned depth, const std::vector<Entry>& nodes) {
        limit(depth < 64);
        // Metadata is pre-order. The content digest includes each storage CLSID last.
        for (const auto& e : nodes) {
            if (depth == 0 && named(e, u"\005DigitalSignature")) {
                check(e.stream, "Invalid installer signature stream");
                read_stream(e.offset, false, signature);
                check(!signature.empty(), "Empty installer signature");
                continue;
            }
            if (depth == 0 && named(e, u"\005MsiDigitalSignatureEx")) {
                check(e.stream, "Invalid extended installer signature");
                data.enhanced = true;
                read_stream(e.offset, false, data.metadata_hash);
                // Excluded from its own metadata, but hashed as a normal stream
                // at this position. Encoded MSI names can sort before U+0005.
                limit(data.metadata_hash.size() <= EVP_MAX_MD_SIZE);
                append(data.content, data.metadata_hash, 0, data.metadata_hash.size());
                continue;
            }
            append(data.metadata, e.name, 0, e.name.size());
            if (e.stream) append(data.metadata, directory, e.offset + 120, 4);
            else append(data.metadata, directory, e.offset + 80, 16);
            append(data.metadata, directory, e.offset + 96, 20);
            if (e.stream) read_stream(e.offset, false, data.content);
            else storage(e.offset, depth + 1, children(e.offset));
        }
        append(data.content, directory, p + 80, 16);
    }

public:
    CompoundFile(const Bytes& input, SubjectData& output) : file(input), data(output) {
        bounds(file, 0, 512);
        const auto major = u16(file, 26);
        const auto shift = u16(file, 30);
        check(!std::memcmp(file.data(), "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8) &&
              ((major == 3 && shift == 9) || (major == 4 && shift == 12)) &&
              u16(file, 28) == 0xfffe && u16(file, 32) == 6 && u32(file, 56) == mini_cutoff,
              "Invalid CFB header");
        sector_size = std::size_t{1} << shift;
        check(file.size() % sector_size == 0, "Unaligned CFB file");
        sector_count = file.size() / sector_size - 1;
        sectors.resize(sector_count);
    }

    Bytes extract() {
        load_fat();
        load_directory();
        const auto root = children(0);
        if (std::none_of(root.begin(), root.end(), [](const Entry& e) {
                return e.stream && named(e, u"\005DigitalSignature");
            })) throw Error("No installer signature", "unsigned");
        load_minis();
        append(data.metadata, directory, 80, 20);
        storage(0, 0, root);
        return std::move(signature);
    }
};

} // namespace

Bytes installer(const Bytes& input, SubjectData& data) {
    return CompoundFile(input, data).extract();
}

} // namespace pesign::detail::formats
