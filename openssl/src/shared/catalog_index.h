#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#endif

namespace pesign_catalog {
#ifdef _WIN32
typedef std::wstring Path;
#else
typedef std::string Path;
#endif

typedef std::function<void(const unsigned char*, std::size_t)> VisitMember;

struct Stamp {
    std::uint64_t volume, id, size, modified, changed;
    bool operator==(const Stamp& other) const {
        return volume == other.volume && id == other.id && size == other.size &&
            modified == other.modified && changed == other.changed;
    }
};

inline bool identify(const Path& path, Stamp& stamp) {
#ifdef _WIN32
    HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    FILE_BASIC_INFO times = {};
    bool ok = GetFileInformationByHandle(file, &info) &&
        GetFileInformationByHandleEx(file, FileBasicInfo, &times, sizeof(times));
    CloseHandle(file);
    if (!ok) return false;
    stamp.volume = info.dwVolumeSerialNumber;
    stamp.id = (std::uint64_t(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    stamp.size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    stamp.modified = times.LastWriteTime.QuadPart;
    stamp.changed = times.ChangeTime.QuadPart;
#else
    struct stat info;
    if (stat(path.c_str(), &info) != 0) return false;
    stamp.volume = info.st_dev;
    stamp.id = info.st_ino;
    stamp.size = info.st_size;
#ifdef __APPLE__
    stamp.modified = std::uint64_t(info.st_mtimespec.tv_sec) * 1000000000 + info.st_mtimespec.tv_nsec;
    stamp.changed = std::uint64_t(info.st_ctimespec.tv_sec) * 1000000000 + info.st_ctimespec.tv_nsec;
#else
    stamp.modified = std::uint64_t(info.st_mtim.tv_sec) * 1000000000 + info.st_mtim.tv_nsec;
    stamp.changed = std::uint64_t(info.st_ctim.tv_sec) * 1000000000 + info.st_ctim.tv_nsec;
#endif
#endif
    return true;
}

// A prefix hit is only a hint. The caller checks signed CTL membership against
// the full digest of the current PE before assigning a catalog or trust verdict.
class Index {
    struct Entry {
        Stamp stamp;
        std::vector<std::uint64_t> prefixes;
    };
    std::map<Path, Entry> entries;
    std::size_t bytes_used;
    std::mutex mutex;
    typedef std::vector<std::vector<unsigned char> > Digests;

    static bool possible(const Entry& entry, const Digests& digests) {
        for (const auto& digest : digests) {
            if (digest.size() < 8) continue;
            std::uint64_t key;
            std::memcpy(&key, digest.data(), sizeof(key));
            if (std::binary_search(entry.prefixes.begin(), entry.prefixes.end(), key)) return true;
        }
        return false;
    }

public:
    Index() : bytes_used(0) {}
    template<class Read>
    bool candidate(const Path& path, const Digests& digests, Read read) {
        Stamp before = {};
        if (!identify(path, before)) return true;
        {
            std::lock_guard<std::mutex> guard(mutex);
            const auto it = entries.find(path);
            if (it != entries.end() && it->second.stamp == before) return possible(it->second, digests);
        }
        Entry fresh;
        fresh.stamp = before;
        const std::size_t max_prefixes = 262144;
        const bool decoded = read([&](const unsigned char* digest, std::size_t size) {
            if (size < sizeof(std::uint64_t) || fresh.prefixes.size() > max_prefixes) return;
            std::uint64_t prefix;
            std::memcpy(&prefix, digest, sizeof(prefix));
            fresh.prefixes.push_back(prefix);
        });
        if (!decoded || fresh.prefixes.size() > max_prefixes) return true;
        std::sort(fresh.prefixes.begin(), fresh.prefixes.end());
        fresh.prefixes.erase(std::unique(fresh.prefixes.begin(), fresh.prefixes.end()), fresh.prefixes.end());
        const bool hit = possible(fresh, digests);
        Stamp after = {};
        if (!identify(path, after) || !(before == after)) return true;
        std::lock_guard<std::mutex> guard(mutex);
        const std::size_t cost = fresh.prefixes.capacity() * sizeof(std::uint64_t);
        const std::size_t limit = 32u * 1024u * 1024u;
        if (cost <= limit) {
            if (bytes_used > limit - cost || entries.size() >= 16384) {
                entries.clear();
                bytes_used = 0;
            }
            Entry& entry = entries[path];
            bytes_used -= entry.prefixes.capacity() * sizeof(std::uint64_t);
            entry.prefixes.swap(fresh.prefixes);
            entry.stamp = after;
            bytes_used += cost;
        }
        return hit;
    }
};
} // namespace pesign_catalog
