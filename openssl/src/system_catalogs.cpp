#include "verification_internal.h"

#ifdef _WIN32
#include <windows.h>
#include <wintrust.h>
#include <mscat.h>

#endif

namespace pesign::detail {
#ifdef _WIN32
namespace {
struct CatalogSearch {
    HCATADMIN admin = nullptr;
    HCATINFO current = nullptr;
    ~CatalogSearch() {
        if (current) CryptCATAdminReleaseCatalogContext(admin, current, 0);
        if (admin) CryptCATAdminReleaseContext(admin, 0);
    }
};

std::filesystem::path catalog_path(const wchar_t* name) {
    std::filesystem::path path(name);
#ifndef _WIN64
    // The catalog database returns native System32 paths even under WOW64.
    BOOL wow64 = FALSE;
    wchar_t windows[MAX_PATH]{};
    auto length = GetWindowsDirectoryW(windows, MAX_PATH);
    if (length && length < MAX_PATH && IsWow64Process(GetCurrentProcess(), &wow64) && wow64) {
        const auto prefix = (std::filesystem::path(windows) / L"System32").wstring() + L"\\";
        if (!_wcsnicmp(name, prefix.c_str(), prefix.size()))
            return std::filesystem::path(windows) / L"Sysnative" / (name + prefix.size());
    }
#endif
    return path;
}
} // namespace
#endif

// Query by the digest of the exact bytes already read. The database only
// locates files. Each returned CTL and its signatures still need verification.
SystemCatalogs system_catalogs(const AnalysisContext& options, CatalogDiscovery& discovery) {
    SystemCatalogs paths;
#ifdef _WIN32
    using Acquire = BOOL (WINAPI*)(HCATADMIN*, const GUID*, LPCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
    const auto acquire = reinterpret_cast<Acquire>(
        GetProcAddress(GetModuleHandleW(L"wintrust.dll"), "CryptCATAdminAcquireContext2"));
    if (!acquire) {
        discovery.status = "unavailable";
        discovery.warnings.push_back("Windows catalog database lookup is unavailable");
        return paths;
    }
    const auto warn = [&](const std::string& message) {
        discovery.status = "partial";
        discovery.warnings.push_back(message);
    };
    for (const auto* digest : {&options.catalog_member_sha256, &options.catalog_member_sha1}) {
        if (digest->empty()) continue;
        CatalogSearch search;
        const auto algorithm = digest->size() == 32 ? L"SHA256" : L"SHA1";
        if (!acquire(&search.admin, nullptr, algorithm, nullptr, 0)) {
            warn("Cannot open Windows catalog context: " + std::to_string(GetLastError()));
            continue;
        }
        auto hash = *digest;
        for (std::size_t n = 0; ; ++n) {
            SetLastError(ERROR_SUCCESS);
            // Continuing the enumeration consumes the previous context.
            search.current = CryptCATAdminEnumCatalogFromHash(search.admin, hash.data(),
                static_cast<DWORD>(hash.size()), 0, search.current ? &search.current : nullptr);
            if (!search.current) {
                const auto error = GetLastError();
                if (error != ERROR_SUCCESS && error != ERROR_NOT_FOUND &&
                    error != static_cast<DWORD>(CRYPT_E_NOT_FOUND))
                    warn("Windows catalog query failed: " + std::to_string(error));
                break;
            }
            if (n >= max_catalog_candidates) {
                warn("Windows catalog enumeration limit reached");
                break;
            }
            CATALOG_INFO info{};
            info.cbStruct = sizeof(info);
            if (!CryptCATCatalogInfoFromContext(search.current, &info, 0)) {
                warn("Cannot resolve a Windows catalog path: " + std::to_string(GetLastError()));
                continue;
            }
            const auto path = catalog_path(info.wszCatalogFile);
            if (paths.size() == max_catalog_candidates && !paths.count(path)) {
                warn("Catalog candidate limit reached");
                return paths;
            }
            auto& ranks = paths[path];
            auto& rank = digest->size() == 32 ? ranks.sha256 : ranks.sha1;
            if (!rank) rank = n + 1;
        }
    }
#else
    (void)options;
    discovery.status = "unavailable";
    discovery.warnings.push_back("Use --catalog-dir to discover catalog evidence outside Windows");
#endif
    return paths;
}
} // namespace pesign::detail
