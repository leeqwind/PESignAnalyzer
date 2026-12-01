#include "internal.h"
#include "../openssl/src/shared/catalog_index.h"

static pesign_catalog::Index catalogIndex;
BOOL OpenCatalogMessage(LPCWSTR name, HCERTSTORE* store, HCRYPTMSG* message) {
    HANDLE file = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    LARGE_INTEGER size;
    BOOL ok = GetFileSizeEx(file, &size);
    if (ok && (size.QuadPart <= 0 || size.QuadPart > 64 * 1024 * 1024)) {
        SetLastError(size.QuadPart ? ERROR_FILE_TOO_LARGE : CRYPT_E_BAD_ENCODE);
        ok = FALSE;
    }
    if (ok) ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, name, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, NULL, NULL, NULL, store, message, NULL);
    DWORD saved = GetLastError();
    CloseHandle(file);
    SetLastError(saved);
    return ok;
}

static BOOL VisitCatalogMessage(HCRYPTMSG message, const pesign_catalog::VisitMember& visit) {
    char type[128] = {};
    DWORD typeSize = sizeof(type);
    if (!CryptMsgGetParam(message, CMSG_INNER_CONTENT_TYPE_PARAM, 0, type, &typeSize) ||
        strcmp(type, szOID_CTL) != 0) return FALSE;
    BYTE* content = NULL;
    DWORD size = 0;
    if (!MyCryptMsgGetParam(message, CMSG_CONTENT_PARAM, 0, (PVOID*)&content, &size)) return FALSE;
    PCTL_INFO ctl = NULL;
    DWORD decoded = 0;
    BOOL ok = CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_CTL, content, size,
        CRYPT_DECODE_ALLOC_FLAG, NULL, &ctl, &decoded);
    ok = ok && ctl && ctl->SubjectAlgorithm.pszObjId;
    if (ok) {
        const char* oid = ctl->SubjectAlgorithm.pszObjId;
        const bool mixed = !strcmp(oid, "1.3.6.1.4.1.311.12.1.2") || !strcmp(oid, "1.3.6.1.4.1.311.12.1.3");
        const size_t expected = !strcmp(oid, szOID_OIWSEC_sha1) ? 20 :
            !strcmp(oid, szOID_NIST_sha256) ? 32 : !strcmp(oid, szOID_NIST_sha384) ? 48 :
            !strcmp(oid, szOID_NIST_sha512) ? 64 : 0;
        for (DWORD i = 0; i < ctl->cCTLEntry; ++i) {
            const CRYPT_DATA_BLOB& id = ctl->rgCTLEntry[i].SubjectIdentifier;
            if (id.cbData != 20 && id.cbData != 32 && id.cbData != 48 && id.cbData != 64) continue;
            if (mixed || expected == id.cbData) visit(id.pbData, id.cbData);
        }
    }
    LocalFree(ctl);
    LocalFree(content);
    return ok;
}

BOOL CatalogMessageContains(HCRYPTMSG message, const CatalogDigests& digests) {
    bool found = false;
    BOOL ok = VisitCatalogMessage(message, [&](const BYTE* bytes, size_t size) {
        if (found) return;
        for (const auto& digest : digests) {
            if (digest.size() == size && std::equal(digest.begin(), digest.end(), bytes)) { found = true; break; }
        }
    });
    if (!ok || !found) SetLastError(ok ? CRYPT_E_NO_MATCH : CRYPT_E_BAD_ENCODE);
    return ok && found;
}

BOOL CatalogContainsAnyDigest(LPCWSTR name, const CatalogDigests& digests) {
    HCRYPTMSG message = NULL;
    if (!OpenCatalogMessage(name, NULL, &message)) return FALSE;
    BOOL found = CatalogMessageContains(message, digests);
    const DWORD error = GetLastError();
    CryptMsgClose(message);
    SetLastError(error);
    return found;
}

BOOL FindCatalogInDirectory(
    CONST std::wstring & Directory,
    CONST std::vector<std::vector<BYTE> > & Digests,
    std::wstring & CatalogName
) {
    WIN32_FIND_DATAW findData = { 0 };
    std::wstring pattern = Directory + L"\\*.cat";
    HANDLE findHandle = FindFirstFileW(pattern.c_str(), &findData);
    if (findHandle != INVALID_HANDLE_VALUE)
    {
        do
        {
            if (!(findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
            {
                std::wstring candidate = Directory + L"\\" +
                    findData.cFileName;
                if (catalogIndex.candidate(candidate, Digests, [&](const pesign_catalog::VisitMember& visit) {
                        HCRYPTMSG message = NULL;
                        if (!OpenCatalogMessage(candidate.c_str(), NULL, &message)) return false;
                        BOOL ok = VisitCatalogMessage(message, visit);
                        CryptMsgClose(message);
                        return ok != FALSE;
                    }) && CatalogContainsAnyDigest(candidate.c_str(), Digests))
                {
                    CatalogName = candidate;
                    FindClose(findHandle);
                    return TRUE;
                }
            }
        } while (FindNextFileW(findHandle, &findData));
        FindClose(findHandle);
    }
    return FALSE;
}

BOOL FindCatalogForFile(const CatalogDigests& digests, std::wstring& CatalogName) {
    CatalogName.clear();
    WCHAR windowsDirectory[MAX_PATH] = { 0 };
    UINT windowsLength = GetWindowsDirectoryW(windowsDirectory, MAX_PATH);
    if (!windowsLength || windowsLength >= MAX_PATH) return FALSE;
    std::wstring catalogRoot = windowsDirectory;
    BOOL wow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow64);
    catalogRoot += wow64 ? L"\\Sysnative\\CatRoot" : L"\\System32\\CatRoot";
    BOOL found = FindCatalogInDirectory(catalogRoot, digests, CatalogName);
    if (!found)
    {
        WIN32_FIND_DATAW findData = { 0 };
        std::wstring pattern = catalogRoot + L"\\*";
        HANDLE findHandle = FindFirstFileW(pattern.c_str(), &findData);
        if (findHandle != INVALID_HANDLE_VALUE)
        {
            do
            {
                if ((findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                    lstrcmpW(findData.cFileName, L".") != 0 &&
                    lstrcmpW(findData.cFileName, L"..") != 0)
                {
                    std::wstring directory = catalogRoot + L"\\" +
                        findData.cFileName;
                    if (FindCatalogInDirectory(directory, digests,
                        CatalogName))
                    {
                        found = TRUE;
                        break;
                    }
                }
            } while (FindNextFileW(findHandle, &findData));
            FindClose(findHandle);
        }
    }
    return found;
}
