#include "verification_internal.h"

#ifdef _WIN32
#include "formats.h"
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mssip.h>
#include <mscat.h>
#include <algorithm>
#include <cstring>
#endif

namespace pesign::detail {

// An observed tag can refer to a different member of the same signed CTL.
// Expose only digest-shaped tags confirmed by the provider's indirect data.
std::string observed_catalog_tag(const wchar_t* tag, const std::uint8_t* digest, std::size_t size) {
    if (!tag || !digest || (size != 20 && size != 32)) return {};
    const auto expected = hex_bytes({digest, digest + size});
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const auto c = tag[i];
        const auto upper = c >= L'a' && c <= L'f' ? c - L'a' + L'A' : c;
        if (upper != expected[i]) return {};
    }
    return tag[expected.size()] == 0 ? expected : std::string{};
}

// Correlate a native observation with independently verified CMS signatures.
// Never use a different candidate's trust, the enumeration order, or the file
// size to decide which signature was observed.
void match_windows_source(WindowsSignatureSource& source, const CatalogDiscovery& discovery) {
    source.matching_candidates.clear();
    if (source.kind != "catalog" || source.signer_sha256.empty() || source.signature_value_sha256.empty()) return;
    bool incomplete = discovery.status != "complete" && discovery.status != "no_match";
    std::string first_hash;
    bool different = false;
    for (std::size_t i = 0; i < discovery.candidates.size(); ++i) {
        const auto& candidate = discovery.candidates[i];
        if (candidate.catalog_sha256.empty() || !candidate.errors.empty()) incomplete = true;
        bool matched = false;
        for (const auto& signature : candidate.signatures) {
            if (signature.parent_signature != -1 || signature.content_type != "1.3.6.1.4.1.311.10.1") continue;
            for (const auto& signer : signature.signers) {
                if (signer.verification.cms_signature == "valid" &&
                    signer.certificate_sha256 == source.signer_sha256 &&
                    signer.signature_value_sha256 == source.signature_value_sha256) matched = true;
            }
        }
        if (!matched) continue;
        if (source.matching_candidates.empty()) first_hash = candidate.catalog_sha256;
        else if (first_hash != candidate.catalog_sha256) different = true;
        source.matching_candidates.push_back(i);
    }
    source.status = incomplete ? "incomplete" : source.matching_candidates.empty() ? "unmatched" :
        source.matching_candidates.size() == 1 ? "unique" : different ? "ambiguous" : "identical_copies";
}

#ifdef _WIN32
namespace {
// WTGetSignatureInfo is an optional Windows export without a stable SDK
// contract. Keep the ABI local to this opt-in diagnostic. A missing API,
// incompatible structure or missing provider evidence yields no attribution.
struct NativeInfo {
    DWORD size, state, kind, available, properties;
    LPWSTR display;
    DWORD display_size;
    LPWSTR publisher;
    DWORD publisher_size;
    LPWSTR url;
    DWORD url_size;
    BYTE* hash;
    DWORD hash_size;
    BOOL os_binary;
};
using Observe = HRESULT (WINAPI*)(LPCWSTR, HANDLE, DWORD, NativeInfo*, PCCERT_CONTEXT*, HANDLE*);

struct Observation {
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE state = nullptr;
    PCCERT_CONTEXT certificate = nullptr;
    ~Observation() {
        if (state) {
            WINTRUST_DATA close{};
            close.cbStruct = sizeof(close);
            close.dwUIChoice = WTD_UI_NONE;
            close.dwUnionChoice = WTD_CHOICE_BLOB;
            close.dwStateAction = WTD_STATEACTION_CLOSE;
            close.hWVTStateData = state;
            GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &close);
        }
        if (certificate) CertFreeCertificateContext(certificate);
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    }
};

// The analyzer works on a snapshot. Reopen without write/delete sharing
// and check that the handle passed to Windows still refers to those bytes.
bool same_input(HANDLE file, const std::vector<std::uint8_t>& bytes) {
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart != static_cast<LONGLONG>(bytes.size())) return false;
    std::uint8_t buffer[32768];
    for (std::size_t offset = 0; offset < bytes.size();) {
        const auto n = static_cast<DWORD>((std::min)(sizeof(buffer), bytes.size() - offset));
        DWORD read = 0;
        if (!ReadFile(file, buffer, n, &read, nullptr) || read != n ||
            std::memcmp(bytes.data() + offset, buffer, n)) return false;
        offset += n;
    }
    return SetFilePointerEx(file, {}, nullptr, FILE_BEGIN) != FALSE;
}

std::string member_tag(const CRYPT_PROVIDER_DATA& provider) {
    if (provider.cbStruct < offsetof(CRYPT_PROVIDER_DATA, pPDSip) + sizeof(provider.pPDSip) ||
        provider.dwSubjectChoice != CPD_CHOICE_SIP) return {};
    const auto* sip = provider.pPDSip;
    if (!sip || sip->cbStruct < sizeof(PROVDATA_SIP) || !sip->psIndirectData) return {};
    const auto* info = sip->psSipSubjectInfo;
    if (!info || info->cbSize < sizeof(SIP_SUBJECTINFO) || info->dwUnionChoice != MSSIP_ADDINFO_CATMEMBER)
        return {};
    const auto* member = info->psCatMember;
    if (!member || member->cbStruct < sizeof(MS_ADDINFO_CATALOGMEMBER) || !member->pMember ||
        member->pMember->cbStruct < sizeof(CRYPTCATMEMBER)) return {};
    const auto& digest = sip->psIndirectData->Digest;
    return observed_catalog_tag(member->pMember->pwszReferenceTag, digest.pbData, digest.cbData);
}

bool identify_catalog(HANDLE state, WindowsSignatureSource& result) {
    auto* provider = WTHelperProvDataFromStateData(state);
    if (!provider || !provider->hMsg) return false;
    auto* signer = WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (!signer || !signer->csCertChain || !signer->pasCertChain || !signer->pasCertChain[0].pCert) return false;
    const auto msg = provider->hMsg;
    char type[64]{};
    DWORD n = sizeof(type);
    if (!CryptMsgGetParam(msg, CMSG_INNER_CONTENT_TYPE_PARAM, 0, type, &n) ||
        n >= sizeof(type) || std::strcmp(type, "1.3.6.1.4.1.311.10.1") != 0) return false;
    DWORD count = 0;
    n = sizeof(count);
    if (!CryptMsgGetParam(msg, CMSG_SIGNER_COUNT_PARAM, 0, &count, &n) || count != 1) return false;
    n = 0;
    if (!CryptMsgGetParam(msg, CMSG_ENCRYPTED_DIGEST, 0, nullptr, &n) || !n || n > max_signed_metadata)
        return false;
    std::vector<std::uint8_t> signature(n), thumbprint(32);
    if (!CryptMsgGetParam(msg, CMSG_ENCRYPTED_DIGEST, 0, signature.data(), &n) || n != signature.size())
        return false;
    n = static_cast<DWORD>(thumbprint.size());
    if (!CertGetCertificateContextProperty(signer->pasCertChain[0].pCert, CERT_SHA256_HASH_PROP_ID,
                                           thumbprint.data(), &n) || n != thumbprint.size()) return false;
    result.signature_value_sha256 = hex_bytes(formats::hash(EVP_sha256(), signature));
    result.signer_sha256 = hex_bytes(thumbprint);
    result.observed_member_tag = member_tag(*provider);
    return true;
}
} // namespace
#endif

WindowsSignatureSource windows_signature_source(const std::filesystem::path& file,
                                               const std::vector<std::uint8_t>& bytes) {
    WindowsSignatureSource result;
#ifdef _WIN32
    const auto observe = reinterpret_cast<Observe>(
        GetProcAddress(GetModuleHandleW(L"wintrust.dll"), "WTGetSignatureInfo"));
    if (!observe || file.empty()) {
        result.diagnostic = "Windows signature observation requires WTGetSignatureInfo and a file path";
        return result;
    }
    Observation native;
    native.file = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (native.file == INVALID_HANDLE_VALUE || !same_input(native.file, bytes)) {
        result.diagnostic = "Cannot confirm the native input matches the analyzed file";
        return result;
    }
    NativeInfo info{};
    info.size = sizeof(info);
    constexpr DWORD embedded = 1, catalog = 2, check_os = 0x800, base = 0x1000, catalog_first = 0x2000;
    const auto hr = observe(file.c_str(), native.file, embedded | catalog | check_os | base | catalog_first,
                            &info, &native.certificate, &native.state);
    if (hr != S_OK) {
        result.diagnostic = "Windows signature observation failed, HRESULT " + std::to_string(hr);
    } else if (info.kind == embedded && native.state) {
        result.kind = "embedded";
        result.status = "not_catalog";
    } else if (info.kind == catalog && native.state && identify_catalog(native.state, result)) {
        result.kind = "catalog";
        result.status = "unmatched";
    } else {
        result.diagnostic = "No identifiable Windows signature, native state " + std::to_string(info.state);
    }
#else
    (void)file;
    (void)bytes;
    result.diagnostic = "Windows signature observation is unavailable on this platform";
#endif
    return result;
}
} // namespace pesign::detail
