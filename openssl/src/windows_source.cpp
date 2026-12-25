#include "verification_internal.h"

#include <algorithm>
#include <openssl/x509_vfy.h>

#ifdef _WIN32
#include "formats.h"
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mssip.h>
#include <mscat.h>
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

namespace {
bool verified_pair(const CatalogEvidence& c) {
    return c.errors.empty() && c.catalog_verification == "valid" && c.verification.overall == "valid";
}

bool comparable_signer(const Signer& signer, RevocationMode mode) {
    const auto& v = signer.verification;
    return signer.digest_algorithm.oid == sha256_oid && signer.certificate_sha256.size() == 64 &&
        signer.subject_der_sha256.size() == 64 && signer.signature_value_sha256.size() == 64 &&
        v.chain.size() >= 2 && v.chain.front().sha256_thumbprint == signer.certificate_sha256 &&
        v.chain.back().sha256_thumbprint.size() == 64 && v.cms_signature == "valid" &&
        v.signed_content == "valid" && v.signature_value == "valid" &&
        (v.revocation == "good" || (mode == RevocationMode::none && v.revocation == "not_checked"));
}

bool same_identity(const Signer& a, const Signer& b) {
    return a.subject_der_sha256 == b.subject_der_sha256 &&
        a.verification.chain.back().sha256_thumbprint == b.verification.chain.back().sha256_thumbprint;
}

const Signer* single_ctl_signer(const CatalogEvidence& c, const std::string& member, RevocationMode mode) {
    if (c.digest_kind != "authenticode" || c.member_sha256 != member ||
        c.catalog_sha256.size() != 64 || !c.errors.empty() ||
        !c.warnings.empty() || c.signatures.size() != 1) return nullptr;
    const auto& sig = c.signatures.front();
    if (sig.parent_signature != -1 || sig.content_type != "1.3.6.1.4.1.311.10.1" ||
        sig.signers.size() != 1 || !sig.catalog_membership) return nullptr;
    const auto& m = *sig.catalog_membership;
    if (m.identifiers != 1 || m.matching_indirect_data != 1) return nullptr;
    const auto& signer = sig.signers.front();
    return comparable_signer(signer, mode) ? &signer : nullptr;
}

// Never infer a binding from the database rank, the native tag, or another SignerInfo.
const Signer* bound_pe_signer(const CatalogEvidence& c, const std::string& member, RevocationMode mode) {
    if (!c.windows_sha256_rank || !c.legacy_member_sha1.empty()) return nullptr;
    const auto* signer = single_ctl_signer(c, member, mode);
    if (!signer || signer->verification.content_digest != "valid") return nullptr;
    const auto& m = *c.signatures.front().catalog_membership;
    return m.status == "verified" && m.algorithm == "SHA-256" &&
        (m.pe_image_check == "plain" || m.pe_image_check == "verified_pages") ? signer : nullptr;
}

bool unresolved_timing_reference(const CatalogEvidence& c, const Signer& signer) {
    const auto& v = signer.verification;
    if (c.catalog_verification != "invalid" || c.verification.overall != "invalid" ||
        v.overall != "invalid" || v.timestamp != "invalid" || signer.timestamps.size() != 1 ||
        v.timing_certificates.size() != 1) return false;
    // Losing trusted time may also leave an expired signer. Other chain
    // failures, unrelated issues and untrusted TSAs are outside this policy.
    if (v.certificate_chain != "trusted" &&
        !(v.certificate_chain == "untrusted" && v.error_code == X509_V_ERR_CERT_HAS_EXPIRED)) return false;
    for (const auto& issue : c.issues)
        if (issue.code != "timestamp_invalid" && issue.code != "certificate_chain_untrusted") return false;
    const auto& t = v.timing_certificates.front();
    return t.tsa_chain_accepted && t.ess_version == "v2" && t.hash_algorithm == "SHA256" &&
           t.signed_digest.size() == 64 && t.attached_digest.size() == 64 &&
           t.signed_digest != t.attached_digest && t.signature_profile != "malformed";
}
} // namespace

StrictCatalogSelection select_strict_catalog(const CatalogDiscovery& d, const AnalysisContext& options) {
    if (!options.strict_timestamps || d.source != "windows" || !d.windows_source ||
        d.status != "complete" || !d.warnings.empty())
        return {"unavailable", {}, {}, "incomplete_discovery"};
    const auto& source = *d.windows_source;
    const auto& matches = source.matching_candidates;
    if (source.kind != "catalog" || (source.status != "unique" && source.status != "identical_copies") ||
        matches.empty()) return {"unavailable", {}, {}, "unresolved_windows_source"};
    const auto& original = d.candidates.at(matches.front());
    // Even a fully verified catalog pair belongs only to its own input.
    // In particular, a language-neutral module cannot vouch for its MUI.
    const auto member = hex_bytes(options.catalog_member_sha256);
    for (auto i : matches) {
        const auto& copy = d.candidates.at(i);
        if (member.size() != 64 || copy.member_sha256 != member)
            return {"unavailable", {}, {}, "different_catalog_member"};
        if (copy.catalog_sha256 != original.catalog_sha256 || copy.verification.overall != original.verification.overall ||
            copy.catalog_verification != original.catalog_verification)
            return {"unavailable", {}, {}, "inconsistent_copies"};
    }
    if (verified_pair(original)) return {"windows", matches.front(), matches, "verified_windows_pair"};

    if (options.catalog_member_kind != CatalogMemberKind::pe || options.catalog_member_sha256.size() != 32)
        return {"ineligible", {}, {}, "unsupported_member"};
    for (auto i : matches) {
        const auto& copy = d.candidates[i];
        const auto* signer = bound_pe_signer(copy, member, options.revocation);
        if (!signer || signer->certificate_sha256 != source.signer_sha256 ||
            signer->signature_value_sha256 != source.signature_value_sha256 ||
            !unresolved_timing_reference(copy, *signer))
            return {"ineligible", {}, {}, "not_isolated_ess_mismatch"};
    }

    const auto& observed = original.signatures.front().signers.front();
    StrictCatalogSelection result{"no_alternative", {}, {}, "no_eligible_pair"};
    for (std::size_t i = 0; i < d.candidates.size(); ++i) {
        const auto& c = d.candidates[i];
        if (!verified_pair(c) || !c.issues.empty() || c.catalog_sha256 == original.catalog_sha256) continue;
        const auto* signer = bound_pe_signer(c, member, options.revocation);
        if (!signer || signer->signature_value_sha256 == source.signature_value_sha256) continue;
        const auto& v = signer->verification;
        // Name and chain end are additional restrictions on a fully trusted
        // pair. Neither proves key continuity or grants trust to the other.
        if (v.overall == "valid" && v.certificate_chain == "trusted" && v.timestamp == "valid" &&
            same_identity(*signer, observed))
            result.eligible_candidates.push_back(i);
    }
    if (result.eligible_candidates.empty()) return result;
    const auto same_certificate = [&](std::size_t i) {
        return d.candidates[i].signatures.front().signers.front().certificate_sha256 == source.signer_sha256;
    };
    // Stable across enumeration order. Content and path only break ties
    // after verification, never as signals of trust or of Windows priority.
    auto& eligible = result.eligible_candidates;
    std::sort(eligible.begin(), eligible.end(), [&](std::size_t i, std::size_t j) {
        if (same_certificate(i) != same_certificate(j)) return same_certificate(i);
        const auto& a = d.candidates[i];
        const auto& b = d.candidates[j];
        return a.catalog_sha256 != b.catalog_sha256 ? a.catalog_sha256 < b.catalog_sha256 : a.file < b.file;
    });
    result.status = "alternative";
    result.candidate_index = eligible.front();
    result.reason = same_certificate(eligible.front()) ? "same_certificate" : "same_subject_and_chain_end";
    return result;
}

namespace {
// A legacy tag can identify the failed native observation. It never
// authenticates the PE. Require an independently trusted CTL and the exact
// same leaf on the embedded SHA-256 signature for this case.
bool legacy_only(const CatalogEvidence& c, const Signer& signer, const WindowsSignatureSource& source,
                 const AnalysisContext& options) {
    const auto& m = *c.signatures.front().catalog_membership;
    const auto& v = signer.verification;
    return c.windows_sha1_rank && !c.windows_sha256_rank && options.catalog_member_sha1.size() == 20 &&
        c.legacy_member_sha1 == hex_bytes(options.catalog_member_sha1) &&
        source.observed_member_tag == c.legacy_member_sha1 &&
        m.status == "legacy_sha1_only" && m.algorithm == "SHA-1" &&
        c.catalog_verification == "valid" && c.verification.overall == "invalid" &&
        c.issues.size() == 1 && c.issues.front().code == "catalog_member_legacy_sha1_only" &&
        v.overall == "invalid" && v.content_digest == "unsupported" &&
        v.certificate_chain == "trusted" && v.timestamp == "valid";
}

bool valid_record(const Analysis& a, std::size_t i) {
    const auto& s = a.signatures[i];
    if (s.certificate_record >= a.certificate_records.size() ||
        a.certificate_records[s.certificate_record].type != 2 || s.catalog_membership ||
        s.content_type != "1.3.6.1.4.1.311.2.1.4" || s.status != "valid" ||
        s.verification.overall != "valid" || s.signers.empty()) return false;
    if (s.parent_signature == -1) return s.parent_signer == -1;
    const auto parent = static_cast<std::size_t>(s.parent_signature);
    return parent < i && a.signatures[parent].certificate_record == s.certificate_record &&
        static_cast<std::size_t>(s.parent_signer) < a.signatures[parent].signers.size();
}

StrictSignatureSelection choose_embedded(const Analysis& a, const Signer& observed,
                                         bool legacy, RevocationMode mode) {
    StrictSignatureSelection best{"none", "sha256_embedded_required", {}, {}, {}};
    bool exact = false, ambiguous = false;
    for (std::size_t i = 0; i < a.signatures.size(); ++i) {
        const auto& sig = a.signatures[i];
        if (!valid_record(a, i)) return {"none", "invalid_embedded_record", {}, {}, {}};
        if (sig.digest_algorithm.oid != sha256_oid) continue;
        if (sig.computed_digest != a.authentihash_sha256 || sig.embedded_digest != sig.computed_digest ||
            sig.pe_image_check == "page_mismatch" || sig.pe_image_check == "digest_mismatch")
            return {"none", "embedded_image_mismatch", {}, {}, {}};
        if (sig.pe_image_check != "plain" && sig.pe_image_check != "verified_pages") continue;
        for (std::size_t j = 0; j < sig.signers.size(); ++j) {
            const auto& signer = sig.signers[j];
            const auto& v = signer.verification;
            if (v.overall != "valid" || v.content_digest != "valid" || v.certificate_chain != "trusted" ||
                v.timestamp != "valid" || signer.timestamps.size() != 1 ||
                signer.timestamps.front().type != "rfc3161" || signer.timestamps.front().digest_algorithm.oid != sha256_oid ||
                !comparable_signer(signer, mode) || signer.signature_value_sha256 == observed.signature_value_sha256 ||
                !same_identity(signer, observed)) continue;
            const bool same = signer.certificate_sha256 == observed.certificate_sha256;
            if (!same && (legacy || exact)) continue;
            if (best.signature_index && same == exact) {
                ambiguous = true;
                continue;
            }
            exact = same;
            ambiguous = false;
            best = {"embedded", same ? "same_certificate" : "same_subject_and_chain_end", {}, i, j};
        }
    }
    if (ambiguous) return {"none", "ambiguous_embedded_signer", {}, {}, {}};
    return best;
}
} // namespace

StrictSignatureSelection select_strict_signature(const Analysis& a, const AnalysisContext& options) {
    if (!options.strict_timestamps || !options.windows_signature_source || !a.catalog_discovery ||
        !a.catalog_discovery->strict_selection || !a.catalog_discovery->windows_source)
        return {"none", "unavailable", {}, {}, {}};
    const auto& d = *a.catalog_discovery;
    const auto& native = *d.windows_source;
    const auto& choice = *d.strict_selection;
    if (d.source != "windows" || d.status != "complete" || !d.warnings.empty() ||
        native.kind != "catalog" || native.matching_candidates.empty() ||
        (native.status != "unique" && native.status != "identical_copies"))
        return {"none", "unresolved_windows_source", {}, {}, {}};
    if (choice.candidate_index && (choice.status == "windows" || choice.status == "alternative"))
        return {choice.status + "_catalog", choice.reason, choice.candidate_index, {}, {}};

    const bool legacy = choice.status == "ineligible";
    if ((!legacy && choice.status != "no_alternative") || options.catalog_member_kind != CatalogMemberKind::pe ||
        options.catalog_member_sha256.size() != 32 || a.subject != "pe" || a.signature_type != "embedded" ||
        !a.catalog_file.empty() || a.status != "valid" || a.trust != "trusted" || a.verification.overall != "valid" ||
        !a.errors.empty() || !a.issues.empty() || !a.warnings.empty() ||
        a.authentihash_sha256 != hex_bytes(options.catalog_member_sha256))
        return {"none", "ineligible_evidence", {}, {}, {}};
    const Signer* observed = nullptr;
    for (auto i : native.matching_candidates) {
        const auto& c = d.candidates.at(i);
        observed = legacy ? single_ctl_signer(c, a.authentihash_sha256, options.revocation)
                          : bound_pe_signer(c, a.authentihash_sha256, options.revocation);
        if (!observed || observed->certificate_sha256 != native.signer_sha256 ||
            observed->signature_value_sha256 != native.signature_value_sha256 ||
            !(legacy ? legacy_only(c, *observed, native, options) : unresolved_timing_reference(c, *observed)))
            return {"none", "ineligible_catalog_failure", {}, {}, {}};
    }
    return choose_embedded(a, *observed, legacy, options.revocation);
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

// Only query the observed input. No inferred sibling or language path
// should be opened or supply evidence for this file.
std::optional<WindowsMuiResource> mui_resource(const std::filesystem::path& file) {
    struct Buffer {
        FILEMUIINFO info;
        WCHAR extra[LOCALE_NAME_MAX_LENGTH];
    } buffer{};
    auto& info = buffer.info;
    DWORD size = sizeof(buffer);
    info.dwSize = size;
    info.dwVersion = MUI_FILEINFO_VERSION;
    if (!GetFileMUIInfo(MUI_QUERY_TYPE | MUI_QUERY_CHECKSUM | MUI_QUERY_LANGUAGE_NAME,
                        file.c_str(), &info, &size) || size > sizeof(buffer) || size < sizeof(info) ||
        (info.dwFileType != MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN &&
         info.dwFileType != MUI_FILETYPE_LANGUAGE_NEUTRAL_MUI)) return {};
    WindowsMuiResource result;
    result.type = info.dwFileType == MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN ? "main" : "language_specific";
    result.checksum = hex_bytes({info.pChecksum, info.pChecksum + sizeof(info.pChecksum)});
    result.service_checksum = hex_bytes({info.pServiceChecksum, info.pServiceChecksum + sizeof(info.pServiceChecksum)});
    const auto offset = info.dwLanguageNameOffset;
    if (!offset) return result;
    if (offset < offsetof(FILEMUIINFO, abBuffer) || offset >= size || offset % sizeof(WCHAR)) return {};
    const auto* bytes = reinterpret_cast<const BYTE*>(&buffer);
    for (std::size_t i = offset; i + sizeof(WCHAR) <= size; i += sizeof(WCHAR)) {
        WCHAR c;
        std::memcpy(&c, bytes + i, sizeof(c));
        if (!c) return result;
        if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
              (c >= L'0' && c <= L'9') || c == L'-' || c == L'_')) return {};
        result.language.push_back(static_cast<char>(c));
    }
    return {};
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
    if (bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z')
        result.mui_resource = mui_resource(file);
#else
    (void)file;
    (void)bytes;
    result.diagnostic = "Windows signature observation is unavailable on this platform";
#endif
    return result;
}
} // namespace pesign::detail
