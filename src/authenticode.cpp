#include "internal.h"

PeImage::PeImage(LPCWSTR file) : error(ERROR_SUCCESS), handle(INVALID_HANDLE_VALUE),
    mapping(NULL), catalogHandle(INVALID_HANDLE_VALUE), data(NULL), layout() {
    // Pin one file identity throughout discovery, metadata and verification.
    handle = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (handle == INVALID_HANDLE_VALUE) { error = GetLastError(); return; }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(handle, &size)) { error = GetLastError(); return; }
    if (size.QuadPart < 64) { error = ERROR_BAD_EXE_FORMAT; return; }
    if (size.QuadPart > MAXDWORD) { error = ERROR_FILE_TOO_LARGE; return; }
    mapping = CreateFileMappingW(handle, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!mapping) { error = GetLastError(); return; }
    data = static_cast<const BYTE*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
    if (!data) { error = GetLastError(); return; }
    try {
        layout = pesign_image::hash_layout<std::runtime_error>(data, static_cast<size_t>(size.QuadPart));
        const size_t end = layout.certificate_offset + layout.certificate_size;
        const pesign_image::Layout<std::runtime_error> reader(data, (size_t)size.QuadPart);
        size_t records = 0;
        for (size_t pos = layout.certificate_offset; pos < end; ) {
            if (++records > 4096 || end - pos < 8) { error = ERROR_BAD_EXE_FORMAT; return; }
            const size_t length = reader.u32(pos);
            if (length < 8 || length > end - pos) { error = ERROR_BAD_EXE_FORMAT; return; }
            const size_t padding = (8 - (length & 7)) & 7;
            if (padding > end - pos - length ||
                !std::all_of(data + pos + length, data + pos + length + padding,
                    [](BYTE byte) { return byte == 0; })) { error = ERROR_BAD_EXE_FORMAT; return; }
            if (reader.u16(pos + 6) == 2) signatures.emplace_back(pos + 8, pos + length);
            pos += length + padding;
        }
    } catch (const std::runtime_error&) {
        error = ERROR_BAD_EXE_FORMAT;
    }
}

PeImage::~PeImage() {
    const DWORD saved = GetLastError();
    if (catalogHandle != INVALID_HANDLE_VALUE) CloseHandle(catalogHandle);
    if (data) UnmapViewOfFile(data);
    if (mapping) CloseHandle(mapping);
    if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    SetLastError(saved);
}

BOOL PeImage::open_signature(size_t index, HCRYPTMSG& message, HCERTSTORE& store) const {
    message = NULL;
    store = NULL;
    if (error) { SetLastError(error); return FALSE; }
    if (index >= signatures.size()) { SetLastError(TRUST_E_NOSIGNATURE); return FALSE; }
    const auto& record = signatures[index];
    const BYTE* bytes = data + record.first;
    DWORD encoded = 0, length = 0;
    DWORD size = (DWORD)(record.second - record.first);
    BYTE tag = 0;
    const BYTE* body = NULL;
    if (!ReadDERElement(bytes, size, encoded, tag, body, length) || tag != 0x30 ||
        !std::all_of(bytes + encoded, bytes + size, [](BYTE b) { return b == 0; })) {
        SetLastError(CRYPT_E_BAD_ENCODE);
        return FALSE;
    }
    message = CryptMsgOpenToDecode(MY_ENCODING, 0, 0, 0, NULL, NULL);
    if (!message) return FALSE;
    DWORD type = 0, typeSize = sizeof(type);
    if (CryptMsgUpdate(message, bytes, encoded, TRUE) &&
        CryptMsgGetParam(message, CMSG_TYPE_PARAM, 0, &type, &typeSize)) {
        if (type == CMSG_SIGNED) store = CertOpenStore(CERT_STORE_PROV_MSG, MY_ENCODING, 0, 0, message);
        else SetLastError(CRYPT_E_BAD_ENCODE);
    }
    if (store) return TRUE;
    const DWORD saved = GetLastError();
    CryptMsgClose(message);
    message = NULL;
    SetLastError(saved);
    return FALSE;
}

BOOL PeImage::pin_catalog(LPCWSTR path) {
    if (catalogHandle != INVALID_HANDLE_VALUE) CloseHandle(catalogHandle);
    catalogHandle = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    return catalogHandle != INVALID_HANDLE_VALUE;
}

BOOL PeImage::hashes(const ALG_ID* algorithms, size_t count, CatalogDigests& result) {
    result.clear();
    if (error) { SetLastError(error); return FALSE; }
    struct HashGroup {
        HCRYPTPROV provider;
        std::map<ALG_ID, HCRYPTHASH> active;
        HashGroup() : provider(0) {}
        ~HashGroup() {
            for (const auto& item : active) if (item.second) CryptDestroyHash(item.second);
            if (provider) CryptReleaseContext(provider, 0);
        }
    } group;
    for (size_t i = 0; i < count; ++i) {
        if (digests.count(algorithms[i])) continue;
        if (!group.provider && !CryptAcquireContextW(&group.provider, NULL, NULL, PROV_RSA_AES,
                CRYPT_VERIFYCONTEXT)) return FALSE;
        if (!CryptCreateHash(group.provider, algorithms[i], 0, 0, &group.active[algorithms[i]])) return FALSE;
    }
    if (!group.active.empty()) {
        for (const auto& range : layout.ranges) {
            for (size_t offset = range.first; offset < range.second; ) {
                DWORD length = static_cast<DWORD>((std::min)(range.second - offset, size_t(65536)));
                for (const auto& item : group.active)
                    if (!CryptHashData(item.second, data + offset, length, 0)) return FALSE;
                offset += length;
            }
        }
        for (const auto& item : group.active) {
            BYTE digest[64];
            DWORD length = sizeof(digest);
            if (!CryptGetHashParam(item.second, HP_HASHVAL, digest, &length, 0)) return FALSE;
            digests[item.first].assign(digest, digest + length);
        }
    }
    for (size_t i = 0; i < count; ++i) result.push_back(digests.at(algorithms[i]));
    return TRUE;
}

PCCERT_CONTEXT FindSignerCertificate(
    HCERTSTORE CertStore,
    PCMSG_SIGNER_INFO SignerInfo
) {
    if (!CertStore || !SignerInfo)
    {
        return NULL;
    }
    CERT_INFO findInfo = { 0 };
    findInfo.Issuer = SignerInfo->Issuer;
    findInfo.SerialNumber = SignerInfo->SerialNumber;
    return CertFindCertificateInStore(CertStore, MY_ENCODING, 0,
        CERT_FIND_SUBJECT_CERT, &findInfo, NULL);
}

BOOL VerifyCmsSigner(
    HCRYPTMSG Message,
    PCCERT_CONTEXT SignerCertificate
) {
    if (!Message || !SignerCertificate)
    {
        return FALSE;
    }
    CMSG_CTRL_VERIFY_SIGNATURE_EX_PARA verify = { 0 };
    verify.cbSize = sizeof(verify);
    verify.dwSignerIndex = 0;
    verify.dwSignerType = CMSG_VERIFY_SIGNER_CERT;
    verify.pvSigner = (PVOID)SignerCertificate;
    return CryptMsgControl(Message, 0,
        CMSG_CTRL_VERIFY_SIGNATURE_EX, &verify);
}

BOOL VerifySignerChain(
    PCCERT_CONTEXT SignerCertificate,
    HCERTSTORE AdditionalStore,
    REVOCATION_MODE Revocation,
    CONST FILETIME * VerificationTime,
    BOOL TimeStampPolicy,
    std::string & ChainStatus,
    std::string & RevocationStatus,
    bool cacheOnly = false,
    DWORD* failure = NULL
) {
    CERT_CHAIN_PARA chainParameters = { 0 };
    CERT_CHAIN_POLICY_PARA policyParameters = { 0 };
    CERT_CHAIN_POLICY_STATUS policyStatus = { 0 };
    PCCERT_CHAIN_CONTEXT chain = NULL;
    LPSTR usageOid = TimeStampPolicy ?
        (LPSTR)szOID_PKIX_KP_TIMESTAMP_SIGNING :
        (LPSTR)szOID_PKIX_KP_CODE_SIGNING;

    chainParameters.cbSize = sizeof(chainParameters);
    chainParameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    chainParameters.RequestedUsage.Usage.cUsageIdentifier = 1;
    chainParameters.RequestedUsage.Usage.rgpszUsageIdentifier = &usageOid;
    const bool offline = cacheOnly || Revocation == REVOCATION_CACHE;
    DWORD chainFlags = offline ? CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE : 0;
    if (Revocation != REVOCATION_NONE)
    {
        chainFlags |= CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT |
            CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT;
        if (Revocation == REVOCATION_CACHE)
        {
            chainFlags |= CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY |
                CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;
        }
    }
    if (!CertGetCertificateChain(NULL, SignerCertificate,
        (LPFILETIME)VerificationTime, AdditionalStore, &chainParameters,
        chainFlags, NULL, &chain))
    {
        if (failure && !*failure) *failure = GetLastError();
        ChainStatus = "error";
        RevocationStatus = Revocation == REVOCATION_NONE ?
            "not_checked" : "unknown";
        return FALSE;
    }

    DWORD trustErrors = chain->TrustStatus.dwErrorStatus;
    if (Revocation == REVOCATION_NONE)
    {
        RevocationStatus = "not_checked";
    }
    else if (trustErrors & CERT_TRUST_IS_REVOKED)
    {
        RevocationStatus = "revoked";
    }
    else if (trustErrors & (CERT_TRUST_REVOCATION_STATUS_UNKNOWN |
        CERT_TRUST_IS_OFFLINE_REVOCATION))
    {
        RevocationStatus = "unknown";
    }
    else
    {
        RevocationStatus = "good";
    }

    policyParameters.cbSize = sizeof(policyParameters);
    policyStatus.cbSize = sizeof(policyStatus);
    LPCSTR policy = TimeStampPolicy ? CERT_CHAIN_POLICY_AUTHENTICODE_TS :
        CERT_CHAIN_POLICY_AUTHENTICODE;
    BOOL policyCall = CertVerifyCertificateChainPolicy(policy, chain,
        &policyParameters, &policyStatus);
    const DWORD policyError = policyCall ? policyStatus.dwError : GetLastError();
    BOOL trusted = policyCall && policyError == ERROR_SUCCESS;
    ChainStatus = trusted ? "trusted" : "untrusted";
    CertFreeCertificateChain(chain);
    if (!trusted && Revocation != REVOCATION_NONE &&
        RevocationStatus == "unknown")
    {
        std::string noRevocationChain;
        std::string ignoredRevocation;
        if (VerifySignerChain(SignerCertificate, AdditionalStore,
            REVOCATION_NONE, VerificationTime, TimeStampPolicy,
            noRevocationChain, ignoredRevocation, offline))
        {
            ChainStatus = "trusted";
            return TRUE;
        }
    }
    if (!trusted && failure && !*failure) *failure = policyError;
    return trusted;
}

void MergeRevocationStatus(
    CONST std::string & AdditionalStatus,
    std::string & Status
) {
    if (Status == "revoked" || AdditionalStatus == "revoked")
        Status = "revoked";
    else if (Status == "unknown" || AdditionalStatus == "unknown")
        Status = "unknown";
    else if (Status == "good" || AdditionalStatus == "good")
        Status = "good";
    else
        Status = "not_checked";
}

// A trusted timestamp with unknown revocation is a fallback while further
// candidates are checked. Only the chosen TSA contributes to the final verdict.
bool SelectTimeStamp(BOOL trusted, const FILETIME& time, const std::string& revocation,
    FILETIME& selectedTime, std::string& selectedStatus, std::string& selectedRevocation) {
    if (!trusted || revocation == "revoked") {
        if (selectedStatus != "valid") {
            selectedStatus = "untrusted";
            MergeRevocationStatus(revocation, selectedRevocation);
        }
        return false;
    }
    selectedTime = time;
    selectedStatus = "valid";
    selectedRevocation = revocation;
    return revocation != "unknown";
}

BOOL VerifyRfc3161TimeStamp(
    PCMSG_SIGNER_INFO SignerInfo,
    HCERTSTORE AdditionalStore,
    REVOCATION_MODE Revocation,
    FILETIME & SigningTime,
    std::string & TimeStampStatus,
    std::string & RevocationStatus
) {
    if (!SignerInfo) return FALSE;
    TimeStampStatus = "absent";
    for (DWORD attributeIndex = 0;
        attributeIndex < SignerInfo->UnauthAttrs.cAttr; attributeIndex++)
    {
        PCRYPT_ATTRIBUTE attribute =
            &SignerInfo->UnauthAttrs.rgAttr[attributeIndex];
        if (!attribute->pszObjId ||
            lstrcmpA(attribute->pszObjId, szOID_RFC3161_counterSign) != 0)
            continue;
        if (TimeStampStatus == "absent") TimeStampStatus = "invalid";
        for (DWORD valueIndex = 0; valueIndex < attribute->cValue;
            valueIndex++)
        {
            PCRYPT_TIMESTAMP_CONTEXT timeStampContext = NULL;
            PCCERT_CONTEXT timeStampSigner = NULL;
            HCERTSTORE timeStampStore = NULL;
            BOOL verified = CryptVerifyTimeStampSignature(
                attribute->rgValue[valueIndex].pbData,
                attribute->rgValue[valueIndex].cbData,
                SignerInfo->EncryptedHash.pbData,
                SignerInfo->EncryptedHash.cbData,
                AdditionalStore, &timeStampContext, &timeStampSigner,
                &timeStampStore);
            bool selected = false;
            if (verified && timeStampContext &&
                timeStampContext->pTimeStamp && timeStampSigner)
            {
                std::string chainStatus;
                std::string timeStampRevocation;
                const FILETIME time = timeStampContext->pTimeStamp->ftTime;
                BOOL trusted = VerifySignerChain(timeStampSigner,
                    timeStampStore ? timeStampStore : AdditionalStore,
                    Revocation, &time, TRUE, chainStatus,
                    timeStampRevocation);
                selected = SelectTimeStamp(trusted, time, timeStampRevocation,
                    SigningTime, TimeStampStatus, RevocationStatus);
            }
            if (timeStampStore) CertCloseStore(timeStampStore, 0);
            if (timeStampSigner)
                CertFreeCertificateContext(timeStampSigner);
            if (timeStampContext) CryptMemFree(timeStampContext);
            if (selected) return TRUE;
        }
    }
    return TimeStampStatus == "valid";
}

BOOL GetSignerSigningTime(
    PCMSG_SIGNER_INFO SignerInfo,
    FILETIME & SigningTime
) {
    if (!SignerInfo) return FALSE;
    for (DWORD index = 0; index < SignerInfo->AuthAttrs.cAttr; index++)
    {
        PCRYPT_ATTRIBUTE attribute = &SignerInfo->AuthAttrs.rgAttr[index];
        if (!attribute->pszObjId ||
            lstrcmpA(attribute->pszObjId, szOID_RSA_signingTime) != 0 ||
            attribute->cValue == 0)
            continue;
        DWORD dataSize = sizeof(SigningTime);
        return CryptDecodeObject(MY_ENCODING, szOID_RSA_signingTime,
            attribute->rgValue[0].pbData,
            attribute->rgValue[0].cbData, 0, &SigningTime, &dataSize);
    }
    return FALSE;
}

BOOL VerifyLegacyTimeStamp(
    HCRYPTMSG Message,
    PCMSG_SIGNER_INFO SignerInfo,
    HCERTSTORE AdditionalStore,
    REVOCATION_MODE Revocation,
    FILETIME & SigningTime,
    std::string & TimeStampStatus,
    std::string & RevocationStatus
) {
    if (!Message || !SignerInfo) return FALSE;
    TimeStampStatus = "absent";
    for (DWORD attributeIndex = 0;
        attributeIndex < SignerInfo->UnauthAttrs.cAttr; attributeIndex++)
    {
        PCRYPT_ATTRIBUTE attribute =
            &SignerInfo->UnauthAttrs.rgAttr[attributeIndex];
        if (!attribute->pszObjId ||
            lstrcmpA(attribute->pszObjId, szOID_RSA_counterSign) != 0)
            continue;
        if (TimeStampStatus == "absent") TimeStampStatus = "invalid";
        PBYTE encodedSigner = NULL;
        DWORD encodedSignerSize = 0;
        if (!MyCryptMsgGetParam(Message, CMSG_ENCODED_SIGNER, 0,
            (PVOID *)&encodedSigner, &encodedSignerSize))
            return FALSE;
        for (DWORD valueIndex = 0; valueIndex < attribute->cValue;
            valueIndex++)
        {
            PCMSG_SIGNER_INFO counterSigner = NULL;
            DWORD counterSignerSize = 0;
            if (!CryptDecodeObject(MY_ENCODING, PKCS7_SIGNER_INFO,
                attribute->rgValue[valueIndex].pbData,
                attribute->rgValue[valueIndex].cbData, 0, NULL,
                &counterSignerSize))
                continue;
            counterSigner = (PCMSG_SIGNER_INFO)LocalAlloc(LPTR,
                counterSignerSize);
            if (!counterSigner) continue;
            PCCERT_CONTEXT counterCertificate = NULL;
            BOOL decoded = CryptDecodeObject(MY_ENCODING,
                PKCS7_SIGNER_INFO, attribute->rgValue[valueIndex].pbData,
                attribute->rgValue[valueIndex].cbData, 0, counterSigner,
                &counterSignerSize);
            if (decoded)
                counterCertificate = FindSignerCertificate(AdditionalStore,
                    counterSigner);
            FILETIME time = {};
            BOOL verified = decoded && counterCertificate &&
                CryptMsgVerifyCountersignatureEncodedEx(0, MY_ENCODING,
                    encodedSigner, encodedSignerSize,
                    attribute->rgValue[valueIndex].pbData,
                    attribute->rgValue[valueIndex].cbData,
                    CMSG_VERIFY_SIGNER_CERT,
                    (PVOID)counterCertificate, 0, NULL) &&
                GetSignerSigningTime(counterSigner, time);
            bool selected = false;
            if (verified)
            {
                std::string chainStatus;
                std::string timeStampRevocation;
                BOOL trusted = VerifySignerChain(counterCertificate,
                    AdditionalStore, Revocation, &time, TRUE,
                    chainStatus, timeStampRevocation);
                selected = SelectTimeStamp(trusted, time, timeStampRevocation,
                    SigningTime, TimeStampStatus, RevocationStatus);
            }
            if (counterCertificate)
                CertFreeCertificateContext(counterCertificate);
            LocalFree(counterSigner);
            if (selected) { LocalFree(encodedSigner); return TRUE; }
        }
        LocalFree(encodedSigner);
    }
    return TimeStampStatus == "valid";
}

void InitializeVerification(VERIFY_RESULT& Verification) {
    Verification.ContentDigest = "error";
    Verification.CmsSignature = "error";
    Verification.CertificateChain = "error";
    Verification.TimeStamp = "not_checked";
    Verification.Revocation = "not_checked";
    Verification.Overall = "invalid";
    Verification.Error = ERROR_SUCCESS;
}

void FinalizeVerification(VERIFY_RESULT & Verification)
{
    BOOL acceptableTimeStamp = Verification.TimeStamp == "valid" ||
        Verification.TimeStamp == "absent";
    if (Verification.ContentDigest == "valid" &&
        Verification.CmsSignature == "valid" &&
        Verification.CertificateChain == "trusted" &&
        acceptableTimeStamp && Verification.Revocation != "revoked" &&
        Verification.Revocation != "unknown")
    {
        Verification.Overall = "valid";
    }
    else if (Verification.ContentDigest == "valid" &&
        Verification.CmsSignature == "valid" &&
        Verification.CertificateChain == "trusted" &&
        acceptableTimeStamp && Verification.Revocation == "unknown")
    {
        Verification.Overall = "indeterminate";
    }
    else
    {
        Verification.Overall = "invalid";
    }
}

BOOL VerifyEmbeddedPe(
    PeImage& image,
    REVOCATION_MODE Revocation,
    VERIFY_RESULT & Verification
) {
    InitializeVerification(Verification);
    if (image.error) { Verification.Error = image.error; return FALSE; }

    HCERTSTORE certStore = NULL;
    HCRYPTMSG message = NULL;
    PCMSG_SIGNER_INFO signerInfo = NULL;
    PCCERT_CONTEXT signerCertificate = NULL;
    PBYTE content = NULL;
    DWORD contentSize = 0;
    char contentType[128] = {};
    DWORD typeLength = sizeof(contentType);
    FILETIME signingTime = { 0 };
    BOOL hasTrustedTimeStamp = FALSE;
    std::string signerRevocation;
    BOOL query = image.open_signature(0, message, certStore);
    if (!query)
    {
        Verification.Error = GetLastError();
        return FALSE;
    }

    BOOL success = MyCryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0,
        (PVOID *)&signerInfo, NULL);
    if (!success || !signerInfo)
    {
        Verification.Error = GetLastError();
        goto Cleanup;
    }
    signerCertificate = FindSignerCertificate(certStore, signerInfo);
    if (!signerCertificate)
    {
        Verification.Error = (DWORD)CRYPT_E_SIGNER_NOT_FOUND;
        goto Cleanup;
    }
    if (VerifyCmsSigner(message, signerCertificate))
    {
        Verification.CmsSignature = "valid";
    }
    else
    {
        Verification.CmsSignature = "invalid";
        Verification.Error = GetLastError();
    }

    success = CryptMsgGetParam(message, CMSG_INNER_CONTENT_TYPE_PARAM, 0, contentType, &typeLength) &&
        !strcmp(contentType, "1.3.6.1.4.1.311.2.1.4") &&
        MyCryptMsgGetParam(message, CMSG_CONTENT_PARAM, 0,
        (PVOID *)&content, &contentSize);
    if (success && content)
    {
        ALG_ID algorithm = 0;
        std::vector<BYTE> expectedDigest;
        CatalogDigests actualDigest;
        if (ParseAuthenticodeDigest(content, contentSize, algorithm,
            expectedDigest))
        {
            if (image.hashes(&algorithm, 1, actualDigest))
            {
                Verification.ContentDigest = expectedDigest == actualDigest.front() ?
                    "valid" : "invalid";
            }
        }
    }

    if (Verification.ContentDigest == "invalid" && !Verification.Error) Verification.Error = TRUST_E_BAD_DIGEST;
    hasTrustedTimeStamp = VerifyRfc3161TimeStamp(signerInfo, certStore,
        Revocation, signingTime, Verification.TimeStamp,
        Verification.Revocation);
    if (Verification.TimeStamp == "absent")
    {
        hasTrustedTimeStamp = VerifyLegacyTimeStamp(message, signerInfo,
            certStore, Revocation, signingTime, Verification.TimeStamp,
            Verification.Revocation);
    }
    signerRevocation = Revocation == REVOCATION_NONE ?
        "not_checked" : "unknown";
    VerifySignerChain(signerCertificate, certStore, Revocation,
        hasTrustedTimeStamp ? &signingTime : NULL, FALSE,
        Verification.CertificateChain, signerRevocation, false, &Verification.Error);
    MergeRevocationStatus(signerRevocation, Verification.Revocation);
    FinalizeVerification(Verification);

Cleanup:
    if (content) LocalFree(content);
    if (signerCertificate) CertFreeCertificateContext(signerCertificate);
    if (signerInfo) LocalFree(signerInfo);
    if (message) CryptMsgClose(message);
    if (certStore) CertCloseStore(certStore, 0);
    return TRUE;
}

BOOL VerifyCatalogPe(
    PeImage& image,
    LPCWSTR CatalogName,
    REVOCATION_MODE Revocation,
    VERIFY_RESULT & Verification
) {
    InitializeVerification(Verification);
    if (image.error) { Verification.Error = image.error; return FALSE; }

    HCERTSTORE certStore = NULL;
    HCRYPTMSG message = NULL;
    PCMSG_SIGNER_INFO signerInfo = NULL;
    PCCERT_CONTEXT signerCertificate = NULL;
    FILETIME signingTime = { 0 };
    BOOL hasTrustedTimeStamp = FALSE;
    std::string signerRevocation;

    BOOL query = OpenCatalogMessage(CatalogName, &certStore, &message);
    if (!query)
    {
        Verification.Error = GetLastError();
        return FALSE;
    }
    if (!MyCryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0,
        (PVOID *)&signerInfo, NULL) || !signerInfo)
    {
        Verification.Error = GetLastError();
        goto Cleanup;
    }
    signerCertificate = FindSignerCertificate(certStore, signerInfo);
    if (!signerCertificate)
    {
        Verification.Error = (DWORD)CRYPT_E_SIGNER_NOT_FOUND;
        goto Cleanup;
    }
    if (VerifyCmsSigner(message, signerCertificate)) Verification.CmsSignature = "valid";
    else {
        Verification.CmsSignature = "invalid";
        Verification.Error = GetLastError();
    }

    {
        CatalogDigests digests;
        if (image.hashes(CATALOG_HASH_ALGORITHMS, _countof(CATALOG_HASH_ALGORITHMS), digests))
            Verification.ContentDigest = CatalogMessageContains(message, digests) ? "valid" : "invalid";
        else Verification.Error = GetLastError();
    }

    if (Verification.ContentDigest == "invalid" && !Verification.Error) Verification.Error = TRUST_E_BAD_DIGEST;
    hasTrustedTimeStamp = VerifyRfc3161TimeStamp(signerInfo, certStore,
        Revocation, signingTime, Verification.TimeStamp,
        Verification.Revocation);
    if (Verification.TimeStamp == "absent")
    {
        hasTrustedTimeStamp = VerifyLegacyTimeStamp(message, signerInfo,
            certStore, Revocation, signingTime, Verification.TimeStamp,
            Verification.Revocation);
    }
    signerRevocation = Revocation == REVOCATION_NONE ?
        "not_checked" : "unknown";
    VerifySignerChain(signerCertificate, certStore, Revocation,
        hasTrustedTimeStamp ? &signingTime : NULL, FALSE,
        Verification.CertificateChain, signerRevocation, false, &Verification.Error);
    MergeRevocationStatus(signerRevocation, Verification.Revocation);
    FinalizeVerification(Verification);

Cleanup:
    if (signerCertificate) CertFreeCertificateContext(signerCertificate);
    if (signerInfo) LocalFree(signerInfo);
    if (message) CryptMsgClose(message);
    if (certStore) CertCloseStore(certStore, 0);
    return TRUE;
}

BOOL VerifyEmbeddedAuthenticode(LPCWSTR file, REVOCATION_MODE mode, VERIFY_RESULT& result) {
    PeImage image(file);
    return VerifyEmbeddedPe(image, mode, result);
}

BOOL VerifyCatalogAuthenticode(LPCWSTR file, LPCWSTR catalog, REVOCATION_MODE mode, VERIFY_RESULT& result) {
    PeImage image(file);
    return VerifyCatalogPe(image, catalog, mode, result);
}
