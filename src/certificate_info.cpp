#include "internal.h"
INT IsCharacterToStrip(
    INT Character
) {
    return 0 == Character || '\t' == Character || '\n' == Character || '\r' == Character;
}

VOID StripString(
    std::string & StrArg
) {
    StrArg.erase(remove_if(StrArg.begin(), StrArg.end(), IsCharacterToStrip), StrArg.end());
}

std::string Utf8(LPCWSTR text) {
    if (!text || !*text) return "";
    const int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    if (!length) return "";
    std::vector<char> buffer(length);
    if (!WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer.data(), length, NULL, NULL)) return "";
    return std::string(buffer.data(), length - 1);
}

BOOL GetStringFromCertContext(PCCERT_CONTEXT certificate, DWORD type, DWORD flags, std::string& name) {
    const DWORD length = CertGetNameStringW(certificate, type, flags, NULL, NULL, 0);
    if (!length) return FALSE;
    std::vector<WCHAR> buffer(length);
    if (!CertGetNameStringW(certificate, type, flags, NULL, buffer.data(), length)) return FALSE;
    name = Utf8(buffer.data());
    StripString(name);
    return TRUE;
}

BOOL CalculateSignVersion(
    DWORD dwVersion,
    std::string & Version
) {
    switch (dwVersion)
    {
    case CERT_V1:
        Version = "V1";
        break;
    case CERT_V2:
        Version = "V2";
        break;
    case CERT_V3:
        Version = "V3";
        break;
    default:
        Version = "Unknown";
        break;
    }
    StripString(Version);
    return TRUE;
}

BOOL CalculateDigestAlgorithm(
    LPCSTR pszObjId,
    std::string & Algorithm
) {
    if (!pszObjId)
    {
        Algorithm = "Unknown";
    }
    else if (!strcmp(pszObjId, szOID_OIWSEC_sha1))
    {
        Algorithm = "SHA1";
    }
    else if (!strcmp(pszObjId, szOID_RSA_MD5))
    {
        Algorithm = "MD5";
    }
    else if (!strcmp(pszObjId, szOID_NIST_sha256))
    {
        Algorithm = "SHA256";
    }
    else if (!strcmp(pszObjId, szOID_NIST_sha384))
    {
        Algorithm = "SHA384";
    }
    else if (!strcmp(pszObjId, szOID_NIST_sha512))
    {
        Algorithm = "SHA512";
    }
    else
    {
        Algorithm = std::string(pszObjId);
    }
    StripString(Algorithm);
    return TRUE;
}

BOOL CalculateCertAlgorithm(
    LPCSTR pszObjId,
    std::string & Algorithm
) {
    if (!pszObjId)
    {
        Algorithm = "Unknown";
    }
    else if (0 == strcmp(pszObjId, szOID_RSA_SHA1RSA))
    {
        Algorithm = "sha1RSA(RSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_OIWSEC_sha1RSASign))
    {
        Algorithm = "sha1RSA(OIW)";
    }
    else if (0 == strcmp(pszObjId, szOID_RSA_MD5RSA))
    {
        Algorithm = "md5RSA(RSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_OIWSEC_md5RSA))
    {
        Algorithm = "md5RSA(OIW)";
    }
    else if (0 == strcmp(pszObjId, szOID_RSA_MD2RSA))
    {
        Algorithm = "md2RSA(RSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_RSA_SHA256RSA))
    {
        Algorithm = "sha256RSA(RSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_RSA_SHA384RSA))
    {
        Algorithm = "sha384RSA(RSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_RSA_SHA512RSA))
    {
        Algorithm = "sha512RSA(RSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_ECDSA_SHA1))
    {
        Algorithm = "sha1ECDSA(ECDSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_ECDSA_SHA256))
    {
        Algorithm = "sha256ECDSA(ECDSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_ECDSA_SHA384))
    {
        Algorithm = "sha384ECDSA(ECDSA)";
    }
    else if (0 == strcmp(pszObjId, szOID_ECDSA_SHA512))
    {
        Algorithm = "sha512ECDSA(ECDSA)";
    }
    else
    {
        Algorithm = pszObjId;
    }
    StripString(Algorithm);
    return TRUE;
}

#define SHA1LEN    20
#define SHA256LEN  32
#define SHA384LEN  48
#define SHA512LEN  64
#define BUFSIZE    2048
#define MD5LEN     16
#define MAX_HASHLEN 64

BOOL CalculateHashOfBytes(
    BYTE *pbBinary,
    ALG_ID Algid,
    DWORD dwBinary,
    std::string & Hash
) {
    BOOL        bReturn             = FALSE;
    HCRYPTPROV  hProv               = 0;
    HCRYPTHASH  hHash               = 0;
    DWORD       cbHash              = 0;
    BYTE        rgbHash[MAX_HASHLEN] = { 0 };
    CHAR        hexbyte[3]          = { 0 };
    CONST CHAR  rgbDigits[]         = "0123456789abcdef";
    std::string CalcHash;

    bReturn = CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    if (!bReturn)
    {
        // Fallback to PROV_RSA_FULL if PROV_RSA_AES is not available
        bReturn = CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
        if (!bReturn)
        {
            return FALSE;
        }
    }
    bReturn = CryptCreateHash(hProv, Algid, 0, 0, &hHash);
    if (!bReturn)
    {
        CryptReleaseContext(hProv, 0);
        return FALSE;
    }
    bReturn = CryptHashData(hHash, pbBinary, dwBinary, 0);
    if (!bReturn)
    {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return FALSE;
    }
    switch (Algid)
    {
    case CALG_SHA1:
        cbHash = SHA1LEN;
        break;
    case CALG_MD5:
        cbHash = MD5LEN;
        break;
    case CALG_SHA_256:
        cbHash = SHA256LEN;
        break;
    case CALG_SHA_384:
        cbHash = SHA384LEN;
        break;
    case CALG_SHA_512:
        cbHash = SHA512LEN;
        break;
    default:
    {
        // Query the actual hash size
        DWORD dwParamSize = sizeof(cbHash);
        bReturn = CryptGetHashParam(hHash, HP_HASHSIZE, (BYTE*)&cbHash, &dwParamSize, 0);
        if (!bReturn || cbHash == 0 || cbHash > MAX_HASHLEN)
        {
            CryptDestroyHash(hHash);
            CryptReleaseContext(hProv, 0);
            return FALSE;
        }
        break;
    }
    }
    hexbyte[2] = '\0';
    bReturn = CryptGetHashParam(hHash, HP_HASHVAL, rgbHash, &cbHash, 0);
    if (!bReturn)
    {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return FALSE;
    }
    for (DWORD i = 0; i < cbHash; i++)
    {
        hexbyte[0] = rgbDigits[rgbHash[i] >> 4];
        hexbyte[1] = rgbDigits[rgbHash[i] & 0xf];
        CalcHash.append(hexbyte);
    }
    Hash = CalcHash;
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return TRUE;
}

BOOL CalculateCertCRLpoint(
    DWORD cExtensions,
    CERT_EXTENSION rgExtensions[],
    std::wstring & CRLpoint
) {
    BOOL                    bReturn         = FALSE;
    PCRL_DIST_POINTS_INFO   pCRLDistPoint   = NULL;
    PCRL_DIST_POINT_NAME    dpn             = NULL;
    PCERT_EXTENSION         pe              = NULL;
    ULONG                   ulDataLen       = 0;

    CRLpoint.clear();
    pe = CertFindExtension(szOID_CRL_DIST_POINTS, cExtensions, rgExtensions);
    if (!pe)
    {
        return FALSE;
    }
    // First query required size
    bReturn = CryptDecodeObject(MY_ENCODING, szOID_CRL_DIST_POINTS,
        pe->Value.pbData,
        pe->Value.cbData,
        CRYPT_DECODE_NOCOPY_FLAG,
        NULL, &ulDataLen
    );
    if (!bReturn || ulDataLen == 0)
    {
        return FALSE;
    }
    // Allocate from heap to avoid stack overflow
    pCRLDistPoint = (PCRL_DIST_POINTS_INFO)LocalAlloc(LPTR, ulDataLen);
    if (!pCRLDistPoint)
    {
        return FALSE;
    }
    bReturn = CryptDecodeObject(MY_ENCODING, szOID_CRL_DIST_POINTS,
        pe->Value.pbData,
        pe->Value.cbData,
        CRYPT_DECODE_NOCOPY_FLAG,
        pCRLDistPoint, &ulDataLen
    );
    if (!bReturn)
    {
        LocalFree(pCRLDistPoint);
        return FALSE;
    }
    std::wstring csProperty;
    for (ULONG idx = 0; idx < pCRLDistPoint->cDistPoint; idx++)
    {
        dpn = &pCRLDistPoint->rgDistPoint[idx].DistPointName;
        if (dpn->dwDistPointNameChoice != CRL_DIST_POINT_FULL_NAME) continue;
        for (ULONG ulAltEntry = 0; ulAltEntry < dpn->FullName.cAltEntry; ulAltEntry++)
        {
            if (dpn->FullName.rgAltEntry[ulAltEntry].dwAltNameChoice != CERT_ALT_NAME_URL) continue;
            if (!csProperty.empty() && dpn->FullName.rgAltEntry[ulAltEntry].pwszURL)
            {
                csProperty += L";";
            }
            if (dpn->FullName.rgAltEntry[ulAltEntry].pwszURL)
            {
                csProperty += dpn->FullName.rgAltEntry[ulAltEntry].pwszURL;
            }
        }
    }
    CRLpoint = csProperty;
    LocalFree(pCRLDistPoint);
    return TRUE;
}

BOOL CalculateSignSerial(
    BYTE *pbData,
    DWORD cbData,
    std::string & Serial
) {
    BOOL  bReturn = FALSE;
    DWORD dwSize  = 0;

    Serial.clear();
    if (!pbData || cbData == 0)
    {
        return FALSE;
    }
    std::vector<BYTE> abSerial(cbData);
    for (DWORD uiIter = 0; uiIter < cbData; uiIter++)
    {
        abSerial[uiIter] = pbData[cbData - 1 - uiIter];
    }
    bReturn = CryptBinaryToStringA(&abSerial[0], cbData,
        CRYPT_STRING_HEX, NULL, &dwSize);
    if (!bReturn)
    {
        return FALSE;
    }
    std::vector<CHAR> NameBuff(dwSize + 1, 0);
    DWORD dwBufferSize = (DWORD)NameBuff.size();
    bReturn = CryptBinaryToStringA(&abSerial[0], cbData,
        CRYPT_STRING_HEX, &NameBuff[0], &dwBufferSize);
    if (!bReturn)
    {
        return FALSE;
    }
    DWORD dwIter2 = 0;
    for (DWORD dwIter1 = 0;
        dwIter1 < dwBufferSize && NameBuff[dwIter1] != '\0';
        dwIter1++)
    {
        if (!isspace((unsigned char)NameBuff[dwIter1]))
        {
            NameBuff[dwIter2++] = NameBuff[dwIter1];
        }
    }
    NameBuff[dwIter2] = '\0';
    Serial = std::string(&NameBuff[0]);
    StripString(Serial);
    return TRUE;
}

static void AppendCertificate(PCCERT_CONTEXT pCurrContext, SIGN_NODE_INFO& SignNode) {
    PCERT_INFO      pCertInfo = pCurrContext->pCertInfo;
    LPCSTR          szObjId   = NULL;
    CERT_NODE_INFO  CertNode;

    // Get certificate algorithm.
    szObjId = pCertInfo->SignatureAlgorithm.pszObjId;
    if (!CalculateCertAlgorithm(szObjId, CertNode.SignAlgorithm))
    {
        CertNode.SignAlgorithm = "Unknown";
    }
    // Get certificate serial.
    if (!CalculateSignSerial(pCertInfo->SerialNumber.pbData,
        pCertInfo->SerialNumber.cbData,
        CertNode.Serial
    )) {
        CertNode.Serial = "";
    }
    // Get certificate version.
    if (!CalculateSignVersion(pCertInfo->dwVersion, CertNode.Version))
    {
        CertNode.Version = "Unknown";
    }
    // Get certficate subject.
    if (!GetStringFromCertContext(pCurrContext,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        CertNode.SubjectName
    )) {
        CertNode.SubjectName = "";
    }
    // Get certificate issuer.
    if (!GetStringFromCertContext(pCurrContext,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CERT_NAME_ISSUER_FLAG,
        CertNode.IssuerName
    )) {
        CertNode.IssuerName = "";
    }
    // Get certificate thumbprint.
    if (!CalculateHashOfBytes(pCurrContext->pbCertEncoded,
        CALG_SHA1,
        pCurrContext->cbCertEncoded,
        CertNode.Thumbprint
    )) {
        CertNode.Thumbprint = "";
    }
    // Get certificate CRL point.
    CalculateCertCRLpoint(pCertInfo->cExtension,
        pCertInfo->rgExtension,
        CertNode.CRLpoint
    );
    // Get certificate validity.
    CertNode.NotBefore = TimeToString(&pCertInfo->NotBefore);
    CertNode.NotAfter  = TimeToString(&pCertInfo->NotAfter);

    SignNode.CertChain.push_back(CertNode);

}

// Use the Windows path builder for issuer selection. Metadata may describe a
// partial or expired chain. Only append links with a confirmed issuer signature.
static void AppendSignerChain(PCCERT_CONTEXT leaf, HCERTSTORE additional, SIGN_NODE_INFO& node) {
    CERT_CHAIN_PARA parameters = {};
    parameters.cbSize = sizeof(parameters);
    PCCERT_CHAIN_CONTEXT chain = NULL;
    AppendCertificate(leaf, node);
    if (!CertGetCertificateChain(NULL, leaf, NULL, additional, &parameters,
        CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, NULL, &chain)) return;
    if (chain->cChain) {
        PCERT_SIMPLE_CHAIN path = chain->rgpChain[0];
        std::set<std::vector<BYTE> > visited;
        visited.insert(std::vector<BYTE>(leaf->pbCertEncoded, leaf->pbCertEncoded + leaf->cbCertEncoded));
        for (DWORD i = 1; i < path->cElement && i < 64; ++i) {
            PCCERT_CONTEXT issuer = path->rgpElement[i]->pCertContext;
            if (!CertCompareCertificateName(MY_ENCODING, &leaf->pCertInfo->Issuer, &issuer->pCertInfo->Subject) ||
                !CryptVerifyCertificateSignatureEx(0, MY_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
                    (void*)leaf, CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void*)issuer, 0, NULL) ||
                !visited.insert(std::vector<BYTE>(issuer->pbCertEncoded,
                    issuer->pbCertEncoded + issuer->cbCertEncoded)).second) break;
            AppendCertificate(issuer, node);
            leaf = issuer;
        }
    }
    CertFreeCertificateChain(chain);
}

BOOL GetSignerCertificateInfo(LPCWSTR file, std::list<SIGN_NODE_INFO>& chain) {
    HCERTSTORE store = NULL;
    HCRYPTMSG message = NULL;
    if (!OpenCatalogMessage(file, &store, &message)) return FALSE;
    BOOL ok = GetMessageSignerInfo(message, store, chain);
    CertCloseStore(store, 0);
    CryptMsgClose(message);
    return ok;
}

BOOL GetMessageSignerInfo(HCRYPTMSG message, HCERTSTORE store, std::list<SIGN_NODE_INFO>& SignChain) {
    std::list<SIGNDATA_HANDLE> SignDataChain;
    BOOL bReturn = AppendMessageSigners(message, store, SignDataChain);
    bool complete = bReturn != FALSE;
    // Appended nested messages are visited in turn, within the global signer limit.
    for (auto signer = SignDataChain.begin(); complete && signer != SignDataChain.end(); ++signer)
        complete = GetNestedSignerInfo(&*signer, SignDataChain) != FALSE;

    list<SIGNDATA_HANDLE>::iterator iter = SignDataChain.begin();
    for (; iter != SignDataChain.end(); iter++)
    {
        PCCERT_CONTEXT      pCurrContext   = NULL;
        LPCSTR              szObjId        = NULL;
        PCMSG_SIGNER_INFO   pCounterSigner = NULL;
        SIGN_NODE_INFO      SignNode;
        CERT_INFO           SignerCertInfo = { 0 };

        // Get signature timestamp.
        GetCounterSignerInfo(iter->pSignerInfo, &pCounterSigner);
        if (pCounterSigner)
        {
            bReturn = GetCounterSignerData(pCounterSigner, SignNode.CounterSign);
        }
        else
        {
            bReturn = GetGeneralizedTimeStamp(iter->pSignerInfo,
                SignNode.CounterSign.TimeStamp
            );
        }
        // Get digest algorithm.
        szObjId = iter->pSignerInfo->HashAlgorithm.pszObjId;
        CalculateDigestAlgorithm(szObjId, SignNode.DigestAlgorithm);
        // Get signature version.
        SignNode.Version = "V" + std::to_string(iter->pSignerInfo->dwVersion);
        // Match both issuer and serial number so another certificate issued
        // by the same CA cannot be mistaken for the signer certificate.
        SignerCertInfo.Issuer = iter->pSignerInfo->Issuer;
        SignerCertInfo.SerialNumber = iter->pSignerInfo->SerialNumber;
        pCurrContext = CertFindCertificateInStore(iter->hCertStoreHandle,
            MY_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            &SignerCertInfo,
            NULL
        );
        if (pCurrContext) {
            AppendSignerChain(pCurrContext, iter->hCertStoreHandle, SignNode);
            CertFreeCertificateContext(pCurrContext);
        }
        if (pCounterSigner) LocalFree(pCounterSigner);
        if (iter->pSignerInfo) LocalFree(iter->pSignerInfo);
        if (iter->hCertStoreHandle) CertCloseStore(iter->hCertStoreHandle, 0);
        SignChain.push_back(SignNode);
    }
    return complete && !SignDataChain.empty();
}
