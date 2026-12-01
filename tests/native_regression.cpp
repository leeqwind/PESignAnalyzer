#include "internal.h"
#include <iostream>

BOOL CalculateCertCRLpoint(DWORD, CERT_EXTENSION[], std::wstring&);

int wmain(int argc, WCHAR** argv) {
    if (argc != 2) return 1;
    VERIFY_RESULT result;
    InitializeVerification(result);
    result.ContentDigest = result.CmsSignature = "valid";
    result.CertificateChain = "trusted";
    result.TimeStamp = "absent";
    MergeRevocationStatus("good", result.Revocation);
    FinalizeVerification(result);
    if (result.Overall != "valid") return 2;
    MergeRevocationStatus("unknown", result.Revocation);
    MergeRevocationStatus("good", result.Revocation);
    FinalizeVerification(result);
    if (result.Overall != "indeterminate") return 3;
    MergeRevocationStatus("revoked", result.Revocation);
    FinalizeVerification(result);
    if (result.Overall != "invalid") return 4;

    // A legal CRL distribution point with one IP address and one URI.
    BYTE ip[] = {127, 0, 0, 1};
    WCHAR url[] = L"http://example.invalid/test.crl";
    CERT_ALT_NAME_ENTRY names[2] = {};
    names[0].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
    names[0].IPAddress.cbData = sizeof(ip);
    names[0].IPAddress.pbData = ip;
    names[1].dwAltNameChoice = CERT_ALT_NAME_URL;
    names[1].pwszURL = url;
    CRL_DIST_POINT point = {};
    point.DistPointName.dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME;
    point.DistPointName.FullName.cAltEntry = 2;
    point.DistPointName.FullName.rgAltEntry = names;
    CRL_DIST_POINTS_INFO info = {1, &point};
    CERT_EXTENSION extension = {};
    extension.pszObjId = (LPSTR)szOID_CRL_DIST_POINTS;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &info,
            CRYPT_ENCODE_ALLOC_FLAG, NULL, &extension.Value.pbData, &extension.Value.cbData)) return 5;
    std::wstring urls;
    BOOL ok = CalculateCertCRLpoint(1, &extension, urls);
    LocalFree(extension.Value.pbData);
    if (!ok || urls != url) return 6;

    FILETIME chosen = {}, firstTime = {1, 0}, secondTime = {2, 0};
    std::string stamp = "invalid", revocation = "not_checked";
    if (SelectTimeStamp(FALSE, firstTime, "revoked", chosen, stamp, revocation)) return 8;
    if (SelectTimeStamp(TRUE, firstTime, "unknown", chosen, stamp, revocation)) return 9;
    if (SelectTimeStamp(FALSE, secondTime, "revoked", chosen, stamp, revocation) ||
        chosen.dwLowDateTime != 1 || stamp != "valid" || revocation != "unknown") return 10;
    if (!SelectTimeStamp(TRUE, secondTime, "good", chosen, stamp, revocation) ||
        chosen.dwLowDateTime != 2 || stamp != "valid" || revocation != "good") return 11;

    PeImage image(argv[1]);
    CatalogDigests first, second;
    if (!image.hashes(CATALOG_HASH_ALGORITHMS, 4, first) ||
        !image.hashes(CATALOG_HASH_ALGORITHMS, 4, second) || first != second || first.size() != 4) return 7;
    return 0;
}
