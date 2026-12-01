#include "internal.h"

BOOL AnalyzePe(PeImage& image, LPCWSTR explicitCatalog,
    std::wstring& catalog, std::string& type, std::list<SIGN_NODE_INFO>& chain) {
    catalog.clear();
    chain.clear();
    type = "none";
    if (image.error) { SetLastError(image.error); return FALSE; }
    if (image.signature_count()) {
        for (size_t i = 0; i < image.signature_count(); ++i) {
            HCRYPTMSG message;
            HCERTSTORE store;
            if (!image.open_signature(i, message, store)) { chain.clear(); return FALSE; }
            BOOL ok = GetMessageSignerInfo(message, store, chain);
            CertCloseStore(store, 0);
            CryptMsgClose(message);
            if (!ok) { chain.clear(); SetLastError(CRYPT_E_BAD_ENCODE); return FALSE; }
        }
        type = "embedded";
        return TRUE;
    }
    if (explicitCatalog && !*explicitCatalog) { SetLastError(TRUST_E_NOSIGNATURE); return FALSE; }
    CatalogDigests digests;
    if (!image.hashes(CATALOG_HASH_ALGORITHMS, _countof(CATALOG_HASH_ALGORITHMS), digests)) return FALSE;
    std::wstring candidate;
    if (explicitCatalog) candidate = explicitCatalog;
    else if (!FindCatalogForFile(digests, candidate)) { SetLastError(TRUST_E_NOSIGNATURE); return FALSE; }
    // Pin the candidate across the membership check and signer extraction.
    if (!image.pin_catalog(candidate.c_str())) return FALSE;
    if (!CatalogContainsAnyDigest(candidate.c_str(), digests)) return FALSE;
    if (!GetSignerCertificateInfo(candidate.c_str(), chain)) {
        chain.clear();
        SetLastError(CRYPT_E_BAD_ENCODE);
        return FALSE;
    }
    catalog = candidate;
    type = "cataloged";
    return TRUE;
}

BOOL AnalyzeFileDigitalSignature(LPCWSTR path, LPCWSTR explicitCatalog, std::wstring& catalog,
    std::string& type, std::list<SIGN_NODE_INFO>& chain) {
    PeImage image(path);
    return AnalyzePe(image, explicitCatalog, catalog, type, chain);
}
