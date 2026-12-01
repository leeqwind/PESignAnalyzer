#pragma once

#include "analyzer/analyzer.h"

#include "../openssl/src/shared/pe_layout.h"
#include <algorithm>
#include <set>
#include <stdexcept>
#include <iostream>
#include <map>
#include <math.h>
#include <strsafe.h>
#include <vector>

#define MY_ENCODING (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
#ifndef szOID_RFC3161_counterSign
#define szOID_RFC3161_counterSign "1.3.6.1.4.1.311.3.3.1"
#endif
#ifndef szOID_NESTED_SIGNATURE
#define szOID_NESTED_SIGNATURE "1.3.6.1.4.1.311.2.4.1"
#endif

#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Advapi32.lib")

struct SIGNDATA_HANDLE {
    DWORD dwObjSize;
    PCMSG_SIGNER_INFO pSignerInfo;
    HCERTSTORE hCertStoreHandle;
};
typedef SIGNDATA_HANDLE *PSIGNDATA_HANDLE;

static const ALG_ID CATALOG_HASH_ALGORITHMS[] = {
    CALG_SHA_256, CALG_SHA1, CALG_SHA_384, CALG_SHA_512
};

BOOL MyCryptMsgGetParam(HCRYPTMSG, DWORD, DWORD, PVOID *, DWORD *);
BOOL AppendMessageSigners(HCRYPTMSG, HCERTSTORE, std::list<SIGNDATA_HANDLE>&);
BOOL GetNestedSignerInfo(PSIGNDATA_HANDLE const, std::list<SIGNDATA_HANDLE> &);
BOOL GetCounterSignerInfo(PCMSG_SIGNER_INFO, PCMSG_SIGNER_INFO *);
std::string TimeToString(FILETIME *, SYSTEMTIME * = NULL);
BOOL GetCounterSignerData(PCMSG_SIGNER_INFO const, SIGN_COUNTER_SIGN &);
BOOL ParseDERFindType(INT, PBYTE, DWORD, DWORD &, DWORD &, DWORD &, INT &);
BOOL GetGeneralizedTimeStamp(PCMSG_SIGNER_INFO, std::string &);
BOOL CalculateHashOfBytes(BYTE *, ALG_ID, DWORD, std::string &);
BOOL GetMessageSignerInfo(HCRYPTMSG, HCERTSTORE, std::list<SIGN_NODE_INFO>&);
BOOL GetSignerCertificateInfo(LPCWSTR, std::list<SIGN_NODE_INFO> &);

BOOL ReadDERElement(const BYTE *, DWORD, DWORD &, BYTE &, const BYTE * &, DWORD &);
ALG_ID DigestAlgorithmFromDEROID(const BYTE *, DWORD);
BOOL ParseAuthenticodeDigest(const BYTE *, DWORD, ALG_ID &, std::vector<BYTE> &);

typedef std::vector<std::vector<BYTE> > CatalogDigests;

class PeImage {
public:
    explicit PeImage(LPCWSTR file);
    ~PeImage();
    BOOL pin_catalog(LPCWSTR path);
    DWORD error;
    size_t signature_count() const { return signatures.size(); }
    BOOL open_signature(size_t index, HCRYPTMSG& message, HCERTSTORE& store) const;
    BOOL hashes(const ALG_ID* algorithms, size_t count, CatalogDigests& result);
private:
    PeImage(const PeImage&);
    PeImage& operator=(const PeImage&);
    HANDLE handle, mapping, catalogHandle;
    const BYTE* data;
    pesign_image::HashLayout layout;
    std::map<ALG_ID, std::vector<BYTE> > digests;
    std::vector<pesign_image::HashLayout::Range> signatures;
};

BOOL OpenCatalogMessage(LPCWSTR, HCERTSTORE*, HCRYPTMSG*);
BOOL CatalogMessageContains(HCRYPTMSG, const CatalogDigests&);
BOOL CatalogContainsAnyDigest(LPCWSTR, const CatalogDigests&);
BOOL FindCatalogForFile(const CatalogDigests&, std::wstring&);
BOOL AnalyzePe(PeImage&, LPCWSTR, std::wstring&, std::string&, std::list<SIGN_NODE_INFO>&);
BOOL VerifyEmbeddedPe(PeImage&, REVOCATION_MODE, VERIFY_RESULT&);
BOOL VerifyCatalogPe(PeImage&, LPCWSTR, REVOCATION_MODE, VERIFY_RESULT&);
std::string Utf8(LPCWSTR);
void InitializeVerification(VERIFY_RESULT&);
bool SelectTimeStamp(BOOL, const FILETIME&, const std::string&, FILETIME&, std::string&, std::string&);
void MergeRevocationStatus(const std::string&, std::string&);
void FinalizeVerification(VERIFY_RESULT&);

using std::endl;
using std::list;
using std::remove_if;
