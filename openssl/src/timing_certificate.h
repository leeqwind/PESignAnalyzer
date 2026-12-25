#pragma once

#include "der.h"
#include "pesign/analyzer.h"

#include <openssl/ts.h>
#include <string>
#include <vector>

namespace pesign::detail {

struct TimingReferences {
    std::vector<unsigned char> v1, v2;
    std::optional<TimingCertificateCheck> check;
};

// Return the remaining X.509 constraints only for a verified Authenticode
// TSA and a timing certificate bound by ESSCertIDv2. A simultaneous ESS v1
// may constrain the same certificate but cannot independently authorize it.
bool resolve_timing_references(asn1::Bytes token, TS_TST_INFO* info, X509* tsa, X509* issuer,
                               asn1::Bytes v1, asn1::Bytes v2, TimingReferences& remaining,
                               std::vector<std::string>& failures);

} // namespace pesign::detail
