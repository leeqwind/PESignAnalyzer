#pragma once

#include "der.h"

#include <openssl/ts.h>
#include <string>
#include <vector>

namespace pesign::detail {

// Called only for a verified Authenticode TSA signature. Resolve one signed
// timing metadata reference and return every remaining X.509 constraint for
// OpenSSL to verify, including the original first ESSCertIDv2.
bool resolve_timing_reference(asn1::Bytes token, TS_TST_INFO* info, X509* tsa, X509* issuer,
                              asn1::Bytes signing_certificate_v2,
                              std::vector<unsigned char>& x509_references, std::vector<std::string>& failures);

} // namespace pesign::detail
