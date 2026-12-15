// Proves: verify_one, the signature check of x509_client_mldsa.c, the
// ML-DSA-87 copy of x509.c, in a host server: it hands its verifier the
// caller's cpu value (docs/decisions.md 334). proof/x509_verify_one.h holds
// the harness. The launch line passes the defines of that object,
// -DCH_ROLE_SERVER -DCH_CPU_RUNTIME -DCH_SIGN_MLDSA.
#include "harness.h"

#include "x509_client_mldsa.c"

#include "x509_verify_one.h"
