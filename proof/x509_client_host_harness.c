// Proves: x509_verify_client_leaf (x509_client.c) in a host server, which
// signs ML-DSA-87 and so holds the ML-DSA-87 copy of x509.c beside the
// P-256 and the RSA copies (docs/decisions.md 297): for each of the three
// algorithms it calls that copy once and the others never, and returns
// the copy's result, its alert and its key. proof/x509_client_harness.c
// holds the harness, over stubs of the copies. The launch line passes the
// defines of that object, -DCH_ROLE_SERVER -DCH_CPU_RUNTIME
// -DCH_SIGN_MLDSA.
#if !defined(CH_SIGN_MLDSA) || defined(CH_PROFILE_CNSA2)
#error "x509_client_host needs a host server's defines on its launch line"
#endif
#include "x509_client_harness.c"
