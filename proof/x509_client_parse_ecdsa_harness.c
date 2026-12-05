// Proves: x509_client_chain_ecdsa, the copy of x509.c's walker that reads
// the chain a client sends to a server whose clients' CA has an ECDSA
// P-256 key (x509_client_ecdsa.c, docs/decisions.md 257), is memory-safe
// and UB-free against any CertificateEntry list, and keeps the result
// contract of x509_verify_leaf. proof/x509parse_harness.c holds the
// harness and argues the bound. This file selects the copy.
//
// The launch line passes -DCH_ROLE_SERVER and no trust value, so the
// object's own sizes are an RSA build's and the copy's are P-256's.
#define X509PARSE_CLIENT_ECDSA 1
#include "x509parse_harness.c"
