// Proves: x509_client_chain_rsa, the copy of x509.c's walker that reads
// the chain a client sends to a server whose clients' CA has an RSA key
// (x509_client_rsa.c, docs/decisions.md 257), is memory-safe and UB-free
// against any CertificateEntry list, and keeps the result contract of
// x509_verify_leaf. proof/x509parse_harness.c holds the harness and
// argues the bound. This file selects the copy.
//
// The launch line passes -DCH_ROLE_SERVER -DCH_PIN_ECDSA, so the object's
// own CH_X509_KEY_MAX is 64 and its CH_X509_MAX is 768. The copy writes a
// modulus of up to 384 bytes into x509_client_leaf_info, and the proof
// holds that copy inside the leaf's own buffer.
#define X509PARSE_CLIENT_RSA 1
#include "x509parse_harness.c"
