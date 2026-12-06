// Proves: x509_client_chain_mldsa, the copy of x509.c's walker that reads
// the chain a client sends to a server of PROFILE=cnsa2, whose clients' CA
// has an ML-DSA-87 key (x509_client_mldsa.c, docs/decisions.md 257), is
// memory-safe and UB-free against any CertificateEntry list, and keeps the
// result contract of x509_verify_leaf. proof/x509parse_harness.c holds the
// harness and argues the bound. This file selects the copy.
//
// The copy builds under the profile alone, so the variant states the
// profile's defines. It names no pin, and CH_X509_CLIENT_TEST gives the
// object the copy, as it does the differential driver. So the object's
// own sizes are an RSA build's and the copy's are ML-DSA-87's.
#define CH_PROFILE_CNSA2 1
#define CH_MLKEM_1024 1
#define CH_SUITE_AES_GCM 1
#define CH_AES_EXTERN 1
#define CH_AES_EXTERN_CONSTANT_TIME 1
#define CH_X509_CLIENT_TEST 1
#define X509PARSE_CLIENT_MLDSA 1
#include "x509parse_harness.c"
