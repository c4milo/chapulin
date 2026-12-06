// Proves: x509_verify_client_leaf (x509_client.c) in a server of
// PROFILE=cnsa2, whose one copy of x509.c is the ML-DSA-87 one
// (x509_client_mldsa.c, docs/decisions.md 257): it calls that copy once,
// hands it the caller's list, CA key, leaf and alert with the second pin
// slot empty, and returns its result, its alert and its key.
// proof/x509_client_harness.c holds the harness, over a stub of the copy.
//
// The copy builds under the profile alone, so the variant states the
// profile's defines, and CH_X509_CLIENT_TEST gives the object the call.
#define CH_PROFILE_CNSA2 1
#define CH_MLKEM_1024 1
#define CH_SUITE_AES_GCM 1
#define CH_AES_EXTERN 1
#define CH_AES_EXTERN_CONSTANT_TIME 1
#define CH_X509_CLIENT_TEST 1
#include "x509_client_harness.c"
