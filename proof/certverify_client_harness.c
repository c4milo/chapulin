// Proves: the three calls a server checks a client's CertificateVerify
// with (handshake_auth.c, docs/decisions.md 257) name the scheme of the
// leaf key's family, hash the signed content with that scheme's hash, and
// run that family's verifier, over every key family byte.
// proof/certverify_webpki_harness.c holds the stubs and the harness, and
// this file selects the part that drives the three calls.
#define CH_PROOF_CLIENT_VERIFY 1
#include "certverify_webpki_harness.c"
