// The raw-mldsa variant of proof/certrequest_harness.c: PROFILE=cnsa2's
// TRUST=raw-mldsa client, whose parser also reports mldsa87
// (handshake_parser.h, docs/decisions.md 257). A proof name is one launch
// line, so the variant gets its own file, the x509der_ecdsa precedent.
#define CH_PIN_MLDSA 1
#include "certrequest_harness.c"
