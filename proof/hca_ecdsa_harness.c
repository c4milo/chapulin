// The raw-ecdsa variant of proof/hca_harness.c: a TRUST=raw-ecdsa client,
// which holds the ECDSA P-256 slot alone (srv_cfg_types.h,
// docs/decisions.md 257). A proof name is one launch line, so the variant
// gets its own file, the x509der_ecdsa precedent.
#define CH_PIN_ECDSA 1
#include "hca_harness.c"
