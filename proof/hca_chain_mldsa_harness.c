// proof/hca_chain_harness.c's formula in PROFILE=cnsa2's TRUST=raw-mldsa
// client, which holds the ML-DSA-87 slot alone (srv_cfg_types.h,
// docs/decisions.md 257).
#define CH_PIN_MLDSA 1
#define HCA_CHAIN
#include "hca_harness.c"
