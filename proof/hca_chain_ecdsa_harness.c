// proof/hca_chain_harness.c's formula in a TRUST=raw-ecdsa client, which
// holds the ECDSA P-256 slot alone (srv_cfg_types.h, docs/decisions.md
// 257).
#define CH_PIN_ECDSA 1
#define HCA_CHAIN
#include "hca_harness.c"
