// Proves proof/hca_harness.c's claims about hca_config_ok, in a formula
// of its own: the sums over 255 certificates of unconstrained length cost
// more than the signing path.
#define HCA_CHAIN
#include "hca_harness.c"
