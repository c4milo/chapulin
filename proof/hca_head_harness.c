// Proves proof/hca_harness.c's claims about hca_certificate_head, in a
// formula of its own: it sums the chain that hca_config_ok sums, and a
// formula with both sums did not converge.
#define HCA_CHAIN
#define HCA_HEAD
#include "hca_harness.c"
