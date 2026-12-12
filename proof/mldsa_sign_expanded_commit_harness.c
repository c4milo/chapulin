// Proves: mlds_commit in a host object (-DCH_CPU_RUNTIME, docs/decisions.md
// 191) is memory-safe and UB-free with the signed-overflow check on, when
// it reads the entries of A from st->ex, over every state, mu, rho'', kappa
// the loop passes and cpu value. Every value it decomposes is in [0, q):
// each row comes frozen from the contract of mlds_invntt_freeze, after the
// sums of commit_column, the real one, over the contracts of the products.
// It leaves y in st->yz, each coefficient in (-gamma1, gamma1].
// proof/mldsa_sign_expanded_harness.c states the stubs.
#define EXPANDED_COMMIT
#include "mldsa_sign_expanded_harness.c"
