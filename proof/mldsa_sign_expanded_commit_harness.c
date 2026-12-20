// Proves: mlds_commit in a host object (-DCH_CPU_RUNTIME, docs/decisions.md
// 191) is memory-safe and UB-free with the signed-overflow check on, when
// it reads the entries of A from st->ex, over every state, mu, rho'', kappa
// the loop passes and cpu value, for every entry of A in [0, q). Every value
// it decomposes is in [0, q): each row comes frozen from the contract of
// mlds_invntt_freeze, after commit_row, the real one, over the contract of
// the row's sums. It leaves NTT(y) in st->yz, each coefficient within
// MLD_NTT_MAX (docs/decisions.md 349).
// proof/mldsa_sign_expanded_harness.c states the stubs.
#define EXPANDED_COMMIT
#include "mldsa_sign_expanded_harness.c"
