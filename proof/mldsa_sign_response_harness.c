// Proves: mlds_response, z = y + c s1 of one round of ML-DSA-87's
// rejection loop (FIPS 204 Algorithm 7, steps 18 to 20 and 23), is
// memory-safe and UB-free with the signed-overflow check on, over every
// secret key and every NTT(c), for every y in (-gamma1, gamma1] that
// mlds_commit leaves in st->yz (docs/decisions.md 313). Each sum of y and
// c s1 fits int32_t, and every coefficient of z it checks is under 2^30.
// The layers are stubbed to their contracts
// (proof/mldsa_sign_step_stubs.h).
#include "harness.h"
#include "mldsa_sign_pack.h"
#include "mldsa_sign_poly.h"
#include "mldsa_sign_step_stubs.h"
#include "sha3.h"

#include "mldsa_sign_steps.c"

static mlds_round st;
static uint8_t sk[MLDSA87_SK_LEN];

int main(void) {
    __CPROVER_havoc_object(sk);
    __CPROVER_havoc_object(&st);
    for (unsigned j = 0; j < MLD_L; j++) {
        for (unsigned n = 0; n < MLD_N; n++) {
            __CPROVER_assume(st.yz[j].coeffs[n] > -MLD_GAMMA1 && st.yz[j].coeffs[n] <= MLD_GAMMA1);
        }
    }
    uint32_t reject = mlds_response(&st, sk);
    __CPROVER_assert(reject <= 1, "mlds_response: a verdict of 0 or 1");
    return 0;
}
