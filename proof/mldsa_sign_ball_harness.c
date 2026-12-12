// Proves: SampleInBall's masked steps in mldsa_sign_pack.c are memory-safe
// and UB-free with the signed-overflow check on, and match the model in
// spec/lean/Spec/MlDsaBall.lean (docs/decisions.md 307):
//  - ball_step, for every 64 entries, every i from 196 to 256 and every
//    position j from the stream, when waits[e] is e - k for each e, with
//    k = i - 196: entry k takes j when the step keeps j, which is j <= i
//    while i is under 256; else an entry at j takes i when the step keeps
//    j; else the entry stays. i grows by 1 when the step keeps j, and
//    waits[e] is then e - (k + 1). That is Spec.MlDsaBall.step: waits[e]
//    is 0 at e = k alone, because e and k are both under 256.
//  - ball_readout, for every 64 entries whose first `placed` are distinct,
//    every placed from 0 to 60, and every 8 sign bytes: coefficient n is
//    the sum of the signs of the first `placed` entries at n, +1 for a 0
//    bit and -1 for a 1 bit. That is Spec.MlDsaBall.readout, and
//    Spec.MlDsaBall.entries_injective proves that the placed entries are
//    distinct, as this part assumes.
// Spec.MlDsaBall.ballFromStream_eq proves that the steps and the readout
// give SampleInBall's loop, and bin/diff_mldsa holds mlds_ball_from_stream
// to Spec.MlDsa.sampleInBallStream. mldsa_sign_ball_stream proves the
// whole loop memory-safe.
#include "harness.h"

#include "mldsa_sign_pack.c"

static void ball_step_matches(void) {
    ball_state s;
    ball_state before;
    uint32_t i = nondet_u32();
    __CPROVER_assume(i >= MLD_N - MLD_TAU && i <= MLD_N);
    uint32_t k = i - (MLD_N - MLD_TAU);
    for (uint32_t e = 0; e < MLDS_BALL_ENTRIES; e++) {
        s.entries[e] = nondet_u8();
        s.waits[e] = (uint8_t)(e - k);
    }
    before = s;
    uint32_t j = nondet_u8();
    uint32_t start = i;
    ball_step(&s, &i, j);
    uint32_t kept = start < MLD_N && j <= start;
    __CPROVER_assert(i == start + kept, "ball_step: i grows by 1 at a kept position");
    for (uint32_t e = 0; e < MLDS_BALL_ENTRIES; e++) {
        uint32_t want = kept && e == k                   ? j
                        : kept && before.entries[e] == j ? start
                                                         : before.entries[e];
        __CPROVER_assert(s.entries[e] == want, "ball_step: Spec.MlDsaBall.step");
        __CPROVER_assert(s.waits[e] == (uint8_t)(e - (k + kept)), "ball_step: waits[e] is e - k");
    }
}

static void ball_readout_matches(void) {
    ball_state s;
    uint8_t stream[MLD_BALL_BYTES];
    uint32_t placed = nondet_u32();
    __CPROVER_assume(placed <= MLD_TAU);
    for (uint32_t e = 0; e < MLDS_BALL_ENTRIES; e++) {
        s.entries[e] = nondet_u8();
        s.waits[e] = nondet_u8();
    }
    for (uint32_t b = 0; b < 8; b++) {
        stream[b] = nondet_u8();
    }
    for (uint32_t e = 1; e < MLD_TAU; e++) {
        for (uint32_t f = 0; f < e; f++) {
            __CPROVER_assume(e >= placed || s.entries[e] != s.entries[f]);
        }
    }
    mld_poly c;
    ball_readout(&c, &s, placed, stream);
    uint32_t n = nondet_u32() % MLD_N;
    int32_t want = 0;
    for (uint32_t e = 0; e < MLD_TAU; e++) {
        if (e < placed && s.entries[e] == n) {
            want += ((stream[e / 8] >> (e % 8)) & 1U) != 0 ? -1 : 1;
        }
    }
    __CPROVER_assert(c.coeffs[n] == want, "ball_readout: Spec.MlDsaBall.readout");
}

int main(void) {
    ball_step_matches();
    ball_readout_matches();
    return 0;
}
