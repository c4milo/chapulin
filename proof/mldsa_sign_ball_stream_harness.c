// Proves: SampleInBall's whole masked loop in mldsa_sign_pack.c,
// mlds_ball_from_stream, is memory-safe and UB-free with the
// signed-overflow check on over every stream of 272 bytes, and its result
// is 0 or 1 (docs/decisions.md 307). mldsa_sign_ball proves its steps and
// its readout against the model in spec/lean/Spec/MlDsaBall.lean. The
// two run apart, because together they passed 7 GB of cbmc and kissat.
#include "harness.h"

#include "mldsa_sign_pack.c"

int main(void) {
    uint8_t stream[MLD_BALL_BYTES];
    for (uint32_t b = 0; b < MLD_BALL_BYTES; b++) {
        stream[b] = nondet_u8();
    }
    mld_poly c;
    uint32_t placed = mlds_ball_from_stream(&c, stream);
    __CPROVER_assert(placed <= 1, "mlds_ball_from_stream: the result is 0 or 1");
    return 0;
}
