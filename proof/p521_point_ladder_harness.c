// Proves, for p521_point_mul, one round of its ladder at a time:
//
//   memory safety and absence of UB in ladder_round over three
//   unconstrained points, an unconstrained scalar and any i in [0, 520],
//   on the shipped round rather than a copy of it. The index and the
//   shift the round reads the scalar with are the one memory access that
//   moves with the loop counter, and this proves them in bounds for every
//   i;
//
//   that the mask the round builds from the bit is 0 or all ones, which
//   proof/p521_field_stubs.h asserts at every cswap. That mask is the
//   whole constant-time claim of the ladder.
//
// Why one round: proof/p256_point_ladder_harness.c's 256 rounds unrolled
// returned no verdict in 42 minutes, and this ladder has 521. The loop in
// p521_point_mul runs i from 520 down to 0 and calls nothing but this
// round.
#include "harness.h"

#include "p521_field_stubs.h"

#include "p521_point.c"

static void point_nondet(p521_point *p) {
    for (size_t j = 0; j < P521_FE_WORDS; j++) {
        p->x.word[j] = nondet_u32();
        p->y.word[j] = nondet_u32();
        p->z.word[j] = nondet_u32();
    }
}

int main(void) {
    p521_scalar k;
    p521_point r0;
    p521_point r1;
    p521_point sum;
    for (size_t j = 0; j < P521_SCALAR_WORDS; j++) {
        k.word[j] = nondet_u32();
    }
    point_nondet(&r0);
    point_nondet(&r1);
    point_nondet(&sum);
    int i = (int)nondet_i64();
    __CPROVER_assume(i >= 0 && i < P521_SCALAR_BITS);
    ladder_round(&r0, &r1, &sum, &k, i);
    return 0;
}
