// Proves that every coefficient of an entry the rejection sampler writes
// lies in [0, q), the bound the row sums take for their a
// (docs/decisions.md 344), by induction over the sampler's loop:
// - the step: if each coefficient below the count j lies in [0, q),
//   then after mlk_sample_groups reads one group, each coefficient
//   below the new count does too;
// - the end: mlk_sample_clear_short writes zero to the whole entry
//   when the count is short of 256, so then every coefficient lies in
//   [0, q).
// A call of mlk_sample_groups on more groups runs the same body on
// each group in turn, and mlk_sample_stream starts at a count of 0,
// where the hypothesis holds of no coefficient, calls it on each chunk
// and ends with mlk_sample_clear_short. Those two loops are the
// source's text, and no formula holds them. A formula over 56 groups,
// the most any caller passes, gave no verdict in 10 minutes.
// mlkem_harness.c's stub of mlk_sample_ntt assumes the result.
//
// Each claim is stated at one free coefficient index, as
// mlkem_harness.c states its bounds. The step reads no coefficient, so
// what it leaves at an index depends on that index alone, and a free
// index makes the hypothesis and the result hold at every index. The
// sampler's writes land at an index the stream picks: an assertion over
// the whole sampler, in mlkem_poly_harness.c, took that formula past
// its 7 GB cap in 27 s.
#include "harness.h"

#include "mlkem_poly.c"

int16_t nondet_i16(void);
unsigned nondet_unsigned(void);

// Typed, fixed-index stores: filling through a byte pointer would make
// every store a whole-object update in the SSA (see mlkem_poly_harness.c).
static void fill_poly_nondet(mlk_poly *p) {
    for (unsigned i = 0; i < 256; i++) {
        p->coeffs[i] = nondet_i16();
    }
}

static int below_q(int16_t c) {
    return c >= 0 && c < MLKEM_Q;
}

int main(void) {
    mlk_poly p;
    uint8_t buf[3];

    fill_poly_nondet(&p);
    fill_nondet(buf, sizeof buf);
    unsigned j = nondet_unsigned();
    unsigned i = nondet_unsigned();
    __CPROVER_assume(j <= 256 && i < 256);
    __CPROVER_assume(i >= j || below_q(p.coeffs[i]));

    unsigned count = mlk_sample_groups(&p, j, buf, 1);
    __CPROVER_assert(count >= j && count <= 256, "the count grows and stays within 256");
    __CPROVER_assert(i >= count || below_q(p.coeffs[i]),
                     "each coefficient below the count lies in [0, q)");

    mlk_sample_clear_short(&p, count);
    __CPROVER_assert(below_q(p.coeffs[i]), "each coefficient lies in [0, q)");
    return 0;
}
