// Proves: mlk_poly_ntt keeps every coefficient inside int16 over its input domain, coefficients
// within MLK_NTT_INPUT_MAX in magnitude (docs/decisions.md 345). mlk_ntt_layer applies
// mlk_ntt_butterfly to each pair of each block of a layer, under the block's twiddle factor: the
// blocks of layer l take twiddles 2^l to 2^(l+1) - 1, in order. So for each twiddle k, this
// harness runs the butterfly once, on two coefficients within FORWARD_BOUND of k's layer, and
// requires both outputs within the next entry. --conversion-check shows that no conversion to
// int16 changes a value. A layer writes each coefficient from two that the layer before it wrote,
// so the claims compose: the coefficients stay within 31274 up to mlk_poly_reduce, which takes
// every int16. Each entry is the least bound that holds: a search over every input within the
// entry before it found a coefficient at the bound. This harness takes twiddles 1 to 31, layers
// 0 to 4, and mlkem_ntt_layer5_harness.c, mlkem_ntt_layer6_low_harness.c and
// mlkem_ntt_layer6_high_harness.c the rest. One formula's time grows faster than its twiddles:
// layer 4 took 247 s, layer 5 605 s, and all 127 gave no verdict in 28 minutes.
// mlkem_ntt_harness.c proves the transform memory-safe and UB-free over every int16 input.
#include "harness.h"

#include "mlkem_poly.c"

#ifndef NTT_TWIDDLES_FROM
#define NTT_TWIDDLES_FROM 1U
#define NTT_TWIDDLES_TO 32U
#endif

int16_t nondet_i16(void);

// FORWARD_BOUND[l] bounds each coefficient's magnitude before layer l + 1, and
// FORWARD_BOUND[7] after the seventh.
static const int16_t FORWARD_BOUND[8] = {
    MLK_NTT_INPUT_MAX, 6681, 10260, 14065, 18061, 22237, 26644, 31274};

static int16_t within(int16_t bound) {
    int16_t c = nondet_i16();
    __CPROVER_assume(c >= -bound && c <= bound);
    return c;
}

int main(void) {
    for (unsigned k = NTT_TWIDDLES_FROM; k < NTT_TWIDDLES_TO; k++) {
        unsigned layer = 0;
        while ((2U << layer) <= k) {
            layer++;
        }
        int16_t bound = FORWARD_BOUND[layer + 1];
        int16_t lo = within(FORWARD_BOUND[layer]);
        int16_t hi = within(FORWARD_BOUND[layer]);
        mlk_ntt_butterfly(&lo, &hi, MLK_ZETAS[k], MLK_ZETAS_TWISTED[k]);
        __CPROVER_assert(lo >= -bound && lo <= bound && hi >= -bound && hi <= bound,
                         "both outputs within the next bound");
    }
    return 0;
}
