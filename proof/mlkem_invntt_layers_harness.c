// Proves: mlk_poly_invntt keeps every coefficient inside int16 over its input domain,
// coefficients within MLK_SUMS_R_MAX in magnitude, as mlk_poly_sums_reduce writes them, and
// writes each in [MLK_INVNTT_OUT_MIN, MLK_INVNTT_OUT_MAX] (docs/decisions.md 345).
// mlk_invntt_pass applies mlk_invntt_butterfly to each pair of each block of a layer, under the
// block's twiddle factor and the reduction MLK_INVNTT_REDUCED names for the layer's span. So for
// each block of each layer, in mlk_invntt_pass's order, this harness runs the butterfly once,
// on two coefficients within INVERSE_BOUND of the layer, and requires both outputs within the
// next entry. It then runs the Barrett product of mlk_invntt_high's last pass on one
// coefficient within the last entry. --conversion-check shows that no conversion to int16
// changes a value. The claims compose as mlkem_ntt_layers_harness.c states for the forward
// transform. A sum before a reduction is at most 23432 in magnitude. Each entry is the least
// bound that holds of its layer.
// mlkem_invntt_low_harness.c and mlkem_invntt_high_harness.c prove the transform memory-safe and
// UB-free over every int16 input.
#include "harness.h"

#include "mlkem_poly.c"

int16_t nondet_i16(void);

// INVERSE_BOUND[l] bounds each coefficient's magnitude before layer l + 1, and
// INVERSE_BOUND[7] before the last pass. The layers of span 8 and 32 reduce their sums.
static const int16_t INVERSE_BOUND[8] = {MLK_SUMS_R_MAX, 5858, 11716, 4435,
                                         8870,           4139, 8278,  16556};

static int16_t within(int16_t bound) {
    int16_t c = nondet_i16();
    __CPROVER_assume(c >= -bound && c <= bound);
    return c;
}

int main(void) {
    unsigned k = 127;
    unsigned layer = 0;
    for (unsigned len = 2; len <= 128; len <<= 1) {
        int16_t bound = INVERSE_BOUND[layer + 1];
        for (unsigned start = 0; start < 256; start += 2 * len) {
            int16_t lo = within(INVERSE_BOUND[layer]);
            int16_t hi = within(INVERSE_BOUND[layer]);
            mlk_invntt_butterfly(&lo, &hi, MLK_ZETAS[k], MLK_ZETAS_TWISTED[k],
                                 MLK_INVNTT_REDUCED(len));
            __CPROVER_assert(lo >= -bound && lo <= bound && hi >= -bound && hi <= bound,
                             "both outputs within the next bound");
            k--;
        }
        layer++;
    }
    __CPROVER_assert(k == 0, "the seven layers read twiddles 127 to 1");
    int16_t scaled =
        mlk_barrett_mul(within(INVERSE_BOUND[7]), MLK_INVNTT_FACTOR, MLK_INVNTT_FACTOR_TWISTED);
    __CPROVER_assert(scaled >= MLK_INVNTT_OUT_MIN && scaled <= MLK_INVNTT_OUT_MAX,
                     "the last pass writes the output range");
    return 0;
}
