// Proves the carry lemma behind p521_field.c's mul_words: in each row the
// uint64 accumulation v = x*y + t + c cannot wrap and its carry out fits
// back in one 32-bit word, for ANY uint32 operands, step by step across
// the row's 17 products. So the carry each row stores in t[i + 17] is a
// whole word and no bit of the product is lost. The memory safety of
// mul_words is proof/p521_field_harness.c's; the value of the product
// rests on test/p521_test.c's vectors and on the differential against
// spec/lean/Spec/P521.lean.
#include "harness.h"

#include <stdint.h>

#include "p521_field.h"

uint32_t nondet_u32(void);

int main(void) {
    uint64_t c = 0;
    for (int j = 0; j < P521_FE_WORDS; j++) {
        uint64_t x = nondet_u32();
        uint64_t y = nondet_u32();
        uint64_t t = nondet_u32();
        uint64_t p = x * y; // <= (2^32-1)^2, no uint64 wrap possible
        __CPROVER_assert(p <= UINT64_MAX - t - c, "accumulate cannot wrap");
        c = (p + t + c) >> 32;
        __CPROVER_assert(c <= UINT32_MAX, "carry fits one word");
    }
    return 0;
}
