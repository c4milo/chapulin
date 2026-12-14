// A randombytes and a crypto_declassify for the link of
// `bench/supercop.sh --build`, which runs nothing it links.
#include "randombytes.h"
#include "crypto_declassify.h"

void randombytes(unsigned char *x, unsigned long long xlen) {
    while (xlen-- > 0) {
        *x++ = 1;
    }
}

void crypto_declassify(const void *x, unsigned long long xlen) {
    (void)x;
    (void)xlen;
}
