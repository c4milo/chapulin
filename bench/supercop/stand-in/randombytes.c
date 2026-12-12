// A randombytes for the link of `bench/supercop.sh --build`, which runs
// nothing it links.
#include "randombytes.h"

void randombytes(unsigned char *x, unsigned long long xlen) {
    while (xlen-- > 0) {
        *x++ = 1;
    }
}
