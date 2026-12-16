// sha3_hw.c with its four calls that run the permutation under second names, and the count of the
// calls into them (test/sha3_route_count.h). The _hw names exist where sha3.h declares them: in an
// arm64 host object that clang compiled, and in every x86-64 host object (docs/decisions.md 99
// and 217). In any other object this file defines no call.
#include "sha3_route_count.h"

#define sha3_256_hw routed_sha3_256_hw
#define sha3_512_hw routed_sha3_512_hw
#define shake_absorb_hw routed_shake_absorb_hw
#define shake_squeeze_hw routed_shake_squeeze_hw
#include "sha3_hw.c"
#undef sha3_256_hw
#undef sha3_512_hw
#undef shake_absorb_hw
#undef shake_squeeze_hw

#if defined(CH_KECCAK_INSTRUCTIONS) || defined(__x86_64__)
// sha3.h's declarations of the calls, which the renames above gave the second names.
void sha3_256_hw(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]);
void sha3_512_hw(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]);
void shake_absorb_hw(shake *s, const uint8_t *in, size_t n);
void shake_squeeze_hw(shake *s, uint8_t *out, size_t n);

void sha3_256_hw(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]) {
    sha3_route_counted.hw++;
    routed_sha3_256_hw(in, n, out);
}

void sha3_512_hw(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]) {
    sha3_route_counted.hw++;
    routed_sha3_512_hw(in, n, out);
}

void shake_absorb_hw(shake *s, const uint8_t *in, size_t n) {
    sha3_route_counted.hw++;
    routed_shake_absorb_hw(s, in, n);
}

void shake_squeeze_hw(shake *s, uint8_t *out, size_t n) {
    sha3_route_counted.hw++;
    routed_shake_squeeze_hw(s, out, n);
}
#endif
