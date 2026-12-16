// sha3.c with its four calls that run the permutation under second names, and the count of the
// calls into them (test/sha3_route_count.h).
#include "sha3_route_count.h"

#define sha3_256 routed_sha3_256
#define sha3_512 routed_sha3_512
#define shake_absorb routed_shake_absorb
#define shake_squeeze routed_shake_squeeze
#include "sha3.c"
#undef sha3_256
#undef sha3_512
#undef shake_absorb
#undef shake_squeeze

sha3_route_calls sha3_route_counted;

// sha3.h's declarations of the calls, which the renames above gave the second names.
void sha3_256(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]);
void sha3_512(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]);
void shake_absorb(shake *s, const uint8_t *in, size_t n);
void shake_squeeze(shake *s, uint8_t *out, size_t n);

void sha3_256(const uint8_t *in, size_t n, uint8_t out[SHA3_256_LEN]) {
    sha3_route_counted.portable++;
    routed_sha3_256(in, n, out);
}

void sha3_512(const uint8_t *in, size_t n, uint8_t out[SHA3_512_LEN]) {
    sha3_route_counted.portable++;
    routed_sha3_512(in, n, out);
}

void shake_absorb(shake *s, const uint8_t *in, size_t n) {
    sha3_route_counted.portable++;
    routed_shake_absorb(s, in, n);
}

void shake_squeeze(shake *s, uint8_t *out, size_t n) {
    sha3_route_counted.portable++;
    routed_shake_squeeze(s, out, n);
}
