// X25519 Diffie-Hellman (RFC 7748). Montgomery ladder over 2^255-19 with
// sixteen int64 words of 16 bits each: uniform schoolbook products, small enough
// bounds for machine checking, and constant time by construction — the
// ladder branches on nothing and indexes memory by nothing secret.
#ifndef CH_X25519_H
#define CH_X25519_H

#include <stdint.h>

#define X25519_LEN 32

// The bytes of stack that x25519 and x25519_base wipe below their own frame after the ladder of
// the 16-word field (docs/decisions.md 289): a device object's, and a host object's copy under
// its own names, which compiles to the same code (test/widemul-builds.sh). bin/x25519_wipe_test
// measures how deep the ladder writes under each compiler, and requires that inside the length.
#define X25519_BELOW_LEN 2432

// out = scalar * point. Returns 1, or 0 when the result is all zero — a
// low-order peer point, which TLS 1.3 requires the caller to reject.
int x25519(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN],
           const uint8_t point[X25519_LEN]);

// out = scalar * base point (9); the keygen path, never low-order.
void x25519_base(uint8_t out[X25519_LEN], const uint8_t scalar[X25519_LEN]);

#endif
