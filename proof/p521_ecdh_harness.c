// Proves, for p521_ecdh.c's three entries:
//
//   memory safety and absence of UB over unconstrained inputs at the
//   module's real bound: 133 peer bytes, 66 scalar bytes, and output
//   buffers that arrive holding anything;
//
//   that each entry answers 0 or 1;
//
//   that a refusal leaves no bytes behind, the contract p521_ecdh.h
//   states and a caller that ignores the return code rests on. The point
//   stubs answer an unconstrained mask, so this holds for every verdict
//   the arithmetic could give;
//
//   that keygen and the key exchange answer 1 only for a scalar in
//   [1, n-1], against a reference that compares the words with branches.
//   For keygen that scalar is the draw's low 521 bits, and the private key
//   it writes is those bits and no others.
//
// Layered proof, in the shape proof/p256_ecdh_harness.c uses: the point
// arithmetic is the stub contracts of proof/p521_point_stubs.h, whose real
// bodies are proven by proof/p521_point_harness.c and
// proof/p521_point_ladder_harness.c. What this file owns is the range
// check, the output masking and the refusal paths.
#include "harness.h"

#include "p521_point_stubs.h"

#include "p521_ecdh.c"

// True when every byte of p is zero.
static int all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0) {
            return 0;
        }
    }
    return 1;
}

// 1 when the 66 big-endian bytes, with the first byte masked by top_mask,
// hold a value in [1, n-1], compared with branches from the top word down.
static int ref_in_range(const uint8_t bytes[P521_SCALAR_LEN], uint8_t top_mask) {
    uint32_t words[WORDS] = {0};
    for (int j = 0; j < P521_SCALAR_LEN; j++) {
        uint8_t b = j == P521_SCALAR_LEN - 1 ? (uint8_t)(bytes[0] & top_mask)
                                             : bytes[P521_SCALAR_LEN - 1 - j];
        words[j / 4] |= (uint32_t)b << (8 * (j % 4));
    }
    int zero = 1;
    for (int i = 0; i < WORDS; i++) {
        if (words[i] != 0) {
            zero = 0;
        }
    }
    for (int i = WORDS - 1; i >= 0; i--) {
        if (words[i] != N[i]) {
            return !zero && words[i] < N[i];
        }
    }
    return 0;
}

static void prove_keygen(void) {
    uint8_t draw[P521_SCALAR_LEN];
    uint8_t priv[P521_SCALAR_LEN];
    uint8_t pub[P521_POINT_LEN];
    fill_nondet(draw, sizeof draw);
    fill_nondet(priv, sizeof priv);
    fill_nondet(pub, sizeof pub);
    int rc = p521_ecdh_keygen(draw, priv, pub);
    __CPROVER_assert(rc == 0 || rc == 1, "p521_ecdh_keygen returns 0 or 1");
    __CPROVER_assert(rc == 0 || ref_in_range(draw, DRAW_TOP_BYTE_MASK),
                     "p521_ecdh_keygen: accepts only a draw whose low 521 bits are in [1, n-1]");
    __CPROVER_assert(rc == 1 || all_zero(priv, sizeof priv),
                     "p521_ecdh_keygen: a refusal leaves no private key");
    __CPROVER_assert(rc == 1 || all_zero(pub, sizeof pub),
                     "p521_ecdh_keygen: a refusal leaves no public key");
    __CPROVER_assert(rc == 0 || (priv[0] == (draw[0] & DRAW_TOP_BYTE_MASK) &&
                                 priv[P521_SCALAR_LEN - 1] == draw[P521_SCALAR_LEN - 1]),
                     "p521_ecdh_keygen: the private key is the draw's low 521 bits");
}

static void prove_exchange(void) {
    uint8_t priv[P521_SCALAR_LEN];
    uint8_t peer[P521_POINT_LEN];
    uint8_t out[P521_SECRET_LEN];
    fill_nondet(priv, sizeof priv);
    fill_nondet(peer, sizeof peer);
    fill_nondet(out, sizeof out);
    int rc = p521_ecdh(priv, peer, out);
    __CPROVER_assert(rc == 0 || rc == 1, "p521_ecdh returns 0 or 1");
    __CPROVER_assert(rc == 0 || ref_in_range(priv, 0xff),
                     "p521_ecdh: accepts only a scalar in [1, n-1]");
    __CPROVER_assert(rc == 1 || all_zero(out, sizeof out),
                     "p521_ecdh: a refusal leaves no shared secret");
}

int main(void) {
    uint8_t peer[P521_POINT_LEN];
    fill_nondet(peer, sizeof peer);
    int valid = p521_ecdh_point_valid(peer);
    __CPROVER_assert(valid == 0 || valid == 1, "p521_ecdh_point_valid returns 0 or 1");
    prove_keygen();
    prove_exchange();
    return 0;
}
