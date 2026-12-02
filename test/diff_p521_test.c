// The P-521 arm of the differential oracle: p521_ecdh.c's key generation
// and key exchange against spec/lean/Spec/P521.lean, through the same Lean
// spec process test/diff_test.c drives. The Makefile builds it as a host
// object's sources, with -DCH_CPU_RUNTIME, and every row runs under both
// answers: WIDEMUL_CONSTANT_TIME, which runs the native copies, and
// WIDEMUL_NOT_STATED, which runs p521_field.c, p521_point.c and
// p521_ecdh.c on the decomposition (widemul.h). The spec computes over Nat
// modulo p, so it serves both copies unchanged.
//
// The rows, each on fresh random inputs:
//
//   key generation: the point p521_ecdh_keygen writes for a draw is the
//   spec's p521_pub of the draw's low 521 bits;
//
//   key exchange: the secret p521_ecdh writes for a scalar a and the
//   spec's point b G is the spec's p521_ecdh of a and that point, byte for
//   byte, at random scalars and at 1, n - 1 and the scalars with one bit;
//
//   refusals: a point off the curve, a coordinate at or above p, a tag
//   other than 0x04, and the scalars 0 and n. The C side refuses each,
//   and the spec answers FAIL to each.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ch_assert.h"
#include "rand.h"
#include "test_random.h"

#include "diff_driver.h"

#include "p521_ecdh.h"
#include "widemul.h"

#ifndef CH_CPU_RUNTIME
#error "test/diff_p521_test.c diffs a host object's P-521: build it with -DCH_CPU_RUNTIME"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#define HEX_LEN(n) (2 * (n) + 1)
// The spec's public key, X then Y, in bytes and in the hex digits of a reply.
enum { PUB_LEN = 2 * P521_FE_LEN, PUB_HEX_LEN = 2 * PUB_LEN };
#define ROUNDS 12

// The order n of the generator, big-endian.
static const uint8_t ORDER[P521_SCALAR_LEN] = {
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b,
    0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c,
    0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09};

// A scalar both sides take: bit 520 clear keeps it below 2^520, which is
// below n, and the low bit set keeps it from zero.
static void draw_scalar(uint8_t d[P521_SCALAR_LEN]) {
    rng_fill(d, P521_SCALAR_LEN);
    d[0] = 0;
    d[P521_SCALAR_LEN - 1] |= 1;
}

// The spec's public key for d, X then Y.
static void spec_pub(uint8_t pub[PUB_LEN], const uint8_t d[P521_SCALAR_LEN]) {
    char d_hex[HEX_LEN(P521_SCALAR_LEN)];
    char cmd[256];
    char reply[512];
    (void)hex_encode(d_hex, d, P521_SCALAR_LEN);
    (void)snprintf(cmd, sizeof cmd, "p521_pub %s", d_hex);
    query(cmd, reply, sizeof reply);
    if (strlen(reply) != PUB_HEX_LEN || !hex_decode(pub, reply, PUB_LEN)) {
        die("p521_pub: malformed spec response");
    }
}

static void diff_keygen(uint8_t widemul) {
    uint8_t draw[P521_SCALAR_LEN];
    uint8_t priv[P521_SCALAR_LEN];
    uint8_t point[P521_POINT_LEN];
    rng_fill(draw, sizeof draw);
    // The bits above bit 520 set, which keygen drops, and bit 519 clear,
    // which keeps the low 521 bits below 2^520 + 2^519 and so below n.
    draw[0] |= 0xfe;
    draw[1] &= 0x7f;
    if (widemul_p521_ecdh_keygen(widemul, draw, priv, point) != 1) {
        die("p521_ecdh_keygen refused a draw below n");
    }
    char d_hex[HEX_LEN(P521_SCALAR_LEN)];
    char want[HEX_LEN(PUB_LEN)];
    char cmd[256];
    (void)hex_encode(d_hex, priv, sizeof priv);
    (void)hex_encode(want, point + 1, PUB_LEN);
    (void)snprintf(cmd, sizeof cmd, "p521_pub %s", d_hex);
    expect(cmd, want);
    comparisons++;
    if (priv[0] != (draw[0] & 1U) || memcmp(priv + 1, draw + 1, sizeof priv - 1) != 0) {
        die("p521_ecdh_keygen: the private key is not the draw's low 521 bits");
    }
}

// The C answer for a and peer against the spec's: the secret's hex, or FAIL
// for a refusal on both sides.
static void diff_exchange(uint8_t widemul, const uint8_t a[P521_SCALAR_LEN],
                          const uint8_t peer[P521_POINT_LEN]) {
    uint8_t shared[P521_SECRET_LEN];
    char a_hex[HEX_LEN(P521_SCALAR_LEN)];
    char peer_hex[HEX_LEN(P521_POINT_LEN)];
    char want[HEX_LEN(P521_SECRET_LEN)];
    char cmd[512];
    int ok = widemul_p521_ecdh(widemul, a, peer, shared);
    (void)hex_encode(a_hex, a, P521_SCALAR_LEN);
    (void)hex_encode(peer_hex, peer, P521_POINT_LEN);
    if (ok) {
        (void)hex_encode(want, shared, sizeof shared);
    } else {
        (void)snprintf(want, sizeof want, "FAIL");
    }
    (void)snprintf(cmd, sizeof cmd, "p521_ecdh %s %s", a_hex, peer_hex);
    expect(cmd, want);
}

static void diff_ecdh(uint8_t widemul) {
    uint8_t a[P521_SCALAR_LEN];
    uint8_t b[P521_SCALAR_LEN];
    uint8_t peer[P521_POINT_LEN];
    draw_scalar(a);
    draw_scalar(b);
    peer[0] = 0x04;
    spec_pub(peer + 1, b);
    diff_exchange(widemul, a, peer);

    // A point off the curve, then the tag of a compressed point.
    peer[P521_POINT_LEN - 1] ^= 1;
    diff_exchange(widemul, a, peer);
    peer[P521_POINT_LEN - 1] ^= 1;
    peer[0] = 0x02;
    diff_exchange(widemul, a, peer);
}

// The scalars at the edges of the range, against one peer: 1, n - 1,
// each scalar with one bit set, 0 and n.
static void diff_edges(uint8_t widemul) {
    uint8_t b[P521_SCALAR_LEN];
    uint8_t peer[P521_POINT_LEN];
    uint8_t a[P521_SCALAR_LEN];
    draw_scalar(b);
    peer[0] = 0x04;
    spec_pub(peer + 1, b);

    memcpy(a, ORDER, sizeof a);
    a[P521_SCALAR_LEN - 1] -= 1; // n - 1: n's low byte is 0x09
    diff_exchange(widemul, a, peer);
    memcpy(a, ORDER, sizeof a);
    diff_exchange(widemul, a, peer);
    memset(a, 0, sizeof a);
    diff_exchange(widemul, a, peer);
    for (int bit = 0; bit < P521_SCALAR_BITS; bit += 37) {
        memset(a, 0, sizeof a);
        a[P521_SCALAR_LEN - 1 - (bit >> 3)] = (uint8_t)(1U << (bit & 7));
        diff_exchange(widemul, a, peer);
    }

    // X at or above p: X + p, which still fits 66 bytes because X < 2^521.
    uint8_t moved[P521_POINT_LEN];
    memcpy(moved, peer, sizeof moved);
    unsigned carry = 0;
    for (int i = P521_FE_LEN; i >= 1; i--) {
        unsigned prime_byte = i == 1 ? 0x01U : 0xffU;
        unsigned sum = moved[i] + prime_byte + carry;
        moved[i] = (uint8_t)sum;
        carry = sum >> 8;
    }
    diff_exchange(widemul, a, moved);
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff p521: seed 0x%016llx\n", (unsigned long long)rng_seed_from_env());
    spawn_spec(path);
    expect("selftest", "ok");
    static const uint8_t ANSWERS[2] = {WIDEMUL_CONSTANT_TIME, WIDEMUL_NOT_STATED};
    for (size_t i = 0; i < sizeof ANSWERS; i++) {
        for (int round = 0; round < ROUNDS; round++) {
            diff_keygen(ANSWERS[i]);
            diff_ecdh(ANSWERS[i]);
        }
        diff_edges(ANSWERS[i]);
    }
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    (void)printf("diff p521: %ld comparisons, C == spec\n", comparisons);
    return 0;
}
