// The library's ML-DSA-87 signer, mldsa_signer.c, against answers that
// do not come from it (docs/decisions.md 159):
//  - Decompose and Power2Round at every r in [0, q), against FIPS 204's
//    division form;
//  - the constant-time SampleInBall against the verifier's sampler;
//  - the masked RejBoundedPoly loop against FIPS 204's branching one, on
//    streams that move kept values by every count up to 706;
//  - the coefficient functions against 64-bit arithmetic;
//  - key generation and signing byte for byte against the test-only
//    signer, test/mldsa_sign.c, which bin/wycheproof_mldsa_sign_test holds
//    to Wycheproof, over 48 seeds, messages and contexts, hedged and
//    deterministic;
//  - the two signing frames against each other, and the stack below a
//    signature (test/mldsa_signer_frames.c, docs/decisions.md 191);
//  - the refusals at their boundaries: a context of 255 bytes signs and
//    one of 256 does not, a key of the wrong length, a key out of range,
//    a public key that is not the key's, and zero rnd, which stops
//    mldsa87_sign with CH_ASSERT. Each refusal leaves sig zeroed.
// The inputs come from SHAKE128 over a counter, so every run reads the
// same bytes.
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "mldsa.h"
#include "mldsa_sign.h"
#include "mldsa_sign_pack.h"
#include "mldsa_sign_poly.h"
#include "mldsa_signer.h"
#include "mldsa_signer_frames.h"
#include "sha3.h"
#include "test_cpu.h"

// The calls under test. The host binary, bin/mldsa_signer_test_host, signs
// under the ch_cfg.cpu value its argument names (test/test_cpu.h), and the
// Makefile runs it with the multiply bit and without it (HOST_VECTOR_CPU).
// On arm64 the first runs the signer's NTT and products on mldsa_vector.c's
// lanes and the second on ct.h's pieces (docs/decisions.md 172). Every
// other build runs the calls that take no value.
#ifdef CH_CPU_RUNTIME
#define KEYGEN(...) mldsa87_keygen_cpu(test_cpu, __VA_ARGS__)
#define SIGN(...) mldsa87_sign_cpu(test_cpu, __VA_ARGS__)
#define SIGN_ANY_RND(...) mldsa87_sign_any_rnd_cpu(test_cpu, __VA_ARGS__)
#else
#define KEYGEN mldsa87_keygen
#define SIGN mldsa87_sign
#define SIGN_ANY_RND mldsa87_sign_any_rnd
#endif

static int failures;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                     \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

static jmp_buf assert_return;
static volatile int expect_assert;

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    if (expect_assert) {
        expect_assert = 0;
        longjmp(assert_return, 1);
    }
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// n bytes of SHAKE128(label || counter).
static void fill(uint8_t *out, size_t n, uint32_t label, uint32_t counter) {
    uint8_t in[8];
    for (unsigned b = 0; b < 4; b++) {
        in[b] = (uint8_t)(label >> (8 * b));
        in[4 + b] = (uint8_t)(counter >> (8 * b));
    }
    shake h;
    shake128_init(&h);
    shake_absorb(&h, in, sizeof in);
    shake_squeeze(&h, out, n);
}

static int all_zero(const uint8_t *p, size_t n) {
    uint8_t any = 0;
    for (size_t i = 0; i < n; i++) {
        any |= p[i];
    }
    return any == 0;
}

// FIPS 204 Algorithm 36 with its division, and Algorithm 35.
static void test_rounding(void) {
    unsigned bad_decompose = 0;
    unsigned bad_power2 = 0;
    for (int32_t r = 0; r < MLD_Q; r++) {
        int32_t low = r % (2 * MLD_GAMMA2);
        if (low > MLD_GAMMA2) {
            low -= 2 * MLD_GAMMA2;
        }
        int32_t want1 = (r - low) / (2 * MLD_GAMMA2);
        int32_t want0 = low;
        if (r - low == MLD_Q - 1) {
            want1 = 0;
            want0 = low - 1;
        }
        int32_t r0 = 0;
        int32_t r1 = mlds_decompose(r, &r0);
        bad_decompose += r1 != want1 || r0 != want0;
        int32_t t0w = r & ((1 << MLD_D) - 1);
        if (t0w > (1 << (MLD_D - 1))) {
            t0w -= 1 << MLD_D;
        }
        int32_t t0 = 0;
        int32_t t1 = mlds_power2round(r, &t0);
        bad_power2 += t0 != t0w || t1 != (r - t0w) >> MLD_D;
    }
    CHECK(bad_decompose == 0);
    CHECK(bad_power2 == 0);
}

// Each coefficient function against int64_t arithmetic, over values that
// include the ends of int32_t.
static void test_coefficients(void) {
    static const int32_t edges[] = {INT32_MIN,
                                    INT32_MIN + 1,
                                    -MLD_Q - 1,
                                    -MLD_Q,
                                    -MLD_Q + 1,
                                    -(MLD_Q - 1) / 2 - 1,
                                    -1,
                                    0,
                                    1,
                                    (MLD_Q - 1) / 2,
                                    (MLD_Q + 1) / 2,
                                    MLD_Q - 1,
                                    MLD_Q,
                                    2 * MLD_Q,
                                    INT32_MAX - 1,
                                    INT32_MAX};
    unsigned bad = 0;
    for (uint32_t n = 0; n < 4000; n++) {
        int32_t a;
        int32_t b;
        if (n < 256) {
            a = edges[n % 16];
            b = edges[n / 16];
        } else {
            uint8_t bytes[8];
            fill(bytes, sizeof bytes, 1, n);
            a = (int32_t)((uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 |
                          (uint32_t)bytes[3] << 24);
            b = (int32_t)((uint32_t)bytes[4] | (uint32_t)bytes[5] << 8 | (uint32_t)bytes[6] << 16 |
                          (uint32_t)bytes[7] << 24);
        }
        int64_t mod_a = (((int64_t)a % MLD_Q) + MLD_Q) % MLD_Q;
        int32_t r = mlds_reduce32(a);
        bad += (((int64_t)r - mod_a) % MLD_Q != 0) || r > 6291200 || r < -6291200;
        bad += mlds_freeze(a) != mod_a;
        int64_t centered = mod_a > (MLD_Q - 1) / 2 ? mod_a - MLD_Q : mod_a;
        bad += mlds_center(a) != centered;
        // a * b * 2^-32 mod q: 2^-32 mod q is 8265825.
        int64_t mod_b = (((int64_t)b % MLD_Q) + MLD_Q) % MLD_Q;
        int64_t want = mod_a * mod_b % MLD_Q * 8265825 % MLD_Q;
        int32_t got = mlds_mul_reduced(a, b);
        bad += (((int64_t)got - want) % MLD_Q != 0) || got >= MLD_Q || got <= -MLD_Q;
        bad += mlds_at_least(mlds_center(a), MLD_GAMMA2) != (llabs(centered) >= MLD_GAMMA2);
    }
    CHECK(bad == 0);
}

// The masked SampleInBall against the verifier's, which branches.
static void test_sample_in_ball(void) {
    unsigned bad = 0;
    for (uint32_t n = 0; n < 200; n++) {
        uint8_t c_tilde[64];
        fill(c_tilde, sizeof c_tilde, 2, n);
        mld_poly want;
        mld_poly got;
        int placed_want = mld_sample_in_ball(&want, c_tilde);
        uint32_t placed = mlds_sample_in_ball(0, &got, c_tilde);
        bad += placed != (uint32_t)placed_want || memcmp(&want, &got, sizeof want) != 0;
    }
    CHECK(bad == 0);
}

// SampleInBall's loop as FIPS 204 writes it, with a branch on each
// position, over a stream. Returns 1 when it placed all 60 signs.
static int ball_reference(mld_poly *c, const uint8_t stream[MLD_BALL_BYTES]) {
    for (unsigned n = 0; n < MLD_N; n++) {
        c->coeffs[n] = 0;
    }
    unsigned i = MLD_N - MLD_TAU;
    for (unsigned at = 8; at < MLD_BALL_BYTES && i < MLD_N; at++) {
        unsigned j = stream[at];
        if (j <= i) {
            unsigned e = i - (MLD_N - MLD_TAU);
            c->coeffs[i] = c->coeffs[j];
            c->coeffs[j] = (stream[e / 8] >> (e % 8)) & 1U ? -1 : 1;
            i++;
        }
    }
    return i == MLD_N;
}

static unsigned ball_differs(const uint8_t stream[MLD_BALL_BYTES]) {
    mld_poly want;
    mld_poly got;
    int placed_want = ball_reference(&want, stream);
    uint32_t placed = mlds_ball_from_stream(&got, stream);
    return placed != (uint32_t)placed_want || memcmp(&want, &got, sizeof want) != 0;
}

// The masked loop against the branching one on chosen streams, and on the
// polynomial a stream that runs out leaves: every position 0, so each
// step moves the sign at 0; each position equal to i, so each sign stays
// where it lands; and the first r positions 255, which every i under 255
// rejects, then 0. r = 204 places the 60th sign at the last byte, and
// r = 205 runs out one sign short.
static void test_ball_streams(void) {
    unsigned bad = 0;
    uint8_t stream[MLD_BALL_BYTES];
    fill(stream, sizeof stream, 4, 0);
    (void)memset(stream + 8, 0, MLD_BALL_BYTES - 8);
    bad += ball_differs(stream);
    for (unsigned at = 8; at < MLD_BALL_BYTES; at++) {
        stream[at] = (uint8_t)(MLD_N - MLD_TAU + (at - 8) % MLD_TAU);
    }
    bad += ball_differs(stream);
    for (unsigned rejected = 0; rejected <= MLD_BALL_BYTES - 8; rejected++) {
        fill(stream, sizeof stream, 5, rejected);
        for (unsigned at = 8; at < MLD_BALL_BYTES; at++) {
            if (at - 8 < rejected) {
                stream[at] = 255;
            } else if (rejected % 2 == 1) {
                stream[at] = 0;
            }
        }
        bad += ball_differs(stream);
    }
    // Random streams, and the same streams with each position in [196, 255],
    // near i, where a host object runs mldsa_ball_lanes.h (docs/decisions.md 315).
    for (uint32_t n = 0; n < 1000; n++) {
        fill(stream, sizeof stream, 7, n);
        bad += ball_differs(stream);
        for (unsigned at = 8; at < MLD_BALL_BYTES; at++) {
            stream[at] = (uint8_t)(MLD_N - MLD_TAU + stream[at] % MLD_TAU);
        }
        bad += ball_differs(stream);
    }
    CHECK(bad == 0);
}

// RejBoundedPoly's loop as FIPS 204 writes it, with a branch on each
// half-byte. Returns 1 when it kept 256 values.
static int eta_reference(mld_poly *p, const uint8_t stream[MLDS_ETA_STREAM_BYTES]) {
    unsigned count = 0;
    for (unsigned at = 0; at < 2 * MLDS_ETA_STREAM_BYTES && count < MLD_N; at++) {
        unsigned z = at % 2 == 0 ? stream[at / 2] & 15U : stream[at / 2] >> 4;
        if (z < 15) {
            p->coeffs[count++] = MLDS_ETA - (int32_t)(z % 5);
        }
    }
    return count == MLD_N;
}

static unsigned eta_differs(const uint8_t stream[MLDS_ETA_STREAM_BYTES]) {
    mld_poly want;
    mld_poly got;
    int kept_want = eta_reference(&want, stream);
    uint32_t kept = mlds_eta_from_stream(&got, stream);
    if (kept != (uint32_t)kept_want) {
        return 1;
    }
    return kept == 1 && memcmp(&want, &got, sizeof want) != 0;
}

// Sets half-byte `at` of stream to z.
static void set_half(uint8_t stream[MLDS_ETA_STREAM_BYTES], unsigned at, unsigned z) {
    unsigned shift = 4U * (at % 2);
    stream[at / 2] = (uint8_t)((stream[at / 2] & ~(15U << shift)) | (z << shift));
}

// Streams whose first 700 to 708 half-bytes are 15: the last kept value
// moves by up to 706, the most a stream that keeps 256 values allows, and a
// run of 707 or more keeps fewer than 256.
static unsigned eta_leading_rejects(void) {
    unsigned bad = 0;
    uint8_t stream[MLDS_ETA_STREAM_BYTES];
    for (unsigned rejected = 700; rejected <= 708; rejected++) {
        fill(stream, sizeof stream, 3, rejected);
        for (unsigned at = 0; at < 2 * MLDS_ETA_STREAM_BYTES; at++) {
            unsigned z = (stream[at / 2] >> (4U * (at % 2))) & 15U;
            set_half(stream, at, at < rejected ? 15U : z % 15U);
        }
        bad += eta_differs(stream);
    }
    return bad;
}

// Runs of 1, 2, 4 and up to 512 rejected half-bytes, each after one kept
// one, in increasing and in decreasing order.
static unsigned eta_doubling_runs(void) {
    unsigned bad = 0;
    uint8_t stream[MLDS_ETA_STREAM_BYTES];
    for (unsigned order = 0; order < 2; order++) {
        fill(stream, sizeof stream, 4, order);
        unsigned at = 0;
        for (unsigned bit = 0; bit < 10; bit++) {
            unsigned run = 1U << (order == 0 ? bit : 9 - bit);
            set_half(stream, at++ % (2 * MLDS_ETA_STREAM_BYTES), 0);
            for (unsigned r = 0; r < run; r++) {
                set_half(stream, at++ % (2 * MLDS_ETA_STREAM_BYTES), 15);
            }
        }
        bad += eta_differs(stream);
    }
    return bad;
}

// Random streams, and random streams in which each half-byte is 15 with a
// probability from 0 to 3/4.
static unsigned eta_random(void) {
    unsigned bad = 0;
    uint8_t stream[MLDS_ETA_STREAM_BYTES];
    uint8_t coin[2 * MLDS_ETA_STREAM_BYTES];
    for (uint32_t n = 0; n < 300; n++) {
        fill(stream, sizeof stream, 5, n);
        bad += eta_differs(stream);
        fill(coin, sizeof coin, 6, n);
        unsigned threshold = (n % 25) * 8;
        for (unsigned at = 0; at < sizeof coin; at++) {
            if (coin[at] < threshold) {
                set_half(stream, at, 15);
            }
        }
        bad += eta_differs(stream);
    }
    return bad;
}

// The masked RejBoundedPoly loop against the branching one. Random
// streams reject one half-byte in 16, so each kept value moves by about
// 17 at most and the passes for 64 and up see no move; the chosen streams
// move values by every count up to 706.
static void test_eta_from_stream(void) {
    unsigned bad = eta_leading_rejects() + eta_doubling_runs() + eta_random();
    CHECK(bad == 0);
}

// The library signer and the test signer over the same inputs.
static void test_against_test_signer(void) {
    static mldsa_test_key key;
    static uint8_t sk[MLDSA87_SK_LEN];
    static uint8_t pk[MLDSA87_PK_LEN];
    unsigned bad = 0;
    for (uint32_t n = 0; n < 48; n++) {
        uint8_t seed[32];
        uint8_t rnd[32];
        uint8_t msg[300];
        uint8_t ctx[255];
        fill(seed, sizeof seed, 3, n);
        fill(rnd, sizeof rnd, 4, n);
        fill(msg, sizeof msg, 5, n);
        fill(ctx, sizeof ctx, 6, n);
        size_t msg_len = ((size_t)n * 37) % sizeof msg;
        size_t ctx_len = n == 0 ? 255 : ((size_t)n * 53) % 256;
        if (n % 4 == 3) {
            memset(rnd, 0, sizeof rnd);
        }
        mldsa_test_keygen(&key, seed);
        CHECK(KEYGEN(sk, pk, seed) == 1);
        bad += memcmp(pk, key.pk, sizeof pk) != 0;
        uint8_t want[MLDSA87_SIG_LEN];
        uint8_t got[MLDSA87_SIG_LEN];
        int want_ok = mldsa_test_sign(&key, msg, msg_len, ctx, ctx_len, rnd, want);
        int got_ok =
            SIGN_ANY_RND(got, sk, sizeof sk, pk, sizeof pk, msg, msg_len, ctx, ctx_len, rnd);
        bad += want_ok != 1 || got_ok != 1 || memcmp(want, got, sizeof want) != 0;
        bad += !mldsa87_verify(pk, sizeof pk, msg, msg_len, ctx, ctx_len, got, sizeof got);
    }
    CHECK(bad == 0);
}

static int sign_zero_rnd_asserts(uint8_t *sig, const uint8_t *sk, const uint8_t *pk) {
    static const uint8_t zero[MLDSA87_RND_LEN] = {0};
    if (setjmp(assert_return) != 0) {
        return 1;
    }
    expect_assert = 1;
    (void)SIGN(sig, sk, MLDSA87_SK_LEN, pk, MLDSA87_PK_LEN, NULL, 0, NULL, 0, zero);
    expect_assert = 0;
    return 0;
}

// Each refusal at its boundary, with sig zeroed.
static void test_refusals(void) {
    static uint8_t sk[MLDSA87_SK_LEN];
    static uint8_t pk[MLDSA87_PK_LEN];
    static uint8_t other_sk[MLDSA87_SK_LEN];
    static uint8_t other_pk[MLDSA87_PK_LEN];
    uint8_t seed[32];
    uint8_t rnd[32];
    uint8_t ctx[256];
    fill(seed, sizeof seed, 7, 0);
    fill(rnd, sizeof rnd, 7, 1);
    fill(ctx, sizeof ctx, 7, 2);
    CHECK(KEYGEN(sk, pk, seed) == 1);
    seed[0] ^= 1;
    CHECK(KEYGEN(other_sk, other_pk, seed) == 1);
    static uint8_t sig[MLDSA87_SIG_LEN];
    CHECK(SIGN(sig, sk, sizeof sk, pk, sizeof pk, NULL, 0, ctx, 255, rnd) == 1);
    CHECK(mldsa87_verify(pk, sizeof pk, NULL, 0, ctx, 255, sig, sizeof sig) == 1);
    memset(sig, 0xa5, sizeof sig);
    CHECK(SIGN(sig, sk, sizeof sk, pk, sizeof pk, NULL, 0, ctx, 256, rnd) == 0);
    CHECK(all_zero(sig, sizeof sig));
    memset(sig, 0xa5, sizeof sig);
    CHECK(SIGN(sig, sk, sizeof sk - 1, pk, sizeof pk, NULL, 0, NULL, 0, rnd) == 0);
    CHECK(all_zero(sig, sizeof sig));
    memset(sig, 0xa5, sizeof sig);
    CHECK(SIGN(sig, sk, sizeof sk, pk, sizeof pk + 1, NULL, 0, NULL, 0, rnd) == 0);
    CHECK(all_zero(sig, sizeof sig));
    // The check under pk: a key that is not pk's signs, and the signature
    // fails mldsa87_verify, so the call returns 0 with sig zeroed.
    memset(sig, 0xa5, sizeof sig);
    CHECK(SIGN(sig, other_sk, sizeof other_sk, pk, sizeof pk, NULL, 0, NULL, 0, rnd) == 0);
    CHECK(all_zero(sig, sizeof sig));
    // s1's first 3-bit value at 5, then s2's last at 7: each out of range.
    static uint8_t bad_key[MLDSA87_SK_LEN];
    memcpy(bad_key, sk, sizeof bad_key);
    bad_key[128] = (uint8_t)((bad_key[128] & 0xf8U) | 5U);
    memset(sig, 0xa5, sizeof sig);
    CHECK(SIGN(sig, bad_key, sizeof bad_key, pk, sizeof pk, NULL, 0, NULL, 0, rnd) == 0);
    CHECK(all_zero(sig, sizeof sig));
    memcpy(bad_key, sk, sizeof bad_key);
    bad_key[128 + 15 * 96 - 1] |= 0xe0U;
    memset(sig, 0xa5, sizeof sig);
    CHECK(SIGN(sig, bad_key, sizeof bad_key, pk, sizeof pk, NULL, 0, NULL, 0, rnd) == 0);
    CHECK(all_zero(sig, sizeof sig));
    // The range check at its edge: every 3-bit value 4, the last in range,
    // reads, and one 5 among them does not.
    uint8_t packed[MLDS_ETA_BYTES];
    mld_poly p;
    for (unsigned i = 0; i < MLDS_ETA_BYTES; i += 3) {
        packed[i] = 0x24;     // 100 100 10
        packed[i + 1] = 0x49; // 0 100 100 1
        packed[i + 2] = 0x92; // 00 100 100
    }
    CHECK(mlds_unpack_eta(&p, packed) == 1 && p.coeffs[0] == -2 && p.coeffs[255] == -2);
    packed[MLDS_ETA_BYTES - 1] = 0xb2; // the last value 5
    CHECK(mlds_unpack_eta(&p, packed) == 0);
    CHECK(sign_zero_rnd_asserts(sig, sk, pk) == 1);
}

// Two hedged signatures of one message differ, and both verify.
static void test_hedge(void) {
    static uint8_t sk[MLDSA87_SK_LEN];
    static uint8_t pk[MLDSA87_PK_LEN];
    static uint8_t first[MLDSA87_SIG_LEN];
    static uint8_t second[MLDSA87_SIG_LEN];
    uint8_t seed[32];
    uint8_t rnd[32];
    fill(seed, sizeof seed, 8, 0);
    CHECK(KEYGEN(sk, pk, seed) == 1);
    const uint8_t msg[] = "CertificateVerify";
    fill(rnd, sizeof rnd, 8, 1);
    CHECK(SIGN(first, sk, sizeof sk, pk, sizeof pk, msg, sizeof msg, NULL, 0, rnd) == 1);
    fill(rnd, sizeof rnd, 8, 2);
    CHECK(SIGN(second, sk, sizeof sk, pk, sizeof pk, msg, sizeof msg, NULL, 0, rnd) == 1);
    CHECK(memcmp(first, second, sizeof first) != 0);
    CHECK(mldsa87_verify(pk, sizeof pk, msg, sizeof msg, NULL, 0, first, sizeof first) == 1);
    CHECK(mldsa87_verify(pk, sizeof pk, msg, sizeof msg, NULL, 0, second, sizeof second) == 1);
}

int main(int argc, char **argv) {
    test_take_cpu(argc, argv);
    test_rounding();
    test_coefficients();
    test_sample_in_ball();
    test_ball_streams();
    test_eta_from_stream();
    test_against_test_signer();
    test_refusals();
    test_hedge();
    failures += (int)mldsa_signer_frame_checks(TEST_SESSION_CPU);
    if (failures != 0) {
        (void)fprintf(stderr, "mldsa signer: %d failure(s)\n", failures);
        return 1;
    }
    (void)printf(
        "mldsa signer: rounding at every r, coefficients, SampleInBall on chosen and random "
        "streams, "
        "RejBoundedPoly, 48 signatures equal to the test signer's, refusals, hedge, no NTT of "
        "the key below a signature: ok\n");
    return 0;
}
