// ML-DSA-87's arm of the differential oracle: mldsa.c and mldsa_poly.c
// against spec/lean/Spec/MlDsa.lean, over the same Lean spec process
// test/diff_test.c drives (docs/decisions.md 154). Its own main, because
// no other row of bin/diff runs this code.
//
// Three kinds of row, each run on fresh random inputs:
// - mldsa87_challenge: a random key, mu and signature whose hints are well
//   formed and whose z is under gamma1 - beta, so every step of
//   Verify_internal runs on both sides and the 64-byte challenge they
//   recompute must match. Then the same with one hint encoding or one z
//   coefficient out of range, which both sides must refuse.
// - mldsa87_verify on a signature valid by construction: a key whose t1
//   is 0 and a signature whose z is 0, so w1 holds only what the hints
//   give, with a random message and context. Both sides must accept it,
//   and must agree on it with one random bit flipped.
// - mldsa87_verify with a context of 255 and of 256 bytes.
// - mldsa87_keygen and mldsa87_sign, mldsa_signer.c, against the model of
//   signing (docs/decisions.md 159): sk and pk from a random seed, then a
//   signature of a random message and context under a random rnd, or 32
//   zero bytes, and one from a random mu. Then a key whose s1 is out of
//   range and a context of 256 bytes, which both sides refuse.
// - mlds_eta_from_stream, RejBoundedPoly's masked loop, against the
//   spec's loop over the same 481 bytes (docs/decisions.md 176): random
//   streams, streams in which a half-byte is 15 with a probability up to
//   3/4, and streams whose first 700 to 708 half-bytes are 15, which move
//   a kept value by up to 706 or keep fewer than 256.
// - mlds_ball_from_stream, SampleInBall's masked loop, against the spec's
//   loop over the same 272 bytes (docs/decisions.md 307): random streams,
//   streams whose every position is kept, and streams that place the 60th
//   sign at the last byte or run out one byte before it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ch_assert.h"
#include "diff_driver.h"
#include "mldsa.h"
#include "mldsa_poly.h"
#include "mldsa_sign_pack.h"
#include "mldsa_signer.h"
#include "sha3.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#define DIFF_HINT_AT (MLDSA87_CTILDE_LEN + MLD_L * MLD_Z_BYTES)

static char request[2 * (MLDSA87_PK_LEN + MLDSA87_SIG_LEN + 2 * 512) + 64];

// The hex of p, or "-" when n is 0, as the protocol spells an empty string.
static size_t put_hex(char *dst, const uint8_t *p, size_t n) {
    if (n == 0) {
        dst[0] = '-';
        dst[1] = '\0';
        return 1;
    }
    return hex_encode(dst, p, n);
}

// Packs 256 values of width bits, the low bit first.
static void pack_bits(uint8_t *out, const uint32_t *values, unsigned width) {
    memset(out, 0, (size_t)32 * width);
    for (unsigned i = 0; i < MLD_N; i++) {
        for (unsigned b = 0; b < width; b++) {
            unsigned at = i * width + b;
            out[at / 8] |= (uint8_t)(((values[i] >> b) & 1U) << (at % 8));
        }
    }
}

// Random hints, at most omega of them, each row's positions increasing.
static void random_hints(uint8_t y[MLD_HINT_BYTES]) {
    memset(y, 0, MLD_HINT_BYTES);
    unsigned used = 0;
    for (unsigned i = 0; i < MLD_K; i++) {
        unsigned count = (unsigned)rng_below(12);
        if (used + count > MLD_OMEGA) {
            count = MLD_OMEGA - used;
        }
        unsigned position = 0;
        for (unsigned h = 0; h < count && position < MLD_N; h++) {
            position += 1 + (unsigned)rng_below(20);
            if (position >= MLD_N) {
                break;
            }
            y[used] = (uint8_t)position;
            used++;
        }
        y[MLD_OMEGA + i] = (uint8_t)used;
    }
}

// z under gamma1 - beta, with the edge values gamma1 - beta - 1 and its
// negative among them.
static void random_z(uint8_t *out) {
    const uint32_t bound = MLD_GAMMA1 - MLD_BETA;
    uint32_t values[MLD_N];
    for (unsigned j = 0; j < MLD_L; j++) {
        for (unsigned i = 0; i < MLD_N; i++) {
            int32_t z = (int32_t)rng_below(2 * bound - 1) - (int32_t)(bound - 1);
            if (rng_below(64) == 0) {
                z = rng_below(2) ? (int32_t)(bound - 1) : -(int32_t)(bound - 1);
            }
            values[i] = (uint32_t)(MLD_GAMMA1 - z);
        }
        pack_bits(out + (size_t)j * MLD_Z_BYTES, values, 20);
    }
}

static void expect_challenge(const uint8_t *pk, const uint8_t *mu, const uint8_t *sig) {
    uint8_t c_tilde[MLDSA87_CTILDE_LEN];
    static char want[2 * MLDSA87_CTILDE_LEN + 1];
    if (mldsa87_challenge(c_tilde, pk, mu, sig) == 1) {
        (void)hex_encode(want, c_tilde, sizeof c_tilde);
    } else {
        (void)strcpy(want, "FAIL");
    }
    size_t at = (size_t)snprintf(request, sizeof request, "mldsa87_challenge ");
    at += put_hex(request + at, pk, MLDSA87_PK_LEN);
    request[at++] = ' ';
    at += put_hex(request + at, mu, MLDSA_MU_LEN);
    request[at++] = ' ';
    (void)put_hex(request + at, sig, MLDSA87_SIG_LEN);
    expect(request, want);
}

static void diff_mldsa_challenge(void) {
    static uint8_t pk[MLDSA87_PK_LEN];
    static uint8_t sig[MLDSA87_SIG_LEN];
    uint8_t mu[MLDSA_MU_LEN];
    for (int round = 0; round < 4; round++) {
        rng_fill(pk, sizeof pk);
        rng_fill(mu, sizeof mu);
        rng_fill(sig, MLDSA87_CTILDE_LEN);
        random_z(sig + MLDSA87_CTILDE_LEN);
        random_hints(sig + DIFF_HINT_AT);
        expect_challenge(pk, mu, sig);
        // One position after the last run, which HintBitUnpack refuses.
        uint8_t *y = sig + DIFF_HINT_AT;
        if (y[MLD_OMEGA + MLD_K - 1] < MLD_OMEGA) {
            y[MLD_OMEGA - 1] = 1;
            expect_challenge(pk, mu, sig);
        }
        // A z coefficient at gamma1 - beta: 120 in the first 20 bits.
        random_hints(sig + DIFF_HINT_AT);
        sig[MLDSA87_CTILDE_LEN] = MLD_BETA;
        sig[MLDSA87_CTILDE_LEN + 1] = 0;
        sig[MLDSA87_CTILDE_LEN + 2] &= 0xf0;
        expect_challenge(pk, mu, sig);
    }
}

static void expect_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                          size_t ctx_len, const uint8_t *sig) {
    int ok = mldsa87_verify(pk, MLDSA87_PK_LEN, msg, msg_len, ctx, ctx_len, sig, MLDSA87_SIG_LEN);
    size_t at = (size_t)snprintf(request, sizeof request, "mldsa87_verify ");
    at += put_hex(request + at, pk, MLDSA87_PK_LEN);
    request[at++] = ' ';
    at += put_hex(request + at, msg, msg_len);
    request[at++] = ' ';
    at += put_hex(request + at, ctx, ctx_len);
    request[at++] = ' ';
    (void)put_hex(request + at, sig, MLDSA87_SIG_LEN);
    expect(request, ok ? "1" : "0");
}

static void shake256_into(uint8_t *out, size_t out_len, const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len) {
    shake h;
    shake256_init(&h);
    shake_absorb(&h, a, a_len);
    shake_absorb(&h, b, b_len);
    shake_squeeze(&h, out, out_len);
}

// A key whose t1 is 0 and a signature with z = 0 and random hints. w' is
// then 0, and UseHint(1, 0) = 15, so w1Encode is 0 but for a nibble of 15
// at each hinted position, and c_tilde follows from SHAKE256 alone.
static void make_signature(uint8_t *pk, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len) {
    memset(pk, 0, MLDSA87_PK_LEN);
    rng_fill(pk, MLD_RHO_BYTES);
    memset(sig, 0, MLDSA87_SIG_LEN);
    for (size_t at = MLDSA87_CTILDE_LEN; at < DIFF_HINT_AT; at += 5) {
        sig[at + 2] = 0x08;
        sig[at + 4] = 0x80;
    }
    uint8_t *y = sig + DIFF_HINT_AT;
    random_hints(y);
    uint8_t w1[MLD_K * MLD_W1_BYTES] = {0};
    unsigned first = 0;
    for (unsigned i = 0; i < MLD_K; i++) {
        for (unsigned h = first; h < y[MLD_OMEGA + i]; h++) {
            w1[i * MLD_W1_BYTES + y[h] / 2] |= (uint8_t)(15U << (4 * (y[h] % 2)));
        }
        first = y[MLD_OMEGA + i];
    }
    uint8_t tr[64];
    shake256_into(tr, sizeof tr, pk, MLDSA87_PK_LEN, NULL, 0);
    static uint8_t m_prime[2 + MLDSA_CONTEXT_MAX + 512];
    m_prime[0] = 0;
    m_prime[1] = (uint8_t)ctx_len;
    memcpy(m_prime + 2, ctx, ctx_len);
    memcpy(m_prime + 2 + ctx_len, msg, msg_len);
    uint8_t mu[MLDSA_MU_LEN];
    shake256_into(mu, sizeof mu, tr, sizeof tr, m_prime, 2 + ctx_len + msg_len);
    shake256_into(sig, MLDSA87_CTILDE_LEN, mu, sizeof mu, w1, sizeof w1);
}

static void diff_mldsa_verify(void) {
    static uint8_t pk[MLDSA87_PK_LEN];
    static uint8_t sig[MLDSA87_SIG_LEN];
    uint8_t msg[512];
    uint8_t ctx[MLDSA_CONTEXT_MAX + 1];
    for (int round = 0; round < 4; round++) {
        size_t msg_len = rng_below(sizeof msg + 1);
        size_t ctx_len = rng_below(MLDSA_CONTEXT_MAX + 1);
        rng_fill(msg, msg_len);
        rng_fill(ctx, ctx_len);
        make_signature(pk, sig, msg, msg_len, ctx, ctx_len);
        if (mldsa87_verify(pk, MLDSA87_PK_LEN, msg, msg_len, ctx, ctx_len, sig, MLDSA87_SIG_LEN) !=
            1) {
            die("mldsa87_verify refused a signature valid by construction");
        }
        expect_verify(pk, msg, msg_len, ctx, ctx_len, sig);
        size_t bit = rng_below((size_t)8 * MLDSA87_SIG_LEN);
        sig[bit / 8] ^= (uint8_t)(1U << (bit % 8));
        expect_verify(pk, msg, msg_len, ctx, ctx_len, sig);
    }
    rng_fill(ctx, sizeof ctx);
    make_signature(pk, sig, msg, 0, ctx, MLDSA_CONTEXT_MAX);
    expect_verify(pk, msg, 0, ctx, MLDSA_CONTEXT_MAX, sig);
    expect_verify(pk, msg, 0, ctx, MLDSA_CONTEXT_MAX + 1, sig);
}

// The C's signature, or FAIL, against the model's.
static void expect_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                        size_t ctx_len, const uint8_t rnd[MLDSA87_RND_LEN], const uint8_t *pk) {
    static uint8_t sig[MLDSA87_SIG_LEN];
    static char want[2 * MLDSA87_SIG_LEN + 1];
    if (mldsa87_sign_any_rnd(sig, sk, MLDSA87_SK_LEN, pk, MLDSA87_PK_LEN, msg, msg_len, ctx,
                             ctx_len, rnd) == 1) {
        (void)hex_encode(want, sig, sizeof sig);
    } else {
        (void)strcpy(want, "FAIL");
    }
    size_t at = (size_t)snprintf(request, sizeof request, "mldsa87_sign ");
    at += put_hex(request + at, sk, MLDSA87_SK_LEN);
    request[at++] = ' ';
    at += put_hex(request + at, msg, msg_len);
    request[at++] = ' ';
    at += put_hex(request + at, ctx, ctx_len);
    request[at++] = ' ';
    (void)put_hex(request + at, rnd, MLDSA87_RND_LEN);
    expect(request, want);
}

static void diff_mldsa_sign(void) {
    static uint8_t sk[MLDSA87_SK_LEN];
    static uint8_t pk[MLDSA87_PK_LEN];
    static uint8_t keys[MLDSA87_SK_LEN + MLDSA87_PK_LEN];
    static char want[2 * (MLDSA87_SK_LEN + MLDSA87_PK_LEN) + 1];
    uint8_t seed[MLDSA87_SEED_LEN];
    uint8_t rnd[MLDSA87_RND_LEN];
    uint8_t msg[512];
    uint8_t ctx[MLDSA_CONTEXT_MAX + 1];
    for (int round = 0; round < 3; round++) {
        rng_fill(seed, sizeof seed);
        if (mldsa87_keygen(sk, pk, seed) != 1) {
            die("mldsa87_keygen refused a seed");
        }
        memcpy(keys, sk, sizeof sk);
        memcpy(keys + sizeof sk, pk, sizeof pk);
        (void)hex_encode(want, keys, sizeof keys);
        size_t at = (size_t)snprintf(request, sizeof request, "mldsa87_keygen ");
        (void)put_hex(request + at, seed, sizeof seed);
        expect(request, want);
        size_t msg_len = rng_below(sizeof msg + 1);
        size_t ctx_len = rng_below(MLDSA_CONTEXT_MAX + 1);
        rng_fill(msg, msg_len);
        rng_fill(ctx, ctx_len);
        if (round == 0) {
            memset(rnd, 0, sizeof rnd);
        } else {
            rng_fill(rnd, sizeof rnd);
        }
        expect_sign(sk, msg, msg_len, ctx, ctx_len, rnd, pk);
    }
    // From mu, with the key of the last round.
    static uint8_t sig[MLDSA87_SIG_LEN];
    uint8_t mu[MLDSA_MU_LEN];
    rng_fill(mu, sizeof mu);
    rng_fill(rnd, sizeof rnd);
    if (mldsa87_sign_mu(sig, sk, pk, mu, rnd) != 0) {
        (void)hex_encode(want, sig, sizeof sig);
    } else {
        (void)strcpy(want, "FAIL");
    }
    size_t at = (size_t)snprintf(request, sizeof request, "mldsa87_sign_mu ");
    at += put_hex(request + at, sk, sizeof sk);
    request[at++] = ' ';
    at += put_hex(request + at, mu, sizeof mu);
    request[at++] = ' ';
    (void)put_hex(request + at, rnd, sizeof rnd);
    expect(request, want);
    // A context of 256 bytes, and a key whose first s1 value is 5.
    rng_fill(ctx, sizeof ctx);
    expect_sign(sk, msg, 0, ctx, MLDSA_CONTEXT_MAX + 1, rnd, pk);
    sk[128] = (uint8_t)((sk[128] & 0xf8U) | 5U);
    expect_sign(sk, msg, 0, NULL, 0, rnd, pk);
}

// One stream through mlds_eta_from_stream and through the spec.
static void expect_eta(const uint8_t stream[MLDS_ETA_STREAM_BYTES]) {
    mld_poly p;
    uint8_t packed[MLDS_ETA_BYTES];
    char want[2 * MLDS_ETA_BYTES + 1];
    if (mlds_eta_from_stream(&p, stream) == 1) {
        mlds_pack(packed, &p, 3, MLDS_ETA);
        (void)hex_encode(want, packed, sizeof packed);
    } else {
        (void)strcpy(want, "FAIL");
    }
    size_t at = (size_t)snprintf(request, sizeof request, "mldsa87_eta_stream ");
    (void)put_hex(request + at, stream, MLDS_ETA_STREAM_BYTES);
    expect(request, want);
}

static void diff_mldsa_eta(void) {
    uint8_t stream[MLDS_ETA_STREAM_BYTES];
    for (int round = 0; round < 20; round++) {
        rng_fill(stream, sizeof stream);
        expect_eta(stream);
        // Each half-byte 15 with a probability of round / 26.
        for (unsigned at = 0; at < 2 * MLDS_ETA_STREAM_BYTES; at++) {
            uint8_t coin;
            rng_fill(&coin, 1);
            if (coin * 26U < (unsigned)round * 256U) {
                stream[at / 2] |= (uint8_t)(15U << (4U * (at % 2)));
            }
        }
        expect_eta(stream);
    }
    for (unsigned rejected = 700; rejected <= 708; rejected++) {
        rng_fill(stream, sizeof stream);
        for (unsigned at = 0; at < 2 * MLDS_ETA_STREAM_BYTES; at++) {
            unsigned shift = 4U * (at % 2);
            unsigned z = at < rejected ? 15U : ((stream[at / 2] >> shift) & 15U) % 15U;
            stream[at / 2] = (uint8_t)((stream[at / 2] & ~(15U << shift)) | (z << shift));
        }
        expect_eta(stream);
    }
}

// One stream through mlds_ball_from_stream and through the spec.
static void expect_ball(const uint8_t stream[MLD_BALL_BYTES]) {
    mld_poly c;
    uint8_t packed[MLDS_ETA_BYTES];
    char want[2 * MLDS_ETA_BYTES + 1];
    if (mlds_ball_from_stream(&c, stream) == 1) {
        mlds_pack(packed, &c, 3, MLDS_ETA);
        (void)hex_encode(want, packed, sizeof packed);
    } else {
        (void)strcpy(want, "FAIL");
    }
    size_t at = (size_t)snprintf(request, sizeof request, "mldsa87_ball_stream ");
    (void)put_hex(request + at, stream, MLD_BALL_BYTES);
    expect(request, want);
}

// Random streams; streams whose positions are all 0 or each equal to i,
// so every step moves a sign; and streams whose first `rejected`
// positions are 255, rejected at every i under 255, and the rest 0. Then
// 204 rejected positions place the 60th sign at the last byte, and 205
// place 59.
static void diff_mldsa_ball(void) {
    uint8_t stream[MLD_BALL_BYTES];
    for (int round = 0; round < 20; round++) {
        rng_fill(stream, sizeof stream);
        expect_ball(stream);
    }
    rng_fill(stream, sizeof stream);
    (void)memset(stream + 8, 0, MLD_BALL_BYTES - 8);
    expect_ball(stream);
    for (unsigned at = 8; at < MLD_BALL_BYTES; at++) {
        stream[at] = (uint8_t)(MLD_N - MLD_TAU + (at - 8) % MLD_TAU);
    }
    expect_ball(stream);
    const unsigned counts[] = {1, 100, 203, 204, 205, 264};
    for (size_t r = 0; r < sizeof counts / sizeof counts[0]; r++) {
        rng_fill(stream, sizeof stream);
        for (unsigned at = 8; at < MLD_BALL_BYTES; at++) {
            stream[at] = at - 8 < counts[r] ? 255 : 0;
        }
        expect_ball(stream);
    }
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff mldsa-87: seed 0x%016llx\n", (unsigned long long)rng_seed_from_env());
    spawn_spec(path);
    expect("selftest", "ok");
    diff_mldsa_challenge();
    diff_mldsa_verify();
    diff_mldsa_sign();
    diff_mldsa_eta();
    diff_mldsa_ball();
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    (void)printf("diff mldsa-87: %ld comparisons, C == spec\n", comparisons);
    return 0;
}
