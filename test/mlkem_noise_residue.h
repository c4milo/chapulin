// What ML-KEM's calls leave of their noise on the stack, for test/mlkem_avx2_equiv_test.c and
// test/mlkem_hw_equiv_test.c (docs/decisions.md 312 and 339).
//
// The copy for the four-way Keccak has a noise source that squeezes the PRF streams of K-PKE up
// to four at a time with keccak_avx2_shake256, into an array in the frame of K-PKE's key
// generation or encryption. Each stream is the first block of SHAKE256(seed || nonce), and the
// seed is sigma or the coins r. The source wipes its four inputs after each call, and the streams
// after the last draw. mlkem.c's own source squeezes one stream at a time in mlk_noise, on the
// path the value names, and wipes the stream and the sponge after each. In an arm64 host object,
// under a value that names the three Keccak states, its source squeezes up to three streams at a
// time with keccak_neon_shake256 into an array in the same frame, and wipes the streams and their
// inputs after the last draw (docs/decisions.md 357).
//
// Before the include, a binary may define two names:
//
//   NOISE_RESIDUE_ENTRY(name), the expression that names its entry for mlkem.h's call `name`:
//   the copy's _avx2 entry by default;
//   NOISE_RESIDUE_TEST, the text that starts each message: "mlkem avx2 equivalence" by default.
//
// The check runs the key generation, encapsulation and decapsulation under one ch_cfg.cpu
// value. Before each call it paints NOISE_RESIDUE_BYTES of the stack below with NOISE_PAINT, and
// after the call it copies them. Then it searches the copy for each 8-byte word of each stream
// and of the seed, at every byte offset. No word may be there. The check computes the streams
// with sha3.c before the paint, so its own computation leaves nothing that the search can find.
//
// A last run copies the streams into an array in the frame of a function that wipes nothing, and
// requires the search to find them there. That shows the search finds a residue where one exists.
// test/stack_residue.c gives the copy and the paint.
#ifndef CH_TEST_MLKEM_NOISE_RESIDUE_H
#define CH_TEST_MLKEM_NOISE_RESIDUE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mlkem.h"
#include "sha3.h"
#include "widemul.h"

#ifndef NOISE_RESIDUE_ENTRY
#define NOISE_RESIDUE_ENTRY(name) name##_avx2
#endif
#ifndef NOISE_RESIDUE_TEST
#define NOISE_RESIDUE_TEST "mlkem avx2 equivalence"
#endif

// Deeper than the frames of the decapsulation, the deepest call.
#define NOISE_RESIDUE_BYTES 32768
#define NOISE_PAINT 0xa5
#define NOISE_PAINT_MARGIN 512
#define NOISE_STREAMS_MAX (2 * MLKEM_K + 1)

void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);
const char *stack_residue_unsearched(void);

static uint8_t noise_copy[NOISE_RESIDUE_BYTES];
static uint8_t noise_streams[NOISE_STREAMS_MAX][SHAKE256_RATE];
static uint8_t noise_seed[32];
static unsigned noise_stream_count;
static uint32_t noise_cpu;
static uint8_t noise_d[32];
static uint8_t noise_z[32];
static uint8_t noise_m[32];
static uint8_t noise_dk[MLKEM_DK_LEN];
static uint8_t noise_ct[MLKEM_CT_LEN];
static uint8_t noise_ss[MLKEM_SS_LEN];

// The seed, the second half of G(in), and count streams from it.
static void noise_expect(const uint8_t *in, size_t n, unsigned count) {
    uint8_t g[64];
    sha3_512(in, n, g);
    memcpy(noise_seed, g + 32, sizeof noise_seed);
    for (unsigned nonce = 0; nonce < count; nonce++) {
        uint8_t prf_in[33];
        memcpy(prf_in, noise_seed, 32);
        prf_in[32] = (uint8_t)nonce;
        shake s;
        shake256_init(&s);
        shake_absorb(&s, prf_in, sizeof prf_in);
        shake_squeeze(&s, noise_streams[nonce], SHAKE256_RATE);
    }
    noise_stream_count = count;
}

static void noise_keygen(void) {
    NOISE_RESIDUE_ENTRY(mlkem_keygen_dk_rank)(noise_cpu, MLKEM_K, noise_dk, noise_d, noise_z);
}

// FIPS 203: dk = dkpke || ek || H(ek) || z, so ek starts after the 384 bytes of each entry of
// dkpke.
static void noise_encaps(void) {
    (void)NOISE_RESIDUE_ENTRY(mlkem_encaps_derand_rank)(noise_cpu, WIDEMUL_CONSTANT_TIME, MLKEM_K,
                                                        noise_ct, noise_ss,
                                                        noise_dk + (size_t)MLKEM_K * 384, noise_m);
}

static void noise_decaps(void) {
    NOISE_RESIDUE_ENTRY(mlkem_decaps_rank)(noise_cpu, WIDEMUL_CONSTANT_TIME, MLKEM_K, noise_ss,
                                           noise_ct, noise_dk);
}

// Leaves the streams in its frame.
static __attribute__((noinline)) void noise_leave(void) {
    volatile uint8_t kept[sizeof noise_streams];
    const uint8_t *from = &noise_streams[0][0];
    for (size_t i = 0; i < sizeof kept; i++) {
        kept[i] = from[i];
    }
}

static __attribute__((noinline)) void noise_paint(void) {
    volatile uint8_t below[NOISE_RESIDUE_BYTES + NOISE_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, NOISE_PAINT);
}

static __attribute__((noinline)) void noise_take(void) {
    volatile uint8_t below[NOISE_RESIDUE_BYTES];
    stack_residue_take(below, NOISE_RESIDUE_BYTES, noise_copy);
}

static __attribute__((noinline)) void noise_run(void (*call)(void)) {
    noise_paint();
    call();
    noise_take();
}

// Whether the copy holds the 8 bytes at word at some byte offset.
static int noise_holds(const uint8_t *word) {
    for (size_t at = 0; at + 8 <= NOISE_RESIDUE_BYTES; at++) {
        if (memcmp(noise_copy + at, word, 8) == 0) {
            return 1;
        }
    }
    return 0;
}

// The words of the streams and of the seed that call leaves below its caller.
static size_t noise_found(void (*call)(void)) {
    call();
    noise_run(call);
    size_t found = 0;
    for (unsigned k = 0; k < noise_stream_count; k++) {
        for (size_t w = 0; w + 8 <= SHAKE256_RATE; w += 8) {
            found += (size_t)noise_holds(noise_streams[k] + w);
        }
    }
    for (size_t w = 0; w < sizeof noise_seed; w += 8) {
        found += (size_t)noise_holds(noise_seed + w);
    }
    return found;
}

static int noise_report(const char *what, size_t found) {
    if (found == 0) {
        return 0;
    }
    (void)fprintf(stderr,
                  "%s: %s under 0x%x left %zu words of its noise streams "
                  "and their seed below it\n",
                  NOISE_RESIDUE_TEST, what, (unsigned)noise_cpu, found);
    return 1;
}

// 0 where none of the three calls leaves a word of its noise and the search finds the words
// that noise_leave leaves, and the count of failures otherwise.
static int noise_residue_check(uint32_t cpu, void (*fill)(uint8_t *, size_t)) {
    const char *why = stack_residue_unsearched();
    if (why != NULL) {
        (void)printf("SKIP %s, the stack below the calls: %s\n", NOISE_RESIDUE_TEST, why);
        return 0;
    }
    noise_cpu = cpu;
    fill(noise_d, sizeof noise_d);
    fill(noise_z, sizeof noise_z);
    fill(noise_m, sizeof noise_m);
    int failed = 0;
    uint8_t g_in[64];
    memcpy(g_in, noise_d, 32);
    g_in[32] = (uint8_t)MLKEM_K;
    noise_expect(g_in, 33, 2 * MLKEM_K);
    failed += noise_report("the key generation", noise_found(noise_keygen));
    memcpy(g_in, noise_m, 32);
    sha3_256(noise_dk + (size_t)MLKEM_K * 384, MLKEM_EK_LEN, g_in + 32);
    noise_expect(g_in, 64, 2 * MLKEM_K + 1);
    failed += noise_report("the encapsulation", noise_found(noise_encaps));
    failed += noise_report("the decapsulation", noise_found(noise_decaps));
    if (noise_found(noise_leave) == 0) {
        failed++;
        (void)fprintf(stderr,
                      "%s: the search found none of the noise streams that a frame "
                      "keeps\n",
                      NOISE_RESIDUE_TEST);
    }
    return failed;
}

#endif
