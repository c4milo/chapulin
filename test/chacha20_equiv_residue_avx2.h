// What chacha20_avx2_xor leaves on the stack on x86-64. Its frame holds the
// input words of chacha20_avx2_lanes.h's setup, eight of them the key side
// by side, for every length the call takes. The call wipes those words
// before it returns, as chacha20_avx512_xor does (docs/decisions.md 226).
// The frame is dead after the return, but its bytes stay in memory below
// this binary's own frames until another call writes over them.
//
// avx2_residue_call makes one call over each length of
// avx2_residue_lengths: one byte, one row less a byte, a pass less a
// partial row, a whole pass, and a pass and part of a second.
// avx2_residue_snapshot copies the stack below its caller as deep as
// AVX2_RESIDUE_BYTES, where the dead frame lay, and run_avx2_residue looks
// in the copy, at every byte offset, for the key's eight words side by
// side, as the input words hold them.
//
// The search finds no key word alone. A pass keeps some of its sixteen
// vectors in spill slots, each word in one lane, and no wipe written in C
// can name a spill slot (docs/decisions.md 90). The search does not look
// at the pass's lanes for that reason.
//
// Included by test/chacha20_equiv_test.c only, which declares the
// generator and the failure count this file uses.
#ifndef CH_CHACHA20_EQUIV_RESIDUE_AVX2_H
#define CH_CHACHA20_EQUIV_RESIDUE_AVX2_H

#ifdef __x86_64__

#define AVX2_RESIDUE_BYTES 8192
#define AVX2_RESIDUE_LENGTH_MAX 600

static const size_t avx2_residue_lengths[] = {1, 31, 300, 512, AVX2_RESIDUE_LENGTH_MAX};

static uint8_t avx2_residue_copy[AVX2_RESIDUE_BYTES];
static uint8_t avx2_residue_key[CHACHA20_KEY];
static uint8_t avx2_residue_nonce[CHACHA20_NONCE];
static uint8_t avx2_residue_in[AVX2_RESIDUE_LENGTH_MAX];
static uint8_t avx2_residue_out[AVX2_RESIDUE_LENGTH_MAX];
static size_t avx2_residue_length;

static __attribute__((noinline)) void avx2_residue_call(void) {
    chacha20_avx2_xor(avx2_residue_key, avx2_residue_nonce, 1, avx2_residue_in, avx2_residue_out,
                      avx2_residue_length);
}

// test/stack_residue.c, compiled as a source of its own.
void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
const char *stack_residue_unsearched(void);

static __attribute__((noinline)) void avx2_residue_snapshot(void) {
    volatile uint8_t below[AVX2_RESIDUE_BYTES];
    stack_residue_take(below, AVX2_RESIDUE_BYTES, avx2_residue_copy);
}

// The first byte offset in the copy where the key's eight words sit side
// by side, or AVX2_RESIDUE_BYTES.
static size_t avx2_residue_find_key(void) {
    for (size_t at = 0; at + CHACHA20_KEY <= AVX2_RESIDUE_BYTES; at++) {
        if (memcmp(&avx2_residue_copy[at], avx2_residue_key, CHACHA20_KEY) == 0) {
            return at;
        }
    }
    return AVX2_RESIDUE_BYTES;
}

static void run_avx2_residue(void) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("chacha20 equivalence: SKIP the AVX2 kernel's stack residue: %s\n", unsearched);
        return;
    }
    rng_fill(avx2_residue_key, sizeof avx2_residue_key);
    rng_fill(avx2_residue_nonce, sizeof avx2_residue_nonce);
    rng_fill(avx2_residue_in, sizeof avx2_residue_in);
    for (size_t i = 0; i < sizeof avx2_residue_lengths / sizeof avx2_residue_lengths[0]; i++) {
        avx2_residue_length = avx2_residue_lengths[i];
        avx2_residue_call();
        avx2_residue_snapshot();
        compared++;
        size_t at = avx2_residue_find_key();
        if (at != AVX2_RESIDUE_BYTES) {
            failures++;
            (void)fprintf(stderr,
                          "chacha20 equivalence: residue: the stack below chacha20_avx2_xor "
                          "over %zu bytes still holds the key's eight words side by side, at "
                          "byte %zu of the copy\n",
                          avx2_residue_length, at);
            return;
        }
    }
    printf("chacha20 equivalence: the stack below the AVX2 kernel holds no key's words side by "
           "side\n");
}

#endif // __x86_64__

#endif
