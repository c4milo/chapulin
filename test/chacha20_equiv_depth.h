// How deep below its caller each ChaCha20 path writes. A host object's
// chacha20_xor and chacha20_xor_cpu call a path and then wipe the stack
// below their own frame: CHACHA20_XOR_BELOW_LEN bytes after the 128-bit,
// SVE2 and AVX2 paths, and CHACHA20_AVX512_BELOW_LEN after the AVX-512
// kernel (docs/decisions.md 274). The path's frames lay right under the
// entry's frame, so the wipe clears them only where the length covers their
// depth.
//
// depth_call calls the path from a frame of its own, as an entry does.
// run_depth paints the stack below that frame, calls the path at each
// length of depth_lengths, copies the stack, and finds the lowest byte that
// no longer holds the paint. It requires that byte inside the path's
// length. lint-stack holds each frame of a path's file under its length
// less 512 bytes on any machine. This holds the sum of the frames the path
// writes under one call, on a CPU that runs the path.
//
// Included by test/chacha20_equiv_test.c only, after the two residue
// headers, which declare the generator, the failure count and the current
// path this file uses.
#ifndef CH_CHACHA20_EQUIV_DEPTH_H
#define CH_CHACHA20_EQUIV_DEPTH_H

#define DEPTH_BYTES 8192
#define DEPTH_PAINT 0xa5
// depth_paint paints this many bytes below the copy as well, so the copy's
// lowest bytes are painted wherever a compiler puts each function's array
// in its frame.
#define DEPTH_PAINT_MARGIN 512
#define DEPTH_LENGTH_MAX ((size_t)16384)

// One block and part of a second, a pass of the widest path and part of a
// second, and a whole TLS record.
static const size_t depth_lengths[] = {100, 2100, DEPTH_LENGTH_MAX};

static uint8_t depth_copy[DEPTH_BYTES];
static uint8_t depth_no_call[DEPTH_BYTES];
static uint8_t depth_key[CHACHA20_KEY];
static uint8_t depth_nonce[CHACHA20_NONCE];
static uint8_t depth_in[DEPTH_LENGTH_MAX];
static uint8_t depth_out[DEPTH_LENGTH_MAX];

// test/stack_residue.c, compiled as a source of its own.
// chacha20_equiv_residue.h and chacha20_equiv_residue_avx2.h declare
// stack_residue_take and stack_residue_unsearched on each architecture
// this binary builds for.
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);

static __attribute__((noinline)) void depth_paint(void) {
    volatile uint8_t below[DEPTH_BYTES + DEPTH_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, DEPTH_PAINT);
}

static __attribute__((noinline)) void depth_snapshot(void) {
    volatile uint8_t below[DEPTH_BYTES];
    stack_residue_take(below, DEPTH_BYTES, depth_copy);
}

static __attribute__((noinline)) void depth_call(size_t n) {
    current->xor_bytes(depth_key, depth_nonce, 1, depth_in, depth_out, n);
}

// How far below the top of the copy the lowest byte lies that the call
// wrote: a byte that no longer holds the paint, and that holds it where no
// call ran. 0 when the call wrote nothing.
static size_t depth_of_copy(void) {
    for (size_t i = 0; i < DEPTH_BYTES; i++) {
        if (depth_copy[i] != DEPTH_PAINT && depth_no_call[i] == DEPTH_PAINT) {
            return DEPTH_BYTES - i;
        }
    }
    return 0;
}

// The deepest of the path's calls at each length, against below_len, the
// bytes its entry wipes.
static void run_depth(size_t below_len) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("chacha20 equivalence: SKIP the depth of %s: %s\n", current->name, unsearched);
        return;
    }
    rng_fill(depth_key, sizeof depth_key);
    rng_fill(depth_nonce, sizeof depth_nonce);
    rng_fill(depth_in, sizeof depth_in);
    // Where no call ran, the paint stays: the bytes the snapshot's own
    // frame and the paint's leave as they are.
    depth_paint();
    depth_snapshot();
    memcpy(depth_no_call, depth_copy, sizeof depth_no_call);
    size_t deepest = 0;
    for (size_t i = 0; i < sizeof depth_lengths / sizeof depth_lengths[0]; i++) {
        depth_paint();
        depth_call(depth_lengths[i]);
        depth_snapshot();
        size_t depth = depth_of_copy();
        deepest = depth > deepest ? depth : deepest;
    }
    compared++;
    if (deepest == 0 || deepest > below_len) {
        failures++;
        (void)fprintf(stderr,
                      "chacha20 equivalence: %s writes %zu bytes below its caller, and the wipe "
                      "below its entry covers %zu\n",
                      current->name, deepest, below_len);
        return;
    }
    printf("chacha20 equivalence: %s writes %zu bytes below its caller, inside the %zu its "
           "entry wipes\n",
           current->name, deepest, below_len);
}

#endif
