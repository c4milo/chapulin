// How deep below its caller each entry of a one-pass AEAD writes. aead.c's
// seal_one_pass and open_one_pass call aead_avx2.c's or aead_avx512.c's
// entry and then wipe the stack below their own frame:
// AEAD_AVX2_BELOW_LEN or AEAD_AVX512_BELOW_LEN bytes (docs/decisions.md
// 285). The entry's frames, and those of the Poly1305 update and the
// ChaCha20 kernel it calls, lay right under that frame, so the wipe clears
// them only where the length covers their depth.
//
// depth_call calls an entry from a frame of its own, as aead.c does, on a
// poly1305 keyed before the paint. run_depth paints the stack below that
// frame, calls the seal and the open at each length of depth_lengths,
// copies the stack, and finds the lowest byte that no longer holds the
// paint. It requires that byte inside the length. lint-stack holds each
// frame of the pass's files under the length less 512 bytes on any
// machine. This holds the sum of the frames a call writes, on a CPU that
// runs the pass.
//
// Included by test/aead_avx2_equiv_test.c and test/aead_avx512_equiv_test.c
// after their residue headers, which declare stack_residue_take and
// stack_residue_unsearched. Each defines DEPTH_NAME, DEPTH_SEAL,
// DEPTH_OPEN, DEPTH_BELOW_LEN and DEPTH_MIN first, and declares the
// generator, the failure count, key, nonce, message and buffer.
#ifndef CH_AEAD_EQUIV_DEPTH_H
#define CH_AEAD_EQUIV_DEPTH_H

// test/stack_residue.c, compiled as a source of its own.
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);

#define DEPTH_BYTES 12288
#define DEPTH_PAINT 0xa5
// depth_paint paints this many bytes below the copy as well, so the copy's
// lowest bytes are painted wherever a compiler puts each function's array
// in its frame.
#define DEPTH_PAINT_MARGIN 512

// The fewest bytes, a pass and part of a second, a rest past a row pass,
// and a whole TLS record and its content type byte.
static const size_t depth_lengths[] = {DEPTH_MIN, DEPTH_MIN + 37, 3000, 16385};

static uint8_t depth_copy[DEPTH_BYTES];
static uint8_t depth_no_call[DEPTH_BYTES];
static poly1305 depth_mac;

static __attribute__((noinline)) void depth_paint(void) {
    volatile uint8_t below[DEPTH_BYTES + DEPTH_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, DEPTH_PAINT);
}

static __attribute__((noinline)) void depth_snapshot(void) {
    volatile uint8_t below[DEPTH_BYTES];
    stack_residue_take(below, DEPTH_BYTES, depth_copy);
}

static __attribute__((noinline)) void depth_call(int seal, size_t n) {
    if (seal) {
        DEPTH_SEAL(key, nonce, &depth_mac, message, n, buffer);
    } else {
        DEPTH_OPEN(key, nonce, &depth_mac, message, n, buffer);
    }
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

static void run_depth(void) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("%s: SKIP the depth of the one pass: %s\n", DEPTH_NAME, unsearched);
        return;
    }
    rng_fill(key, sizeof key);
    rng_fill(nonce, sizeof nonce);
    rng_fill(message, sizeof message);
    depth_paint();
    depth_snapshot();
    memcpy(depth_no_call, depth_copy, sizeof depth_no_call);
    size_t deepest = 0;
    for (int seal = 0; seal < 2; seal++) {
        for (size_t i = 0; i < sizeof depth_lengths / sizeof depth_lengths[0]; i++) {
            poly1305_init(&depth_mac, key);
            depth_paint();
            depth_call(seal, depth_lengths[i]);
            depth_snapshot();
            size_t depth = depth_of_copy();
            deepest = depth > deepest ? depth : deepest;
        }
    }
    compared++;
    if (deepest == 0 || deepest > DEPTH_BELOW_LEN) {
        failures++;
        (void)fprintf(stderr,
                      "%s: the one pass writes %zu bytes below its caller, and the wipe below "
                      "aead.c's frame covers %zu\n",
                      DEPTH_NAME, deepest, (size_t)DEPTH_BELOW_LEN);
        return;
    }
    printf("%s: the one pass writes %zu bytes below its caller, inside the %zu aead.c wipes\n",
           DEPTH_NAME, deepest, (size_t)DEPTH_BELOW_LEN);
}

#endif
