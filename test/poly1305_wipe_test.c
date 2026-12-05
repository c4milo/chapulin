// How deep Poly1305's block loop on the 16x16 decomposition writes below its
// entries (docs/decisions.md 285). poly1305_update and poly1305_final each
// call a body that is never inlined, and then wipe POLY1305_BELOW_LEN bytes
// of the stack below their own frame, where the body's frames lay. A body
// keeps the accumulator, r and their products in stack slots of its
// compiler's choosing, so the wipe has to cover the body's frames.
//
// This binary is a device object's build. A host object's copy under its
// own names compiles to the same code (test/widemul-builds.sh), so the
// binary measures that copy too. It paints the stack, calls each body by
// its own name with no wipe after it, and requires the lowest byte the body
// wrote within POLY1305_BELOW_LEN of its caller. Each lane that runs
// bin/residue_diff_test runs this binary too, so the length is measured
// under each compiler. bin/residue_diff_test finds the bytes that an entry
// leaves; this measures the margin the length keeps.
//
// This file includes poly1305.c itself, so it can call the bodies, which
// poly1305.c keeps static. The random values come from a fixed seed, so a
// run replays exactly.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// The test flags assert the native multiply, and a device object ships the
// 16x16 decomposition unless its build asserts the native one. The
// decomposition's frames are the deeper of the two, so this binary measures
// them, whatever the flags assert.
#define CH_CT_WIDEMUL 1
#include "poly1305.c"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "poly1305 wipe: CH_ASSERT(%s) failed at %s:%d\n", cond, file, line);
    exit(1);
}

#define DEPTH_BYTES 4096
#define DEPTH_PAINT 0xa5
// depth_paint paints this many bytes below the copy as well, so the copy's
// lowest bytes are painted wherever a compiler puts each function's array
// in its frame.
#define DEPTH_PAINT_MARGIN 512
// A part of a block, a block and its part, and whole blocks with a part
// after them: the final runs a block after each.
#define DEPTH_LENGTHS 3
static const size_t depth_lengths[DEPTH_LENGTHS] = {7, 23, 2100};
#define DEPTH_LENGTH_MAX 2100

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);
static int failures = 0;
static unsigned long compared = 0;

static uint64_t rng_next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static void rng_fill(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        p[i] = (uint8_t)rng_next();
    }
}

static uint8_t depth_key[POLY1305_KEY];
static uint8_t depth_in[DEPTH_LENGTH_MAX];
static uint8_t depth_tag[POLY1305_TAG];
static uint8_t depth_copy[DEPTH_BYTES];
static uint8_t depth_no_call[DEPTH_BYTES];
static poly1305 depth_mac;
static size_t depth_len;

// test/stack_residue.c, compiled as a source of its own.
void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);
const char *stack_residue_unsearched(void);

static __attribute__((noinline)) void depth_snapshot(void) {
    volatile uint8_t below[DEPTH_BYTES];
    stack_residue_take(below, DEPTH_BYTES, depth_copy);
}

static __attribute__((noinline)) void depth_paint(void) {
    volatile uint8_t below[DEPTH_BYTES + DEPTH_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, DEPTH_PAINT);
}

static __attribute__((noinline)) void depth_body_update(void) {
    (void)update(&depth_mac, depth_in, depth_len, KERNEL_NONE);
}

static __attribute__((noinline)) void depth_body_final(void) {
    final(&depth_mac, depth_tag);
}

// How far below the top of the copy the lowest byte lies that the call
// since depth_paint wrote: a byte that no longer holds the paint, and that
// holds it where no call ran. 0 when the call wrote nothing.
static size_t depth_of_copy(void) {
    for (size_t i = 0; i < DEPTH_BYTES; i++) {
        if (depth_copy[i] != DEPTH_PAINT && depth_no_call[i] == DEPTH_PAINT) {
            return DEPTH_BYTES - i;
        }
    }
    return 0;
}

// The deepest that body writes over the lengths, against the length the
// entry wipes. Each length keys a context and updates it before the paint
// where the body is the final, so the paint holds the final's frames alone.
static void check_depth(const char *name, void (*body)(void), int is_final) {
    size_t deepest = 0;
    for (size_t i = 0; i < DEPTH_LENGTHS; i++) {
        poly1305_init(&depth_mac, depth_key);
        depth_len = depth_lengths[i];
        if (is_final) {
            (void)update(&depth_mac, depth_in, depth_len, KERNEL_NONE);
        }
        depth_paint();
        body();
        depth_snapshot();
        size_t depth = depth_of_copy();
        deepest = depth > deepest ? depth : deepest;
    }
    compared++;
    if (deepest == 0 || deepest > POLY1305_BELOW_LEN) {
        failures++;
        (void)fprintf(stderr,
                      "poly1305 wipe: %s writes %zu bytes below its caller, and the wipe below "
                      "the entry covers %d\n",
                      name, deepest, POLY1305_BELOW_LEN);
        return;
    }
    printf("poly1305 wipe: %s writes %zu bytes below its caller, inside the %d the entry "
           "wipes\n",
           name, deepest, POLY1305_BELOW_LEN);
}

int main(void) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("poly1305 wipe: SKIP: %s\n", unsearched);
        return 0;
    }
    rng_fill(depth_key, sizeof depth_key);
    rng_fill(depth_in, sizeof depth_in);

    // Where no call ran, the paint stays: the bytes the snapshot's own
    // frame and the paint's leave as they are.
    depth_paint();
    depth_snapshot();
    memcpy(depth_no_call, depth_copy, sizeof depth_no_call);

    check_depth("update", depth_body_update, 0);
    check_depth("final", depth_body_final, 1);

    if (failures != 0) {
        (void)fprintf(stderr, "poly1305 wipe: %d of %lu checks failed\n", failures, compared);
        return 1;
    }
    printf("poly1305 wipe: %lu checks pass: the wipe below poly1305_update and poly1305_final "
           "covers the frames of their bodies\n",
           compared);
    return 0;
}
