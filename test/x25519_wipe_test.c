// How deep X25519 writes below its entries (docs/decisions.md 289). x25519
// and x25519_base call clamp_and_ladder, which is never inlined, and then
// wipe the stack below their own frame once, where the ladder's frames lay.
// The ladder's field calls keep words of the field elements in stack slots
// of their compiler's choosing, so the wipe has to cover their frames.
//
// The binary paints the stack, calls clamp_and_ladder with no wipe after
// it, and requires the lowest byte the call wrote within the length the
// entries wipe. Built as a device object, it runs the 16-word field against
// X25519_BELOW_LEN. A host object's copy under its own names compiles to
// the same code (test/widemul-builds.sh), so this measures that copy too.
// Built with -DCH_CPU_RUNTIME, as bin/x25519_wipe_test_host, it includes
// x25519_wide.c in place of x25519.c and runs the wide field's ladder and
// its table's scan against X25519_WIDE_BELOW_LEN. Each lane that runs
// bin/residue_diff_test runs the device build, so the length is measured
// under each compiler.
//
// This file includes the field's file itself, so it can call
// clamp_and_ladder, which x25519.c keeps static. The random values come
// from a fixed seed, so a run replays exactly.
#include <stdio.h>
#include <string.h>

#ifdef CH_CPU_RUNTIME
#include "x25519_wide.c"
#define LADDER_NAME "the wide field's ladder"
#define BASE_NAME "the wide field's scan of its table"
#define BASE_POINT NULL
#else
#include "x25519.c"
#define LADDER_NAME "the 16-word field's ladder"
#define BASE_NAME "the 16-word field's ladder on the point 9"
static const uint8_t nine[X25519_LEN] = {9};
#define BASE_POINT nine
#endif

#define DEPTH_BYTES 16384
#define DEPTH_PAINT 0xa5
// depth_paint paints this many bytes below the copy as well, so the copy's
// lowest bytes are painted wherever a compiler puts each function's array
// in its frame.
#define DEPTH_PAINT_MARGIN 512
#define DEPTH_RUNS 3

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);
static int failures = 0;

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

static uint8_t depth_scalar[X25519_LEN];
static uint8_t depth_point[X25519_LEN];
static uint8_t depth_out[X25519_LEN];
static uint8_t depth_copy[DEPTH_BYTES];
static uint8_t depth_no_call[DEPTH_BYTES];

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

static __attribute__((noinline)) void depth_ladder(void) {
    clamp_and_ladder(depth_out, depth_scalar, depth_point);
}

static __attribute__((noinline)) void depth_base(void) {
    clamp_and_ladder(depth_out, depth_scalar, BASE_POINT);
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

// The deepest that body writes over the runs, each with a fresh scalar and
// point, against the length the entries wipe.
static void check_depth(const char *name, void (*body)(void)) {
    size_t deepest = 0;
    // One call before the paint. A dynamic executable binds a libc call,
    // such as the memcpy clang writes at -Os, on its first call, and the
    // resolver's frame lies below the body's. That is the loader's frame,
    // written once, and not the body's.
    body();
    for (int i = 0; i < DEPTH_RUNS; i++) {
        rng_fill(depth_scalar, sizeof depth_scalar);
        rng_fill(depth_point, sizeof depth_point);
        depth_paint();
        body();
        depth_snapshot();
        size_t depth = depth_of_copy();
        deepest = depth > deepest ? depth : deepest;
    }
    if (deepest == 0 || deepest > LADDER_BELOW_LEN) {
        failures++;
        (void)fprintf(stderr,
                      "x25519 wipe: %s writes %zu bytes below its caller, and the wipe below the "
                      "entry covers %d\n",
                      name, deepest, LADDER_BELOW_LEN);
        return;
    }
    printf("x25519 wipe: %s writes %zu bytes below its caller, inside the %d the entry wipes\n",
           name, deepest, LADDER_BELOW_LEN);
}

int main(void) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("x25519 wipe: SKIP: %s\n", unsearched);
        return 0;
    }
    depth_paint();
    depth_snapshot();
    memcpy(depth_no_call, depth_copy, sizeof depth_no_call);
    check_depth(LADDER_NAME, depth_ladder);
    check_depth(BASE_NAME, depth_base);
    if (failures != 0) {
        (void)fprintf(stderr, "x25519 wipe: %d of 2 checks failed\n", failures);
        return 1;
    }
    printf("x25519 wipe: 2 checks pass: the wipe below x25519 and x25519_base covers the frames "
           "of the ladder\n");
    return 0;
}
