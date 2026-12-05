// How deep P-256's key exchange writes below its entries (docs/decisions.md
// 286). p256_ecdh_keygen_cpu and p256_ecdh_cpu call a body that is never
// inlined, and then wipe the stack below their own frame once, where the
// body's frames lay. The 32-bit field's point additions, products and
// selects keep coordinates in stack slots of their compiler's choosing, so
// the wipe has to cover their frames.
//
// The binary paints the stack, calls each body on the 32-bit field with no
// wipe after it, and requires the lowest byte the call wrote within
// P256_ECDH_BELOW_LEN. It runs as a device object builds it, and as a host
// object does, under -DCH_CPU_RUNTIME, as bin/p256_ecdh_wipe_test_host.
// Each lane that runs bin/residue_diff_test runs the device build, so the
// length is measured under each compiler.
//
// This file includes p256_ecdh.c itself, so it can call the bodies, which
// p256_ecdh.c keeps static. The random values come from a fixed seed, so a
// run replays exactly.
#include <stdio.h>
#include <string.h>

#include "p256_ecdh.c"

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

static uint8_t depth_draw[P256_SCALAR_LEN];
static uint8_t depth_priv[P256_SCALAR_LEN];
static uint8_t depth_peer[P256_POINT_LEN];
static uint8_t depth_pub[P256_POINT_LEN];
static uint8_t depth_secret[P256_SECRET_LEN];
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

// Each body runs on the 32-bit field: no answer names the native multiply,
// and cpu 0 names no field of p256_adx.h's.
static __attribute__((noinline)) void depth_keygen(void) {
    (void)keygen_body(0, WIDEMUL_NOT_STATED, depth_draw, depth_priv, depth_pub);
}

static __attribute__((noinline)) void depth_ecdh(void) {
    (void)ecdh_body(0, WIDEMUL_NOT_STATED, depth_priv, depth_peer, depth_secret);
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

// A fresh draw and a fresh peer for each run. The peer is the public key of
// another draw, made before the paint. A draw out of range makes the run
// fail on its depth: one is out of range with probability below 2^-32.
static void draw_run(void) {
    uint8_t other[P256_SCALAR_LEN];
    rng_fill(other, sizeof other);
    (void)p256_ecdh_keygen(WIDEMUL_NOT_STATED, other, depth_priv, depth_peer);
    rng_fill(depth_draw, sizeof depth_draw);
    (void)p256_ecdh_keygen(WIDEMUL_NOT_STATED, depth_draw, depth_priv, depth_pub);
}

// The deepest that body writes over the runs, against the length the
// entries wipe.
static void check_depth(const char *name, void (*body)(void)) {
    size_t deepest = 0;
    // One call before the paint. A dynamic executable binds a libc call,
    // such as the memcpy clang writes at -Os, on its first call, and the
    // resolver's frame lies below the body's. That is the loader's frame,
    // written once, and not the body's.
    body();
    for (int i = 0; i < DEPTH_RUNS; i++) {
        draw_run();
        depth_paint();
        body();
        depth_snapshot();
        size_t depth = depth_of_copy();
        deepest = depth > deepest ? depth : deepest;
    }
    if (deepest == 0 || deepest > P256_ECDH_BELOW_LEN) {
        failures++;
        (void)fprintf(stderr,
                      "p256_ecdh wipe: %s writes %zu bytes below its caller, and the wipe below "
                      "the entry covers %d\n",
                      name, deepest, P256_ECDH_BELOW_LEN);
        return;
    }
    printf("p256_ecdh wipe: %s writes %zu bytes below its caller, inside the %d the entry "
           "wipes\n",
           name, deepest, P256_ECDH_BELOW_LEN);
}

int main(void) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("p256_ecdh wipe: SKIP: %s\n", unsearched);
        return 0;
    }
    depth_paint();
    depth_snapshot();
    memcpy(depth_no_call, depth_copy, sizeof depth_no_call);
    check_depth("the key generation on the 32-bit field", depth_keygen);
    check_depth("the shared secret on the 32-bit field", depth_ecdh);
    if (failures != 0) {
        (void)fprintf(stderr, "p256_ecdh wipe: %d of 2 checks failed\n", failures);
        return 1;
    }
    printf("p256_ecdh wipe: 2 checks pass: the wipe below p256_ecdh_keygen_cpu and "
           "p256_ecdh_cpu covers the frames of their bodies\n");
    return 0;
}
