// How deep below its caller each path of Poly1305's native copy writes. A
// host object's update and final entries call a body and then wipe the
// stack below their own frame by the length of the path the body ran
// (docs/decisions.md 285): POLY1305_NATIVE_BELOW_LEN after the loop on the
// native multiply, POLY1305_VECTOR_BELOW_LEN after the 128-bit path, and
// POLY1305_AVX2_BELOW_LEN and POLY1305_IFMA_BELOW_LEN after the two x86-64
// kernels. The body's frames lay right under the entry's frame, so the wipe
// clears them only where the length covers their depth. The loop on the
// 16x16 decomposition compiles to a device object's code, which
// bin/poly1305_wipe_test measures.
//
// The bodies are static in poly1305.c. test/poly1305_equiv_vector.c, which
// compiles the native copy, calls them through the functions declared
// below, with no wipe after them.
// depth_call calls a body from a frame of its own, as an entry does.
// run_depth paints the stack below that frame, calls the body at each of
// the path's lengths, copies the stack, and finds the lowest byte that no
// longer holds the paint. It requires that byte inside the path's length.
// lint-stack holds each frame of a path's file under its length less 512
// bytes on any machine. This holds the sum of the frames the path writes
// under one call, on a CPU that runs the path.
//
// Included by test/poly1305_equiv_residue.h only, after its declaration
// of stack_residue_take. Its run_residue calls run_depths, which measures
// the paths a run of the current path holds. test/poly1305_equiv_test.c
// declares the generator, the failure count and the paths this file uses.
#ifndef CH_POLY1305_EQUIV_DEPTH_H
#define CH_POLY1305_EQUIV_DEPTH_H

// The bodies of the native copy's update, with the kernel each entry
// passes, and of its final.
void poly1305_body_update_native(poly1305 *p, const uint8_t *in, size_t n);
void poly1305_body_update_avx2_native(poly1305 *p, const uint8_t *in, size_t n);
void poly1305_body_update_ifma_native(poly1305 *p, const uint8_t *in, size_t n);
void poly1305_body_final_native(poly1305 *p, uint8_t tag[POLY1305_TAG]);
// test/stack_residue.c, compiled as a source of its own.
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);
const char *stack_residue_unsearched(void);

#define DEPTH_BYTES 8192
#define DEPTH_PAINT 0xa5
// depth_paint paints this many bytes below the copy as well, so the copy's
// lowest bytes are painted wherever a compiler puts each function's array
// in its frame.
#define DEPTH_PAINT_MARGIN 512
#define DEPTH_LENGTH_MAX ((size_t)16384)
#define DEPTH_LENGTHS 3

// A path's body: its update, then its final where the path has one, at
// each of three lengths that reach it, against the bytes its entry wipes.
typedef struct {
    const char *name;
    void (*update)(poly1305 *p, const uint8_t *in, size_t n);
    void (*final)(poly1305 *p, uint8_t tag[POLY1305_TAG]);
    size_t lengths[DEPTH_LENGTHS];
    size_t below_len;
} depth_path;

// The loop alone runs on the native multiply below POLY1305_VECTOR_MIN, 128
// bytes. A final runs a block after an update that leaves part of one.
static const depth_path depth_native_loop = {
    .name = "the block loop on the native multiply",
    .update = poly1305_body_update_native,
    .final = poly1305_body_final_native,
    .lengths = {16, 100, 127},
    .below_len = POLY1305_NATIVE_BELOW_LEN,
};
static const depth_path depth_vector = {
    .name = "the 128-bit path",
    .update = poly1305_body_update_native,
    .final = NULL,
    .lengths = {128, 2100, DEPTH_LENGTH_MAX},
    .below_len = POLY1305_VECTOR_BELOW_LEN,
};
#ifdef CH_POLY1305_AVX2
static const depth_path depth_avx2 = {
    .name = "the AVX2 kernel",
    .update = poly1305_body_update_avx2_native,
    .final = NULL,
    .lengths = {512, 2100, DEPTH_LENGTH_MAX},
    .below_len = POLY1305_AVX2_BELOW_LEN,
};
#endif
#ifdef CH_POLY1305_IFMA
static const depth_path depth_ifma = {
    .name = "the AVX-512 IFMA kernel",
    .update = poly1305_body_update_ifma_native,
    .final = NULL,
    .lengths = {512, 2100, DEPTH_LENGTH_MAX},
    .below_len = POLY1305_IFMA_BELOW_LEN,
};
#endif

static uint8_t depth_copy[DEPTH_BYTES];
static uint8_t depth_no_call[DEPTH_BYTES];
static uint8_t depth_key[POLY1305_KEY];
static uint8_t depth_in[DEPTH_LENGTH_MAX];
static uint8_t depth_tag[POLY1305_TAG];
static poly1305 depth_mac;

static __attribute__((noinline)) void depth_paint(void) {
    volatile uint8_t below[DEPTH_BYTES + DEPTH_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, DEPTH_PAINT);
}

static __attribute__((noinline)) void depth_snapshot(void) {
    volatile uint8_t below[DEPTH_BYTES];
    stack_residue_take(below, DEPTH_BYTES, depth_copy);
}

static __attribute__((noinline)) void depth_call(const depth_path *path, size_t n) {
    path->update(&depth_mac, depth_in, n);
    if (path->final != NULL) {
        path->final(&depth_mac, depth_tag);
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

// The deepest of the path's calls, against the bytes its entry wipes. The
// context is keyed before the paint, so the key's load is not counted: an
// entry's caller keys it with poly1305_init.
static void run_depth(const depth_path *path) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("poly1305 equivalence: SKIP the depth of %s: %s\n", path->name, unsearched);
        return;
    }
    rng_fill(depth_key, sizeof depth_key);
    rng_fill(depth_in, sizeof depth_in);
    depth_paint();
    depth_snapshot();
    memcpy(depth_no_call, depth_copy, sizeof depth_no_call);
    size_t deepest = 0;
    for (size_t i = 0; i < DEPTH_LENGTHS; i++) {
        poly1305_init_native(&depth_mac, depth_key);
        depth_paint();
        depth_call(path, path->lengths[i]);
        depth_snapshot();
        size_t depth = depth_of_copy();
        deepest = depth > deepest ? depth : deepest;
    }
    compared++;
    if (deepest == 0 || deepest > path->below_len) {
        failures++;
        (void)fprintf(stderr,
                      "poly1305 equivalence: %s writes %zu bytes below its caller, and the wipe "
                      "below its entry covers %zu\n",
                      path->name, deepest, path->below_len);
        return;
    }
    printf("poly1305 equivalence: %s writes %zu bytes below its caller, inside the %zu its "
           "entry wipes\n",
           path->name, deepest, path->below_len);
}

// The run of vector_128 also measures the block loop on the native
// multiply, which no entry of the path table names.
static void run_depths(void) {
    if (current == &vector_128) {
        run_depth(&depth_native_loop);
        run_depth(&depth_vector);
    }
#ifdef CH_POLY1305_AVX2
    if (current == &vector_avx2) {
        run_depth(&depth_avx2);
    }
#endif
#ifdef CH_POLY1305_IFMA
    if (current == &vector_ifma) {
        run_depth(&depth_ifma);
    }
#endif
}

#endif
