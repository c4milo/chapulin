// What the multi-state Keccak's entry for secret streams leaves on the stack:
// keccak_avx2_shake256 and keccak_avx512_shake256_x8 for test/mldsa_avx2_equiv_test.c, and
// keccak_neon_shake256 for test/keccak_neon_equiv_test.c (docs/decisions.md 309, 337 and 347).
//
// The check runs one call three times from the same caller: with a first secret input, with a
// second one, and with the first again. Before each run it paints the stack below with
// SECRET_PAINT, and after the run it copies the stack below. A byte that the two runs with the
// first input leave the same, and that the run with the second input leaves different, depends
// on the secret, so a wipe missed it. A byte that the harness writes is the same in each run.
//
// The check runs three times:
//
//   - on the entry, which must leave no such byte. Its copy must also hold a run of zero bytes
//     at least three quarters of the wipe below long, because that wipe writes zero over
//     KECCAK_AVX2_BELOW_LEN, KECCAK_AVX512_BELOW_LEN or KECCAK_NEON_BELOW_LEN bytes under the
//     entry's frame. A body that
//     writes no byte that depends on the secret, as the qemu lane's clang compiles the arm64
//     body, gives the search nothing to find, and the run then shows that the wipe ran;
//   - on the body alone, `*_shake256_squeeze`, which wipes nothing, on a state in its caller's
//     frame. The state holds the last permutation, so this run must leave such bytes: that
//     shows the check finds a residue where one exists;
//   - on the body alone on a state in static storage, as the entry keeps its state in its own
//     frame above the wipe. The deepest byte this run writes must lie within the entry's wipe
//     below, the length the includer passes, under the top of the copy.
//     The depth counts the frames of the body and of its calls, and the small frame of the
//     function that calls the body. A compiler may keep every lane in registers, as clang does
//     for the SHA-3 form on arm64, and then only this bound holds the wipe below.
//
// The includer gives a function that writes input set 0 or 1 where both calls read their input,
// and the two calls, which take no argument: so no value that differs between the runs but the
// input passes through the harness's frames.
// test/stack_residue.c gives the copy and the paint.
#ifndef CH_TEST_KECCAK_SECRET_RESIDUE_H
#define CH_TEST_KECCAK_SECRET_RESIDUE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define SECRET_RESIDUE_BYTES 8192
#define SECRET_PAINT 0xa5
// The paint covers this many bytes below the copy as well, so the copy's lowest bytes hold the
// paint wherever a compiler puts each function's array in its frame.
#define SECRET_PAINT_MARGIN 512
// The bytes at the bottom of secret_take's array that the copy leaves out. A compiler that
// guards against stack clash writes a probe into the lowest kilobyte of a large frame: Ubuntu's
// gcc for arm64 writes zero to sp + 1024 as secret_take starts, before the copy reads the array.
// gcc for x86-64 probes with an OR of zero, which leaves the byte as it was.
#define SECRET_PROBE_MARGIN 2048

void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);
const char *stack_residue_unsearched(void);

static uint8_t secret_copy[3][SECRET_RESIDUE_BYTES];

static __attribute__((noinline)) void secret_paint(void) {
    volatile uint8_t below[SECRET_PROBE_MARGIN + SECRET_RESIDUE_BYTES + SECRET_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, SECRET_PAINT);
}

// The copy is the top SECRET_RESIDUE_BYTES of the array, the bytes nearest the caller's frame.
static __attribute__((noinline)) void secret_take(uint8_t *copy) {
    volatile uint8_t below[SECRET_PROBE_MARGIN + SECRET_RESIDUE_BYTES];
    stack_residue_take(below + SECRET_PROBE_MARGIN, SECRET_RESIDUE_BYTES, copy);
}

// Writes input set which, paints, runs call, and copies.
static __attribute__((noinline)) void secret_run(void (*load)(int), void (*call)(void), int which,
                                                 uint8_t *copy) {
    load(which);
    secret_paint();
    call();
    secret_take(copy);
}

// The bytes that depend on the secret after three runs of call, and in *depth how far below
// the top of the copy the deepest byte lies that a run wrote.
static size_t secret_residue(void (*load)(int), void (*call)(void), size_t *depth) {
    load(0);
    call();
    secret_run(load, call, 0, secret_copy[0]);
    secret_run(load, call, 1, secret_copy[1]);
    secret_run(load, call, 0, secret_copy[2]);
    size_t found = 0;
    *depth = 0;
    for (size_t i = 0; i < SECRET_RESIDUE_BYTES; i++) {
        if (*depth == 0 &&
            (secret_copy[0][i] != SECRET_PAINT || secret_copy[1][i] != SECRET_PAINT)) {
            *depth = SECRET_RESIDUE_BYTES - i;
        }
        if (secret_copy[0][i] == secret_copy[2][i] && secret_copy[0][i] != secret_copy[1][i]) {
            found++;
        }
    }
    return found;
}

// The longest run of zero bytes in a copy. After the entry, the calls that follow its wipe
// below write over a few of the bytes it wrote, so the run holds most of the wipe's length.
// The entry's wipe of its states gives a shorter run: 400 bytes for two states, 800 for four
// and 1,600 for eight, less than three quarters of each wipe below.
static size_t secret_zero_run(const uint8_t *copy) {
    size_t longest = 0;
    size_t run = 0;
    for (size_t i = 0; i < SECRET_RESIDUE_BYTES; i++) {
        run = copy[i] == 0 ? run + 1 : 0;
        longest = run > longest ? run : longest;
    }
    return longest;
}

// 0 where the entry leaves nothing and its wipe below ran, and the body leaves residue within
// the wipe's length, and the count of failures otherwise. what names the entry.
static int secret_residue_check(const char *what, void (*load)(int), void (*entry)(void),
                                void (*body_on_frame)(void), void (*body)(void), size_t below_len) {
    const char *why = stack_residue_unsearched();
    if (why != NULL) {
        (void)printf("SKIP %s, the stack below it: %s\n", what, why);
        return 0;
    }
    int failed = 0;
    size_t depth = 0;
    size_t found = secret_residue(load, entry, &depth);
    if (found != 0) {
        failed++;
        (void)fprintf(stderr, "%s: %zu bytes of the stack below it depend on the secret\n", what,
                      found);
    }
    size_t zeros = secret_zero_run(secret_copy[0]);
    if (zeros < below_len / 4 * 3) {
        failed++;
        (void)fprintf(stderr,
                      "%s: the longest run of zero bytes below it is %zu bytes, and its wipe "
                      "below writes %zu\n",
                      what, zeros, below_len);
    }
    found = secret_residue(load, body_on_frame, &depth);
    if (found == 0) {
        failed++;
        (void)fprintf(stderr,
                      "%s: its body left no byte that depends on the secret, so the check "
                      "finds nothing\n",
                      what);
    }
    (void)secret_residue(load, body, &depth);
    if (depth == 0 || depth > below_len) {
        failed++;
        (void)fprintf(stderr, "%s: its body wrote %zu bytes deep, and its wipe below covers %zu\n",
                      what, depth, below_len);
    }
    return failed;
}

#endif
