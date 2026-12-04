// What sha256.c's portable entries leave on the stack (docs/decisions.md
// 256). sha256_update, sha256_final and sha256_of each call a body that is
// never inlined and then wipe SHA256_BELOW_LEN bytes of the stack below
// their own frame, where the bodies' frames lay. The compression function
// keeps each block's message schedule in an array of its frame: the first
// 16 words are the block, and the other 48 give it back. Under HMAC
// (RFC 2104 section 2) the blocks are the key XOR the pads, or a long key
// itself.
//
// This binary checks three things:
//
//   - the depth: it paints the stack, calls each body by its own name with
//     no wipe after it, and requires the lowest byte the body wrote within
//     SHA256_BELOW_LEN of its caller, so the wipe covers the body's frames;
//   - the search: the schedule that sha256_update_body leaves with no wipe
//     after it must be found, so a search that could find nothing fails;
//   - the residue: after each entry, and after hmac_sha256 with a key
//     shorter and a key longer than a block, the stack below the caller
//     holds no four words side by side of the schedule of any block the
//     call compressed, and no four words side by side of the state after
//     any of those blocks, each word in the host's byte order as the
//     arrays hold them.
//
// This file includes sha256.c itself, so it can call the bodies, which
// sha256.c keeps static. The search holds a claim about optimized code
// alone, as test/stack_residue.c states, and a binary built otherwise
// skips it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "hkdf.h"
#include "sha256.c"

#define RESIDUE_BYTES 4096
#define RESIDUE_PAINT 0xa5
// residue_paint paints this many bytes below the copy as well, so the
// copy's lowest bytes are painted wherever a compiler puts each function's
// array in its frame.
#define RESIDUE_PAINT_MARGIN 512
// The words side by side that one match takes.
#define RESIDUE_RUN ((size_t)4)
#define SCHEDULE_WORDS 64
// Two whole blocks and 7 bytes of a third, so sha256_update_body takes the
// loop over whole blocks and the partial block both.
#define UPDATE_LEN ((size_t)2 * SHA256_BLOCK + 7)
// One whole block and 36 bytes of a second: a key RFC 2104 hashes first.
#define LONG_KEY_LEN 100
#define SHORT_KEY_LEN 32
#define MESSAGE_LEN 48
// The longest message this test hashes is a pad block and a message, and
// its padding fits one more block.
#define PADDED_BLOCKS_MAX 3

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures = 0;
static unsigned long compared = 0;

static uint8_t residue_input[UPDATE_LEN];
static uint8_t residue_key[LONG_KEY_LEN];
static uint8_t residue_message[MESSAGE_LEN];
static uint8_t residue_out[SHA256_LEN];
static uint8_t residue_copy[RESIDUE_BYTES];
static uint8_t residue_no_call[RESIDUE_BYTES];
static sha256 residue_context;
static size_t residue_key_len;

// test/stack_residue.c, compiled as a source of its own.
void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);
const char *stack_residue_unsearched(void);

static __attribute__((noinline)) void residue_snapshot(void) {
    volatile uint8_t below[RESIDUE_BYTES];
    stack_residue_take(below, RESIDUE_BYTES, residue_copy);
}

static __attribute__((noinline)) void residue_paint(void) {
    volatile uint8_t below[RESIDUE_BYTES + RESIDUE_PAINT_MARGIN];
    stack_residue_fill(below, sizeof below, RESIDUE_PAINT);
}

// How far below the top of the copy the lowest byte lies that the call
// since residue_paint wrote: a byte that no longer holds the paint, and
// that holds it where no call ran. 0 when the call wrote nothing.
static size_t residue_depth(void) {
    for (size_t i = 0; i < RESIDUE_BYTES; i++) {
        if (residue_copy[i] != RESIDUE_PAINT && residue_no_call[i] == RESIDUE_PAINT) {
            return RESIDUE_BYTES - i;
        }
    }
    return 0;
}

// Whether the copy holds the RESIDUE_RUN words at words side by side. A
// run that holds a zero word is not searched: a padding block's schedule
// starts with zero words, and the wipe writes zero over the copy.
static int residue_holds(const uint32_t *words) {
    for (size_t i = 0; i < RESIDUE_RUN; i++) {
        if (words[i] == 0) {
            return 0;
        }
    }
    for (size_t at = 0; at + RESIDUE_RUN * 4 <= RESIDUE_BYTES; at++) {
        if (memcmp(&residue_copy[at], words, RESIDUE_RUN * 4) == 0) {
            return 1;
        }
    }
    return 0;
}

// The message schedule of one block, FIPS 180-4 section 6.2.2 step 1, as
// the compression function's array holds it.
static void residue_schedule(const uint8_t block[SHA256_BLOCK], uint32_t w[SCHEDULE_WORDS]) {
    for (size_t t = 0; t < 16; t++) {
        const uint8_t *p = block + 4 * t;
        w[t] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    }
    for (size_t t = 16; t < SCHEDULE_WORDS; t++) {
        uint32_t s0 = rotate_right(w[t - 15], 7) ^ rotate_right(w[t - 15], 18) ^ (w[t - 15] >> 3);
        uint32_t s1 = rotate_right(w[t - 2], 17) ^ rotate_right(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
}

// Writes message and its padding, FIPS 180-4 section 5.1.1, and returns
// the count of blocks.
static size_t residue_pad(const uint8_t *message, size_t n, uint8_t *padded) {
    size_t blocks = (n + 1 + 8 + SHA256_BLOCK - 1) / SHA256_BLOCK;
    if (blocks > PADDED_BLOCKS_MAX) {
        (void)fprintf(stderr, "sha256 wipe: a message of %zu bytes is too long\n", n);
        exit(1);
    }
    memset(padded, 0, blocks * SHA256_BLOCK);
    memcpy(padded, message, n);
    padded[n] = 0x80;
    uint64_t bits = (uint64_t)n * 8;
    for (size_t i = 0; i < 8; i++) {
        padded[blocks * SHA256_BLOCK - 1 - i] = (uint8_t)(bits >> (8 * i));
    }
    return blocks;
}

// Whether the copy holds a run of the schedule of block, or a run of the
// state after it, which the call advances in h.
static int residue_holds_block(const uint8_t block[SHA256_BLOCK], uint32_t h[8]) {
    uint32_t w[SCHEDULE_WORDS];
    residue_schedule(block, w);
    compress(h, block);
    for (size_t t = 0; t + RESIDUE_RUN <= SCHEDULE_WORDS; t++) {
        if (residue_holds(&w[t])) {
            return 1;
        }
    }
    for (size_t i = 0; i + RESIDUE_RUN <= 8; i++) {
        if (residue_holds(&h[i])) {
            return 1;
        }
    }
    return 0;
}

// Whether the copy holds a run of the schedule or of the state of a block
// that a hash of message compresses. Each call here writes the stack
// again, and the copy stays as the snapshot took it.
static int residue_holds_hash(const uint8_t *message, size_t n) {
    uint8_t padded[PADDED_BLOCKS_MAX * SHA256_BLOCK];
    size_t blocks = residue_pad(message, n, padded);
    sha256 initial;
    sha256_init(&initial);
    for (size_t b = 0; b < blocks; b++) {
        if (residue_holds_block(padded + b * SHA256_BLOCK, initial.h)) {
            return 1;
        }
    }
    return 0;
}

// Whether the copy holds a run of a block that hmac_sha256 compresses
// with residue_key_len bytes of residue_key: the key's own blocks when it
// is longer than a block, and the inner and the outer hash.
static int residue_holds_hmac(void) {
    uint8_t key_block[SHA256_BLOCK] = {0};
    if (residue_key_len > SHA256_BLOCK) {
        if (residue_holds_hash(residue_key, residue_key_len)) {
            return 1;
        }
        sha256_of(residue_key, residue_key_len, key_block);
    } else {
        memcpy(key_block, residue_key, residue_key_len);
    }
    uint8_t inner[SHA256_BLOCK + MESSAGE_LEN];
    uint8_t outer[SHA256_BLOCK + SHA256_LEN];
    for (size_t i = 0; i < SHA256_BLOCK; i++) {
        inner[i] = key_block[i] ^ 0x36;
        outer[i] = key_block[i] ^ 0x5c;
    }
    memcpy(inner + SHA256_BLOCK, residue_message, MESSAGE_LEN);
    sha256_of(inner, sizeof inner, outer + SHA256_BLOCK);
    return residue_holds_hash(inner, sizeof inner) || residue_holds_hash(outer, sizeof outer);
}

static int residue_holds_input(void) {
    return residue_holds_hash(residue_input, UPDATE_LEN);
}

static int residue_holds_key(void) {
    return residue_holds_hash(residue_key, LONG_KEY_LEN);
}

static __attribute__((noinline)) void residue_body_update(void) {
    sha256_init(&residue_context);
    sha256_update_body(&residue_context, residue_input, UPDATE_LEN);
}

static __attribute__((noinline)) void residue_body_final(void) {
    sha256_final_body(&residue_context, residue_out);
}

static __attribute__((noinline)) void residue_entry_update(void) {
    sha256_init(&residue_context);
    sha256_update(&residue_context, residue_input, UPDATE_LEN);
}

// The context holds the long key's last 36 bytes before the call, and the
// key's first block went through sha256_update before residue_paint.
static __attribute__((noinline)) void residue_entry_final(void) {
    sha256_final(&residue_context, residue_out);
}

static __attribute__((noinline)) void residue_entry_of(void) {
    sha256_of(residue_key, LONG_KEY_LEN, residue_out);
}

static __attribute__((noinline)) void residue_entry_hmac(void) {
    hmac_sha256(residue_key, residue_key_len, residue_message, MESSAGE_LEN, residue_out);
}

static void residue_start_final(void) {
    sha256_init(&residue_context);
    sha256_update(&residue_context, residue_key, LONG_KEY_LEN);
}

static void check_depth(const char *name, void (*body)(void)) {
    residue_paint();
    body();
    residue_snapshot();
    size_t depth = residue_depth();
    compared++;
    if (depth == 0 || depth > SHA256_BELOW_LEN) {
        failures++;
        (void)fprintf(stderr,
                      "sha256 wipe: %s writes %zu bytes below its caller, and the wipe below "
                      "the entry covers %d\n",
                      name, depth, SHA256_BELOW_LEN);
        return;
    }
    printf("sha256 wipe: %s writes %zu bytes below its caller, inside the %d the entry "
           "wipes\n",
           name, depth, SHA256_BELOW_LEN);
}

// The residue after entry: none of the blocks holds says it compressed.
static void check_residue(const char *name, void (*entry)(void), int (*holds)(void)) {
    residue_paint();
    entry();
    residue_snapshot();
    compared++;
    if (holds()) {
        failures++;
        (void)fprintf(stderr,
                      "sha256 wipe: residue: the stack below %s holds a block's schedule or "
                      "the state after it\n",
                      name);
    }
}

// The search must find the schedule that a body with no wipe after it
// leaves, or it could find nothing.
static void check_search(void) {
    residue_paint();
    residue_body_update();
    residue_snapshot();
    compared++;
    if (!residue_holds_input()) {
        failures++;
        (void)fprintf(stderr, "sha256 wipe: the search finds no schedule that "
                              "sha256_update_body leaves with no wipe, so it could find "
                              "nothing\n");
    }
}

static void fill_inputs(void) {
    for (size_t i = 0; i < UPDATE_LEN; i++) {
        residue_input[i] = (uint8_t)(0x5a + 13 * i);
    }
    for (size_t i = 0; i < LONG_KEY_LEN; i++) {
        residue_key[i] = (uint8_t)(0x3b + 7 * i);
    }
    for (size_t i = 0; i < MESSAGE_LEN; i++) {
        residue_message[i] = (uint8_t)(0xc1 ^ i);
    }
}

int main(void) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("sha256 wipe: SKIP: %s\n", unsearched);
        return 0;
    }
    fill_inputs();

    // Where no call ran, the paint stays: the bytes the snapshot's own
    // frame and the paint's leave as they are.
    residue_paint();
    residue_snapshot();
    memcpy(residue_no_call, residue_copy, sizeof residue_no_call);

    check_depth("sha256_update_body", residue_body_update);
    residue_start_final();
    check_depth("sha256_final_body", residue_body_final);
    check_search();

    check_residue("sha256_update", residue_entry_update, residue_holds_input);
    residue_start_final();
    check_residue("sha256_final", residue_entry_final, residue_holds_key);
    check_residue("sha256_of", residue_entry_of, residue_holds_key);
    residue_key_len = LONG_KEY_LEN;
    check_residue("hmac_sha256 with a long key", residue_entry_hmac, residue_holds_hmac);
    residue_key_len = SHORT_KEY_LEN;
    check_residue("hmac_sha256 with a short key", residue_entry_hmac, residue_holds_hmac);

    if (failures != 0) {
        (void)fprintf(stderr, "sha256 wipe: %d of %lu checks failed\n", failures, compared);
        return 1;
    }
    printf("sha256 wipe: %lu checks pass: the stack below each SHA-256 entry and hmac_sha256 "
           "holds no block's schedule and no state after a block\n",
           compared);
    return 0;
}
