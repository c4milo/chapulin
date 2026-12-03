// What hkdf.c's portable HMAC-SHA-256 leaves on the stack for a key longer
// than one block. RFC 2104 section 2 hashes such a key first, through
// sha256_of, and that digest is the key HMAC runs under. sha256_of's
// context then holds the digest as its state words and the key's last
// partial block as raw bytes. hash.h and scram.h say each call wipes every
// copy of a key and every hash state it makes, so sha256_of wipes its
// context before it returns.
//
// This binary paints the stack, calls sha256_of and then hmac_sha256 with
// a key of HMAC_KEY_LEN bytes, copies the stack below its caller after
// each and searches the
// copy for two things: four of the digest's state words side by side, as
// the context holds them, and HMAC_TAIL_RUN bytes of the key's last partial
// block. A helper that hashes the key in a context it does not wipe must be
// found by the same search, so a search that could find nothing fails.
//
// The search holds a claim about optimized code alone, as
// test/stack_residue.c states, and a binary built otherwise skips it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "hkdf.h"
#include "sha256.h"

#define RESIDUE_BYTES 4096
#define RESIDUE_PAINT 0xa5
#define RESIDUE_PAINT_MARGIN 512
// One whole block and 36 bytes of a second: the tail the context keeps.
#define HMAC_KEY_LEN 100
#define HMAC_TAIL_RUN 16
#define STATE_RUN ((size_t)4)

static int failures = 0;

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}
static uint8_t residue_key[HMAC_KEY_LEN];
static uint8_t residue_message[48];
static uint8_t residue_mac[SHA256_LEN];
static uint8_t residue_copy[RESIDUE_BYTES];
static uint32_t residue_state[8];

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

// sha256_of alone, which RFC 2104's long-key step calls. HMAC's later
// hashes may write over its dead frame, so the search right after it is
// the one that shows whether it wipes.
static __attribute__((noinline)) void call_hash_of(void) {
    sha256_of(residue_key, sizeof residue_key, residue_mac);
}

static __attribute__((noinline)) void call_hmac(void) {
    hmac_sha256(residue_key, sizeof residue_key, residue_message, sizeof residue_message,
                residue_mac);
}

// sha256_of as it was before it wiped its context: the control the search
// must find. The context's address goes to sha256.c's functions, which
// this unit does not inline, so its bytes are in the frame.
static __attribute__((noinline)) void call_unwiped_hash(void) {
    sha256 s;
    sha256_init(&s);
    sha256_update(&s, residue_key, sizeof residue_key);
    sha256_final(&s, residue_mac);
}

// Whether the copy holds STATE_RUN words of residue_state side by side, in
// the order and the byte order the context keeps them.
static int copy_holds_state(void) {
    for (size_t start = 0; start + STATE_RUN <= 8; start++) {
        const uint8_t *run = (const uint8_t *)&residue_state[start];
        for (size_t at = 0; at + STATE_RUN * 4 <= RESIDUE_BYTES; at++) {
            if (memcmp(residue_copy + at, run, STATE_RUN * 4) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

// Whether the copy holds HMAC_TAIL_RUN bytes of the key's last partial
// block side by side.
static int copy_holds_tail(void) {
    const uint8_t *tail = residue_key + SHA256_BLOCK;
    size_t tail_len = HMAC_KEY_LEN - SHA256_BLOCK;
    for (size_t start = 0; start + HMAC_TAIL_RUN <= tail_len; start++) {
        for (size_t at = 0; at + HMAC_TAIL_RUN <= RESIDUE_BYTES; at++) {
            if (memcmp(residue_copy + at, tail + start, HMAC_TAIL_RUN) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int search_after(void (*call)(void)) {
    residue_paint();
    call();
    residue_snapshot();
    return copy_holds_state() | (copy_holds_tail() << 1);
}

int main(void) {
    for (size_t i = 0; i < sizeof residue_key; i++) {
        residue_key[i] = (uint8_t)(0x3b + 7 * i);
    }
    for (size_t i = 0; i < sizeof residue_message; i++) {
        residue_message[i] = (uint8_t)(0xc1 ^ i);
    }
    // The digest of the key, as the context's state words hold it.
    uint8_t digest[SHA256_LEN];
    sha256_of(residue_key, sizeof residue_key, digest);
    for (size_t i = 0; i < 8; i++) {
        residue_state[i] = (uint32_t)digest[4 * i] << 24 | (uint32_t)digest[4 * i + 1] << 16 |
                           (uint32_t)digest[4 * i + 2] << 8 | digest[4 * i + 3];
    }
    const char *reason = stack_residue_unsearched();
    if (reason != NULL) {
        (void)printf("hmac_wipe: SKIP the search: %s\n", reason);
        return 0;
    }
    if (search_after(call_unwiped_hash) != 3) {
        (void)printf("FAIL hmac_wipe: the search did not find the state and the key's tail that "
                     "an unwiped context leaves\n");
        failures++;
    }
    int found = search_after(call_hash_of);
    if (found & 1) {
        (void)printf("FAIL hmac_wipe: sha256_of left SHA-256(key) as state words on the stack\n");
        failures++;
    }
    if (found & 2) {
        (void)printf("FAIL hmac_wipe: sha256_of left the key's last block on the stack\n");
        failures++;
    }
    found = search_after(call_hmac);
    if (found & 1) {
        (void)printf("FAIL hmac_wipe: hmac_sha256 left SHA-256(key) as state words on the stack\n");
        failures++;
    }
    if (found & 2) {
        (void)printf("FAIL hmac_wipe: hmac_sha256 left the key's last block on the stack\n");
        failures++;
    }
    if (failures == 0) {
        (void)printf("hmac_wipe: hmac_sha256 with a %d-byte key leaves neither SHA-256(key) nor "
                     "the key's tail on the stack\n",
                     HMAC_KEY_LEN);
    }
    return failures != 0;
}
