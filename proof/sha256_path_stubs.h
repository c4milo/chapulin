// SHA-256 as a contract stub that records the path of each call, for the
// harness of a host object's source that hashes through sha256.h's entries
// (docs/decisions.md 334). A harness includes this file after harness.h and
// before the source it proves. It does not define CH_PROOF_STUB_SHA256.
//
// Each stub holds its call to a readable input and to a writable state or
// output, records its path and answers any digest. So a proof over it covers
// every value the hash can return, and proves nothing about a digest's
// value. The stubs write the state's eight words through their own type.
// harness.h's stub fills the state a byte at a time, which gave cbmc no
// formula for proof/pbkdf2_harness.c's some 40 hash calls (docs/proofs.md).
#ifndef CH_PROOF_SHA256_PATH_STUBS_H
#define CH_PROOF_SHA256_PATH_STUBS_H

#include "sha256.h"

// The path every update, final and whole-message call took since the
// harness last wrote HASH_PATH_NONE: 0 when each ran sha256.c's code, 1 when
// each ran sha256_hw.c's, and HASH_PATH_MIXED when the calls differed.
#define HASH_PATH_NONE (-1)
#define HASH_PATH_MIXED 2
static int hash_path = HASH_PATH_NONE;

static void hash_path_took(int on_instructions) {
    if (hash_path == HASH_PATH_NONE) {
        hash_path = on_instructions;
    } else if (hash_path != on_instructions) {
        hash_path = HASH_PATH_MIXED;
    }
}

static void sha256_state_havoc(sha256 *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256: state writable");
    for (size_t i = 0; i < 8; i++) {
        s->h[i] = nondet_u32();
    }
}

static void sha256_updated(sha256 *s, const uint8_t *in, size_t n, int on_instructions) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "sha256_update: input readable");
    sha256_state_havoc(s);
    hash_path_took(on_instructions);
}

static void sha256_ended(sha256 *s, uint8_t out[SHA256_LEN], int on_instructions) {
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "sha256_final: output writable");
    sha256_state_havoc(s);
    for (size_t i = 0; i < SHA256_LEN; i++) {
        out[i] = nondet_u8();
    }
    hash_path_took(on_instructions);
}

void sha256_init(sha256 *s) {
    sha256_state_havoc(s);
    s->total_bytes = 0;
    s->fill = 0;
}

void sha256_update(sha256 *s, const uint8_t *in, size_t n) {
    sha256_updated(s, in, n, 0);
}

void sha256_final(sha256 *s, uint8_t out[SHA256_LEN]) {
    sha256_ended(s, out, 0);
}

void sha256_update_hw(sha256 *s, const uint8_t *in, size_t n) {
    sha256_updated(s, in, n, 1);
}

void sha256_final_hw(sha256 *s, uint8_t out[SHA256_LEN]) {
    sha256_ended(s, out, 1);
}

#endif
