// What gcm_hash_data_hw, gcm_seal_passes_hw and gcm_open_passes_hw leave
// on the stack. Each computes the powers of the hash subkey it needs,
// keeps them in its ghash_state on its frame beside the subkey and the
// sums each pass adds up, and wipes that state once when the call ends;
// the seal and the open keep the pass's keystream in the same object and
// wipe it with them. The frame is
// dead after the return, but its bytes stay in memory below this binary's
// own frames until another call writes over them.
//
// Each run makes one call over three passes of data, residue_snapshot
// copies the stack below its caller as deep as RESIDUE_BYTES, where the
// dead frame lay, and residue_look looks in the copy for three things, in
// the layout ghash_vector.h's registers hold them: an element as the high
// word of the 128-bit value SP 800-38D's bytes read big-endian and then
// its low word, and a product as bits 0 to 63 and then bits 64 to 127,
// each word in the host's byte order:
//
//   H, and each power of it the call computed times x^-1, which is what
//   ghash_state holds;
//   the two words of each such power added together, the operand of the
//   middle product, as one 64-bit word, so a copy of the word alone that
//   the compiler left in a stack slot of its own is found;
//   the three sums the last pass leaves in ghash_state, the carry-less
//   products of its blocks and the powers before the reduction.
//
// One more run hashes data whose last block is partial and looks for the
// accumulator before that block. With the ciphertext, which is public, it
// gives an equation in H (docs/decisions.md 373).
//
// The seal's and the open's runs also look for each block of the last
// pass's keystream, its ciphertext exclusive-ored with its plaintext.
//
// The seal and the open are called through residue_seal_passes and
// residue_open_passes: gcm_hw.c's entries, and on an x86-64 CPU that has
// them gcm_vaes.c's in a second run, which keep the same state and wipe
// it the same way (gcm_vaes.h). On arm64, which has no such entries, the
// runs call gcm_arm64.c's whole seal and open through residue_seal_aead
// and residue_open_aead instead, with no associated data, under a subkey
// that is the forward cipher of the zero block and from a zero
// accumulator, which is where those entries start GHASH; and on a CPU
// with FEAT_SHA3 gcm_arm64_eor3.c's in a second run. Those runs also look
// for the first counter block's keystream, which the tag takes.
//
// The portable multiply and residue_carryless_multiply compute them only
// after the copy, so their own frames cannot hold them first.
//
// Every run is made twice. The first time each entry computes its powers
// from the subkey. The second time it takes stored powers
// (docs/decisions.md 234) and a null subkey, and reads the powers where
// they lie, in a static array of this file: the search then requires that
// the stack holds no copy of H, of a power or of a power's words added.
// test/ghash_powers_soft.h computes the stored powers before the call, in
// a function that is never inlined, and residue_scrub then writes zero
// over the stack that function used, so the search finds only what the
// call under test left.
//
// Included by test/ghash_equiv_test.c only, which declares the portable
// multiply and data loop, the generator and the failure count this file
// uses.
#ifndef CH_GHASH_EQUIV_RESIDUE_H
#define CH_GHASH_EQUIV_RESIDUE_H

#include "gcm_hw.h"
#ifdef __aarch64__
#include "gcm_arm64.h"
#endif

// ghash_vector.h's GHASH_PASS_BLOCKS, which this binary does not include.
#define RESIDUE_POWERS 8
#define RESIDUE_PASSES 3
#define RESIDUE_BYTES 4096
#define RESIDUE_DATA (RESIDUE_PASSES * RESIDUE_POWERS * AES_BLOCK)

static uint8_t residue_copy[RESIDUE_BYTES];
static uint8_t residue_data[RESIDUE_DATA];
static uint8_t residue_sealed[RESIDUE_DATA];
static uint8_t residue_opened[RESIDUE_DATA];
static uint8_t residue_acc[AES_BLOCK]; // the accumulator a call starts from
static uint8_t residue_result[AES_BLOCK];
static uint8_t residue_subkey[AES_BLOCK];
static uint8_t residue_round_keys[AES_ROUND_KEYS * AES_BLOCK];
static uint8_t residue_counter[AES_BLOCK];
// Whether the runs hand the entries stored powers, the powers, and what a
// call takes: the subkey and no powers, or no subkey and the powers.
static int residue_use_stored;
static uint8_t residue_stored[GHASH_POWERS_SOFT_LEN];
static const uint8_t *residue_subkey_arg = residue_subkey;
static const uint8_t *residue_powers_arg;

#ifdef __aarch64__
// The entries each run's seal and open call: gcm_arm64.c's, unless the
// test main names gcm_arm64_eor3.c's. A seal and an open take the same
// shape of arguments.
typedef void (*residue_aead)(const uint8_t *round_keys, size_t rounds, const uint8_t *powers,
                             const uint8_t nonce[AES_IV], const uint8_t *aad, size_t aad_len,
                             const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[AES_BLOCK]);
static residue_aead residue_seal_aead = gcm_seal_arm64;
static residue_aead residue_open_aead = gcm_open_arm64;
static uint8_t residue_tag[AES_BLOCK];
#else
// The entry each run's seal and open call: gcm_hw.c's, unless the test
// main names gcm_vaes.c's.
typedef void (*residue_passes)(const uint8_t *round_keys, size_t rounds, uint8_t counter[AES_BLOCK],
                               uint8_t acc[AES_BLOCK], const uint8_t *subkey, const uint8_t *powers,
                               const uint8_t *in, size_t passes, uint8_t *out);
static residue_passes residue_seal_passes = gcm_seal_passes_hw;
static residue_passes residue_open_passes = gcm_open_passes_hw;
#endif

static __attribute__((noinline)) void residue_hash_call(void) {
    memcpy(residue_result, residue_acc, AES_BLOCK);
    gcm_hash_data_hw(residue_result, residue_subkey_arg, residue_powers_arg, residue_data,
                     sizeof residue_data);
}

// Data that ends in a partial block of five bytes.
#define RESIDUE_PARTIAL 5
#define RESIDUE_WHOLE (RESIDUE_DATA - AES_BLOCK)

static __attribute__((noinline)) void residue_partial_call(void) {
    memcpy(residue_result, residue_acc, AES_BLOCK);
    gcm_hash_data_hw(residue_result, residue_subkey_arg, residue_powers_arg, residue_data,
                     RESIDUE_WHOLE + RESIDUE_PARTIAL);
}

#ifdef __aarch64__
// residue_counter's first twelve bytes are the nonce.
static __attribute__((noinline)) void residue_seal_call(void) {
    residue_seal_aead(residue_round_keys, AES_128_ROUNDS, residue_powers_arg, residue_counter, NULL,
                      0, residue_data, sizeof residue_data, residue_sealed, residue_tag);
}

static __attribute__((noinline)) void residue_open_call(void) {
    residue_open_aead(residue_round_keys, AES_128_ROUNDS, residue_powers_arg, residue_counter, NULL,
                      0, residue_data, sizeof residue_data, residue_opened, residue_tag);
}
#else
static __attribute__((noinline)) void residue_seal_call(void) {
    memcpy(residue_result, residue_acc, AES_BLOCK);
    uint8_t counter[AES_BLOCK];
    memcpy(counter, residue_counter, AES_BLOCK);
    residue_seal_passes(residue_round_keys, AES_128_ROUNDS, counter, residue_result,
                        residue_subkey_arg, residue_powers_arg, residue_data, RESIDUE_PASSES,
                        residue_sealed);
}

// residue_data read as ciphertext, opened into a second buffer.
static __attribute__((noinline)) void residue_open_call(void) {
    memcpy(residue_result, residue_acc, AES_BLOCK);
    uint8_t counter[AES_BLOCK];
    memcpy(counter, residue_counter, AES_BLOCK);
    residue_open_passes(residue_round_keys, AES_128_ROUNDS, counter, residue_result,
                        residue_subkey_arg, residue_powers_arg, residue_data, RESIDUE_PASSES,
                        residue_opened);
}
#endif

// test/stack_residue.c, compiled as a source of its own.
void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
void stack_residue_fill(volatile uint8_t *below, size_t n, uint8_t value);

static __attribute__((noinline)) void residue_snapshot(void) {
    volatile uint8_t below[RESIDUE_BYTES];
    stack_residue_take(below, RESIDUE_BYTES, residue_copy);
}

// Zero over the stack below the caller, as deep as the snapshot reads.
// test/stack_residue.c writes it, for the reason that file gives.
static __attribute__((noinline)) void residue_scrub(void) {
    volatile uint8_t below[RESIDUE_BYTES];
    stack_residue_fill(below, RESIDUE_BYTES, 0);
}

// The stored powers of residue_subkey, from bit arithmetic.
static __attribute__((noinline)) void residue_store_powers(void) {
    ghash_powers_soft(residue_stored, residue_subkey);
}

// What the next call takes for its subkey and its powers.
static void residue_choose_powers(void) {
    residue_subkey_arg = residue_subkey;
    residue_powers_arg = NULL;
    if (residue_use_stored) {
        residue_store_powers();
        residue_scrub();
        residue_subkey_arg = NULL;
        residue_powers_arg = residue_stored;
    }
}

// x^-1 in SP 800-38D's bytes: x^127 + x^6 + x + 1, the element ghash_hw.c
// multiplies H by.
static const uint8_t residue_inverse_x[AES_BLOCK] = {0xc2, [AES_BLOCK - 1] = 0x01};

// The two 64-bit words of a block SP 800-38D writes as 16 big-endian
// bytes, in the order ghash_vector.h's registers hold an element:
// words[0] reads bytes 0 to 7, the high word, and words[1] bytes 8 to 15,
// the low word.
static void residue_words(const uint8_t block[AES_BLOCK], uint64_t words[2]) {
    words[0] = 0;
    words[1] = 0;
    for (size_t i = 0; i < 8; i++) {
        words[0] = (words[0] << 8) | block[i];
        words[1] = (words[1] << 8) | block[8 + i];
    }
}

// product ^= the 128-bit carry-less product of a and b, bits 0 to 63 in
// product[0].
static void residue_carryless_multiply(uint64_t a, uint64_t b, uint64_t product[2]) {
    for (unsigned i = 0; i < 64; i++) {
        if ((b >> i) & 1U) {
            product[0] ^= a << i;
            if (i > 0) {
                product[1] ^= a >> (64 - i);
            }
        }
    }
}

// Whether the copy holds the n bytes at p.
static int residue_holds(const void *p, size_t n) {
    for (size_t at = 0; at + n <= RESIDUE_BYTES; at++) {
        if (memcmp(&residue_copy[at], p, n) == 0) {
            return 1;
        }
    }
    return 0;
}

static int residue_found(const char *run, const char *what, size_t index, const void *p, size_t n) {
    if (!residue_holds(p, n)) {
        return 0;
    }
    char case_name[128];
    (void)snprintf(case_name, sizeof case_name, "%s residue%s, %s %zu", run,
                   residue_use_stored ? " on stored powers" : "", what, index);
    fail(case_name, "the stack below the call still holds this value");
    return 1;
}

// The three sums of the last pass over hashed, as ghash_vector.h adds them
// up: low, high and middle, each the sum over the pass's blocks of a
// product of a block's words and its power's words. The first block has
// the accumulator added, which is the accumulator after the passes
// before. powers holds two words for each power, H^(k + 1) * x^-1 at
// 2 * k.
static void residue_sums(const uint8_t *hashed, const uint64_t *powers, uint64_t sums[3][2]) {
    size_t last = (size_t)(RESIDUE_PASSES - 1) * RESIDUE_POWERS * AES_BLOCK;
    uint8_t acc[AES_BLOCK];
    memcpy(acc, residue_acc, AES_BLOCK);
    ghash_hash_data_soft(acc, residue_subkey, hashed, last);
    memset(sums, 0, sizeof(uint64_t[3][2]));
    for (size_t j = 0; j < RESIDUE_POWERS; j++) {
        uint8_t block[AES_BLOCK];
        memcpy(block, &hashed[last + j * AES_BLOCK], AES_BLOCK);
        for (size_t i = 0; j == 0 && i < AES_BLOCK; i++) {
            block[i] = (uint8_t)(block[i] ^ acc[i]);
        }
        uint64_t x[2];
        residue_words(block, x);
        const uint64_t *h = &powers[2 * (RESIDUE_POWERS - 1 - j)];
        residue_carryless_multiply(x[1], h[1], sums[0]);
        residue_carryless_multiply(x[0], h[0], sums[1]);
        residue_carryless_multiply(x[0] ^ x[1], h[0] ^ h[1], sums[2]);
    }
}

// The subkey, its powers, their words added and the last pass's sums over
// hashed, looked for in the copy the last snapshot took.
static int residue_look(const char *run, const uint8_t *hashed) {
    uint64_t subkey[2];
    residue_words(residue_subkey, subkey);
    if (residue_found(run, "H", 1, subkey, AES_BLOCK)) {
        return 1;
    }
    // The two words of H^(k + 1) * x^-1 at 2 * k, and halves their sum.
    uint64_t powers[2 * RESIDUE_POWERS];
    uint8_t power[AES_BLOCK];
    memcpy(power, residue_subkey, AES_BLOCK);
    for (size_t k = 0; k < RESIDUE_POWERS; k++) {
        if (k > 0) {
            ghash_multiply_soft(power, residue_subkey);
        }
        uint8_t twisted[AES_BLOCK];
        memcpy(twisted, power, AES_BLOCK);
        ghash_multiply_soft(twisted, residue_inverse_x);
        uint64_t *words = &powers[2 * k];
        residue_words(twisted, words);
        uint64_t halves = words[0] ^ words[1];
        if (residue_found(run, "power of H times x^-1, H^", k + 1, words, AES_BLOCK) ||
            residue_found(run, "power's halves added, H^", k + 1, &halves, sizeof halves)) {
            return 1;
        }
    }
    uint64_t sums[3][2];
    residue_sums(hashed, powers, sums);
    static const char *const names[3] = {"low sum", "high sum", "middle sum"};
    for (size_t i = 0; i < 3; i++) {
        if (residue_found(run, names[i], RESIDUE_PASSES, sums[i], AES_BLOCK)) {
            return 1;
        }
    }
    return 0;
}

// The accumulator before the partial block, looked for in the copy the last
// snapshot took.
static int residue_partial(void) {
    uint8_t acc[AES_BLOCK];
    memcpy(acc, residue_acc, AES_BLOCK);
    ghash_hash_data_soft(acc, residue_subkey, residue_data, RESIDUE_WHOLE);
    uint64_t words[2];
    residue_words(acc, words);
    return residue_found("partial block", "accumulator before block", RESIDUE_WHOLE / AES_BLOCK,
                         words, AES_BLOCK);
}

// Each block of the last pass's keystream, in exclusive-ored with out,
// looked for in the copy the last snapshot took.
static int residue_keystream(const char *run, const uint8_t *in, const uint8_t *out) {
    size_t last = (size_t)(RESIDUE_PASSES - 1) * RESIDUE_POWERS * AES_BLOCK;
    for (size_t b = 0; b < RESIDUE_POWERS; b++) {
        uint8_t keystream[AES_BLOCK] = {0};
        for (size_t i = 0; i < AES_BLOCK; i++) {
            size_t at = last + b * AES_BLOCK + i;
            keystream[i] = (uint8_t)(out[at] ^ in[at]);
        }
        if (residue_found(run, "keystream block", b, keystream, AES_BLOCK)) {
            return 1;
        }
    }
    return 0;
}

// A new subkey, accumulator, key and counter block for the next run: the
// values residue_look computed for the run before can sit in a
// callee-saved register that the next call then saves on its own frame,
// and the copy would find them there.
static void residue_fresh_inputs(void) {
    rng_fill(residue_subkey, sizeof residue_subkey);
    rng_fill(residue_acc, sizeof residue_acc);
    uint8_t key[AES_128_KEY];
    rng_fill(key, sizeof key);
    aes_expand_round_keys(key, residue_round_keys);
    rng_fill(residue_counter, sizeof residue_counter);
#ifdef __aarch64__
    static const uint8_t zero[AES_BLOCK] = {0};
    aes_cipher_block(residue_round_keys, zero, residue_subkey);
    memset(residue_acc, 0, sizeof residue_acc);
#endif
    residue_choose_powers();
}

#ifdef __aarch64__
// The first counter block's keystream, looked for in the copy the last
// snapshot took.
static int residue_mask(const char *run) {
    uint8_t first[AES_BLOCK];
    memcpy(first, residue_counter, AES_IV);
    memset(&first[AES_IV], 0, AES_BLOCK - AES_IV - 1);
    first[AES_BLOCK - 1] = 1;
    uint8_t mask[AES_BLOCK];
    aes_cipher_block(residue_round_keys, first, mask);
    return residue_found(run, "first counter block's keystream", 1, mask, AES_BLOCK);
}
// On arm64 a whole AEAD also computes the first counter block's keystream.
#define RESIDUE_MASK(run) residue_mask(run)
#else
// gcm_hw.c's passes take the counter from the caller and compute no such
// keystream.
#define RESIDUE_MASK(run) 0
#endif

static void run_residue_runs(void) {
    rng_fill(residue_subkey, sizeof residue_subkey);
    rng_fill(residue_acc, sizeof residue_acc);
    rng_fill(residue_data, sizeof residue_data);
    residue_choose_powers();
    residue_hash_call();
    residue_snapshot();
    if (residue_look("data loop", residue_data)) {
        return;
    }

    residue_fresh_inputs();
    residue_partial_call();
    residue_snapshot();
    if (residue_partial()) {
        return;
    }

    residue_fresh_inputs();
    residue_seal_call();
    residue_snapshot();
    if (residue_look("one-pass seal", residue_sealed) ||
        residue_keystream("one-pass seal", residue_data, residue_sealed) ||
        RESIDUE_MASK("one-pass seal")) {
        return;
    }

    // The open hashes what it reads, so residue_data is what its sums
    // cover.
    residue_fresh_inputs();
    residue_open_call();
    residue_snapshot();
    if (residue_look("one-pass open", residue_data) || RESIDUE_MASK("one-pass open")) {
        return;
    }
    (void)residue_keystream("one-pass open", residue_data, residue_opened);
}

// The runs with powers each entry computes, then with stored powers.
static void run_residue(void) {
    for (residue_use_stored = 0; residue_use_stored <= 1 && failures == 0; residue_use_stored++) {
        run_residue_runs();
    }
    residue_use_stored = 0;
    residue_choose_powers();
}

#endif
