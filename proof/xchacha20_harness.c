// Proves: xchacha20.c's four calls are memory safe and free of UB over any
// key, nonce, aad and message of up to the harness's bounds, NULL pointers
// with a length of 0 among them, and any CPU value. And that they keep
// what xchacha20.h states:
// - both answer CH_EINVAL exactly for a value cpu_value_ok refuses or a
//   length above CH_XCHACHA20_LEN_MAX, and then call nothing;
// - the AEAD runs under the caller's CPU value, the subkey that
//   draft-irtf-cfrg-xchacha-03 section 2.2 defines, words 0 to 3 and 12 to
//   15 of the state after the rounds, and the nonce of section 2.3, four
//   zero bytes and the last eight of the caller's;
// - a call with a short nonce runs no block, and the AEAD runs under the
//   caller's own key and nonce;
// - an open answers CH_EAUTH exactly when the AEAD refuses the tag, and
//   then the plaintext holds zeros.
//
// chacha20_block, aead_seal_cpu and aead_open_cpu are stubs in this file.
// The block stub picks any state after the rounds and answers it with the
// starting state added, as RFC 8439 section 2.3 defines the block, so the
// harness knows the words the subkey must be. The open stub writes any
// bytes on both answers, though aead.h's contract permits none on a
// mismatch, so the zeros the harness asserts are xchacha20.c's. The
// chacha20 and aead harnesses prove the real calls. ct_wipe is
// proof/ct_wipe_stub.c's loop.
#include "harness.h"

#include "aead.h"
#include "chacha20.h"
#include "cpu.h"
#include "xchacha20.h"

#define INPUT_MAX 4

// The inputs of the call under proof, which the stubs compare theirs to.
static uint32_t cpu;
static uint8_t key[CH_XCHACHA20_KEY_LEN];
static uint8_t nonce[CH_XCHACHA20_NONCE_LEN];
// Whether the call under proof is one of ChaCha20-Poly1305's, which reads
// the first 12 bytes of nonce.
static int is_short;

// The state after the 20 rounds that the block stub picked.
static uint32_t rounds[16];
static int blocks;
static int aeads;
static int aead_opens;

static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// RFC 8439 section 2.3's starting state, for the key, the counter and the
// nonce the caller handed the block.
static uint32_t starting_word(int i, const uint8_t *block_key, uint32_t counter,
                              const uint8_t *block_nonce) {
    static const uint32_t constants[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    if (i < 4) {
        return constants[i];
    }
    if (i < 12) {
        return word(block_key + 4 * (i - 4));
    }
    return i == 12 ? counter : word(block_nonce + 4 * (i - 13));
}

void chacha20_block(const uint8_t block_key[CHACHA20_KEY],
                    const uint8_t block_nonce[CHACHA20_NONCE], uint32_t counter,
                    uint8_t out[CHACHA20_BLOCK]) {
    __CPROVER_assert(__CPROVER_r_ok(block_key, CHACHA20_KEY), "the block's key is readable");
    __CPROVER_assert(__CPROVER_r_ok(block_nonce, CHACHA20_NONCE), "the block's nonce is readable");
    __CPROVER_assert(__CPROVER_w_ok(out, CHACHA20_BLOCK), "the block is writable");
    // HChaCha20's state takes the first 16 bytes of the nonce as words 12
    // to 15, which the block names its counter and its nonce.
    __CPROVER_assert(counter == word(nonce), "word 12 is the nonce's first");
    for (int i = 0; i < CHACHA20_NONCE; i++) {
        __CPROVER_assert(block_nonce[i] == nonce[4 + i], "words 13 to 15 are the nonce's next");
    }
    for (int i = 0; i < CHACHA20_KEY; i++) {
        __CPROVER_assert(block_key[i] == key[i], "the block runs under the caller's key");
    }
    for (int i = 0; i < 16; i++) {
        rounds[i] = nondet_u32();
        uint32_t sum = rounds[i] + starting_word(i, block_key, counter, block_nonce);
        out[4 * i] = (uint8_t)sum;
        out[4 * i + 1] = (uint8_t)(sum >> 8);
        out[4 * i + 2] = (uint8_t)(sum >> 16);
        out[4 * i + 3] = (uint8_t)(sum >> 24);
    }
    blocks++;
}

// The subkey and the nonce that XChaCha20-Poly1305 gives the AEAD.
static void long_nonce_inputs(const uint8_t *subkey, const uint8_t *short_nonce) {
    for (int i = 0; i < 4; i++) {
        __CPROVER_assert(word(subkey + 4 * i) == rounds[i], "words 0 to 3 of the subkey");
        __CPROVER_assert(word(subkey + 16 + 4 * i) == rounds[12 + i], "words 4 to 7 of the subkey");
        __CPROVER_assert(short_nonce[i] == 0, "the short nonce starts with zeros");
    }
    for (int i = 0; i < 8; i++) {
        __CPROVER_assert(short_nonce[4 + i] == nonce[16 + i], "the short nonce ends as the nonce");
    }
}

// The key and the nonce that ChaCha20-Poly1305 gives the AEAD.
static void short_nonce_inputs(const uint8_t *aead_key, const uint8_t *short_nonce) {
    for (int i = 0; i < AEAD_KEY; i++) {
        __CPROVER_assert(aead_key[i] == key[i], "the AEAD runs under the caller's key");
    }
    for (int i = 0; i < AEAD_NONCE; i++) {
        __CPROVER_assert(short_nonce[i] == nonce[i], "the AEAD runs under the caller's nonce");
    }
}

static void aead_inputs(uint32_t aead_cpu, const uint8_t *subkey, const uint8_t *short_nonce,
                        const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t n,
                        const uint8_t *out) {
    __CPROVER_assert(aead_cpu == cpu, "the AEAD runs under the caller's value");
    __CPROVER_assert(__CPROVER_r_ok(aad, aad_len), "the aad is readable");
    __CPROVER_assert(__CPROVER_r_ok(in, n), "the input is readable");
    __CPROVER_assert(__CPROVER_w_ok(out, n), "the output is writable");
    if (is_short) {
        short_nonce_inputs(subkey, short_nonce);
    } else {
        long_nonce_inputs(subkey, short_nonce);
    }
    aeads++;
}

void aead_seal_cpu(uint32_t aead_cpu, const uint8_t subkey[AEAD_KEY],
                   const uint8_t short_nonce[AEAD_NONCE], const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t n, uint8_t *ct, uint8_t tag[AEAD_TAG]) {
    aead_inputs(aead_cpu, subkey, short_nonce, aad, aad_len, pt, n, ct);
    fill_nondet(ct, n);
    fill_nondet(tag, AEAD_TAG);
}

int aead_open_cpu(uint32_t aead_cpu, const uint8_t subkey[AEAD_KEY],
                  const uint8_t short_nonce[AEAD_NONCE], const uint8_t *aad, size_t aad_len,
                  const uint8_t *ct, size_t n, const uint8_t tag[AEAD_TAG], uint8_t *pt) {
    aead_inputs(aead_cpu, subkey, short_nonce, aad, aad_len, ct, n, pt);
    __CPROVER_assert(__CPROVER_r_ok(tag, AEAD_TAG), "the tag is readable");
    fill_nondet(pt, n);
    aead_opens = nondet_u8() & 1;
    return aead_opens;
}

static int seal(const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t n, uint8_t *out,
                uint8_t *tag) {
    return is_short ? ch_chacha20_poly1305_seal(cpu, key, nonce, aad, aad_len, in, n, out, tag)
                    : ch_xchacha20_poly1305_seal(cpu, key, nonce, aad, aad_len, in, n, out, tag);
}

static int open(const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t n, const uint8_t *tag,
                uint8_t *out) {
    return is_short ? ch_chacha20_poly1305_open(cpu, key, nonce, aad, aad_len, in, n, tag, out)
                    : ch_xchacha20_poly1305_open(cpu, key, nonce, aad, aad_len, in, n, tag, out);
}

int main(void) {
    uint8_t aad[INPUT_MAX];
    uint8_t in[INPUT_MAX];
    uint8_t out[INPUT_MAX];
    uint8_t tag[CH_XCHACHA20_TAG_LEN];
    cpu = nondet_u32();
    fill_nondet(key, sizeof key);
    fill_nondet(nonce, sizeof nonce);
    fill_nondet(aad, sizeof aad);
    fill_nondet(in, sizeof in);
    fill_nondet(out, sizeof out);
    fill_nondet(tag, sizeof tag);
    size_t aad_len = nondet_size_t();
    size_t n = nondet_size_t();
    __CPROVER_assume(aad_len <= INPUT_MAX);
    // Any length the calls refuse, and any the harness's buffers hold.
    __CPROVER_assume(n <= INPUT_MAX || (uint64_t)n > CH_XCHACHA20_LEN_MAX);
    int taken = cpu_value_ok(cpu) && (uint64_t)n <= CH_XCHACHA20_LEN_MAX;
    const uint8_t *aad_or_null = aad_len == 0 && (nondet_u8() & 1) ? NULL : aad;
    int empty_null = n == 0 && (nondet_u8() & 1);
    const uint8_t *in_or_null = empty_null ? NULL : in;
    uint8_t *out_or_null = empty_null ? NULL : out;
    int seals = nondet_u8() & 1;
    is_short = nondet_u8() & 1;
    int rc = seals ? seal(aad_or_null, aad_len, in_or_null, n, out_or_null, tag)
                   : open(aad_or_null, aad_len, in_or_null, n, tag, out_or_null);
    __CPROVER_assert((rc == CH_EINVAL) == !taken, "a refusal is the value's or the length's");
    __CPROVER_assert(aeads == taken, "a refusal runs no AEAD");
    __CPROVER_assert(blocks == (taken && !is_short), "the long nonce alone takes a block");
    if (taken && seals) {
        __CPROVER_assert(rc == CH_OK, "a seal the call takes is made");
    }
    if (taken && !seals) {
        __CPROVER_assert(rc == (aead_opens ? CH_OK : CH_EAUTH), "the open's answer is the AEAD's");
        size_t i = nondet_size_t();
        __CPROVER_assume(i < INPUT_MAX && i < n);
        __CPROVER_assert(aead_opens || out[i] == 0, "a refused open leaves zeros");
    }
    return 0;
}
