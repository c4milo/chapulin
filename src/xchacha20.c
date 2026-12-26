// xchacha20.h's calls (docs/decisions.md 362). xchacha20.h states each
// contract. This file derives the subkey and the short nonce of
// draft-irtf-cfrg-xchacha-03 section 2.3 and hands them to aead.c, the
// ChaCha20-Poly1305 a session seals its records with. The two calls with a
// short nonce hand the caller's key and nonce over as they are. Outside a
// CH_XCHACHA20 build it holds nothing, and xchacha20.h's includes keep the
// unit from being empty.
#include "xchacha20.h"

#ifdef CH_XCHACHA20

#include "aead.h"
#include "chacha20.h"
#include "cpu.h"
#include "ct.h"

_Static_assert(CH_XCHACHA20_KEY_LEN == AEAD_KEY, "xchacha20.h states the AEAD's key length");
_Static_assert(CH_XCHACHA20_TAG_LEN == AEAD_TAG, "xchacha20.h states the AEAD's tag length");
_Static_assert(CH_CHACHA20_KEY_LEN == AEAD_KEY, "xchacha20.h states the AEAD's key length");
_Static_assert(CH_CHACHA20_NONCE_LEN == AEAD_NONCE, "xchacha20.h states the AEAD's nonce length");
_Static_assert(CH_CHACHA20_TAG_LEN == AEAD_TAG, "xchacha20.h states the AEAD's tag length");

// The bytes of the nonce HChaCha20 reads. The rest go in the short nonce.
#define HCHACHA20_NONCE_LEN 16

// "expand 32-byte k", the first four words of ChaCha20's state (RFC 8439
// section 2.3).
static const uint8_t SIGMA[16] = {'e', 'x', 'p', 'a', 'n', 'd', ' ', '3',
                                  '2', '-', 'b', 'y', 't', 'e', ' ', 'k'};

static uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// Writes the four little-endian words at sums less the four at addends,
// modulo 2^32.
static void subtract_words(uint8_t out[16], const uint8_t sums[16], const uint8_t addends[16]) {
    for (size_t i = 0; i < 16; i += 4) {
        uint32_t word = load32(sums + i) - load32(addends + i);
        out[i] = (uint8_t)word;
        out[i + 1] = (uint8_t)(word >> 8);
        out[i + 2] = (uint8_t)(word >> 16);
        out[i + 3] = (uint8_t)(word >> 24);
    }
}

// HChaCha20 (draft-irtf-cfrg-xchacha-03 section 2.2): words 0 to 3 and 12
// to 15 of ChaCha20's state after its 20 rounds. chacha20_block gives
// those words with the starting state added, and the starting words 0 to
// 3 and 12 to 15 are the constants and the nonce, which are public. So
// the subkey is the block's words less these, and this file holds no
// round of its own. The block holds the subkey and the key's words masked
// by the rounds, so it is wiped.
static void hchacha20(const uint8_t key[CH_XCHACHA20_KEY_LEN],
                      const uint8_t nonce[HCHACHA20_NONCE_LEN],
                      uint8_t subkey[CH_XCHACHA20_KEY_LEN]) {
    uint8_t block[CHACHA20_BLOCK];
    chacha20_block(key, nonce + 4, load32(nonce), block);
    subtract_words(subkey, block, SIGMA);
    subtract_words(subkey + 16, block + 48, nonce);
    ct_wipe(block, sizeof block);
}

// The nonce aead.c takes (section 2.3): four zero bytes, then the last
// eight bytes of the caller's.
static void short_nonce(const uint8_t nonce[CH_XCHACHA20_NONCE_LEN], uint8_t out[AEAD_NONCE]) {
    for (size_t i = 0; i < 4; i++) {
        out[i] = 0;
    }
    for (size_t i = 0; i < 8; i++) {
        out[4 + i] = nonce[HCHACHA20_NONCE_LEN + i];
    }
}

// What an empty range points at: xchacha20.h permits NULL there, and
// aead.c's paths take a valid pointer (C11 7.24.1).
static const uint8_t *bytes_or(const uint8_t *p, size_t n, const uint8_t *nothing) {
    return n != 0 ? p : nothing;
}

static int request_ok(uint32_t cpu, size_t n) {
    return cpu_value_ok(cpu) && (uint64_t)n <= CH_XCHACHA20_LEN_MAX;
}

// The seal of both AEADs once the key and the short nonce are known.
static void seal_short(uint32_t cpu, const uint8_t key[AEAD_KEY], const uint8_t nonce[AEAD_NONCE],
                       const uint8_t *aad, size_t aad_len, const uint8_t *plaintext, size_t n,
                       uint8_t *ciphertext, uint8_t tag[AEAD_TAG]) {
    uint8_t nothing[1] = {0};
    aead_seal_cpu(cpu, key, nonce, bytes_or(aad, aad_len, nothing), aad_len,
                  bytes_or(plaintext, n, nothing), n, n != 0 ? ciphertext : nothing, tag);
}

// The open of both AEADs: CH_OK or CH_EAUTH.
static int open_short(uint32_t cpu, const uint8_t key[AEAD_KEY], const uint8_t nonce[AEAD_NONCE],
                      const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext, size_t n,
                      const uint8_t tag[AEAD_TAG], uint8_t *plaintext) {
    uint8_t nothing[1] = {0};
    uint8_t *out = n != 0 ? plaintext : nothing;
    int opened = aead_open_cpu(cpu, key, nonce, bytes_or(aad, aad_len, nothing), aad_len,
                               bytes_or(ciphertext, n, nothing), n, tag, out);
    if (!opened) {
        // aead_open_cpu's one pass has wiped them, and its two passes wrote
        // nothing. The wipe here makes the caller's bytes the same either
        // way.
        ct_wipe(out, n);
        return CH_EAUTH;
    }
    return CH_OK;
}

int ch_xchacha20_poly1305_seal(uint32_t cpu, const uint8_t key[CH_XCHACHA20_KEY_LEN],
                               const uint8_t nonce[CH_XCHACHA20_NONCE_LEN], const uint8_t *aad,
                               size_t aad_len, const uint8_t *plaintext, size_t n,
                               uint8_t *ciphertext, uint8_t tag[CH_XCHACHA20_TAG_LEN]) {
    if (!request_ok(cpu, n)) {
        return CH_EINVAL;
    }
    uint8_t subkey[AEAD_KEY];
    uint8_t nonce12[AEAD_NONCE];
    hchacha20(key, nonce, subkey);
    short_nonce(nonce, nonce12);
    seal_short(cpu, subkey, nonce12, aad, aad_len, plaintext, n, ciphertext, tag);
    ct_wipe(subkey, sizeof subkey);
    return CH_OK;
}

int ch_xchacha20_poly1305_open(uint32_t cpu, const uint8_t key[CH_XCHACHA20_KEY_LEN],
                               const uint8_t nonce[CH_XCHACHA20_NONCE_LEN], const uint8_t *aad,
                               size_t aad_len, const uint8_t *ciphertext, size_t n,
                               const uint8_t tag[CH_XCHACHA20_TAG_LEN], uint8_t *plaintext) {
    if (!request_ok(cpu, n)) {
        return CH_EINVAL;
    }
    uint8_t subkey[AEAD_KEY];
    uint8_t nonce12[AEAD_NONCE];
    hchacha20(key, nonce, subkey);
    short_nonce(nonce, nonce12);
    int rc = open_short(cpu, subkey, nonce12, aad, aad_len, ciphertext, n, tag, plaintext);
    ct_wipe(subkey, sizeof subkey);
    return rc;
}

int ch_chacha20_poly1305_seal(uint32_t cpu, const uint8_t key[CH_CHACHA20_KEY_LEN],
                              const uint8_t nonce[CH_CHACHA20_NONCE_LEN], const uint8_t *aad,
                              size_t aad_len, const uint8_t *plaintext, size_t n,
                              uint8_t *ciphertext, uint8_t tag[CH_CHACHA20_TAG_LEN]) {
    if (!request_ok(cpu, n)) {
        return CH_EINVAL;
    }
    seal_short(cpu, key, nonce, aad, aad_len, plaintext, n, ciphertext, tag);
    return CH_OK;
}

int ch_chacha20_poly1305_open(uint32_t cpu, const uint8_t key[CH_CHACHA20_KEY_LEN],
                              const uint8_t nonce[CH_CHACHA20_NONCE_LEN], const uint8_t *aad,
                              size_t aad_len, const uint8_t *ciphertext, size_t n,
                              const uint8_t tag[CH_CHACHA20_TAG_LEN], uint8_t *plaintext) {
    if (!request_ok(cpu, n)) {
        return CH_EINVAL;
    }
    return open_short(cpu, key, nonce, aad, aad_len, ciphertext, n, tag, plaintext);
}

#endif
