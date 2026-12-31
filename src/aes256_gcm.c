// aes256_gcm.h's calls (docs/decisions.md 371). aes256_gcm.h states each
// contract. gcm.c takes a 96-bit IV alone, on every one of its paths. This
// file holds the other arm of SP 800-38D section 7.1, step 2, for an IV of
// 256 bits, over the AES and GHASH instructions a session's AES-GCM runs.
// It runs one block at a time: its callers seal values of a file, and no
// record. Outside a CH_AES256_GCM build it holds nothing, and
// aes256_gcm.h's includes keep the unit from being empty.
//
// The key is secret, so it takes the type of a traffic key, which the AES
// instructions alone run (INV-26). Every local computed from it is wiped.
#include "aes256_gcm.h"

#ifdef CH_AES256_GCM

#include <string.h>

#include "aes_traffic_key.h"
#include "cpu.h"
#include "ct.h"
#include "ghash_hw.h"

_Static_assert(CH_AES256_GCM_KEY_LEN == AES_256_KEY, "aes256_gcm.h states AES-256's key length");
_Static_assert(CH_AES256_GCM_TAG_LEN == GCM_TAG, "aes256_gcm.h states GCM's tag length");

// What one call computes from the key and the nonce.
typedef struct {
    aes_traffic_key key;
    uint8_t subkey[AES_BLOCK];        // H, the hash subkey
    uint8_t first_counter[AES_BLOCK]; // J0, the first counter block
} gcm_state;

// Writes len in bits as 64 bits, the most significant byte first.
static void write_bits(uint8_t out[8], size_t len) {
    uint64_t bits = (uint64_t)len * 8U;
    for (size_t i = 0; i < 8; i++) {
        out[i] = (uint8_t)(bits >> (8 * (7 - i)));
    }
}

// GHASH over n bytes, the last block padded with zeros (section 7.1, step
// 4). gcm_hash_data_hw gets whole blocks alone, because clang leaves the
// hash so far in dead stack when that function pads a partial block
// (docs/decisions.md 371).
static void hash_padded(const gcm_state *s, const uint8_t *data, size_t n, uint8_t acc[AES_BLOCK]) {
    size_t rest = n % AES_BLOCK;
    gcm_hash_data_hw(acc, s->subkey, NULL, data, n - rest);
    if (rest != 0) {
        uint8_t last[AES_BLOCK] = {0};
        memcpy(last, data + (n - rest), rest);
        gcm_hash_data_hw(acc, s->subkey, NULL, last, sizeof last);
    }
}

// SP 800-38D section 7.1, step 5: GHASH over the aad, the data and the
// block of their two lengths.
static void hash(const gcm_state *s, const uint8_t *aad, size_t aad_len, const uint8_t *data,
                 size_t n, uint8_t out[AES_BLOCK]) {
    uint8_t lengths[AES_BLOCK];
    write_bits(lengths, aad_len);
    write_bits(lengths + 8, n);
    memset(out, 0, AES_BLOCK);
    hash_padded(s, aad, aad_len, out);
    hash_padded(s, data, n, out);
    gcm_hash_data_hw(out, s->subkey, NULL, lengths, sizeof lengths);
}

// Steps 1 and 2. For an IV that is not 96 bits, J0 is GHASH over the IV
// padded to a block, 64 zero bits and the IV's length in 64 bits. The
// nonce is two whole blocks, so that is the GHASH of an empty aad and the
// nonce as the data.
static void start(gcm_state *s, uint32_t cpu, const uint8_t key[CH_AES256_GCM_KEY_LEN],
                  const uint8_t nonce[CH_AES256_GCM_NONCE_LEN]) {
    static const uint8_t zeros[AES_BLOCK] = {0};
    aes_traffic_key_init_cpu(&s->key, cpu, key, CH_AES256_GCM_KEY_LEN);
    aes_encrypt_schedule(&s->key.key, zeros, s->subkey);
    hash(s, NULL, 0, nonce, CH_AES256_GCM_NONCE_LEN, s->first_counter);
}

// inc32 (section 6.2): the last 32 bits increase by one, modulo 2^32. J0
// is a hash here, so they may start at any value and wrap.
static void increment(uint8_t counter[AES_BLOCK]) {
    unsigned carry = 1;
    for (size_t i = AES_BLOCK; i > AES_BLOCK - 4; i--) {
        carry += counter[i - 1];
        counter[i - 1] = (uint8_t)carry;
        carry >>= 8;
    }
}

// Step 3, GCTR (section 6.5) from the block after J0. in may be out.
static void counter_mode(const gcm_state *s, const uint8_t *in, size_t n, uint8_t *out) {
    uint8_t counter[AES_BLOCK];
    uint8_t keystream[AES_BLOCK];
    memcpy(counter, s->first_counter, AES_BLOCK);
    for (size_t at = 0; at < n; at++) {
        if (at % AES_BLOCK == 0) {
            increment(counter);
            aes_encrypt_schedule(&s->key.key, counter, keystream);
        }
        out[at] = (uint8_t)(in[at] ^ keystream[at % AES_BLOCK]);
    }
    ct_wipe(counter, sizeof counter);
    ct_wipe(keystream, sizeof keystream);
}

// Steps 5 and 6: the tag is the GHASH under the forward cipher of J0.
static void compute_tag(const gcm_state *s, const uint8_t *aad, size_t aad_len,
                        const uint8_t *ciphertext, size_t n, uint8_t tag[GCM_TAG]) {
    uint8_t hashed[AES_BLOCK];
    uint8_t mask[AES_BLOCK];
    hash(s, aad, aad_len, ciphertext, n, hashed);
    aes_encrypt_schedule(&s->key.key, s->first_counter, mask);
    for (size_t i = 0; i < GCM_TAG; i++) {
        tag[i] = (uint8_t)(hashed[i] ^ mask[i]);
    }
    ct_wipe(hashed, sizeof hashed);
    ct_wipe(mask, sizeof mask);
}

static int request_ok(uint32_t cpu, size_t aad_len, size_t n) {
    return cpu_value_ok(cpu) && (cpu & CH_CPU_CONSTANT_TIME_AES) != 0 &&
           (uint64_t)aad_len <= CH_AES256_GCM_LEN_MAX && (uint64_t)n <= CH_AES256_GCM_LEN_MAX;
}

int ch_aes256_gcm_seal(uint32_t cpu, const uint8_t key[CH_AES256_GCM_KEY_LEN],
                       const uint8_t nonce[CH_AES256_GCM_NONCE_LEN], const uint8_t *aad,
                       size_t aad_len, const uint8_t *plaintext, size_t n, uint8_t *ciphertext,
                       uint8_t tag[CH_AES256_GCM_TAG_LEN]) {
    if (!request_ok(cpu, aad_len, n)) {
        return CH_EINVAL;
    }
    gcm_state s;
    start(&s, cpu, key, nonce);
    counter_mode(&s, plaintext, n, ciphertext);
    compute_tag(&s, aad, aad_len, ciphertext, n, tag);
    ct_wipe(&s, sizeof s);
    return CH_OK;
}

int ch_aes256_gcm_open(uint32_t cpu, const uint8_t key[CH_AES256_GCM_KEY_LEN],
                       const uint8_t nonce[CH_AES256_GCM_NONCE_LEN], const uint8_t *aad,
                       size_t aad_len, const uint8_t *ciphertext, size_t n,
                       const uint8_t tag[CH_AES256_GCM_TAG_LEN], uint8_t *plaintext) {
    if (!request_ok(cpu, aad_len, n)) {
        return CH_EINVAL;
    }
    gcm_state s;
    uint8_t want[GCM_TAG];
    start(&s, cpu, key, nonce);
    compute_tag(&s, aad, aad_len, ciphertext, n, want);
    // The answer goes to the caller, so the branch on it is public.
    int rc = CH_EAUTH;
    if (ct_memeq_public(want, tag, GCM_TAG)) {
        counter_mode(&s, ciphertext, n, plaintext);
        rc = CH_OK;
    } else {
        ct_wipe(plaintext, n);
    }
    ct_wipe(want, sizeof want);
    ct_wipe(&s, sizeof s);
    return rc;
}

#endif
