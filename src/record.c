#include "record.h"

#include <string.h>

#include "ct.h"
#include "hkdf.h"
#include "suite.h"
#include "widemul.h"
#ifdef CH_SUITE_AES_GCM
#include "aes_traffic_key.h"
#include "gcm.h"

// The three suites take the same 12-byte IV and write the same 16-byte
// tag, so only the key length and the hash vary: suite_key_len and
// suite_hash_len (suite.h).
_Static_assert(SUITE_KEY_MAX == AEAD_KEY, "rec_dir.key holds the longest suite key");

// Seals and opens one AES-GCM record body in place, the two AES arms of
// seal_body and open_body below. The round keys live on this frame and
// are wiped before it returns. In a host object k points at d's stored
// powers of the hash subkey, which the AEAD reads from d, so this frame
// holds no power.
static void seal_aes_gcm(const rec_dir *d, const uint8_t nonce[AEAD_NONCE],
                         const uint8_t hdr[REC_HDR], uint8_t *body, size_t len) {
    aes_traffic_key k;
    aes_traffic_gcm_key_of(&k, d->cpu, d);
    gcm_traffic_seal(&k, nonce, hdr, REC_HDR, body, len, body, body + len);
    ct_wipe(&k, sizeof k);
}

static int open_aes_gcm(const rec_dir *d, const uint8_t nonce[AEAD_NONCE], const uint8_t *rec,
                        size_t len, uint8_t *pt) {
    aes_traffic_key k;
    aes_traffic_gcm_key_of(&k, d->cpu, d);
    int ok = gcm_traffic_open(&k, nonce, rec, REC_HDR, rec + REC_HDR, len, rec + REC_HDR + len, pt);
    ct_wipe(&k, sizeof k);
    return ok;
}
#endif

// The AEAD of one record: len bytes of TLSInnerPlaintext at body sealed
// in place with the tag after them, under whichever AEAD d runs, with
// the record header as the associated data (RFC 9846 §5.2).
static void seal_body(const rec_dir *d, const uint8_t nonce[AEAD_NONCE], const uint8_t hdr[REC_HDR],
                      uint8_t *body, size_t len) {
#ifdef CH_SUITE_AES_GCM
    if (suite_runs_aes_gcm(d->suite)) {
        seal_aes_gcm(d, nonce, hdr, body, len);
        return;
    }
#endif
    AEAD_SEAL_CPU(d->cpu, d->key, nonce, hdr, REC_HDR, body, len, body, body + len);
}

// The other direction: the record at rec holds a header, len bytes of
// ciphertext and the tag, and pt gets the plaintext. Returns 1 when the
// tag matched and 0 when it did not, with no plaintext at pt: AES-GCM
// wipes the len bytes it wrote while it hashed (gcm.h), and
// ChaCha20-Poly1305 writes none (aead.h).
static int open_body(const rec_dir *d, const uint8_t nonce[AEAD_NONCE], const uint8_t *rec,
                     size_t len, uint8_t *pt) {
#ifdef CH_SUITE_AES_GCM
    if (suite_runs_aes_gcm(d->suite)) {
        return open_aes_gcm(d, nonce, rec, len, pt);
    }
#endif
    return AEAD_OPEN_CPU(d->cpu, d->key, nonce, rec, REC_HDR, rec + REC_HDR, len,
                         rec + REC_HDR + len, pt);
}

#ifdef CH_SUITE_AES_GCM

void rec_dir_init_suite(rec_dir *d, const uint8_t *secret, uint16_t suite) {
    // The whole array is written before the shorter derive, so an AES-128
    // key leaves no bytes of the previous key behind it.
    ct_wipe(d->key, sizeof d->key);
    d->suite = suite;
    size_t hash_len = suite_hash_len(suite);
    HKDF_EXPAND_LABEL_CPU(d->cpu, hash_len, secret, "key", NULL, 0, d->key, suite_key_len(suite));
    HKDF_EXPAND_LABEL_CPU(d->cpu, hash_len, secret, "iv", NULL, 0, d->iv, AEAD_NONCE);
    d->seq = 0;
#ifdef CH_AES_STORED_SCHEDULE
    // The schedule of the key just derived and the powers of its hash
    // subkey, or zero under ChaCha20, so neither of the previous key
    // stays behind (suite.h).
    ct_wipe(d->schedule, sizeof d->schedule);
    ct_wipe(d->ghash_powers, sizeof d->ghash_powers);
    d->stored = 0;
    if (suite_runs_aes_gcm(suite)) {
        d->stored = (uint8_t)gcm_traffic_key_store(d->schedule, d->ghash_powers, d->cpu, d->key,
                                                   suite_key_len(suite));
    }
#endif
}
#endif

void rec_dir_init(rec_dir *d, const uint8_t secret[SHA256_LEN]) {
#ifdef CH_SUITE_AES_GCM
    rec_dir_init_suite(d, secret, SUITE_CHACHA20_POLY1305_SHA256);
#else
    HKDF_EXPAND_LABEL_CPU(d->cpu, SHA256_LEN, secret, "key", NULL, 0, d->key, AEAD_KEY);
    HKDF_EXPAND_LABEL_CPU(d->cpu, SHA256_LEN, secret, "iv", NULL, 0, d->iv, AEAD_NONCE);
    d->seq = 0;
#endif
}

void rec_dir_update(uint8_t *secret, rec_dir *d) {
#ifdef CH_SUITE_AES_GCM
    size_t hash_len = suite_hash_len(d->suite);
#else
    size_t hash_len = SHA256_LEN;
#endif
    uint8_t next[HKDF_HASH_MAX];
    HKDF_EXPAND_LABEL_CPU(d->cpu, hash_len, secret, "traffic upd", NULL, 0, next, hash_len);
    for (size_t i = 0; i < hash_len; i++) {
        secret[i] = next[i];
    }
    ct_wipe(next, sizeof next);
    // KeyUpdate changes the key and never the AEAD. rec_dir_init here
    // would move an AES-GCM direction to ChaCha20 at its first KeyUpdate.
    REC_DIR_INIT_SUITE(d, secret, d->suite);
}

// Per-record nonce: IV XOR the sequence number in the low 8 bytes.
//
// The function is never inlined (docs/decisions.md 292). Inlined, its bytes
// are values of rec_seal and of rec_open. clang 21.1 for x86-64 then kept
// three of them in registers that a callee saves, and the AEAD's entry
// stored those registers in its own frame, which no wipe names. Out of
// line, the function restores each such register before it returns. So
// rec_seal and rec_open hold the nonce in their array alone, which they
// wipe.
//
// d is restrict: the nonce is the caller's own array, so a store to it
// changes nothing that d names. Without the qualifier an out-of-line body
// copies the IV a byte at a time and reads the sequence number again for
// each byte, because the compiler cannot tell that.
static __attribute__((noinline)) void nonce_of(const rec_dir *restrict d,
                                               uint8_t nonce[AEAD_NONCE]) {
    for (size_t i = 0; i < AEAD_NONCE; i++) {
        nonce[i] = d->iv[i];
    }
    for (size_t i = 0; i < 8; i++) {
        nonce[AEAD_NONCE - 1 - i] ^= (uint8_t)(d->seq >> (8 * i));
    }
}

int rec_seal(rec_dir *d, uint8_t type, const uint8_t *pt, size_t n, uint8_t *out, size_t cap,
             size_t *out_len) {
    if (d->seq == UINT64_MAX) {
        return -1; // RFC 9846 §5.3: stop before the next increment could wrap
    }
#ifdef CH_SUITE_AES_GCM
    // RFC 9846 §5.5: an AES-GCM key seals no record at or past its ceiling
    // (record.h). ch_write sends the KeyUpdate before it, so this refusal
    // is the rule itself, for any path that would seal past it.
    if (suite_runs_aes_gcm(d->suite) && d->seq >= REC_AES_GCM_RECORDS_MAX) {
        return -1;
    }
#endif
    size_t body = n + 1 + AEAD_TAG; // inner type byte + tag
    if (body > 0x4000 + 256 || REC_HDR + body > cap) {
        return -1;
    }
    out[0] = REC_APPDATA; // outer type is always application_data
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (uint8_t)(body >> 8);
    out[4] = (uint8_t)body;

    // Build TLSInnerPlaintext in place: content || type, no padding.
    // memmove, because pt may overlap inner (record.h). ch_write_parts
    // copies the content to inner itself, and then there is nothing to move.
    uint8_t *inner = out + REC_HDR;
    if (pt != inner) {
        memmove(inner, pt, n);
    }
    inner[n] = type;

    uint8_t nonce[AEAD_NONCE];
    nonce_of(d, nonce);
    seal_body(d, nonce, out, inner, n + 1);
    // The nonce is the IV XOR the sequence number, and the sequence number
    // is public, so the nonce gives the IV back. Each call wipes its copy
    // (docs/decisions.md 288).
    ct_wipe(nonce, sizeof nonce);
    d->seq++;
    *out_len = REC_HDR + body;
    return 0;
}

int rec_open(rec_dir *d, const uint8_t *rec, size_t n, uint8_t *pt, size_t cap, size_t *pt_len,
             uint8_t *type) {
    if (d->seq == UINT64_MAX) {
        return -1; // RFC 9846 §5.3: stop before the next increment could wrap
    }
    if (n < REC_HDR + 1 + AEAD_TAG) {
        return -1;
    }
    size_t body = ((size_t)rec[3] << 8) | rec[4];
    if (rec[0] != REC_APPDATA || body != n - REC_HDR || body > 0x4000 + 256) {
        return -1;
    }
    size_t inner_len = body - AEAD_TAG;
    // RFC 9846 §5.4: TLSInnerPlaintext (content + type + padding) tops out
    // at 2^14 + 1 even when our buffer could hold more.
    if (inner_len > 0x4001 || inner_len > cap) {
        return -1;
    }
    uint8_t nonce[AEAD_NONCE];
    nonce_of(d, nonce);
    int opened = open_body(d, nonce, rec, inner_len, pt);
    ct_wipe(nonce, sizeof nonce);
    if (!opened) {
        return -1;
    }
    d->seq++;
    // Strip zero padding to expose the inner content type; an all-zero
    // inner plaintext is malformed.
    while (inner_len > 0 && pt[inner_len - 1] == 0) {
        inner_len--;
    }
    if (inner_len == 0) {
        return -1;
    }
    *type = pt[inner_len - 1];
    *pt_len = inner_len - 1;
    return 0;
}
