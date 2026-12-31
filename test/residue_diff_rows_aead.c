// The differential residue check's rows for ChaCha20, Poly1305, the AEAD
// and the record layer (test/residue_diff.h, docs/decisions.md 269). A
// host build calls each through the entry that takes a session's
// ch_cfg.cpu, so each value the check runs picks its kernels; a device
// build calls the portable entries under the answer its build states. The
// messages are long enough for every kernel: AEAD_AVX512_MIN and
// AEAD_AVX2_MIN are 2,048 and 1,024 bytes, and the vector Poly1305 runs
// from 512.
//
// An AEAD's ciphertext and tag are public, and the rows write them to
// residue_output, so a copy of them in dead stack is not residue. An open
// takes a ciphertext sealed under its own key, so each run's ciphertext
// differs: the row seals into residue_output first, and the open reads
// it from there. The AES-GCM suites run through rec_seal and rec_open
// alone, because the body of a traffic key is private to five sources
// (INV-26).
#include <string.h>

#include "aead.h"
#include "aes256_gcm.h"
#include "chacha20.h"
#include "poly1305.h"
#include "record.h"
#include "residue_diff.h"
#include "widemul.h"
#include "widemul_answer.h"
#include "xchacha20.h"

#ifdef CH_CPU_RUNTIME
#include "cpu_cfg.h"
#define RESIDUE_WIDEMUL widemul_of_cpu(residue_cpu)
#else
#define RESIDUE_WIDEMUL WIDEMUL_BUILD_ANSWER
#endif

// What each call may still leave (docs/decisions.md 269). ChaCha20 wipes
// the stack below its entries, a device object's (docs/decisions.md 229)
// and a host object's on each path (docs/decisions.md 274). Poly1305's
// entries in both objects wipe the stack below themselves after each
// path, and aead.c wipes below the one pass (docs/decisions.md 288).
// rec_seal and rec_open wipe their copy of the nonce. So no row of those
// calls holds a mark, and GCM_KNOWN marks the AES-GCM records alone.

// Past AEAD_AVX512_MIN, and not a multiple of a block or of a vector pass.
#define MESSAGE_LEN ((size_t)2100)
// Below AEAD_AVX2_MIN and past POLY1305_AVX2_MIN and POLY1305_IFMA_MIN, 512:
// the two-pass AEAD, whose MAC runs a kernel where the session's
// ch_cfg.cpu picks one.
#define SHORT_LEN ((size_t)1000)
// Under a block: an update that runs no block, so that the final runs one.
#define PARTIAL_LEN ((size_t)7)
#define AAD_LEN ((size_t)13)
#define RECORD_CAP ((size_t)(REC_HDR + MESSAGE_LEN + 1 + AEAD_TAG))

static uint8_t message[MESSAGE_LEN];
static const uint8_t nonce[AEAD_NONCE] = {7, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0, 0, 1};
static poly1305 mac;
static rec_dir direction;

// The public message every row protects: the same in each run.
static void message_fill(void) {
    for (size_t i = 0; i < MESSAGE_LEN; i++) {
        message[i] = (uint8_t)(i * 31 + 3);
    }
}

static void row_chacha20_xor(void) {
    message_fill();
#ifdef CH_CPU_RUNTIME
    chacha20_xor_cpu(residue_cpu, residue_secret, nonce, 1, message, residue_secret_output,
                     MESSAGE_LEN);
#else
    chacha20_xor(residue_secret, nonce, 1, message, residue_secret_output, MESSAGE_LEN);
#endif
}

#ifdef CH_CPU_RUNTIME
// A host object's chacha20_xor, which aead_seal and aead_open call for a
// caller that holds no ch_cfg.cpu: the 128-bit path under every value of
// residue_cpu.
static void row_chacha20_xor_no_cpu(void) {
    message_fill();
    chacha20_xor(residue_secret, nonce, 1, message, residue_secret_output, MESSAGE_LEN);
}
#endif

static void row_chacha20_block(void) {
    chacha20_block(residue_secret, nonce, 0, residue_secret_output);
}

// An update of n bytes under the session's ch_cfg.cpu, which picks its
// path in a host object.
static void poly1305_update_of(size_t n) {
#ifdef CH_CPU_RUNTIME
    widemul_poly1305_update_cpu(residue_cpu, RESIDUE_WIDEMUL, &mac, message, n);
#else
    widemul_poly1305_update(RESIDUE_WIDEMUL, &mac, message, n);
#endif
}

static void row_poly1305(void) {
    message_fill();
    poly1305_init(&mac, residue_secret);
    poly1305_update_of(MESSAGE_LEN);
    widemul_poly1305_final(RESIDUE_WIDEMUL, &mac, residue_output);
}

// The update alone: its own wipe, with no final after it.
static void row_poly1305_update(void) {
    message_fill();
    poly1305_init(&mac, residue_secret);
    poly1305_update_of(MESSAGE_LEN);
}

// The final alone: the update before it runs no block, so it wipes nothing.
static void row_poly1305_final(void) {
    message_fill();
    poly1305_init(&mac, residue_secret);
    poly1305_update_of(PARTIAL_LEN);
    widemul_poly1305_final(RESIDUE_WIDEMUL, &mac, residue_output);
}

#ifdef CH_CPU_RUNTIME
// The update for a caller that holds no ch_cfg.cpu: the native copy's
// update with no kernel, or the decomposed copy's, under the answer
// residue_cpu gives.
static void row_poly1305_no_cpu(void) {
    message_fill();
    poly1305_init(&mac, residue_secret);
    widemul_poly1305_update(RESIDUE_WIDEMUL, &mac, message, MESSAGE_LEN);
    widemul_poly1305_final(RESIDUE_WIDEMUL, &mac, residue_output);
}
#endif

static void aead_seal_of(size_t n) {
    message_fill();
    AEAD_SEAL_CPU(residue_cpu, residue_secret, nonce, message, AAD_LEN, message, n, residue_output,
                  residue_output + n);
}

static void aead_open_of(size_t n) {
    aead_seal_of(n);
    int opened = AEAD_OPEN_CPU(residue_cpu, residue_secret, nonce, message, AAD_LEN, residue_output,
                               n, residue_output + n, residue_secret_output);
    residue_secret_output[n] = (uint8_t)opened;
}

static void row_aead_seal(void) {
    aead_seal_of(MESSAGE_LEN);
}

static void row_aead_open(void) {
    aead_open_of(MESSAGE_LEN);
}

static void row_aead_seal_short(void) {
    aead_seal_of(SHORT_LEN);
}

static void row_aead_open_short(void) {
    aead_open_of(SHORT_LEN);
}

// An open that refuses the tag: the two-pass open returns before it
// decrypts, so ChaCha20's wipe does not run after the MAC.
static void row_aead_open_forged(void) {
    aead_seal_of(MESSAGE_LEN);
    residue_output[MESSAGE_LEN] ^= 1;
    int opened = AEAD_OPEN_CPU(residue_cpu, residue_secret, nonce, message, AAD_LEN, residue_output,
                               MESSAGE_LEN, residue_output + MESSAGE_LEN, residue_secret_output);
    residue_secret_output[MESSAGE_LEN] = (uint8_t)opened;
}

#ifdef CH_CPU_RUNTIME
// aead_seal and aead_open for a caller that holds no ch_cfg.cpu, as
// srv_ticket.c is: the 128-bit keystream and the MAC with no kernel.
static void row_aead_seal_no_cpu(void) {
    message_fill();
    aead_seal(RESIDUE_WIDEMUL, residue_secret, nonce, message, AAD_LEN, message, MESSAGE_LEN,
              residue_output, residue_output + MESSAGE_LEN);
}

static void row_aead_open_no_cpu(void) {
    row_aead_seal_no_cpu();
    int opened = aead_open(RESIDUE_WIDEMUL, residue_secret, nonce, message, AAD_LEN, residue_output,
                           MESSAGE_LEN, residue_output + MESSAGE_LEN, residue_secret_output);
    residue_secret_output[MESSAGE_LEN] = (uint8_t)opened;
}
#endif

// The record rows key a direction from a traffic secret, as a session
// does, under the suite named.
static void direction_init(uint16_t suite) {
    memset(&direction, 0, sizeof direction);
#ifdef CH_CPU_RUNTIME
    direction.cpu = residue_cpu;
#endif
    REC_DIR_INIT_SUITE(&direction, residue_secret, suite);
    (void)suite;
}

// Whether a session under residue_cpu runs suite: one without
// CH_CPU_CONSTANT_TIME_AES selects ChaCha20 alone (aes.h).
static int suite_runs(uint16_t suite) {
#ifdef CH_CPU_RUNTIME
    if (suite != SUITE_CHACHA20_POLY1305_SHA256 && (residue_cpu & CH_CPU_CONSTANT_TIME_AES) == 0) {
        residue_skipped = "a session without CH_CPU_CONSTANT_TIME_AES selects ChaCha20 alone";
        return 0;
    }
#endif
    (void)suite;
    return 1;
}

static void record_seal(uint16_t suite) {
    if (!suite_runs(suite)) {
        return;
    }
    message_fill();
    direction_init(suite);
    size_t sealed = 0;
    int rc = rec_seal(&direction, REC_APPDATA, message, MESSAGE_LEN, residue_output, RECORD_CAP,
                      &sealed);
    residue_secret_output[0] = (uint8_t)rc;
}

// Seals, then opens the record under a direction keyed again, whose
// sequence starts where the seal's did.
static void record_open(uint16_t suite) {
    if (!suite_runs(suite)) {
        return;
    }
    record_seal(suite);
    direction_init(suite);
    size_t opened = 0;
    uint8_t type = 0;
    int rc = rec_open(&direction, residue_output, REC_HDR + MESSAGE_LEN + 1 + AEAD_TAG,
                      residue_secret_output, RESIDUE_OUTPUT_MAX, &opened, &type);
    residue_secret_output[RESIDUE_OUTPUT_MAX - 1] = (uint8_t)rc;
}

static void row_rec_dir_init(void) {
    direction_init(SUITE_CHACHA20_POLY1305_SHA256);
}

static void row_rec_dir_update(void) {
    direction_init(SUITE_CHACHA20_POLY1305_SHA256);
    memcpy(residue_secret_output, residue_secret, SHA256_LEN);
    rec_dir_update(residue_secret_output, &direction);
}

static void row_rec_seal_chacha(void) {
    record_seal(SUITE_CHACHA20_POLY1305_SHA256);
}

static void row_rec_open_chacha(void) {
    record_open(SUITE_CHACHA20_POLY1305_SHA256);
}

#ifdef CH_SUITE_AES_GCM
#define GCM_KNOWN "GHASH's and the counter's lanes in the frames of gcm_vaes.c's loops"

static void row_rec_seal_aes128(void) {
    record_seal(SUITE_AES_128_GCM_SHA256);
}

static void row_rec_open_aes128(void) {
    record_open(SUITE_AES_128_GCM_SHA256);
}

static void row_rec_seal_aes256(void) {
    record_seal(SUITE_AES_256_GCM_SHA384);
}

static void row_rec_open_aes256(void) {
    record_open(SUITE_AES_256_GCM_SHA384);
}
#endif

#ifdef CH_XCHACHA20
// xchacha20.h's calls, whose subkey is a secret of their own
// (docs/decisions.md 362). The ciphertext and the tag are public.
static const uint8_t long_nonce[CH_XCHACHA20_NONCE_LEN] = {9, 8, 7, 6, 5, 4, 3, 2, 1};

static int xchacha20_seal_of(void) {
    message_fill();
    return ch_xchacha20_poly1305_seal(residue_cpu, residue_secret, long_nonce, message, AAD_LEN,
                                      message, SHORT_LEN, residue_output,
                                      residue_output + SHORT_LEN);
}

static void row_xchacha20_seal(void) {
    residue_secret_output[0] = (uint8_t)xchacha20_seal_of();
}

static void row_xchacha20_open(void) {
    residue_secret_output[SHORT_LEN] = (uint8_t)xchacha20_seal_of();
    residue_secret_output[SHORT_LEN + 1] = (uint8_t)ch_xchacha20_poly1305_open(
        residue_cpu, residue_secret, long_nonce, message, AAD_LEN, residue_output, SHORT_LEN,
        residue_output + SHORT_LEN, residue_secret_output);
}

// The two calls with a short nonce run under the caller's key itself.
static int chacha20_poly1305_seal_of(void) {
    message_fill();
    return ch_chacha20_poly1305_seal(residue_cpu, residue_secret, long_nonce, message, AAD_LEN,
                                     message, SHORT_LEN, residue_output,
                                     residue_output + SHORT_LEN);
}

static void row_chacha20_poly1305_seal(void) {
    residue_secret_output[0] = (uint8_t)chacha20_poly1305_seal_of();
}

static void row_chacha20_poly1305_open(void) {
    residue_secret_output[SHORT_LEN] = (uint8_t)chacha20_poly1305_seal_of();
    residue_secret_output[SHORT_LEN + 1] = (uint8_t)ch_chacha20_poly1305_open(
        residue_cpu, residue_secret, long_nonce, message, AAD_LEN, residue_output, SHORT_LEN,
        residue_output + SHORT_LEN, residue_secret_output);
}
#endif

#ifdef CH_AES256_GCM
// aes256_gcm.h's calls (docs/decisions.md 371), which run with
// CH_CPU_CONSTANT_TIME_AES alone. Every other value is refused, and the
// row then holds a refusal to leaving nothing.
static const uint8_t gcm_nonce[CH_AES256_GCM_NONCE_LEN] = {9, 8, 7, 6, 5, 4, 3, 2, 1};

static int aes256_gcm_seal_of(void) {
    message_fill();
    return ch_aes256_gcm_seal(residue_cpu, residue_secret, gcm_nonce, message, AAD_LEN, message,
                              SHORT_LEN, residue_output, residue_output + SHORT_LEN);
}

static void row_aes256_gcm_seal(void) {
    residue_secret_output[0] = (uint8_t)aes256_gcm_seal_of();
}

static void row_aes256_gcm_open(void) {
    residue_secret_output[SHORT_LEN] = (uint8_t)aes256_gcm_seal_of();
    residue_secret_output[SHORT_LEN + 1] = (uint8_t)ch_aes256_gcm_open(
        residue_cpu, residue_secret, gcm_nonce, message, AAD_LEN, residue_output, SHORT_LEN,
        residue_output + SHORT_LEN, residue_secret_output);
}
#endif

#define ROW(name, what, call, output_len, known) {name, what, call, output_len, known, 0}
#define RECORD_LEN (REC_HDR + MESSAGE_LEN + 1 + AEAD_TAG)

const residue_row residue_rows_aead[] = {
    ROW("chacha20_xor", "2,100 bytes", row_chacha20_xor, 0, NULL),
#ifdef CH_CPU_RUNTIME
    ROW("chacha20_xor", "2,100 bytes, no ch_cfg.cpu", row_chacha20_xor_no_cpu, 0, NULL),
#endif
    ROW("chacha20_block", "one block", row_chacha20_block, 0, NULL),
    ROW("poly1305_update", "2,100 bytes, then the tag", row_poly1305, POLY1305_TAG, NULL),
    ROW("poly1305_update", "2,100 bytes", row_poly1305_update, 0, NULL),
    ROW("poly1305_final", "7 bytes, then the tag", row_poly1305_final, POLY1305_TAG, NULL),
#ifdef CH_CPU_RUNTIME
    ROW("poly1305_update", "2,100 bytes, no ch_cfg.cpu", row_poly1305_no_cpu, POLY1305_TAG, NULL),
#endif
    ROW("aead_seal", "2,100 bytes", row_aead_seal, MESSAGE_LEN + AEAD_TAG, NULL),
    ROW("aead_open", "2,100 bytes it sealed", row_aead_open, MESSAGE_LEN + AEAD_TAG, NULL),
    ROW("aead_seal", "1,000 bytes", row_aead_seal_short, SHORT_LEN + AEAD_TAG, NULL),
    ROW("aead_open", "1,000 bytes it sealed", row_aead_open_short, SHORT_LEN + AEAD_TAG, NULL),
    ROW("aead_open", "2,100 bytes, a forged tag", row_aead_open_forged, MESSAGE_LEN + AEAD_TAG,
        NULL),
#ifdef CH_CPU_RUNTIME
    ROW("aead_seal", "2,100 bytes, no ch_cfg.cpu", row_aead_seal_no_cpu, MESSAGE_LEN + AEAD_TAG,
        NULL),
    ROW("aead_open", "2,100 bytes, no ch_cfg.cpu", row_aead_open_no_cpu, MESSAGE_LEN + AEAD_TAG,
        NULL),
#endif
#ifdef CH_XCHACHA20
    ROW("ch_xchacha20_poly1305_seal", "1,000 bytes", row_xchacha20_seal, SHORT_LEN + AEAD_TAG,
        NULL),
    ROW("ch_xchacha20_poly1305_open", "1,000 bytes it sealed", row_xchacha20_open,
        SHORT_LEN + AEAD_TAG, NULL),
    ROW("ch_chacha20_poly1305_seal", "1,000 bytes", row_chacha20_poly1305_seal,
        SHORT_LEN + AEAD_TAG, NULL),
    ROW("ch_chacha20_poly1305_open", "1,000 bytes it sealed", row_chacha20_poly1305_open,
        SHORT_LEN + AEAD_TAG, NULL),
#endif
#ifdef CH_AES256_GCM
    ROW("ch_aes256_gcm_seal", "1,000 bytes", row_aes256_gcm_seal, SHORT_LEN + AEAD_TAG, NULL),
    ROW("ch_aes256_gcm_open", "1,000 bytes it sealed", row_aes256_gcm_open, SHORT_LEN + AEAD_TAG,
        NULL),
#endif
    ROW("rec_dir_init", "TLS_CHACHA20_POLY1305_SHA256", row_rec_dir_init, 0, NULL),
    ROW("rec_dir_update", "a KeyUpdate", row_rec_dir_update, 0, NULL),
    ROW("rec_seal", "TLS_CHACHA20_POLY1305_SHA256", row_rec_seal_chacha, RECORD_LEN, NULL),
    ROW("rec_open", "TLS_CHACHA20_POLY1305_SHA256", row_rec_open_chacha, RECORD_LEN, NULL),
#ifdef CH_SUITE_AES_GCM
    ROW("rec_seal", "TLS_AES_128_GCM_SHA256", row_rec_seal_aes128, RECORD_LEN, GCM_KNOWN),
    ROW("rec_open", "TLS_AES_128_GCM_SHA256", row_rec_open_aes128, RECORD_LEN, GCM_KNOWN),
    ROW("rec_seal", "TLS_AES_256_GCM_SHA384", row_rec_seal_aes256, RECORD_LEN, GCM_KNOWN),
    ROW("rec_open", "TLS_AES_256_GCM_SHA384", row_rec_open_aes256, RECORD_LEN, GCM_KNOWN),
#endif
};
const size_t residue_rows_aead_count = sizeof residue_rows_aead / sizeof residue_rows_aead[0];
