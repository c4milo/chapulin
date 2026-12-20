// The differential residue check's rows for the hashes, HMAC, HKDF and the
// key schedule (test/residue_diff.h, docs/decisions.md 269). A host build
// calls each through the entry that takes a session's ch_cfg.cpu, under
// the value the check runs; a device build calls the portable entry. Each
// output these calls write is a secret, but a Finished MAC's, so a copy of
// an output in dead stack is residue too.
#include <string.h>

#include "hkdf.h"
#include "keysched.h"
#include "residue_diff.h"
#include "sha256.h"
#include "sha3.h"
#include "sha512.h"

#ifdef CH_SCRAM
#include "pbkdf2.h"
#include "scram.h"
#endif

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
#include "keccak_avx2.h"
#elif defined(CH_CPU_RUNTIME) && defined(__aarch64__)
#include "keccak_neon.h"
#endif

#ifdef CH_CPU_RUNTIME
#define CPU_CALL(f, ...) f##_cpu(residue_cpu, __VA_ARGS__)
#define KS_CALL(f, ...) f##_cpu(residue_cpu, __VA_ARGS__)
#else
#define CPU_CALL(f, ...) f(__VA_ARGS__)
#define KS_CALL(f, ...) f(__VA_ARGS__)
#endif

// Two whole blocks and 7 bytes of a third for SHA-256, so an update takes
// the loop over whole blocks and the partial block both, and one whole
// block and 36 bytes of a second for HMAC, a key RFC 2104 hashes first.
#define SHA256_UPDATE_LEN ((size_t)2 * SHA256_BLOCK + 7)
#define SHA512_UPDATE_LEN ((size_t)2 * SHA512_BLOCK + 7)
#define LONG_KEY_256 100
#define LONG_KEY_384 200
#define MESSAGE_LEN 48

static const uint8_t message[MESSAGE_LEN] = {
    0xc1, 0xc0, 0xc3, 0xc2, 0xc5, 0xc4, 0xc7, 0xc6, 0xc9, 0xc8, 0xcb, 0xca, 0xcd, 0xcc, 0xcf, 0xce,
    0xd1, 0xd0, 0xd3, 0xd2, 0xd5, 0xd4, 0xd7, 0xd6, 0xd9, 0xd8, 0xdb, 0xda, 0xdd, 0xdc, 0xdf, 0xde,
    0xe1, 0xe0, 0xe3, 0xe2, 0xe5, 0xe4, 0xe7, 0xe6, 0xe9, 0xe8, 0xeb, 0xea, 0xed, 0xec, 0xef, 0xee,
};

static sha256 context_256;
static sha512 context_512;
static shake context_shake;

static void row_sha256_update(void) {
    sha256_init(&context_256);
    CPU_CALL(sha256_update, &context_256, residue_secret, SHA256_UPDATE_LEN);
}

static void row_sha256_final(void) {
    sha256_init(&context_256);
    CPU_CALL(sha256_update, &context_256, residue_secret, LONG_KEY_256);
    CPU_CALL(sha256_final, &context_256, residue_secret_output);
}

static void row_sha256_of(void) {
    CPU_CALL(sha256_of, residue_secret, LONG_KEY_256, residue_secret_output);
}

static void row_sha512_update(void) {
    sha512_init(&context_512);
    CPU_CALL(sha512_update, &context_512, residue_secret, SHA512_UPDATE_LEN);
}

static void row_sha512_final(void) {
    sha512_init(&context_512);
    CPU_CALL(sha512_update, &context_512, residue_secret, LONG_KEY_384);
    CPU_CALL(sha512_final, &context_512, residue_secret_output);
}

static void row_sha384_final(void) {
    sha384_init(&context_512);
    CPU_CALL(sha512_update, &context_512, residue_secret, LONG_KEY_384);
    CPU_CALL(sha384_final, &context_512, residue_secret_output);
}

static void row_sha512_256_final(void) {
    sha512_256_init(&context_512);
    CPU_CALL(sha512_update, &context_512, residue_secret, LONG_KEY_384);
    CPU_CALL(sha512_256_final, &context_512, residue_secret_output);
}

static void row_sha512_of(void) {
    CPU_CALL(sha512_of, residue_secret, LONG_KEY_384, residue_secret_output);
}

static void row_sha384_of(void) {
    CPU_CALL(sha384_of, residue_secret, LONG_KEY_384, residue_secret_output);
}

static void row_sha3_256(void) {
    CPU_CALL(sha3_256, residue_secret, LONG_KEY_384, residue_secret_output);
}

static void row_sha3_512(void) {
    CPU_CALL(sha3_512, residue_secret, LONG_KEY_384, residue_secret_output);
}

static void row_shake256(void) {
    shake256_init(&context_shake);
    CPU_CALL(shake_absorb, &context_shake, residue_secret, LONG_KEY_384);
    CPU_CALL(shake_squeeze, &context_shake, residue_secret_output, 2 * SHAKE256_RATE + 5);
}

static void row_shake128(void) {
    shake128_init(&context_shake);
    CPU_CALL(shake_absorb, &context_shake, residue_secret, LONG_KEY_384);
    CPU_CALL(shake_squeeze, &context_shake, residue_secret_output, 2 * SHAKE128_RATE + 5);
}

static void row_hmac_sha256_short(void) {
    CPU_CALL(hmac_sha256, residue_secret, SHA256_LEN, message, MESSAGE_LEN, residue_secret_output);
}

static void row_hmac_sha256_long(void) {
    CPU_CALL(hmac_sha256, residue_secret, LONG_KEY_256, message, MESSAGE_LEN,
             residue_secret_output);
}

static void row_hmac_sha384_short(void) {
    CPU_CALL(hmac, SHA384_LEN, residue_secret, SHA384_LEN, message, MESSAGE_LEN,
             residue_secret_output);
}

static void row_hmac_sha384_long(void) {
    CPU_CALL(hmac, SHA384_LEN, residue_secret, LONG_KEY_384, message, MESSAGE_LEN,
             residue_secret_output);
}

static void row_hkdf_extract(void) {
    CPU_CALL(hkdf_extract, SHA256_LEN, message, SHA256_LEN, residue_secret, SHA256_LEN,
             residue_secret_output);
}

static void row_hkdf_extract_384(void) {
    CPU_CALL(hkdf_extract, SHA384_LEN, message, SHA384_LEN, residue_secret, SHA384_LEN,
             residue_secret_output);
}

static void row_hkdf_expand(void) {
    CPU_CALL(hkdf_expand, SHA256_LEN, residue_secret, message, MESSAGE_LEN, residue_secret_output,
             3 * SHA256_LEN + 5);
}

static void row_hkdf_expand_label(void) {
    CPU_CALL(hkdf_expand_label, SHA256_LEN, residue_secret, "key", message, SHA256_LEN,
             residue_secret_output, 16);
}

static void row_hkdf_expand_label_384(void) {
    CPU_CALL(hkdf_expand_label, SHA384_LEN, residue_secret, "key", message, SHA384_LEN,
             residue_secret_output, 32);
}

static void row_hkdf_derive_secret(void) {
    hkdf_derive_secret(SHA256_LEN, residue_secret, "derived", message, residue_secret_output);
}

static void row_ks_early(void) {
    KS_CALL(ks_early, SHA256_LEN, residue_secret, SHA256_LEN, 1, residue_secret_output,
            residue_secret_output + SHA384_LEN);
}

// The MAC a Finished message carries is public: the output is the row's.
static void row_ks_verify_data(void) {
    KS_CALL(ks_verify_data, SHA256_LEN, residue_secret, message, residue_output);
}

static void row_ks_handshake(void) {
    KS_CALL(ks_handshake, SHA384_LEN, residue_secret, residue_secret + SHA384_LEN, SHA384_LEN,
            message, residue_secret_output, residue_secret_output + SHA384_LEN,
            residue_secret_output + (size_t)2 * SHA384_LEN);
}

static void row_ks_master(void) {
    KS_CALL(ks_master, SHA256_LEN, residue_secret, message, residue_secret_output,
            residue_secret_output + SHA384_LEN, residue_secret_output + (size_t)2 * SHA384_LEN);
}

static void row_ks_res_master(void) {
    KS_CALL(ks_res_master, SHA384_LEN, residue_secret, message, residue_secret_output);
}

static void row_ks_res_psk(void) {
    KS_CALL(ks_res_psk, SHA256_LEN, residue_secret, message, 8, residue_secret_output);
}

static void row_hmac_sha384(void) {
    hmac_sha384(residue_secret, LONG_KEY_384, message, MESSAGE_LEN, residue_secret_output);
}

#ifdef CH_EXPORTER
#define EXPORTER_LEN 64
static const char exporter_label[] = "EXPORTER-residue";

static void row_ks_exp_master(void) {
    KS_CALL(ks_exp_master, SHA384_LEN, residue_secret, message, residue_secret_output);
}

static void row_ks_exporter(void) {
    KS_CALL(ks_exporter, SHA256_LEN, residue_secret, exporter_label, message, MESSAGE_LEN,
            residue_secret_output, EXPORTER_LEN);
}
#endif

#ifdef CH_SCRAM
// SCRAM-SHA-256's salted password (RFC 5802 section 3), at an iteration
// count that runs the loop more than once.
#define PBKDF2_ITERATIONS 3u
#define PBKDF2_OUT_LEN 40
#define SALT_LEN 16

static void row_pbkdf2(void) {
    int rc = pbkdf2_hmac_sha256(residue_cpu, residue_secret, SHA256_BLOCK + 9, message, SALT_LEN,
                                PBKDF2_ITERATIONS, residue_secret_output, PBKDF2_OUT_LEN);
    residue_secret_output[PBKDF2_OUT_LEN] = (uint8_t)rc;
}
#endif

// The streams of the multi-state Keccak on secret input (docs/decisions.md 309), as ML-DSA-87's
// signer squeezes them for y: 66 bytes in for each state, five blocks out, with each state's
// input a part of its own of the secret.
#define SECRET_STREAM_IN 66
#define SECRET_STREAM_BLOCKS 5

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
static void row_keccak_avx2_shake256(void) {
    if ((residue_cpu & CH_CPU_AVX2) == 0) {
        residue_skipped = "the four-way Keccak runs for a value with CH_CPU_AVX2 alone";
        return;
    }
    uint8_t *out[4];
    const uint8_t *in[4];
    for (size_t k = 0; k < 4; k++) {
        out[k] = residue_secret_output + k * SECRET_STREAM_BLOCKS * SHAKE256_RATE;
        in[k] = residue_secret + k * SECRET_STREAM_IN;
    }
    keccak_avx2_shake256(out, SECRET_STREAM_BLOCKS, in, SECRET_STREAM_IN, residue_cpu);
}

// The eight-way entry for secret streams, which ML-DSA-87's signer runs under CH_CPU_AVX512
// (docs/decisions.md 337).
static void row_keccak_avx512_shake256_x8(void) {
    if ((residue_cpu & CH_CPU_AVX2) == 0 || !keccak_avx2_runs_avx512(residue_cpu)) {
        residue_skipped = "the eight-way Keccak takes a secret for a value with CH_CPU_AVX2 and "
                          "CH_CPU_AVX512 alone";
        return;
    }
    uint8_t *out[8];
    const uint8_t *in[8];
    for (size_t k = 0; k < 8; k++) {
        out[k] = residue_secret_output + k * SECRET_STREAM_BLOCKS * SHAKE256_RATE;
        in[k] = residue_secret + k * SECRET_STREAM_IN;
    }
    keccak_avx512_shake256_x8(out, SECRET_STREAM_BLOCKS, in, SECRET_STREAM_IN);
}
#elif defined(CH_CPU_RUNTIME) && defined(__aarch64__)
// The three-state entry for secret streams, which ML-DSA-87's signer runs under
// CH_CPU_CONSTANT_TIME_SHA3 or CH_CPU_CONSTANT_TIME_EOR3, in the form each bit states
// (docs/decisions.md 347).
static void row_keccak_neon_shake256(void) {
    if (!keccak_neon_runs_x3(residue_cpu)) {
        residue_skipped = "the three Keccak states take a secret for a value with "
                          "CH_CPU_CONSTANT_TIME_SHA3 or CH_CPU_CONSTANT_TIME_EOR3 alone";
        return;
    }
    uint8_t *out[KECCAK_NEON_STREAMS];
    const uint8_t *in[KECCAK_NEON_STREAMS];
    for (size_t k = 0; k < KECCAK_NEON_STREAMS; k++) {
        out[k] = residue_secret_output + k * SECRET_STREAM_BLOCKS * SHAKE256_RATE;
        in[k] = residue_secret + k * SECRET_STREAM_IN;
    }
    keccak_neon_shake256(residue_cpu, out, SECRET_STREAM_BLOCKS, in, SECRET_STREAM_IN);
}

// The four-state entry for secret streams, which the signer runs for a group of four under the
// same bits (docs/decisions.md 352).
static void row_keccak_neon_shake256_x4(void) {
    if (!keccak_neon_runs_x3(residue_cpu)) {
        residue_skipped = "the four Keccak states take a secret for a value with "
                          "CH_CPU_CONSTANT_TIME_SHA3 or CH_CPU_CONSTANT_TIME_EOR3 alone";
        return;
    }
    uint8_t *out[KECCAK_NEON_STREAMS_X4];
    const uint8_t *in[KECCAK_NEON_STREAMS_X4];
    for (size_t k = 0; k < KECCAK_NEON_STREAMS_X4; k++) {
        out[k] = residue_secret_output + k * SECRET_STREAM_BLOCKS * SHAKE256_RATE;
        in[k] = residue_secret + k * SECRET_STREAM_IN;
    }
    keccak_neon_shake256_x4(residue_cpu, out, SECRET_STREAM_BLOCKS, in, SECRET_STREAM_IN);
}
#endif

#define ROW(name, what, call, output_len, known) {name, what, call, output_len, known, 0}

const residue_row residue_rows_hash[] = {
    ROW("sha256_update", "2 blocks and 7 bytes", row_sha256_update, 0, NULL),
    ROW("sha256_final", "100 bytes, then the digest", row_sha256_final, 0, NULL),
    ROW("sha256_of", "100 bytes", row_sha256_of, 0, NULL),
    ROW("sha512_update", "2 blocks and 7 bytes", row_sha512_update, 0, NULL),
    ROW("sha512_final", "200 bytes, then the digest", row_sha512_final, 0, NULL),
    ROW("sha384_final", "200 bytes, then the digest", row_sha384_final, 0, NULL),
    ROW("sha512_256_final", "200 bytes, then the digest", row_sha512_256_final, 0, NULL),
    ROW("sha512_of", "200 bytes", row_sha512_of, 0, NULL),
    ROW("sha384_of", "200 bytes", row_sha384_of, 0, NULL),
    ROW("sha3_256", "200 bytes", row_sha3_256, 0, NULL),
    ROW("sha3_512", "200 bytes", row_sha3_512, 0, NULL),
    ROW("shake_absorb", "SHAKE256: 200 bytes in, 277 out", row_shake256, 0, NULL),
    ROW("shake_squeeze", "SHAKE128: 200 bytes in, 341 out", row_shake128, 0, NULL),
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
    ROW("keccak_avx2_shake256", "four streams: 66 bytes in, 680 out", row_keccak_avx2_shake256, 0,
        NULL),
    ROW("keccak_avx512_shake256_x8", "eight streams: 66 bytes in, 680 out",
        row_keccak_avx512_shake256_x8, 0, NULL),
#elif defined(CH_CPU_RUNTIME) && defined(__aarch64__)
    ROW("keccak_neon_shake256", "three streams: 66 bytes in, 680 out", row_keccak_neon_shake256, 0,
        NULL),
    ROW("keccak_neon_shake256_x4", "four streams: 66 bytes in, 680 out",
        row_keccak_neon_shake256_x4, 0, NULL),
#endif
    ROW("hmac_sha256", "a key of 32 bytes", row_hmac_sha256_short, 0, NULL),
    ROW("hmac_sha256", "a key of 100 bytes", row_hmac_sha256_long, 0, NULL),
    ROW("hmac", "SHA-384, a key of 48 bytes", row_hmac_sha384_short, 0, NULL),
    ROW("hmac", "SHA-384, a key of 200 bytes", row_hmac_sha384_long, 0, NULL),
    ROW("hkdf_extract", "SHA-256", row_hkdf_extract, 0, NULL),
    ROW("hkdf_extract", "SHA-384", row_hkdf_extract_384, 0, NULL),
    ROW("hkdf_expand", "SHA-256, 101 bytes", row_hkdf_expand, 0, NULL),
    ROW("hkdf_expand_label", "SHA-256", row_hkdf_expand_label, 0, NULL),
    ROW("hkdf_expand_label", "SHA-384", row_hkdf_expand_label_384, 0, NULL),
    ROW("hkdf_derive_secret", "SHA-256", row_hkdf_derive_secret, 0, NULL),
    ROW("ks_early", "SHA-256, a PSK", row_ks_early, 0, NULL),
    ROW("ks_verify_data", "SHA-256", row_ks_verify_data, SHA256_LEN, NULL),
    ROW("ks_handshake", "SHA-384", row_ks_handshake, 0, NULL),
    ROW("ks_master", "SHA-256", row_ks_master, 0, NULL),
    ROW("ks_res_master", "SHA-384", row_ks_res_master, 0, NULL),
    ROW("ks_res_psk", "SHA-256", row_ks_res_psk, 0, NULL),
    ROW("hmac_sha384", "a key of 200 bytes", row_hmac_sha384, 0, NULL),
#ifdef CH_EXPORTER
    ROW("ks_exp_master", "SHA-384", row_ks_exp_master, 0, NULL),
    ROW("ks_exporter", "SHA-256, 64 bytes", row_ks_exporter, 0, NULL),
#endif
#ifdef CH_SCRAM
    ROW("pbkdf2_hmac_sha256", "3 iterations, 40 bytes", row_pbkdf2, 0, NULL),
#endif
};
const size_t residue_rows_hash_count = sizeof residue_rows_hash / sizeof residue_rows_hash[0];
