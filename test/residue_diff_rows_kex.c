// The differential residue check's rows for the key exchanges: X25519,
// P-256, P-521 in a host build, and ML-KEM at both ranks
// (test/residue_diff.h, docs/decisions.md 269). A host build calls each
// through the dispatcher a session calls, under the value the check runs;
// a device build calls the portable entry under the answer its build
// states.
//
// The peer's share is public, and each row computes it inside the call
// from a fixed scalar or seed, so it is the same in both runs. A key
// generation's public key and an encapsulation's ciphertext are public,
// and the rows write them to residue_output. A shared secret is a secret,
// so its copies in dead stack are residue.
#include <string.h>

#include "mlkem.h"
#include "p256_ecdh.h"
#include "residue_diff.h"
#include "widemul.h"
#include "widemul_answer.h"
#include "x25519.h"

#ifdef CH_CPU_RUNTIME
#include "cpu_cfg.h"
#include "p521_ecdh.h"
#define RESIDUE_WIDEMUL widemul_of_cpu(residue_cpu)
#else
#define RESIDUE_WIDEMUL WIDEMUL_BUILD_ANSWER
#endif

// What each call may still leave (docs/decisions.md 269). x25519.c's
// field and P-256's 32-bit field leave field elements on every target;
// x25519_adx.c and the wide P-256 files leave none, so a host build marks
// a row only for the values that run the first two.
#define X25519_KNOWN                                                                               \
    "field elements of the ladder in the frames of x25519.c's field calls: mul, carry, cswap and " \
    "pack"
#define X25519_WIDE_KNOWN                                                                          \
    "field elements of the ladder in the frames of x25519.c's field calls, or of "                 \
    "x25519_wide.c's column carries and pack"
#define P256_KNOWN                                                                                 \
    "coordinates in the frames of p256_point.c's additions and of p256_field.c's products and "    \
    "selects"
#define P521_KNOWN                                                                                 \
    "coordinates in the frames of p521_point.c's additions and of the multiplication by the "      \
    "base point"
// clang 23 for x86-64 leaves four bytes at the top of p521_point_mul's
// frame, and gcc 13 leaves none. What they hold is not read yet.
#define P521_ECDH_KNOWN "four bytes at the top of p521_point_mul's frame, under clang 23 for x86-64"
// Compress writes each coefficient of u and v in a byte or a word before
// ByteEncode packs them (FIPS 203 Algorithm 14). An encapsulation
// publishes them in the ciphertext, and a decapsulation's re-encryption
// makes them from m'. gcc for mips32r2 and for the Cortex-M3 leaves a few
// of them in a frame, and gcc for x86-64 leaves none.
#define MLKEM_COMPRESS_KNOWN                                                                       \
    "coefficients of the ciphertext that Compress writes before ByteEncode packs them"
#ifdef CH_CPU_RUNTIME
#define X25519_BASE_KNOWN X25519_WIDE_KNOWN
#define MLKEM_KNOWN                                                                                \
    MLKEM_COMPRESS_KNOWN ", and products of the compression, from ct_widemul's pieces under the "  \
                         "decomposed multiply and from mlkem_avx2.c's lanes at rank 3"
#else
#define X25519_BASE_KNOWN X25519_KNOWN
#define MLKEM_KNOWN MLKEM_COMPRESS_KNOWN
#endif

#ifdef CH_CPU_RUNTIME
// The paths of widemul.h's dispatchers that leave field elements: every
// one but x25519_adx.c's for a shared secret, and P-256's 32-bit field.
static void x25519_mark(void) {
#ifdef __x86_64__
    if (widemul_native(RESIDUE_WIDEMUL) && (residue_cpu & CH_CPU_BMI2_ADX) != 0) {
        return;
    }
#endif
    residue_known = X25519_WIDE_KNOWN;
}

static void p256_mark(void) {
    if (!widemul_native(RESIDUE_WIDEMUL)) {
        residue_known = P256_KNOWN;
    }
}
#else
static void x25519_mark(void) {
    residue_known = X25519_KNOWN;
}

static void p256_mark(void) {
    residue_known = P256_KNOWN;
}
#endif

// The bytes of dk_pke for each rank: 256 fields of 12 bits (FIPS 203
// Algorithm 16, ByteEncode12).
#define DK_PKE_PER_RANK ((size_t)384)
#define MLKEM_SEED_LEN 32

// The fixed scalars and seeds of the public peer shares.
static const uint8_t peer_scalar[66] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
    0xdc, 0xfe, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4,
    0xc3, 0xd2, 0xe1, 0x70, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08, 0x19, 0x2a,
    0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x09,
    0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x01, 0x12, 0x01,
};
static uint8_t peer_point[133];
static uint8_t peer_private[66];
static uint8_t mlkem_ek[MLKEM_EK_LEN_MAX];
static uint8_t mlkem_dk[MLKEM_DK_LEN_MAX];
static uint8_t mlkem_ct[MLKEM_CT_LEN_MAX];
static uint8_t mlkem_ss[MLKEM_SS_LEN];

static void row_x25519(void) {
    x25519_mark();
#ifdef CH_CPU_RUNTIME
    widemul_x25519_base(RESIDUE_WIDEMUL, peer_point, peer_scalar);
    (void)widemul_x25519_cpu(residue_cpu, RESIDUE_WIDEMUL, residue_secret_output, residue_secret,
                             peer_point);
#else
    widemul_x25519_base(RESIDUE_WIDEMUL, peer_point, peer_scalar);
    (void)widemul_x25519(RESIDUE_WIDEMUL, residue_secret_output, residue_secret, peer_point);
#endif
}

static void row_x25519_base(void) {
    widemul_x25519_base(RESIDUE_WIDEMUL, residue_output, residue_secret);
}

static void row_p256_ecdh_keygen(void) {
    p256_mark();
    int rc = p256_ecdh_keygen_cpu(residue_cpu, RESIDUE_WIDEMUL, residue_secret,
                                  residue_secret_output, residue_output);
    residue_secret_output[P256_SCALAR_LEN] = (uint8_t)rc;
}

static void row_p256_ecdh(void) {
    p256_mark();
    (void)p256_ecdh_keygen_cpu(residue_cpu, RESIDUE_WIDEMUL, peer_scalar, peer_private, peer_point);
    int rc = p256_ecdh_cpu(residue_cpu, RESIDUE_WIDEMUL, residue_secret, peer_point,
                           residue_secret_output);
    residue_secret_output[P256_SECRET_LEN] = (uint8_t)rc;
}

#ifdef CH_CPU_RUNTIME
static void row_p521_ecdh_keygen(void) {
    int rc = widemul_p521_ecdh_keygen(RESIDUE_WIDEMUL, residue_secret, residue_secret_output,
                                      residue_output);
    residue_secret_output[P521_SCALAR_LEN] = (uint8_t)rc;
}

static void row_p521_ecdh(void) {
    (void)widemul_p521_ecdh_keygen(RESIDUE_WIDEMUL, peer_scalar, peer_private, peer_point);
    int rc = widemul_p521_ecdh(RESIDUE_WIDEMUL, residue_secret, peer_point, residue_secret_output);
    residue_secret_output[P521_SECRET_LEN] = (uint8_t)rc;
}
#endif

// A host build runs ML-KEM through the entries a session calls, which
// take its ch_cfg.cpu; a device build through the _rank entries.
#ifdef CH_CPU_RUNTIME
#define MLKEM_KEYGEN(rank, ek, dk, d, z) mlkem_keygen_derand_rank(rank, ek, dk, d, z)
#define MLKEM_ENCAPS(rank, ct, ss, ek, m)                                                          \
    mlkem_encaps_derand_rank_cpu(residue_cpu, RESIDUE_WIDEMUL, rank, ct, ss, ek, m)
#define MLKEM_DECAPS(rank, ss, ct, dk)                                                             \
    mlkem_decaps_rank_cpu(residue_cpu, RESIDUE_WIDEMUL, rank, ss, ct, dk)
#else
#define MLKEM_KEYGEN(rank, ek, dk, d, z) mlkem_keygen_derand_rank(rank, ek, dk, d, z)
#define MLKEM_ENCAPS(rank, ct, ss, ek, m)                                                          \
    mlkem_encaps_derand_rank(RESIDUE_WIDEMUL, rank, ct, ss, ek, m)
#define MLKEM_DECAPS(rank, ss, ct, dk) mlkem_decaps_rank(RESIDUE_WIDEMUL, rank, ss, ct, dk)
#endif

// The peer's key pair, from the fixed seeds: the same in both runs.
static void mlkem_peer(unsigned rank) {
    MLKEM_KEYGEN(rank, mlkem_ek, mlkem_dk, peer_scalar, peer_scalar + MLKEM_SEED_LEN);
}

static void mlkem_encaps_row(unsigned rank) {
    mlkem_peer(rank);
    int rc = MLKEM_ENCAPS(rank, residue_output, residue_secret_output, mlkem_ek, residue_secret);
    residue_secret_output[MLKEM_SS_LEN] = (uint8_t)rc;
}

// Writes the secret's bytes over dk_pke as coefficients below q, and over
// z, so a run's decapsulation key differs from the other run's in its
// secret parts alone: ek and H(ek) stay the peer's (FIPS 203 Algorithm
// 16).
static void mlkem_secret_dk(unsigned rank) {
    size_t fields = (size_t)rank * DK_PKE_PER_RANK * 2 / 3;
    for (size_t i = 0; i < fields; i += 2) {
        unsigned low =
            (residue_secret[i] | (unsigned)residue_secret[i + 1] << 8) % (unsigned)MLKEM_Q;
        unsigned high =
            (residue_secret[i + 1] ^ (unsigned)residue_secret[i] << 4) % (unsigned)MLKEM_Q;
        mlkem_dk[i / 2 * 3] = (uint8_t)low;
        mlkem_dk[i / 2 * 3 + 1] = (uint8_t)(low >> 8 | high << 4);
        mlkem_dk[i / 2 * 3 + 2] = (uint8_t)(high >> 4);
    }
    size_t dk_len = mlkem_dk_len(rank);
    memcpy(mlkem_dk + dk_len - MLKEM_SEED_LEN, residue_secret + fields, MLKEM_SEED_LEN);
}

// The ciphertext is the peer's encapsulation under a fixed message, and
// each run decapsulates it with a key of its own secret, so each run
// takes the implicit-reject path or re-encrypts to a ciphertext of its
// own: both depend on the secret.
static void mlkem_decaps_row(unsigned rank) {
    mlkem_peer(rank);
    (void)MLKEM_ENCAPS(rank, mlkem_ct, mlkem_ss, mlkem_ek, peer_scalar);
    mlkem_secret_dk(rank);
    MLKEM_DECAPS(rank, residue_secret_output, mlkem_ct, mlkem_dk);
}

static void row_mlkem768_encaps(void) {
    mlkem_encaps_row(MLKEM_RANK_768);
}

static void row_mlkem768_decaps(void) {
    mlkem_decaps_row(MLKEM_RANK_768);
}

static void row_mlkem1024_encaps(void) {
    mlkem_encaps_row(MLKEM_RANK_1024);
}

static void row_mlkem1024_decaps(void) {
    mlkem_decaps_row(MLKEM_RANK_1024);
}

#define ROW(name, what, call, output_len, known) {name, what, call, output_len, known, 0}

const residue_row residue_rows_kex[] = {
    ROW("x25519", "a shared secret", row_x25519, 0, NULL),
    ROW("x25519_base", "a public key", row_x25519_base, X25519_LEN, X25519_BASE_KNOWN),
    ROW("p256_ecdh_keygen", "a key pair", row_p256_ecdh_keygen, P256_POINT_LEN, NULL),
    ROW("p256_ecdh", "a shared secret", row_p256_ecdh, 0, NULL),
#ifdef CH_CPU_RUNTIME
    ROW("p521_ecdh_keygen", "a key pair", row_p521_ecdh_keygen, P521_POINT_LEN, P521_KNOWN),
    ROW("p521_ecdh", "a shared secret", row_p521_ecdh, 0, P521_ECDH_KNOWN),
#endif
    ROW("mlkem_encaps_derand", "ML-KEM-768", row_mlkem768_encaps, MLKEM_CT_LEN_768, MLKEM_KNOWN),
    ROW("mlkem_decaps", "ML-KEM-768", row_mlkem768_decaps, 0, MLKEM_KNOWN),
    ROW("mlkem_encaps_derand", "ML-KEM-1024", row_mlkem1024_encaps, MLKEM_CT_LEN_1024, MLKEM_KNOWN),
    ROW("mlkem_decaps", "ML-KEM-1024", row_mlkem1024_decaps, 0, MLKEM_KNOWN),
};
const size_t residue_rows_kex_count = sizeof residue_rows_kex / sizeof residue_rows_kex[0];
