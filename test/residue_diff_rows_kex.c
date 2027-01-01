// The differential residue check's rows for the key exchanges: X25519,
// P-256, P-521 in a host build, and ML-KEM at both ranks, and for the two
// calls that make and write a stored P-256 key
// (test/residue_diff.h, docs/decisions.md 269). A host build calls each
// through the dispatcher a session calls, under the value the check runs;
// a device build calls the portable entry under the answer its build
// states.
//
// The peer's share is public, and each row computes it inside the call
// from a fixed scalar or seed, so it is the same in both runs. A key
// generation's public key and an encapsulation's ciphertext are public,
// and the rows write them to residue_output. A shared secret is a secret,
// so its copies in dead stack are residue. ML-KEM's key generation runs with a
// fixed rho, so its matrix is the same in both runs
// (test/residue_mlkem_keygen.h).
#include <stdlib.h>
#include <string.h>

#include "mlkem.h"
#include "mlkem_poly.h"
#include "p256_ecdh.h"
#include "residue_diff.h"
#include "residue_mlkem_keygen.h"
#include "widemul.h"
#include "widemul_answer.h"
#include "x25519.h"
#include "xwing.h"

#ifdef CH_CPU_RUNTIME
#include "p521_ecdh.h"
#endif
#ifdef CH_CERTIFICATE_REQUEST
#include "certificate_request.h"
#endif
#ifdef CH_CPU_RUNTIME
#define RESIDUE_WIDEMUL widemul_of_cpu(residue_cpu)
#else
#define RESIDUE_WIDEMUL WIDEMUL_BUILD_ANSWER
#endif

// What each call may still leave (docs/decisions.md 269). x25519 and
// x25519_base wipe the stack below the ladder of the 16-word field and of
// the wide field, and p256_ecdh_keygen_cpu and p256_ecdh_cpu below their
// point arithmetic (docs/decisions.md 289). x25519_adx.c and the wide
// P-256 files leave nothing. ML-KEM's encryption, which a decapsulation runs
// again on the message it decrypted, and its key generation wipe the stack below
// their own frames (docs/decisions.md 372 and 374). So no row of those calls holds a mark.
#define P521_KNOWN                                                                                 \
    "coordinates in the frames of p521_point.c's additions and of the multiplication by the "      \
    "base point"
// clang 23 for x86-64 leaves four bytes at the top of p521_point_mul's
// frame, and gcc 13 leaves none. What they hold is not read yet.
#define P521_ECDH_KNOWN "four bytes at the top of p521_point_mul's frame, under clang 23 for x86-64"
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
    int rc = p256_ecdh_keygen_cpu(residue_cpu, RESIDUE_WIDEMUL, residue_secret,
                                  residue_secret_output, residue_output);
    residue_secret_output[P256_SCALAR_LEN] = (uint8_t)rc;
}

static void row_p256_ecdh(void) {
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

#ifdef CH_CERTIFICATE_REQUEST
// certificate_request.h's calls that hold a private key (docs/decisions.md
// 363). The public point is public in both, and the file is a secret.
static void row_p256_key_generate(void) {
    int rc =
        ch_p256_key_generate(residue_cpu, residue_secret, residue_secret_output, residue_output);
    residue_secret_output[P256_SCALAR_LEN] = (uint8_t)rc;
}

static void row_p256_key_to_pem(void) {
    row_p256_ecdh_keygen();
    int rc = ch_p256_key_to_pem(residue_cpu, residue_secret, residue_secret_output);
    residue_secret_output[CH_P256_KEY_PEM_LEN] = (uint8_t)rc;
}
#endif

// ML-KEM's entries take the session's ch_cfg.cpu first, which a device
// build does not read (docs/decisions.md 339).
#define MLKEM_KEYGEN(rank, ek, dk, d, z) mlkem_keygen_derand_rank(residue_cpu, rank, ek, dk, d, z)
#define MLKEM_ENCAPS(rank, ct, ss, ek, m)                                                          \
    mlkem_encaps_derand_rank(residue_cpu, RESIDUE_WIDEMUL, rank, ct, ss, ek, m)
#define MLKEM_DECAPS(rank, ss, ct, dk)                                                             \
    mlkem_decaps_rank(residue_cpu, RESIDUE_WIDEMUL, rank, ss, ct, dk)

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
// 16). It is never inlined, and mlkem_secret_dk_clear runs after it. gcc 16
// for the Cortex-M3 spilled two of these coefficients into the row's own
// frame, where the check counted them as the decapsulation's.
static __attribute__((noinline)) void mlkem_secret_dk(unsigned rank) {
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

// Writes zero over the stack that mlkem_secret_dk's frame held, so the
// check finds what the decapsulation leaves there and nothing of the row's.
static __attribute__((noinline)) void mlkem_secret_dk_clear(void) {
    uint8_t below[512];
    ct_wipe(below, sizeof below);
}

// The ciphertext is the peer's encapsulation under a fixed message, and
// each run decapsulates it with a key of its own secret, so each run
// takes the implicit-reject path or re-encrypts to a ciphertext of its
// own: both depend on the secret.
static void mlkem_decaps_row(unsigned rank) {
    mlkem_peer(rank);
    (void)MLKEM_ENCAPS(rank, mlkem_ct, mlkem_ss, mlkem_ek, peer_scalar);
    mlkem_secret_dk(rank);
    mlkem_secret_dk_clear();
    MLKEM_DECAPS(rank, residue_secret_output, mlkem_ct, mlkem_dk);
}

// The public output of a key generation: ek, and t as mlk_pke_keygen's frame
// holds it. ek gives t to an observer, and mlk_pke_keygen leaves t unwiped.
#define MLKEM_KEYGEN_OUTPUT_768 (MLKEM_EK_LEN_768 + MLKEM_RANK_768 * sizeof(mlk_poly))
#define MLKEM_KEYGEN_OUTPUT_1024 (MLKEM_EK_LEN_1024 + MLKEM_RANK_1024 * sizeof(mlk_poly))

static void mlkem_public_output(unsigned rank, const uint8_t *ek) {
    static mlk_poly t;
    memcpy(residue_output, ek, mlkem_ek_len(rank));
    for (unsigned i = 0; i < rank; i++) {
        mlk_poly_frombytes(&t, ek + (size_t)i * MLK_POLY_BYTES);
        mlk_poly_reduce(&t);
        memcpy(residue_output + mlkem_ek_len(rank) + i * sizeof t, &t, sizeof t);
    }
}

// Each row of a key generation calls it twice. The public output comes from
// the first call, so nothing writes over what the second one leaves. The
// peer's key generation runs between them and writes the same values over the
// registers and the stack in both runs. Without it, a register kept a
// coefficient of t, and ___chkstk_darwin stored it in the second call's frame.
static void mlkem_keygen_dk_row(unsigned rank) {
    const uint8_t *z = residue_secret + MLKEM_SEED_LEN;
    residue_mlkem_keygen_dk_rank(residue_cpu, rank, residue_secret_output, residue_secret, z);
    mlkem_public_output(rank, residue_secret_output + (size_t)rank * MLK_POLY_BYTES);
    mlkem_peer(rank);
    residue_mlkem_keygen_dk_rank(residue_cpu, rank, residue_secret_output, residue_secret, z);
}

static void mlkem_keygen_derand_row(unsigned rank) {
    const uint8_t *z = residue_secret + MLKEM_SEED_LEN;
    residue_mlkem_keygen_derand_rank(residue_cpu, rank, mlkem_ek, residue_secret_output,
                                     residue_secret, z);
    mlkem_public_output(rank, mlkem_ek);
    mlkem_peer(rank);
    residue_mlkem_keygen_derand_rank(residue_cpu, rank, mlkem_ek, residue_secret_output,
                                     residue_secret, z);
}

static void mlkem_pke_keygen(unsigned rank) {
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
    if (mlkem_matrix_on_avx2(residue_cpu)) {
        residue_mlkem_pke_keygen_avx2(residue_cpu, rank, residue_secret_output, residue_secret);
        return;
    }
#endif
    residue_mlkem_pke_keygen(residue_cpu, rank, residue_secret_output, residue_secret);
}

// K-PKE's key generation alone, whose last callee keeps a copy of s.
static void mlkem_keygen_kept_row(unsigned rank) {
    residue_mlkem_kept = 1;
    mlkem_pke_keygen(rank);
    mlkem_public_output(rank, residue_secret_output + (size_t)rank * MLK_POLY_BYTES);
    mlkem_peer(rank);
    mlkem_pke_keygen(rank);
    residue_mlkem_kept = 0;
}

static void row_mlkem768_keygen_dk(void) {
    mlkem_keygen_dk_row(MLKEM_RANK_768);
}

static void row_mlkem1024_keygen_dk(void) {
    mlkem_keygen_dk_row(MLKEM_RANK_1024);
}

static void row_mlkem768_keygen_derand(void) {
    mlkem_keygen_derand_row(MLKEM_RANK_768);
}

static void row_mlkem1024_keygen_derand(void) {
    mlkem_keygen_derand_row(MLKEM_RANK_1024);
}

static void row_mlkem768_keygen_kept(void) {
    mlkem_keygen_kept_row(MLKEM_RANK_768);
}

static void row_mlkem1024_keygen_kept(void) {
    mlkem_keygen_kept_row(MLKEM_RANK_1024);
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

#ifdef CH_XWING
// xwing.h's encapsulation (docs/decisions.md 370), whose ciphertext is
// public and whose mark is the one of ML-KEM's own row.
// test/residue_exempt.txt says why the two calls that take a decapsulation
// key have no row.
static void row_xwing_encapsulate(void) {
    if (ch_xwing_encapsulation_key(residue_cpu, mlkem_ek, peer_scalar) != CH_OK ||
        ch_xwing_encapsulate(residue_cpu, residue_output, residue_secret_output, mlkem_ek,
                             residue_secret) != CH_OK) {
        abort();
    }
}
#endif

#define ROW(name, what, call, output_len, known) {name, what, call, output_len, known, 0}

const residue_row residue_rows_kex[] = {
    ROW("x25519", "a shared secret", row_x25519, 0, NULL),
    ROW("x25519_base", "a public key", row_x25519_base, X25519_LEN, NULL),
    ROW("p256_ecdh_keygen", "a key pair", row_p256_ecdh_keygen, P256_POINT_LEN, NULL),
    ROW("p256_ecdh", "a shared secret", row_p256_ecdh, 0, NULL),
#ifdef CH_CPU_RUNTIME
    ROW("p521_ecdh_keygen", "a key pair", row_p521_ecdh_keygen, P521_POINT_LEN, P521_KNOWN),
    ROW("p521_ecdh", "a shared secret", row_p521_ecdh, 0, P521_ECDH_KNOWN),
#endif
#ifdef CH_CERTIFICATE_REQUEST
    ROW("ch_p256_key_generate", "a key pair", row_p256_key_generate, 64, NULL),
    ROW("ch_p256_key_to_pem", "a private key's file", row_p256_key_to_pem, P256_POINT_LEN, NULL),
#endif
#ifdef CH_XWING
    ROW("ch_xwing_encapsulate", "a shared secret", row_xwing_encapsulate, CH_XWING_CIPHERTEXT_LEN,
        NULL),
#endif
    ROW("mlkem_keygen_dk_rank", "ML-KEM-768", row_mlkem768_keygen_dk, MLKEM_KEYGEN_OUTPUT_768,
        NULL),
    ROW("mlkem_keygen_derand_rank", "ML-KEM-768", row_mlkem768_keygen_derand,
        MLKEM_KEYGEN_OUTPUT_768, NULL),
    ROW("mlkem_keygen_dk_rank", "ML-KEM-768, a callee keeps s", row_mlkem768_keygen_kept,
        MLKEM_KEYGEN_OUTPUT_768, NULL),
    ROW("mlkem_keygen_dk_rank", "ML-KEM-1024", row_mlkem1024_keygen_dk, MLKEM_KEYGEN_OUTPUT_1024,
        NULL),
    ROW("mlkem_keygen_derand_rank", "ML-KEM-1024", row_mlkem1024_keygen_derand,
        MLKEM_KEYGEN_OUTPUT_1024, NULL),
    ROW("mlkem_keygen_dk_rank", "ML-KEM-1024, a callee keeps s", row_mlkem1024_keygen_kept,
        MLKEM_KEYGEN_OUTPUT_1024, NULL),
    ROW("mlkem_encaps_derand_rank", "ML-KEM-768", row_mlkem768_encaps, MLKEM_CT_LEN_768, NULL),
    ROW("mlkem_decaps_rank", "ML-KEM-768", row_mlkem768_decaps, 0, NULL),
    ROW("mlkem_encaps_derand_rank", "ML-KEM-1024", row_mlkem1024_encaps, MLKEM_CT_LEN_1024, NULL),
    ROW("mlkem_decaps_rank", "ML-KEM-1024", row_mlkem1024_decaps, 0, NULL),
};
const size_t residue_rows_kex_count = sizeof residue_rows_kex / sizeof residue_rows_kex[0];
