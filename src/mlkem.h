// ML-KEM (FIPS 203): the post-quantum KEM chapulin offers in the TLS 1.3
// key_share. ML-KEM-768 sits beside x25519 in X25519MLKEM768, and
// ML-KEM-1024 stands alone under PROFILE=cnsa2 (docs/decisions.md 150).
// An object holds one parameter set or both. CH_MLKEM_1024 makes
// ML-KEM-1024 the object's rank, and its absence ML-KEM-768.
// CH_MLKEM_TWO_RANKS adds the other set beside it: the _rank calls then
// take the rank, 3 or 4, at run time (docs/decisions.md 177). Every
// server role outside PROFILE=cnsa2 selects either rank (srv_kex.h,
// docs/decisions.md 179), so CH_ROLE_SERVER sets the define below, and
// no build line has to.
//
// The entry points are derandomized: the caller supplies every random
// byte (d, z, m), because chapulin draws only at the sites INV-4 lists,
// through rand_draw (rand.h). keygen and encaps take their seeds as
// arguments; nothing here draws.
//
// The KEX=pq and TRUST=webpki builds and every server role package mlkem.c,
// mlkem_poly.c and sha3.c; a raw or ca client under KEX=x25519 compiles
// them into test binaries only.
#ifndef CH_MLKEM_H
#define CH_MLKEM_H

#if defined(CH_ROLE_SERVER) && !defined(CH_PROFILE_CNSA2) && !defined(CH_MLKEM_TWO_RANKS)
#define CH_MLKEM_TWO_RANKS
#endif

#include <stddef.h>
#include <stdint.h>

#define MLKEM_RANK_768 3  // the module rank k of ML-KEM-768
#define MLKEM_RANK_1024 4 // the module rank k of ML-KEM-1024
#define MLKEM_EK_LEN_768 1184
#define MLKEM_DK_LEN_768 2400
#define MLKEM_CT_LEN_768 1088
#define MLKEM_EK_LEN_1024 1568
#define MLKEM_DK_LEN_1024 3168
#define MLKEM_CT_LEN_1024 1568
#ifdef CH_MLKEM_1024
#define MLKEM_K MLKEM_RANK_1024        // the object's module rank
#define MLKEM_EK_LEN MLKEM_EK_LEN_1024 // encapsulation key (public)
#define MLKEM_DK_LEN MLKEM_DK_LEN_1024 // decapsulation key (secret)
#define MLKEM_CT_LEN MLKEM_CT_LEN_1024 // ciphertext
#else
#define MLKEM_K MLKEM_RANK_768        // the object's module rank
#define MLKEM_EK_LEN MLKEM_EK_LEN_768 // encapsulation key (public)
#define MLKEM_DK_LEN MLKEM_DK_LEN_768 // decapsulation key (secret)
#define MLKEM_CT_LEN MLKEM_CT_LEN_768 // ciphertext
#endif
// The largest rank the object runs, which sizes every vector on its stack.
#if defined(CH_MLKEM_TWO_RANKS) || defined(CH_MLKEM_1024)
#define MLKEM_K_MAX MLKEM_RANK_1024
#define MLKEM_EK_LEN_MAX MLKEM_EK_LEN_1024
#define MLKEM_DK_LEN_MAX MLKEM_DK_LEN_1024
#define MLKEM_CT_LEN_MAX MLKEM_CT_LEN_1024
#else
#define MLKEM_K_MAX MLKEM_RANK_768
#define MLKEM_EK_LEN_MAX MLKEM_EK_LEN_768
#define MLKEM_DK_LEN_MAX MLKEM_DK_LEN_768
#define MLKEM_CT_LEN_MAX MLKEM_CT_LEN_768
#endif
#define MLKEM_Q 3329    // field modulus
#define MLKEM_N 256     // polynomial degree
#define MLKEM_SS_LEN 32 // shared secret
// Where dk holds ek: after the K-PKE decryption key, 384 bytes per rank (FIPS 203 Algorithm 16).
#define MLKEM_DK_EK_AT ((size_t)384 * MLKEM_K)

// Whether the object runs ML-KEM at rank: its own rank, and under
// CH_MLKEM_TWO_RANKS the other one too.
static inline int mlkem_rank_held(unsigned rank) {
#ifdef CH_MLKEM_TWO_RANKS
    return rank == MLKEM_RANK_768 || rank == MLKEM_RANK_1024;
#else
    return rank == MLKEM_K;
#endif
}

// The byte lengths of ek, dk and ct at rank 3 or 4 (FIPS 203 Table 3).
static inline size_t mlkem_ek_len(unsigned rank) {
    return rank == MLKEM_RANK_1024 ? MLKEM_EK_LEN_1024 : MLKEM_EK_LEN_768;
}

static inline size_t mlkem_dk_len(unsigned rank) {
    return rank == MLKEM_RANK_1024 ? MLKEM_DK_LEN_1024 : MLKEM_DK_LEN_768;
}

static inline size_t mlkem_ct_len(unsigned rank) {
    return rank == MLKEM_RANK_1024 ? MLKEM_CT_LEN_1024 : MLKEM_CT_LEN_768;
}

// The four calls below at the rank the caller names, 3 for ML-KEM-768 or 4
// for ML-KEM-1024. Each array holds the bytes mlkem_ek_len, mlkem_dk_len or
// mlkem_ct_len gives at that rank. The four calls below run these at
// MLKEM_K. Each has the contract of the call it is named for.
//
// Requires: mlkem_rank_held(rank). In an object that holds one rank, the
// call runs MLKEM_K whatever rank holds; under CH_MLKEM_TWO_RANKS it runs
// ML-KEM-1024 for 4 and ML-KEM-768 for any other value. So no rank makes a
// call read or write past the lengths of rank 4.
void mlkem_keygen_dk_rank(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32],
                          const uint8_t z[32]);
void mlkem_keygen_derand_rank(uint32_t cpu, unsigned rank, uint8_t *ek, uint8_t *dk,
                              const uint8_t d[32], const uint8_t z[32]);
int mlkem_encaps_derand_rank(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t *ct,
                             uint8_t ss[MLKEM_SS_LEN], const uint8_t *ek, const uint8_t m[32]);
void mlkem_decaps_rank(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t ss[MLKEM_SS_LEN],
                       const uint8_t *ct, const uint8_t *dk);

// Derives (ek, dk) from a 32-byte d and 32-byte z (FIPS 203 Algorithm
// 16, ML-KEM.KeyGen_internal). d seeds the K-PKE key pair; z is the
// implicit-reject secret, copied into dk. Both functions write the same
// dk; mlkem_keygen_derand also copies the ek out. FIPS 203's dk layout
// carries the ek at dk + MLKEM_K * 384, so a caller that stores only the
// (d, z) seed calls mlkem_keygen_dk and reads its ek there, spending one
// dk-sized buffer instead of two.
//
// Every call here takes cpu first: the ch_cfg.cpu of the session it runs
// for (CH_CFG_CPU, cpu.h), or 0 from a caller with no session. In a host
// object the value picks the path of each SHA-3 and SHAKE call, as
// sha3.h's _cpu calls do, and the Keccak that samples the matrix
// (docs/decisions.md 339). A device object reads no bit of it.
static inline void mlkem_keygen_dk(uint32_t cpu, uint8_t dk[MLKEM_DK_LEN], const uint8_t d[32],
                                   const uint8_t z[32]) {
    mlkem_keygen_dk_rank(cpu, MLKEM_K, dk, d, z);
}

static inline void mlkem_keygen_derand(uint32_t cpu, uint8_t ek[MLKEM_EK_LEN],
                                       uint8_t dk[MLKEM_DK_LEN], const uint8_t d[32],
                                       const uint8_t z[32]) {
    mlkem_keygen_derand_rank(cpu, MLKEM_K, ek, dk, d, z);
}

// Encapsulates against a peer ek using a 32-byte message m (FIPS 203
// Algorithm 17, ML-KEM.Encaps_internal). Writes ct[MLKEM_CT_LEN] and ss[32].
// Returns 0 on success, nonzero if ek fails the FIPS 203 section 7.2
// modulus check (a coefficient at or above q). This call and
// mlkem_decaps take after cpu the answer their compression runs under, a
// WIDEMUL_ value (widemul.h); key generation compresses nothing.
static inline int mlkem_encaps_derand(uint32_t cpu, uint8_t widemul, uint8_t ct[MLKEM_CT_LEN],
                                      uint8_t ss[MLKEM_SS_LEN], const uint8_t ek[MLKEM_EK_LEN],
                                      const uint8_t m[32]) {
    return mlkem_encaps_derand_rank(cpu, widemul, MLKEM_K, ct, ss, ek, m);
}

// Decapsulates ct with dk (FIPS 203 Algorithm 18,
// ML-KEM.Decaps_internal). Always writes a 32-byte ss; on an invalid ct
// it writes the implicit-reject secret, selected in constant time. dk is
// trusted (locally generated), so it carries no modulus check.
static inline void mlkem_decaps(uint32_t cpu, uint8_t widemul, uint8_t ss[MLKEM_SS_LEN],
                                const uint8_t ct[MLKEM_CT_LEN], const uint8_t dk[MLKEM_DK_LEN]) {
    mlkem_decaps_rank(cpu, widemul, MLKEM_K, ss, ct, dk);
}

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
#include "cpu_cfg.h"

// Whether a call samples the matrix on the four-way Keccak: where cpu, the
// session's ch_cfg.cpu, holds CH_CPU_AVX2. The bit states no timing, and
// the path reads public input alone (keccak_avx2.h).
static inline int mlkem_matrix_on_avx2(uint32_t cpu) {
    return (cpu & CH_CPU_AVX2) != 0;
}

// Three of the calls above at a rank with each row of the matrix sampled on
// four Keccak states side by side: mlkem.c compiled once more, with
// mlkem_avx2.c's row sampler (keccak_avx2.h, docs/decisions.md 107). An
// x86-64 host object holds them, and the _rank calls above run them where
// mlkem_matrix_on_avx2 holds. cpu picks the path of each SHA-3 and SHAKE
// call as it does above, and the form of the four-way permutation
// (docs/decisions.md 311 and 339). Each has the contract of the call it is
// named for.
//
// Requires: what that call requires, and a value that holds CH_CPU_AVX2,
// the caller's statement that the CPU has AVX2. On a CPU without it the
// first permutation faults.
void mlkem_keygen_dk_rank_avx2(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32],
                               const uint8_t z[32]);
int mlkem_encaps_derand_rank_avx2(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t *ct,
                                  uint8_t ss[MLKEM_SS_LEN], const uint8_t *ek, const uint8_t m[32]);
void mlkem_decaps_rank_avx2(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t ss[MLKEM_SS_LEN],
                            const uint8_t *ct, const uint8_t *dk);
#endif

#endif
