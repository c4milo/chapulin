// ML-KEM (FIPS 203), at the ranks mlkem.h's mlkem_rank_held names: K-PKE (Algorithms 13-15) and
// the Fujisaki-Okamoto KEM wrapper (Algorithms 16-18) around it. Every function takes the rank
// mlk_rank returned, so each loop runs over the first rank polys of a vector. The rank is 2 at
// least, so a loop over it runs its body once at least.
//
// G = SHA3-512, H = SHA3-256, J = SHAKE256(32), PRF and XOF are SHAKE. Each of them takes cpu,
// the session's ch_cfg.cpu, through sha3.h's _CPU calls, so in a host object each SHA-3 and
// SHAKE call runs where the value puts the session's SHA-3 (docs/decisions.md 339).
// Every secret stack buffer is wiped before return. The one implicit reject select is
// branchless masked arithmetic over 32 bytes.
#include "mlkem.h"

#include <string.h>

#include "ct.h"
#include "mlkem_neon.h"
#include "mlkem_noise.h"
#include "mlkem_poly.h"
#include "mlkem_vector.h"
#include "sha3.h"
#include "widemul.h"

// The K-PKE secret key, ByteEncode12 of s-hat, and the t-hat of an ek: the
// rank polys at 384 bytes each.
static size_t mlk_polyvec_bytes(unsigned rank) {
    return (size_t)MLK_POLY_BYTES * rank;
}

// Where FIPS 203's dk = dkpke || ek || H(ek) || z holds each part.
static size_t mlk_dk_ek_at(unsigned rank) {
    return mlk_polyvec_bytes(rank);
}

static size_t mlk_dk_h_at(unsigned rank) {
    return mlk_dk_ek_at(rank) + mlkem_ek_len(rank);
}

static size_t mlk_dk_z_at(unsigned rank) {
    return mlk_dk_h_at(rank) + 32;
}

_Static_assert((size_t)MLK_POLY_BYTES * MLKEM_RANK_768 * 2 + 32 + 32 + 32 == MLKEM_DK_LEN_768,
               "dk holds dkpke, ek, H(ek) and z");
_Static_assert((size_t)MLK_POLY_BYTES * MLKEM_RANK_1024 * 2 + 32 + 32 + 32 == MLKEM_DK_LEN_1024,
               "dk holds dkpke, ek, H(ek) and z");
_Static_assert((size_t)MLK_POLY_BYTES *MLKEM_RANK_768 + 32 == MLKEM_EK_LEN_768,
               "ek holds t-hat and rho");
_Static_assert((size_t)MLK_POLY_BYTES *MLKEM_RANK_1024 + 32 == MLKEM_EK_LEN_1024,
               "ek holds t-hat and rho");
_Static_assert(32 * 10 * MLKEM_RANK_768 + 32 * 4 == MLKEM_CT_LEN_768, "ct holds u and v");
_Static_assert(32 * 11 * MLKEM_RANK_1024 + 32 * 5 == MLKEM_CT_LEN_1024, "ct holds u and v");
_Static_assert(MLKEM_DK_EK_AT == (size_t)MLK_POLY_BYTES * MLKEM_K, "mlkem.h's ek offset");

// The forward and inverse NTT, the base multiplication and the sum this object runs. A host
// object runs them on eight lanes at a time (mlkem_vector.h) in every session. A device object
// runs mlkem_poly.c's loops, which CBMC proves and which bin/mlkem_vector_equiv_test holds the
// vector path to. mlkem_poly.c compiles to the same code in both objects
// (test/widemul-builds.sh), so the choice is made here, and each name takes the arguments of both
// of its calls. The lanes' Barrett reduction runs the NTT's 16x16 multiplies, and their
// Decompress_1 of the message reads one byte of the message a step (docs/decisions.md 232).
#ifdef CH_CPU_RUNTIME
#define mlk_ntt mlk_vector_ntt
#define mlk_invntt mlk_vector_invntt
#define mlk_mulcache mlk_vector_mulcache_compute
#define mlk_basemul_sums mlk_vector_basemul_sums
#define mlk_sums_reduce mlk_vector_sums_reduce
#define mlk_add mlk_vector_add
#define mlk_reduce mlk_vector_reduce
#define mlk_frommsg mlk_vector_frommsg
#else
#define mlk_ntt mlk_poly_ntt
#define mlk_invntt mlk_poly_invntt
#define mlk_mulcache mlk_poly_mulcache_compute
#define mlk_basemul_sums mlk_poly_basemul_sums
#define mlk_sums_reduce mlk_poly_sums_reduce
#define mlk_add mlk_poly_add
#define mlk_reduce mlk_poly_reduce
#define mlk_frommsg mlk_poly_frommsg
#endif

// Compress_du and Compress_dv of a polynomial into the ciphertext under the answer widemul.
// mlkem_avx2.c's copy runs rank 3's on AVX2's 32x32 products where the answer states the
// multiply (docs/decisions.md 232). The answer and the rank are public.
static void mlk_compress_du(uint8_t widemul, uint8_t *out, const mlk_poly *p, unsigned rank) {
#if defined(CH_MLKEM_AVX2_COPY) && MLK_HOLDS_768
    if (widemul_native(widemul) && rank == MLKEM_RANK_768) {
        mlk_poly_compress_10_avx2(out, p);
        return;
    }
#endif
    widemul_mlk_poly_compress_du(widemul, out, p, rank);
}

static void mlk_compress_dv(uint8_t widemul, uint8_t *out, const mlk_poly *p, unsigned rank) {
#if defined(CH_MLKEM_AVX2_COPY) && MLK_HOLDS_768
    if (widemul_native(widemul) && rank == MLKEM_RANK_768) {
        mlk_poly_compress_4_avx2(out, p);
        return;
    }
#endif
    widemul_mlk_poly_compress(widemul, out, p, rank);
}

// ByteDecode12 of 384 bytes into p: t-hat from an ek and s-hat from a dk. mlkem_avx2.c's copy
// reads 16 fields a step on AVX2 (docs/decisions.md 232). Both read the fields as shifts and
// masks of bytes, with no branch, so a secret s-hat takes either.
static void mlk_frombytes(mlk_poly *p, const uint8_t in[MLK_POLY_BYTES]) {
#ifdef CH_MLKEM_AVX2_COPY
    mlk_poly_frombytes_avx2(p, in);
#else
    mlk_poly_frombytes(p, in);
#endif
}

// mlkem_avx2.c compiles this file once more for an x86-64 host object, whose sessions with
// CH_CPU_AVX2 sample each row's three entries side by side (docs/decisions.md 107). That copy
// defines CH_MLKEM_AVX2_COPY and supplies mlk_matvec_row, so the text between the #ifndef
// below and its #endif is this file's alone.
#ifndef CH_MLKEM_AVX2_COPY
#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
// out = row i of A o s, or of A^T o s where transposed is 1, as mlk_matvec_row below computes it,
// for a session of an arm64 host object whose ch_cfg.cpu, cpu, holds CH_CPU_CONSTANT_TIME_SHA3 or
// CH_CPU_CONSTANT_TIME_EOR3 (mlk_neon_runs, docs/decisions.md 343). The row's entries are sampled
// three at a time on keccak_neon.c's three Keccak states (mlkem_neon.h). The fourth entry of an
// ML-KEM-1024 row runs mlk_sample_ntt alone, on the path cpu picks for its SHAKE calls. The entries
// are public. The sums hold products with the secret vector, so they are wiped.
static void mlk_matvec_row_x3(uint32_t cpu, mlk_poly *out, const uint8_t seed[32], unsigned i,
                              int transposed, const mlk_polyvec *s,
                              const mlk_polyvec_mulcache *cache, unsigned rank) {
    mlk_poly a[MLK_NEON_ENTRIES];
    mlk_poly_sums sums;
    unsigned j = 0;
    for (; j + MLK_NEON_ENTRIES <= rank; j += MLK_NEON_ENTRIES) {
        mlk_sample_x3_neon(a, seed, i, transposed, j);
        for (unsigned k = 0; k < MLK_NEON_ENTRIES; k++) {
            mlk_basemul_sums(&sums, &a[k], &s->vec[j + k], &cache->vec[j + k], j + k);
        }
    }
    for (; j < rank; j++) {
        uint8_t x0 = transposed ? (uint8_t)i : (uint8_t)j;
        uint8_t x1 = transposed ? (uint8_t)j : (uint8_t)i;
        mlk_sample_ntt(cpu, &a[0], seed, x0, x1);
        mlk_basemul_sums(&sums, &a[0], &s->vec[j], &cache->vec[j], j);
    }
    mlk_sums_reduce(out, &sums);
    ct_wipe(&sums, sizeof sums);
}
#endif // CH_CPU_RUNTIME && __aarch64__

// out = row i of A o s, expanding A one entry at a time from the public seed. FIPS 203 samples
// A[i][j] from rho || j || i, so keygen (transposed = 0) reads row i of A and encrypt
// (transposed = 1) reads row i of A^T. The index bytes are public, so the choice is not a
// secret-dependent branch, and a is public. cache holds s's cache, entry j that of entry j of s.
// The sums hold products with the secret vector, so they are wiped. They take one Montgomery
// reduction after the last term (docs/decisions.md 344).
// cpu, the session's ch_cfg.cpu, picks the path of each SHAKE call. In an arm64 host object a
// session whose value states FEAT_SHA3 samples three entries at a time, above. For any other
// session one state in general registers runs every stream: on plain NEON a state takes more
// time than that, 339 ns against 254 ns on an Arm Neoverse N2 (docs/decisions.md 309). The frame
// is the call's own: inlined, its entry and its sums put mlk_pke_encrypt's frame past
// STACK_BUDGET_KEX_HYBRID (docs/decisions.md 344).
static __attribute__((noinline)) void
mlk_matvec_row(uint32_t cpu, mlk_poly *out, const uint8_t seed[32], unsigned i, int transposed,
               const mlk_polyvec *s, const mlk_polyvec_mulcache *cache, unsigned rank) {
#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
    if (mlk_neon_runs(cpu)) {
        mlk_matvec_row_x3(cpu, out, seed, i, transposed, s, cache, rank);
        return;
    }
#endif
    mlk_poly a;
    mlk_poly_sums sums;
    unsigned j = 0;
    do {
        uint8_t x0 = transposed ? (uint8_t)i : (uint8_t)j;
        uint8_t x1 = transposed ? (uint8_t)j : (uint8_t)i;
        mlk_sample_ntt(cpu, &a, seed, x0, x1);
        mlk_basemul_sums(&sums, &a, &s->vec[j], &cache->vec[j], j);
    } while (++j < rank);
    mlk_sums_reduce(out, &sums);
    ct_wipe(&sums, sizeof sums);
}
#endif // CH_MLKEM_AVX2_COPY

// v = t o r (with R^-1), with t-hat read from ek one entry at a time into one row of sums, and
// cache r's cache. The sums hold products with the secret r, so they are wiped. The frame is the
// call's own: inlined, t and the sums put mlk_pke_encrypt's frame past STACK_BUDGET_KEX_HYBRID.
static __attribute__((noinline)) void mlk_dot_ek(mlk_poly *v, const uint8_t *ek,
                                                 const mlk_polyvec *r,
                                                 const mlk_polyvec_mulcache *cache, unsigned rank) {
    mlk_poly t;
    mlk_poly_sums sums;
    unsigned i = 0;
    do {
        mlk_frombytes(&t, ek + mlk_entry_at(MLK_POLY_BYTES, i));
        mlk_basemul_sums(&sums, &t, &r->vec[i], &cache->vec[i], i);
    } while (++i < rank);
    mlk_sums_reduce(v, &sums);
    ct_wipe(&sums, sizeof sums);
}

// The bytes of stack mlk_pke_keygen and mlk_pke_encrypt wipe below their own frames
// (docs/decisions.md 372 and 374). They cover each frame that holds a value made from s, e, r, the
// noise or the message, and mlkem_avx2.c's row has the largest. The sampler of the public matrix
// writes deeper, so the wipe adds no stack. bin/residue_diff_test fails on a byte that a frame
// leaves below the length.
#ifdef CH_MLKEM_AVX2_COPY
#define MLKEM_BELOW_LEN 3072
#else
#define MLKEM_BELOW_LEN 2048
#endif

// The wipe, in chacha20.c's form: the array is the frame, and the call goes through a volatile
// pointer, so the compiler cannot compile it into its caller, above the frames it wipes.
static void wipe_frame(void) {
    uint8_t below[MLKEM_BELOW_LEN];
    ct_wipe(below, sizeof below);
}

static void (*const volatile wipe_frame_call)(void) = wipe_frame;

// K-PKE.KeyGen (Algorithm 13). Writes ek (t-hat || rho) and the K-PKE secret key dkpke (s-hat).
// sigma, the secret vectors and the frames below are wiped. mlk_matvec_row and the noise source
// read cpu, the session's ch_cfg.cpu.
static void mlk_pke_keygen(uint32_t cpu, unsigned rank, uint8_t *ek, uint8_t *dkpke,
                           const uint8_t d[32]) {
    uint8_t gin[33];
    uint8_t g[64];
    mlk_polyvec s;
    mlk_polyvec_mulcache cache;
    mlk_poly e;
    mlk_poly t;
    mlk_noise_source noise;
    memcpy(gin, d, 32);
    gin[32] = (uint8_t)rank;
    SHA3_512_CPU(cpu, gin, 33, g); // (rho, sigma) = G(d || k)
    const uint8_t *rho = g;
    const uint8_t *sigma = g + 32;
    // rho is public: ek carries it, and A's rejection sampling branches on
    // the bytes it expands to.
    CT_DECLASSIFY(g, 32);
    mlk_noise_start(&noise, cpu, sigma, 2 * rank);
    for (unsigned i = 0; i < rank; i++) {
        mlk_noise_draw(&noise, &s.vec[i], (uint8_t)i);
        mlk_ntt(&s.vec[i]);
        mlk_mulcache(&cache.vec[i], &s.vec[i]); // s's cache, which each row reads
    }
    // Row i of t needs entry i of e alone, so e and t take one poly at a time. Each entry of e
    // comes from its own nonce, so the order of the draws changes no value.
    for (unsigned i = 0; i < rank; i++) {
        mlk_matvec_row(cpu, &t, rho, i, 0, &s, &cache, rank); // t = A o s (with R^-1)
        mlk_poly_tomont(&t);                                  // undo the R^-1
        mlk_noise_draw(&noise, &e, (uint8_t)(rank + i));
        mlk_ntt(&e);
        mlk_add(&t, &t, &e);
        mlk_reduce(&t);
        mlk_poly_tobytes(ek + mlk_entry_at(MLK_POLY_BYTES, i), &t);
        mlk_poly_tobytes(dkpke + mlk_entry_at(MLK_POLY_BYTES, i), &s.vec[i]);
    }
    memcpy(ek + mlk_polyvec_bytes(rank), rho, 32);
    mlk_noise_end(&noise);
    // The noise source and the transforms keep coefficients of s and e in stack slots of their
    // compiler's choosing, so their frames are wiped.
    wipe_frame_call();
    ct_wipe(gin, sizeof gin);
    ct_wipe(g, sizeof g);
    ct_wipe(&s, sizeof s);
    ct_wipe(&cache, sizeof cache);
    ct_wipe(&e, sizeof e);
}

// K-PKE.Encrypt (Algorithm 14). coins seeds the noise; m is the 32-byte message. Writes the
// mlkem_ct_len(rank)-byte ciphertext. widemul is the answer the compression runs under
// (widemul.h), and mlk_matvec_row and the noise source read cpu, the session's ch_cfg.cpu.
static void mlk_pke_encrypt(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t *ct,
                            const uint8_t *ek, const uint8_t m[32], const uint8_t coins[32]) {
    const uint8_t *rho = ek + mlk_polyvec_bytes(rank);
    mlk_polyvec r;
    mlk_polyvec_mulcache cache;
    mlk_poly u;
    mlk_poly noise;
    mlk_noise_source source;
    mlk_noise_start(&source, cpu, coins, 2 * rank + 1);
    unsigned entry = 0;
    do {
        mlk_noise_draw(&source, &r.vec[entry], (uint8_t)entry);
        mlk_ntt(&r.vec[entry]);
        mlk_mulcache(&cache.vec[entry], &r.vec[entry]); // r's cache, for v and each entry of u
    } while (++entry < rank);
    // Entry i of u goes into the ciphertext as soon as it is computed, so u
    // takes one poly at a time.
    for (unsigned i = 0; i < rank; i++) {
        mlk_matvec_row(cpu, &u, rho, i, 1, &r, &cache, rank); // A^T o r (with R^-1)
        mlk_invntt(&u);                                       // inverse NTT absorbs R^-1
        mlk_noise_draw(&source, &noise, (uint8_t)(rank + i));
        mlk_add(&u, &u, &noise); // + e1
        mlk_reduce(&u);
        mlk_compress_du(widemul, ct + mlk_entry_at(mlk_poly_comp_du_bytes(rank), i), &u, rank);
    }
    // v = t o r (with R^-1) takes u's polynomial once u's last entry is in ct, so the frame holds
    // two polynomials beside r and its cache (docs/decisions.md 344).
    mlk_poly *v = &u;
    mlk_dot_ek(v, ek, &r, &cache, rank);
    mlk_invntt(v);
    mlk_noise_draw(&source, &noise, (uint8_t)(2 * rank)); // e2
    mlk_noise_end(&source);
    mlk_add(v, v, &noise);
    mlk_frommsg(&noise, m); // Decompress1(m)
    mlk_add(v, v, &noise);
    mlk_reduce(v);
    mlk_compress_dv(widemul, ct + mlk_polyvec_comp_bytes(rank), v, rank);
    // The calls above keep coefficients of u, v and e2 in stack slots of their compiler's choosing,
    // and a decapsulation makes those from the decrypted message. So their frames are wiped.
    wipe_frame_call();
    // u and v are published only compressed; the low bits the
    // compression drops depend on the secret noise, so both are wiped.
    ct_wipe(&r, sizeof r);
    ct_wipe(&cache, sizeof cache);
    ct_wipe(&u, sizeof u);
    ct_wipe(&noise, sizeof noise);
}

// K-PKE.Decrypt (Algorithm 15). Recovers the 32-byte message from a ciphertext and the K-PKE
// secret key, and compresses the message under the answer widemul. The frame is the call's own:
// inlined into decapsulation, beside the re-encryption's ciphertext, its polynomials and its sums
// put mlkem_decaps_rank's frame past STACK_BUDGET_KEX_HYBRID (docs/decisions.md 344).
static __attribute__((noinline)) void mlk_pke_decrypt(uint8_t widemul, unsigned rank, uint8_t m[32],
                                                      const uint8_t *dkpke, const uint8_t *ct) {
    mlk_poly u;
    mlk_poly s;
    mlk_poly v;
    mlk_poly w;
    mlk_poly_sums sums;
    mlk_poly_mulcache cache;
    mlk_poly_decompress(&v, ct + mlk_polyvec_comp_bytes(rank), rank);
    // w = s o NTT(u) (with R^-1), one term for each entry of u and s into one row of sums, so
    // each takes one poly at a time.
    unsigned i = 0;
    do {
        mlk_poly_decompress_du(&u, ct + mlk_entry_at(mlk_poly_comp_du_bytes(rank), i), rank);
        mlk_ntt(&u);
        mlk_frombytes(&s, dkpke + mlk_entry_at(MLK_POLY_BYTES, i));
        mlk_mulcache(&cache, &u); // u's cache, for its one term
        mlk_basemul_sums(&sums, &s, &u, &cache, i);
    } while (++i < rank);
    mlk_sums_reduce(&w, &sums);
    ct_wipe(&sums, sizeof sums);
    ct_wipe(&cache, sizeof cache);
    mlk_invntt(&w);           // inverse NTT absorbs R^-1
    mlk_poly_sub(&w, &v, &w); // v - s o u
    mlk_reduce(&w);
    widemul_mlk_poly_tomsg(widemul, m, &w);
    ct_wipe(&s, sizeof s);
    ct_wipe(&w, sizeof w);
}

// FIPS 203 section 7.2 modulus check: every 12-bit field of the encoded t-hat must be a valid
// Z_q element. ByteDecode12 reduces mod q, so a field at or above q would not round-trip. Reads
// only the public ek, so the value-dependent branch leaks nothing. Returns nonzero on failure.
// mlkem_avx2.c's copy reads 16 fields a step on AVX2 (docs/decisions.md 232).
static int mlk_modulus_check(const uint8_t *ek, unsigned rank) {
    size_t t_bytes = mlk_polyvec_bytes(rank);
#ifdef CH_MLKEM_AVX2_COPY
    return mlk_field_at_or_above_q_avx2(ek, t_bytes);
#else
    for (size_t i = 0; i < t_bytes; i += 3) {
        uint16_t lo = (uint16_t)((ek[i] | ((uint16_t)ek[i + 1] << 8)) & 0xfff);
        uint16_t hi = (uint16_t)(((ek[i + 1] >> 4) | ((uint16_t)ek[i + 2] << 4)) & 0xfff);
        if (lo >= MLKEM_Q || hi >= MLKEM_Q) {
            return 1;
        }
    }
    return 0;
#endif
}

// K_bar = J(z || ct) = SHAKE256(z || ct, 32), the implicit-reject secret. cpu, the session's
// ch_cfg.cpu, picks the path of each SHAKE call.
static void mlk_reject_secret(uint32_t cpu, uint8_t out[32], const uint8_t z[32], const uint8_t *ct,
                              unsigned rank) {
    (void)cpu; // a device object's Keccak takes no description of the CPU (sha3.h)
    shake s;
    shake256_init(&s);
    SHAKE_ABSORB_CPU(cpu, &s, z, 32);
    SHAKE_ABSORB_CPU(cpu, &s, ct, mlkem_ct_len(rank));
    SHAKE_SQUEEZE_CPU(cpu, &s, out, 32);
    ct_wipe(&s, sizeof s);
}

// The bodies of mlkem.h's calls, with cpu, the session's ch_cfg.cpu, first, from this file's
// calls and from mlkem_avx2.c's (docs/decisions.md 311 and 339). Each is inlined into its calls.
static inline __attribute__((always_inline)) void
mlk_keygen_dk(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32], const uint8_t z[32]) {
    rank = mlk_rank(rank);
    // dk = dkpke || ek || H(ek) || z, the ek written in place at mlk_dk_ek_at: a caller that stores
    // only the (d, z) seed re-expands into one dk-sized buffer and reads the ek out of the slice.
    mlk_pke_keygen(cpu, rank, dk + mlk_dk_ek_at(rank), dk, d);
    SHA3_256_CPU(cpu, dk + mlk_dk_ek_at(rank), mlkem_ek_len(rank), dk + mlk_dk_h_at(rank));
    memcpy(dk + mlk_dk_z_at(rank), z, 32);
}

static inline __attribute__((always_inline)) int
mlk_encaps(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t *ct, uint8_t ss[MLKEM_SS_LEN],
           const uint8_t *ek, const uint8_t m[32]) {
    rank = mlk_rank(rank);
    if (mlk_modulus_check(ek, rank) != 0) {
        return 1;
    }
    uint8_t gin[64]; // m || H(ek)
    uint8_t g[64];   // (K, r)
    memcpy(gin, m, 32);
    SHA3_256_CPU(cpu, ek, mlkem_ek_len(rank), gin + 32);
    SHA3_512_CPU(cpu, gin, 64, g);
    mlk_pke_encrypt(cpu, widemul, rank, ct, ek, m, g + 32); // coins = r
    memcpy(ss, g, 32);                                      // shared secret = K
    ct_wipe(gin, sizeof gin);
    ct_wipe(g, sizeof g);
    return 0;
}

static inline __attribute__((always_inline)) void mlk_decaps(uint32_t cpu, uint8_t widemul,
                                                             unsigned rank,
                                                             uint8_t ss[MLKEM_SS_LEN],
                                                             const uint8_t *ct, const uint8_t *dk) {
    rank = mlk_rank(rank);
    const uint8_t *dkpke = dk;
    const uint8_t *ek = dk + mlk_dk_ek_at(rank);
    const uint8_t *h = dk + mlk_dk_h_at(rank); // H(ek)
    const uint8_t *z = dk + mlk_dk_z_at(rank);
    size_t ct_len = mlkem_ct_len(rank);
    uint8_t mp[32];
    uint8_t gin[64]; // m' || h
    uint8_t g[64];   // (K', r')
    uint8_t kbar[32];
    uint8_t ct2[MLKEM_CT_LEN_MAX];
    mlk_pke_decrypt(widemul, rank, mp, dkpke, ct);
    memcpy(gin, mp, 32);
    memcpy(gin + 32, h, 32);
    SHA3_512_CPU(cpu, gin, 64, g);
    mlk_reject_secret(cpu, kbar, z, ct, rank);
    mlk_pke_encrypt(cpu, widemul, rank, ct2, ek, mp, g + 32); // re-encrypt with r'
    // ss = (ct == ct2) ? K' : K_bar, selected in constant time.
    uint32_t eq = ct_memeq(ct, ct2, ct_len);
    uint8_t keep = (uint8_t)(-(uint8_t)eq); // 0xff on match, 0x00 otherwise
    for (unsigned i = 0; i < 32; i++) {
        ss[i] = (uint8_t)((g[i] & keep) | (kbar[i] & (uint8_t)~keep));
    }
    ct_wipe(mp, sizeof mp);
    ct_wipe(gin, sizeof gin);
    ct_wipe(g, sizeof g);
    ct_wipe(kbar, sizeof kbar);
    ct_wipe(ct2, sizeof ct2);
}

// mlkem.h's calls. mlkem_avx2.c defines its own three, the _avx2 calls, so the text from here to
// the #endif is this file's alone. In an x86-64 host object a call whose cpu holds CH_CPU_AVX2
// runs its _avx2 call (mlkem_matrix_on_avx2, mlkem.h).
#ifndef CH_MLKEM_AVX2_COPY
void mlkem_keygen_dk_rank(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32],
                          const uint8_t z[32]) {
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
    if (mlkem_matrix_on_avx2(cpu)) {
        mlkem_keygen_dk_rank_avx2(cpu, rank, dk, d, z);
        return;
    }
#endif
    mlk_keygen_dk(cpu, rank, dk, d, z);
}

void mlkem_keygen_derand_rank(uint32_t cpu, unsigned rank, uint8_t *ek, uint8_t *dk,
                              const uint8_t d[32], const uint8_t z[32]) {
    rank = mlk_rank(rank);
    mlkem_keygen_dk_rank(cpu, rank, dk, d, z);
    memcpy(ek, dk + mlk_dk_ek_at(rank), mlkem_ek_len(rank));
}

int mlkem_encaps_derand_rank(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t *ct,
                             uint8_t ss[MLKEM_SS_LEN], const uint8_t *ek, const uint8_t m[32]) {
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
    if (mlkem_matrix_on_avx2(cpu)) {
        return mlkem_encaps_derand_rank_avx2(cpu, widemul, rank, ct, ss, ek, m);
    }
#endif
    return mlk_encaps(cpu, widemul, rank, ct, ss, ek, m);
}

void mlkem_decaps_rank(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t ss[MLKEM_SS_LEN],
                       const uint8_t *ct, const uint8_t *dk) {
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)
    if (mlkem_matrix_on_avx2(cpu)) {
        mlkem_decaps_rank_avx2(cpu, widemul, rank, ss, ct, dk);
        return;
    }
#endif
    mlk_decaps(cpu, widemul, rank, ss, ct, dk);
}
#endif // CH_MLKEM_AVX2_COPY
