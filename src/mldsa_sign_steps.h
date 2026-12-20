// The steps of one round of ML-DSA-87's rejection loop (FIPS 204
// Algorithm 7, steps 11 to 28), and the sampling of a row of A times a
// vector, private to mldsa_sign_round.c and mldsa_signer.c
// (docs/decisions.md 159). Each step sits apart from the round that calls
// them, so that a proof runs each step once at its real bounds and a proof
// of the round replaces the steps with their contracts.
#ifndef CH_MLDSA_SIGN_STEPS_H
#define CH_MLDSA_SIGN_STEPS_H

#include <stdint.h>

#include "mldsa.h"
#include "mldsa_avx2.h"
#include "mldsa_neon.h"
#include "mldsa_poly.h"
#include "mldsa_sign_pack.h"
#include "mldsa_signer.h"

// The polynomials of y, s1 or s2 that one call of the samplers below writes at most. A host
// object squeezes their SHAKE256 streams several at a time, MLDS_WIDE_STREAMS (mldsa_avx2.h,
// mldsa_neon.h, docs/decisions.md 309), and every other object one at a time.
#ifdef MLDS_WIDE_STREAMS
#define MLDS_STREAM_GROUP MLDS_WIDE_STREAMS
#else
#define MLDS_STREAM_GROUP 1
#endif

// The polynomials of a group that starts at first, of total: MLDS_STREAM_GROUP, or fewer in the
// last group. A group of one takes no comparison, so a device object's loops keep their count of
// branches (lint-wide-multiply).
static inline unsigned mlds_group_count(unsigned first, unsigned total) {
#if MLDS_STREAM_GROUP > 1
    return total - first < MLDS_STREAM_GROUP ? total - first : MLDS_STREAM_GROUP;
#else
    (void)first;
    (void)total;
    return 1;
#endif
}

// The place of polynomial i in its group. A group of one takes no division.
static inline unsigned mlds_group_at(unsigned i) {
#if MLDS_STREAM_GROUP > 1
    return i % MLDS_STREAM_GROUP;
#else
    (void)i;
    return 0;
#endif
}

// Where the parts of sk start (FIPS 204 Algorithm 24, skEncode).
#define MLDS_SK_KEY_AT MLD_RHO_BYTES
#define MLDS_SK_TR_AT (MLDS_SK_KEY_AT + 32)
#define MLDS_SK_S1_AT (MLDS_SK_TR_AT + 64)
#define MLDS_SK_S2_AT (MLDS_SK_S1_AT + MLD_L * MLDS_ETA_BYTES)
#define MLDS_SK_T0_AT (MLDS_SK_S2_AT + MLD_K * MLDS_ETA_BYTES)
// Where the parts of a signature start (FIPS 204 Algorithm 26, sigEncode).
#define MLDS_SIG_Z_AT MLDSA87_CTILDE_LEN
#define MLDS_SIG_HINT_AT (MLDS_SIG_Z_AT + MLD_L * MLD_Z_BYTES)

_Static_assert(MLDSA87_SK_LEN == MLDS_SK_T0_AT + MLD_K * MLDS_T0_BYTES, "FIPS 204 Table 2 sk size");
_Static_assert(MLDSA87_SIG_LEN == MLDS_SIG_HINT_AT + MLD_HINT_BYTES, "FIPS 204 Table 2 sig size");

#ifdef CH_CPU_RUNTIME
// What a host object's signer computes once for each signature, before
// the first round, and keeps until the last (docs/decisions.md 191): A,
// which comes from rho and is public, and the NTT of each polynomial of
// s1, s2 and t0, which are secret. It is 80,896 bytes, so a device
// object keeps decision 159's round, which computes these again in each
// round.
typedef struct {
    mld_poly s1_hat[MLD_L];
    mld_poly s2_hat[MLD_K];
    mld_poly t0_hat[MLD_K];
} mlds_key_hat;

typedef struct {
    mld_poly a_hat[MLD_ENTRIES]; // A in row order, A[i][j] at i * MLD_L + j, in the NTT domain
    mlds_key_hat key;            // the secrets, which the signer wipes
} mlds_expanded;
#endif

// The working state of one round of the rejection loop.
typedef struct {
    mld_poly yz[MLD_L]; // NTT(y), then z
    mld_poly w[MLD_K];  // w = A y, then w - c s2, each in [0, q)
    // The commit's sums of a row of w, where a row's entries of A are sampled one at a time, or
    // the two polynomials the later steps read. The commit writes NTT(c) last, after its last
    // row, so the two never hold values at once (docs/decisions.md 349).
    union {
        struct {
            mld_poly c_hat; // NTT(c)
            mld_poly s_hat; // one polynomial of s1, s2 or t0, as each step needs it
        };
        mld_row_sums sums;
    };
    mld_poly product; // an entry of A, w1, or c times a polynomial of s2 or t0
    uint8_t c_tilde[MLDSA87_CTILDE_LEN];
    uint8_t hints[MLD_K][MLD_N / 8]; // the hint of each coefficient, one bit each
    uint32_t cpu; // the session's ch_cfg.cpu, which mldsa_sign_poly.h's dispatchers read
#ifdef CH_CPU_RUNTIME
    // The key and A that mlds_expand wrote, or NULL: each step then decodes
    // and samples what it needs, as in a device object.
    const mlds_expanded *ex;
#endif
} mlds_round;

// The entries of A that key generation holds: a group of the sampler of several entries where a
// row is not a whole number of groups, since the group then runs on into the next row, and one
// entry otherwise (docs/decisions.md 354). So it is MLD_WIDE_ENTRIES, three, in an arm64 host
// object, and one in every other object. An x86-64 host object samples a whole row at a time on
// a frame of its own (mldsa_sign_steps.c).
#ifdef MLD_WIDE_ENTRIES
#if MLD_L % MLD_WIDE_ENTRIES != 0
#define MLDS_KEYGEN_ROOM MLD_WIDE_ENTRIES
#endif
#endif
#ifndef MLDS_KEYGEN_ROOM
#define MLDS_KEYGEN_ROOM 1
#endif

// The working state of key generation: NTT(s1), one row of t, the room for
// entries of A, the sums of a row whose entries are sampled apart, one group
// of polynomials of s2, and the three seeds.
typedef struct {
    mld_poly s1_hat[MLD_L];
    mld_poly row;
    mld_poly room[MLDS_KEYGEN_ROOM];
    mld_row_sums sums;
    mld_poly s2[MLDS_STREAM_GROUP];
    uint8_t seeds[128]; // rho, rho' and K (FIPS 204 Algorithm 6, step 1)
    uint32_t cpu;       // the session's ch_cfg.cpu, as in mlds_round
} mlds_keygen_state;

// ExpandS's polynomials nonce to nonce + count - 1 of rho' into p[0] to p[count - 1] (FIPS 204
// Algorithm 33), each the polynomial mlds_sample_eta writes, for count from 1 to
// MLDS_STREAM_GROUP. Returns 1 when each holds 256 coefficients, and 0 otherwise. For a count
// of 2 or more and a cpu that mlds_wide_streams_run admits, the streams run several at a time on
// the multi-state Keccak, whose call wipes what it leaves (docs/decisions.md 309).
uint32_t mlds_sample_eta_group(uint32_t cpu, mld_poly *p, const uint8_t rho_prime[64],
                               uint16_t nonce, unsigned count);

// row = NTT^-1(sum over j of A[i][j] o v_hat[j]), each coefficient in
// [0, q), with room for the entries of A. A is public and v_hat
// is not, so each sum is mldsa_sign_poly.c's mlds_poly_row, with one
// reduction for each coefficient, and v_hat is a transform's output, as its
// bounds require (docs/decisions.md 349). sums holds the sums between
// entries that are sampled apart. Returns 1, or 0 with row zeroed when an
// entry of A stops at its sampling bound, so that key generation reads
// defined values on that path too. cpu is the session's ch_cfg.cpu, which
// picks the sums' path (mldsa_sign_poly.h).
//
// Where room holds a group of entries (MLDS_KEYGEN_ROOM above one), the last group of row i may
// run on into row i + 1, and the call for row i + 1 reads its entries from room
// (docs/decisions.md 354). So key generation calls it for rows 0 to MLD_K - 1 in turn, with one
// room and one cpu, and stops at the first row that returns 0.
int mlds_matrix_row(uint32_t cpu, mld_poly *row, mld_poly room[MLDS_KEYGEN_ROOM],
                    mld_row_sums *sums, const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                    const mld_poly v_hat[MLD_L]);

// Returns 1 when every coefficient of s1 and s2 in sk is in [-2, 2], and 0
// otherwise. It writes st->s_hat. A key that fails gives the same answer
// at every call, so the answer is public.
uint32_t mlds_key_in_range(mlds_round *st, const uint8_t sk[MLDSA87_SK_LEN]);

#ifdef CH_CPU_RUNTIME
// Writes A, NTT(s1), NTT(s2) and NTT(t0) of sk to ex (FIPS 204 Algorithm 7, steps 1 to 5), with A
// on the four-way Keccak for a cpu that holds CH_CPU_AVX2 on x86-64, and on the three Keccak
// states on arm64. Returns 1 when every coefficient of s1 and s2 is in [-2, 2] and every entry of
// A holds 256 coefficients, and 0 otherwise. Each answer is public, as mlds_key_in_range's is and
// as a sampler's bound is (FIPS 204 Appendix C). ex holds secrets on every path, and the caller
// wipes ex->key.
uint32_t mlds_expand(mlds_expanded *ex, uint32_t cpu, const uint8_t sk[MLDSA87_SK_LEN]);
#endif

// The commitment w = A y and the challenge for it (FIPS 204 Algorithm 7,
// steps 11 to 17): writes NTT(y) to st->yz, for a y with each coefficient
// in (-gamma1, gamma1], w to st->w with each coefficient in [0, q),
// c-tilde to st->c_tilde and NTT(c) to st->c_hat. st->yz keeps NTT(y), so
// mlds_response squeezes no stream (docs/decisions.md 313), and the sums of
// w take A one row at a time, each sum with one reduction for each
// coefficient (docs/decisions.md 349). w1Encode of each row goes into the
// hash of mu in the order of the rows. Each entry of A comes from st->ex in
// a host object that set it, and is sampled from the rho in sk otherwise.
// Returns 1, or 0 when a sampler stops at its bound.
int mlds_commit(mlds_round *st, const uint8_t *sk, const uint8_t mu[MLDSA_MU_LEN],
                const uint8_t rho2[64], unsigned kappa);

// z = y + c s1 into st->yz (FIPS 204 Algorithm 7, steps 18 to 20 and 23),
// from the NTT(y) that mlds_commit left in st->yz, for a y with each
// coefficient in (-gamma1, gamma1]: one inverse NTT of NTT(c) o NTT(s1[j])
// + NTT(y[j]) for each j, with one reduction for the product and the sum
// (docs/decisions.md 349). NTT(s1) comes from st->ex where it is set, and
// from sk otherwise. c s1 is under beta in absolute value, so z is under
// q / 2, and the centered result is z exactly. Returns 1 when a coefficient
// of z reaches gamma1 - beta, and 0 otherwise.
uint32_t mlds_response(mlds_round *st, const uint8_t *sk);

// Row i of the low-bits check, the ct0 check and the hints (FIPS 204
// Algorithm 7, steps 21 to 28), for a w in [0, q). The hint of a
// coefficient is MakeHint(-ct0, w - cs2 + ct0): whether the high bits of
// w - cs2 + ct0 and of w - cs2 differ. Sets the row's hint bits in
// st->hints, which the caller cleared, and adds their count to *count.
// Writes w - cs2 to st->w[i]. NTT(s2[i]) and NTT(t0[i]) come from st->ex
// where it is set, and from sk otherwise. Returns 1 when a check rejects the round,
// and 0 otherwise.
uint32_t mlds_hint_row(mlds_round *st, const uint8_t *sk, unsigned i, uint32_t *count);

// sigEncode (FIPS 204 Algorithm 26) of the round that passed: c-tilde, z
// as gamma1 - z at 20 bits, and the hints as HintBitPack writes them. The
// round passed, so every byte here is the signature's, which is public, and
// at most omega hints are set. A hint past omega would write no position,
// so sig takes 4627 bytes and no more for any st.
void mlds_encode(uint8_t sig[MLDSA87_SIG_LEN], const mlds_round *st);

// Row i of t = A s1 + s2, and its two halves (FIPS 204 Algorithm 6, steps
// 4 to 6): t1 into pk and t0 into sk, with s2[i] into sk, from st's seeds
// and NTT(s1). Returns 1, or 0 when a sampler stops at its bound.
uint32_t mlds_keygen_row(mlds_keygen_state *st, uint8_t *sk, uint8_t *pk, unsigned i);

#endif
