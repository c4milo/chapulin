// ML-DSA-87 verification (FIPS 204 Algorithms 3 and 8): the decoding of
// the key and the signature, the hashes, and the order of the polynomial
// steps. mldsa_poly.c holds the arithmetic.
//
// The matrix A is never held whole. Each row of w is A[i] o NTT(z) -
// NTT(c) o NTT(t1[i] * 2^d), and each entry A[i][j] is sampled from rho
// just before its product, so one entry, the sum, NTT(z) and NTT(c) are
// the polynomials alive at once. Each row's w1 bytes go into the hash at
// once, so w1 is never held whole either (docs/decisions.md 154). A row
// sums the product of -NTT(c) and NTT(t1[i] * 2^d) beside A's. A host
// object samples several entries at a time, and sums each row's products in
// 64 bits with one reduction for each coefficient (docs/decisions.md 349 as
// amended).
#include "mldsa.h"

#include "ct.h"
#include "mldsa_avx2.h"
#include "mldsa_neon.h"
#include "mldsa_poly.h"
#include "mldsa_vector.h"
#include "sha3.h"

// Where the parts of a signature start (FIPS 204 Algorithm 27, sigDecode).
#define MLD_SIG_Z_AT MLDSA87_CTILDE_LEN
#define MLD_SIG_HINT_AT (MLD_SIG_Z_AT + MLD_L * MLD_Z_BYTES)

_Static_assert(MLDSA87_PK_LEN == MLD_RHO_BYTES + MLD_K * MLD_T1_BYTES, "FIPS 204 Table 2 pk size");
_Static_assert(MLDSA87_SIG_LEN == MLD_SIG_HINT_AT + MLD_HINT_BYTES, "FIPS 204 Table 2 sig size");

// The transforms and the products this object runs, for a session whose
// ch_cfg.cpu is cpu. A host object runs them on mldsa_vector.c's lanes
// where mld_vector_runs takes cpu for public operands: on arm64 in every
// session, and on x86-64 in a session whose cpu holds CH_CPU_AVX2. Every
// input of verification is public, so no other bit picks the lanes. Every
// other call runs mldsa_poly.c's loops, which CBMC proves and which
// bin/mldsa_vector_equiv_test holds the lanes to.
static void mld_ntt(uint32_t cpu, mld_poly *p) {
#if MLD_VECTOR
    if (mld_vector_runs(cpu, 0)) {
        mld_lanes_ntt(cpu, p);
        return;
    }
#else
    (void)cpu;
#endif
    mld_poly_ntt(p);
}

static void mld_invntt_tomont(uint32_t cpu, mld_poly *p) {
#if MLD_VECTOR
    if (mld_vector_runs(cpu, 0)) {
        mld_lanes_invntt_tomont(cpu, p);
        return;
    }
#else
    (void)cpu;
#endif
    mld_poly_invntt_tomont(p);
}

#ifdef CH_CPU_RUNTIME
static void mld_row(uint32_t cpu, mld_poly *r, mld_row_sums *sum, const mld_poly *a,
                    const mld_poly *b, unsigned count, unsigned flags) {
#if MLD_VECTOR
    if (mld_vector_runs(cpu, 0)) {
        mld_lanes_row(cpu, r, sum, a, b, count, flags);
        return;
    }
#else
    (void)cpu;
#endif
    mld_poly_row(r, sum, a, b, count, flags);
}
#endif

// The checks of FIPS 204 Algorithm 21, HintBitUnpack, on the hint
// encoding y: the first omega bytes are positions, and byte omega + i ends
// row i's run of them. Returns 1 when each end is at least the one before
// and at most omega, the positions in each run increase, and every byte
// after the last run is 0. HintBitUnpack returns its failure symbol for
// any other y.
//
// Position at starts a run when it is 0 or when a row ends at it, so the
// order check skips it. One pass over the omega positions makes the order
// check and the zero check. Each loop's count is a constant, so the CBMC
// formula holds no loop whose count depends on y.
static int mld_hints_well_formed(const uint8_t y[MLD_HINT_BYTES]) {
    uint8_t starts_run[MLD_OMEGA + 1] = {0};
    unsigned last = 0;
    for (unsigned i = 0; i < MLD_K; i++) {
        unsigned end = y[MLD_OMEGA + i];
        if (end < last || end > MLD_OMEGA) {
            return 0;
        }
        starts_run[end] = 1;
        last = end;
    }
    for (unsigned at = 0; at < MLD_OMEGA; at++) {
        if (at >= last) {
            if (y[at] != 0) {
                return 0;
            }
        } else if (at > 0 && !starts_run[at] && y[at - 1] >= y[at]) {
            return 0;
        }
    }
    return 1;
}

// The entries of A that a row's buffer holds: MLD_WIDE_ENTRIES in a host
// object that samples several at a time, and one everywhere else.
#ifdef MLD_WIDE_ENTRIES
#define MLD_ROW_CAP MLD_WIDE_ENTRIES
#else
#define MLD_ROW_CAP 1
#endif

#ifdef CH_CPU_RUNTIME
// The count entries of A from A[i][first] on, in row order, into buffer[0] to buffer[count - 1],
// for count up to MLD_ROW_CAP: on the sampler of several entries where mld_wide_runs holds, and one
// entry at a time otherwise. The entries may run on into row i + 1 (docs/decisions.md 354).
// Returns 1, or 0 when an entry stops at its sampling bound.
static int mld_sample_entries(uint32_t cpu, mld_poly buffer[MLD_ROW_CAP],
                              const uint8_t pk[MLDSA87_PK_LEN], unsigned i, unsigned first,
                              unsigned count) {
#ifdef MLD_WIDE_ENTRIES
    if (mld_wide_runs(cpu)) {
        return mld_sample_ntt_wide(cpu, buffer, pk, i, first, count);
    }
#endif
    for (unsigned k = 0; k < count; k++) {
        unsigned row = i;
        unsigned column = first + k;
        mld_group_place(&row, &column, MLD_ROW_CAP);
        if (!mld_sample_ntt_cpu(cpu, &buffer[k], pk, (uint8_t)column, (uint8_t)row)) {
            return 0;
        }
    }
    return 1;
}

// Row i of w, A[i] o NTT(z) - NTT(c) o NTT(t1[i] * 2^d), into w_and_z[0], with one reduction
// for each coefficient (docs/decisions.md 349 as amended). minus_c_and_entries[0] holds -NTT(c),
// reduced under q, and w_and_z[0] takes NTT(t1[i] * 2^d) first, so the row's first call of
// mld_row adds that pair's product beside its entries'. Each call takes the buffer's entries, which
// the sampler writes MLD_ROW_CAP at a time in row order (docs/decisions.md 354). On x86-64 the
// buffer holds the whole row, so the row is one call of MLD_ROW_PRODUCTS products, and its sums
// stay in registers. On arm64 it holds three entries, and wide holds the sums between the calls.
// There a group may run on into the next row: row i's first entries are then the ones the call
// for row i - 1 sampled last, from buffer[held] on. The row's first call takes -NTT(c) from the
// slot just before them, buffer[held - 1], whose entry row i - 1 has summed. The last call writes w
// over w_and_z[0]. So challenge calls this for rows 0 to MLD_K - 1 in turn, with one buffer.
// Returns 1, or 0 when an entry stops at its sampling bound.
static int mld_row_sum(uint32_t cpu, mld_poly minus_c_and_entries[1 + MLD_ROW_CAP],
                       mld_row_sums *wide, unsigned i, const uint8_t pk[MLDSA87_PK_LEN],
                       mld_poly w_and_z[1 + MLD_L]) {
    mld_poly *w = &w_and_z[0];
    mld_poly *buffer = &minus_c_and_entries[1];
    mld_poly_unpack_t1_shifted(w, pk + MLD_RHO_BYTES + (size_t)i * MLD_T1_BYTES);
    mld_ntt(cpu, w);
    unsigned first = 0;
#ifdef MLD_WIDE_CROSSES_ROWS
    _Static_assert(MLD_ROW_CAP < MLD_L, "a row's held entries do not end it");
    unsigned held = i * MLD_L % MLD_ROW_CAP;
    if (held != 0) {
        first = MLD_ROW_CAP - held;
        minus_c_and_entries[held] = minus_c_and_entries[0];
        mld_row(cpu, w, wide, &minus_c_and_entries[held], w_and_z, 1 + first, MLD_ROW_FIRST);
    }
#endif
    for (unsigned take = 0; first < MLD_L; first += take) {
        unsigned count = mld_group_count(i * MLD_L + first, MLD_ROW_CAP);
        if (!mld_sample_entries(cpu, buffer, pk, i, first, count)) {
            return 0;
        }
        take = mld_group_take(first, count, MLD_ROW_CAP);
        unsigned last = first + take == MLD_L ? MLD_ROW_LAST : 0U;
        if (first == 0) {
            mld_row(cpu, w, wide, minus_c_and_entries, w_and_z, 1 + take, MLD_ROW_FIRST | last);
        } else {
            mld_row(cpu, w, wide, buffer, &w_and_z[1 + first], take, last);
        }
    }
    return 1;
}
#else
// The same row in a device object, which has no space for a row's 64-bit sums: each product
// takes its own reduction, the sum of MLD_ROW_PRODUCTS products none, and then mld_poly_reduce
// brings each coefficient within the inverse NTT's bound (docs/decisions.md 349 as amended).
// The buffer's one entry takes NTT(t1[i] * 2^d) first. Returns 1, or 0 when an entry stops at
// its sampling bound.
static int mld_row_sum(uint32_t cpu, mld_poly minus_c_and_entries[1 + MLD_ROW_CAP], unsigned i,
                       const uint8_t pk[MLDSA87_PK_LEN], mld_poly w_and_z[1 + MLD_L]) {
    mld_poly *w = &w_and_z[0];
    mld_poly *entry = &minus_c_and_entries[1];
    mld_poly_unpack_t1_shifted(entry, pk + MLD_RHO_BYTES + (size_t)i * MLD_T1_BYTES);
    mld_ntt(cpu, entry);
    mld_poly_pointwise(w, &minus_c_and_entries[0], entry);
    for (unsigned j = 0; j < MLD_L; j++) {
        if (!mld_sample_ntt_cpu(cpu, entry, pk, (uint8_t)j, (uint8_t)i)) {
            return 0;
        }
        mld_poly_pointwise_acc(w, entry, &w_and_z[1 + j]);
    }
    mld_poly_reduce(w);
    return 1;
}
#endif

// w1Encode of row i of w'_Approx (FIPS 204 Algorithm 8, steps 9 and 10), which mld_row_sum
// writes into w_and_z[0]. Returns 0 when an entry of A stops at its sampling bound.
static int mld_row_w1(uint32_t cpu, uint8_t w1[MLD_W1_BYTES], unsigned i,
                      const uint8_t pk[MLDSA87_PK_LEN], const uint8_t sig[MLDSA87_SIG_LEN],
                      mld_poly minus_c_and_entries[1 + MLD_ROW_CAP], mld_poly w_and_z[1 + MLD_L]) {
#ifdef CH_CPU_RUNTIME
#if MLD_ROW_CAP < MLD_L
    mld_row_sums wide;
    mld_row_sums *sums = &wide;
#else
    mld_row_sums *sums = NULL;
#endif
    int sampled = mld_row_sum(cpu, minus_c_and_entries, sums, i, pk, w_and_z);
#else
    int sampled = mld_row_sum(cpu, minus_c_and_entries, i, pk, w_and_z);
#endif
    if (!sampled) {
        return 0;
    }
    mld_poly *w = &w_and_z[0];
    mld_invntt_tomont(cpu, w);
    const uint8_t *y = sig + MLD_SIG_HINT_AT;
    unsigned first = i == 0 ? 0 : y[MLD_OMEGA + i - 1];
    unsigned end = y[MLD_OMEGA + i];
    mld_lanes_use_hint(cpu, w1, w, y + first, end - first);
    return 1;
}

// mldsa87_challenge with every hash and every transform on cpu, the
// session's ch_cfg.cpu, or 0 for a call that holds none (mld_absorb,
// mld_ntt).
static int challenge(uint32_t cpu, uint8_t c_tilde[MLDSA87_CTILDE_LEN],
                     const uint8_t pk[MLDSA87_PK_LEN], const uint8_t mu[MLDSA_MU_LEN],
                     const uint8_t sig[MLDSA87_SIG_LEN]) {
    if (!mld_hints_well_formed(sig + MLD_SIG_HINT_AT)) {
        return 0;
    }
    // NTT(z) from w_and_z[1] on, and each row of w in w_and_z[0].
    mld_poly w_and_z[1 + MLD_L];
    for (unsigned j = 0; j < MLD_L; j++) {
        mld_poly *z_hat = &w_and_z[1 + j];
        if (!mld_poly_unpack_z(z_hat, sig + MLD_SIG_Z_AT + (size_t)j * MLD_Z_BYTES)) {
            return 0;
        }
        mld_ntt(cpu, z_hat);
    }
    // -NTT(c) in minus_c_and_entries[0], and each row's entries of A after it.
    mld_poly minus_c_and_entries[1 + MLD_ROW_CAP];
    mld_poly *minus_c = &minus_c_and_entries[0];
    if (!mld_sample_in_ball_cpu(cpu, minus_c, sig)) {
        return 0;
    }
    mld_ntt(cpu, minus_c);
    mld_poly_negate(minus_c);
    shake h;
    shake256_init(&h);
    mld_absorb(cpu, &h, mu, MLDSA_MU_LEN);
    for (unsigned i = 0; i < MLD_K; i++) {
        uint8_t w1[MLD_W1_BYTES];
        if (!mld_row_w1(cpu, w1, i, pk, sig, minus_c_and_entries, w_and_z)) {
            return 0;
        }
        mld_absorb(cpu, &h, w1, sizeof w1);
    }
    mld_squeeze(cpu, &h, c_tilde, MLDSA87_CTILDE_LEN);
    return 1;
}

int mldsa87_challenge(uint8_t c_tilde[MLDSA87_CTILDE_LEN], const uint8_t pk[MLDSA87_PK_LEN],
                      const uint8_t mu[MLDSA_MU_LEN], const uint8_t sig[MLDSA87_SIG_LEN]) {
    return challenge(0, c_tilde, pk, mu, sig);
}

// mldsa87_verify with every hash on cpu, as challenge.
static int verify(uint32_t cpu, const uint8_t *pk, size_t pk_len, const uint8_t *msg,
                  size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig,
                  size_t sig_len) {
    if (pk_len != MLDSA87_PK_LEN || sig_len != MLDSA87_SIG_LEN || ctx_len > MLDSA_CONTEXT_MAX) {
        return 0;
    }
    // tr = H(pk, 64), then mu = H(tr || M', 64), where M' is the domain
    // byte 0 for pure ML-DSA, the context's length, the context and the
    // message (FIPS 204 Algorithm 3 step 5, Algorithm 8 steps 6 and 7).
    uint8_t tr[64];
    shake h;
    shake256_init(&h);
    mld_absorb(cpu, &h, pk, MLDSA87_PK_LEN);
    mld_squeeze(cpu, &h, tr, sizeof tr);
    const uint8_t prefix[2] = {0, (uint8_t)ctx_len};
    uint8_t mu[MLDSA_MU_LEN];
    shake256_init(&h);
    mld_absorb(cpu, &h, tr, sizeof tr);
    mld_absorb(cpu, &h, prefix, sizeof prefix);
    mld_absorb(cpu, &h, ctx, ctx_len);
    mld_absorb(cpu, &h, msg, msg_len);
    mld_squeeze(cpu, &h, mu, sizeof mu);
    uint8_t c_tilde[MLDSA87_CTILDE_LEN];
    if (!challenge(cpu, c_tilde, pk, mu, sig)) {
        return 0;
    }
    return ct_memeq(c_tilde, sig, MLDSA87_CTILDE_LEN) == 1;
}

int mldsa87_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len) {
    return verify(0, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len);
}

#ifdef CH_CPU_RUNTIME
int mldsa87_verify_cpu(uint32_t cpu, const uint8_t *pk, size_t pk_len, const uint8_t *msg,
                       size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig,
                       size_t sig_len) {
    return verify(cpu, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len);
}

int mldsa87_challenge_cpu(uint32_t cpu, uint8_t c_tilde[MLDSA87_CTILDE_LEN],
                          const uint8_t pk[MLDSA87_PK_LEN], const uint8_t mu[MLDSA_MU_LEN],
                          const uint8_t sig[MLDSA87_SIG_LEN]) {
    return challenge(cpu, c_tilde, pk, mu, sig);
}
#endif
