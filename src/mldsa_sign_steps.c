// The steps of one round of ML-DSA-87's rejection loop (FIPS 204
// Algorithm 7), and a row of key generation (Algorithm 6). Contract in
// mldsa_sign_steps.h.
//
// In a device object neither s1, s2 nor t0 is held whole in the NTT
// domain. Each step that needs one polynomial of them decodes it from sk
// and transforms it, so a round holds NTT(y) or z, w, NTT(c) and two
// polynomials of work: 18 of them, 18 kB (docs/decisions.md 159). Each
// entry of A is sampled from rho just before its product, as the verifier
// samples it (mldsa.c), and the commit's sums of a row take the buffer of
// NTT(c) and of one polynomial of work (docs/decisions.md 349). A host object's signer runs
// mlds_expand once for each signature, and each step then reads A and the three NTTs from st->ex
// (docs/decisions.md 191).
#include "mldsa_sign_steps.h"

#include "ct.h"
#include "mldsa_sign_poly.h"
#include "sha3.h"

#ifdef MLDS_WIDE_STREAMS
// The bytes each secret stream absorbs: a 64-byte seed, then the nonce, its low byte first (FIPS
// 204 Algorithms 33 and 34).
#define MLDS_STREAM_INPUT 66
// The SHAKE256 blocks that hold ExpandMask's MLDS_MASK_BYTES and RejBoundedPoly's
// MLDS_ETA_STREAM_BYTES.
#define MLDS_MASK_BLOCKS ((MLDS_MASK_BYTES + SHAKE256_RATE - 1) / SHAKE256_RATE)
#define MLDS_ETA_BLOCKS ((MLDS_ETA_STREAM_BYTES + SHAKE256_RATE - 1) / SHAKE256_RATE)

// The SHAKE256 streams of seed with the nonces nonce to nonce + count - 1, blocks blocks each,
// into out[0] to out[count - 1], on the multi-state Keccak. A stream past count takes the last
// nonce again, and nothing reads it. The call wipes the states, the stack below it and the
// vector registers (mldsa_avx2.h, mldsa_neon.h), and this function wipes its copies of the seed.
static void wide_streams(uint32_t cpu, uint8_t *const out[MLDS_WIDE_STREAMS], size_t blocks,
                         const uint8_t seed[64], uint16_t nonce, unsigned count) {
    uint8_t input[MLDS_WIDE_STREAMS][MLDS_STREAM_INPUT];
    const uint8_t *in[MLDS_WIDE_STREAMS];
    for (unsigned k = 0; k < MLDS_WIDE_STREAMS; k++) {
        uint16_t n = (uint16_t)(nonce + (k < count ? k : count - 1));
        for (unsigned b = 0; b < 64; b++) {
            input[k][b] = seed[b];
        }
        input[k][64] = (uint8_t)n;
        input[k][65] = (uint8_t)(n >> 8);
        in[k] = input[k];
    }
    mlds_shake256_wide(cpu, out, blocks, in, MLDS_STREAM_INPUT, count);
    ct_wipe(input, sizeof input);
}

// mlds_expand_mask for nonce to nonce + count - 1 into p[0] to p[count - 1], from streams
// squeezed several at a time.
static void expand_mask_wide(uint32_t cpu, mld_poly *p, const uint8_t rho2[64], uint16_t nonce,
                             unsigned count) {
    uint8_t stream[MLDS_WIDE_STREAMS][MLDS_MASK_BLOCKS * SHAKE256_RATE];
    uint8_t *out[MLDS_WIDE_STREAMS];
    for (unsigned k = 0; k < MLDS_WIDE_STREAMS; k++) {
        out[k] = stream[k];
    }
    wide_streams(cpu, out, MLDS_MASK_BLOCKS, rho2, nonce, count);
    for (unsigned k = 0; k < count; k++) {
#if MLD_VECTOR_ROUND
        if (mlds_lanes_run(cpu)) {
            mld_vector_unpack_mask(&p[k], stream[k]);
            continue;
        }
#endif
        mlds_unpack(&p[k], stream[k], 20, MLD_GAMMA1);
    }
    ct_wipe(stream, sizeof stream);
}

// mlds_sample_eta for nonce to nonce + count - 1 into p[0] to p[count - 1], from streams
// squeezed several at a time.
static uint32_t sample_eta_wide(uint32_t cpu, mld_poly *p, const uint8_t rho_prime[64],
                                uint16_t nonce, unsigned count) {
    uint8_t stream[MLDS_WIDE_STREAMS][MLDS_ETA_BLOCKS * SHAKE256_RATE];
    uint8_t *out[MLDS_WIDE_STREAMS];
    for (unsigned k = 0; k < MLDS_WIDE_STREAMS; k++) {
        out[k] = stream[k];
    }
    wide_streams(cpu, out, MLDS_ETA_BLOCKS, rho_prime, nonce, count);
    uint32_t ok = 1;
    for (unsigned k = 0; k < count; k++) {
        ok &= mlds_eta_from_stream_cpu(cpu, &p[k], stream[k]);
    }
    ct_wipe(stream, sizeof stream);
    return ok;
}
#endif // MLDS_WIDE_STREAMS

// ExpandMask's polynomials nonce to nonce + count - 1 of rho2 into p[0] to p[count - 1], each
// the polynomial mlds_expand_mask writes, for count from 1 to MLDS_STREAM_GROUP. A count of one
// runs mlds_expand_mask, which takes less time than several states with one read.
static void expand_mask_group(uint32_t cpu, mld_poly *p, const uint8_t rho2[64], uint16_t nonce,
                              unsigned count) {
#ifdef MLDS_WIDE_STREAMS
    if (count > 1 && mlds_wide_streams_run(cpu)) {
        expand_mask_wide(cpu, p, rho2, nonce, count);
        return;
    }
    for (unsigned k = 0; k < count; k++) {
        mlds_expand_mask(cpu, &p[k], rho2, (uint16_t)(nonce + k));
    }
#else
    // A group holds one polynomial in this object (MLDS_STREAM_GROUP).
    (void)count;
    mlds_expand_mask(cpu, p, rho2, nonce);
#endif
}

uint32_t mlds_sample_eta_group(uint32_t cpu, mld_poly *p, const uint8_t rho_prime[64],
                               uint16_t nonce, unsigned count) {
#ifdef MLDS_WIDE_STREAMS
    if (count > 1 && mlds_wide_streams_run(cpu)) {
        return sample_eta_wide(cpu, p, rho_prime, nonce, count);
    }
    uint32_t ok = 1;
    for (unsigned k = 0; k < count; k++) {
        ok &= mlds_sample_eta(cpu, &p[k], rho_prime, (uint16_t)(nonce + k));
    }
#else
    // A group holds one polynomial in this object (MLDS_STREAM_GROUP).
    (void)count;
    uint32_t ok = mlds_sample_eta(cpu, p, rho_prime, nonce);
#endif
    return ok;
}

// The flags of the call of mlds_row that adds products first to first + count - 1 of a row's
// MLD_L.
static unsigned row_flags(unsigned first, unsigned count) {
    return (first == 0 ? MLD_ROW_FIRST : 0U) | (first + count == MLD_L ? MLD_ROW_LAST : 0U);
}

#ifdef MLD_WIDE_ENTRIES
// The sum mlds_matrix_row computes before its inverse NTT, with A's entries sampled
// MLD_WIDE_ENTRIES at a time in row order into buffer (docs/decisions.md 354): on the eight-way or
// the four-way Keccak on x86-64 (mldsa_avx2.h) and on the three Keccak states on arm64
// (mldsa_neon.h). On x86-64 a group is a whole row, so one call of mlds_row sums it, its sums
// stay in registers, and its buffer is this frame's: buffer is not read. On arm64 a group of three
// may run on into the next row. Row i then first sums the entries that the call for row i - 1
// sampled last, from buffer[held] on, and its own last group may leave entries in buffer for row i
// + 1. sums holds the sums between the calls. Returns 1, or 0 when an entry stops at its sampling
// bound. The entries are public, so buffer is not wiped.
static int mlds_matrix_row_wide(uint32_t cpu, mld_poly *row, mld_row_sums *sums,
                                mld_poly buffer[MLDS_KEYGEN_CAP], const uint8_t rho[MLD_RHO_BYTES],
                                unsigned i, const mld_poly v_hat[MLD_L]) {
    unsigned first = 0;
#if MLDS_KEYGEN_CAP == 1
    // A row is a whole number of groups here, so no entry is left for the next row, and the
    // group's buffer is this frame's.
    (void)buffer;
    mld_poly group[MLD_WIDE_ENTRIES];
#else
    mld_poly *group = buffer;
    _Static_assert(MLD_WIDE_ENTRIES < MLD_L, "a row's held entries do not end it");
    unsigned held = i * MLD_L % MLD_WIDE_ENTRIES;
    if (held != 0) {
        first = MLD_WIDE_ENTRIES - held;
        mlds_row(cpu, row, sums, &group[held], v_hat, first, MLD_ROW_FIRST);
    }
#endif
    for (unsigned take = 0; first < MLD_L; first += take) {
        unsigned count = mld_group_count(i * MLD_L + first, MLD_WIDE_ENTRIES);
        if (!mld_sample_ntt_wide(cpu, group, rho, i, first, count)) {
            return 0;
        }
        take = mld_group_take(first, count, MLD_WIDE_ENTRIES);
        mlds_row(cpu, row, sums, group, &v_hat[first], take, row_flags(first, take));
    }
    return 1;
}
#endif // MLD_WIDE_ENTRIES

// The sum mlds_matrix_row computes before its inverse NTT: on the sampler of several entries where
// mld_wide_runs holds, and otherwise each entry sampled into buffer[0], and its sums held in sums
// between the entries.
static int mlds_matrix_row_sum(uint32_t cpu, mld_poly *row, mld_poly buffer[MLDS_KEYGEN_CAP],
                               mld_row_sums *sums, const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                               const mld_poly v_hat[MLD_L]) {
#ifdef MLD_WIDE_ENTRIES
    if (mld_wide_runs(cpu)) {
        return mlds_matrix_row_wide(cpu, row, sums, buffer, rho, i, v_hat);
    }
#endif
    for (unsigned j = 0; j < MLD_L; j++) {
        if (!mld_sample_ntt_cpu(cpu, &buffer[0], rho, (uint8_t)j, (uint8_t)i)) {
            return 0;
        }
        mlds_row(cpu, row, sums, &buffer[0], &v_hat[j], 1, row_flags(j, 1));
    }
    return 1;
}

int mlds_matrix_row(uint32_t cpu, mld_poly *row, mld_poly buffer[MLDS_KEYGEN_CAP],
                    mld_row_sums *sums, const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                    const mld_poly v_hat[MLD_L]) {
    if (!mlds_matrix_row_sum(cpu, row, buffer, sums, rho, i, v_hat)) {
        // Defined values for the caller. Its ct_wipe of its state
        // writes zero to row afterwards as well.
        for (unsigned n = 0; n < MLD_N; n++) {
            row->coeffs[n] = 0;
        }
#if MLDS_KEYGEN_CAP > 1
        // And for the next row, which reads the entries this row's last group left in buffer.
        for (unsigned k = 0; k < MLDS_KEYGEN_CAP; k++) {
            for (unsigned n = 0; n < MLD_N; n++) {
                buffer[k].coeffs[n] = 0;
            }
        }
#endif
        return 0;
    }
    mlds_invntt_freeze(cpu, row);
    return 1;
}

#ifdef CH_CPU_RUNTIME
// A into a_hat in row order, each entry sampled in the NTT domain from rho. Returns 1, or 0 when
// an entry stops at its sampling bound. Where the object samples several entries at a time
// (MLD_WIDE_ENTRIES), each call takes the next MLD_WIDE_ENTRIES entries in row order straight
// into a_hat: a row on x86-64 for a cpu that holds CH_CPU_AVX2, and on arm64 three entries that
// may run on from one row into the next, so A's 56 entries take 18 groups and two entries alone
// (docs/decisions.md 354). Each entry is public.
static int expand_matrix(uint32_t cpu, mld_poly a_hat[MLD_ENTRIES],
                         const uint8_t rho[MLD_RHO_BYTES]) {
    unsigned i = 0;
    unsigned j = 0;
#ifdef MLD_WIDE_ENTRIES
    if (mld_wide_runs(cpu)) {
        for (unsigned at = 0; at < MLD_ENTRIES; at += MLD_WIDE_ENTRIES) {
            unsigned count = mld_group_count(at, MLD_WIDE_ENTRIES);
            if (!mld_sample_ntt_wide(cpu, &a_hat[at], rho, i, j, count)) {
                return 0;
            }
            // A group holds at most MLD_L entries, so the next one starts at most one row on.
            j += count;
            if (j >= MLD_L) {
                j -= MLD_L;
                i += 1;
            }
        }
        return 1;
    }
#endif
    for (unsigned at = 0; at < MLD_ENTRIES; at++) {
        if (!mld_sample_ntt_cpu(cpu, &a_hat[at], rho, (uint8_t)j, (uint8_t)i)) {
            return 0;
        }
        mld_next_entry(&i, &j);
    }
    return 1;
}

uint32_t mlds_expand(mlds_expanded *ex, uint32_t cpu, const uint8_t sk[MLDSA87_SK_LEN]) {
    uint32_t ok = 1;
    for (unsigned j = 0; j < MLD_L; j++) {
        ok &= mlds_unpack_eta(&ex->key.s1_hat[j], sk + MLDS_SK_S1_AT + (size_t)j * MLDS_ETA_BYTES);
        mlds_ntt(cpu, &ex->key.s1_hat[j]);
    }
    for (unsigned i = 0; i < MLD_K; i++) {
        ok &= mlds_unpack_eta(&ex->key.s2_hat[i], sk + MLDS_SK_S2_AT + (size_t)i * MLDS_ETA_BYTES);
        mlds_ntt(cpu, &ex->key.s2_hat[i]);
        mlds_unpack(&ex->key.t0_hat[i], sk + MLDS_SK_T0_AT + (size_t)i * MLDS_T0_BYTES, 13,
                    1 << (MLD_D - 1));
        mlds_ntt(cpu, &ex->key.t0_hat[i]);
    }
    ok &= (uint32_t)expand_matrix(cpu, ex->a_hat, sk);
    return ok;
}

#endif // CH_CPU_RUNTIME

// Row i of w = A NTT(y), in the NTT domain, into st->w[i]: the sum over j of A[i][j] o
// NTT(y[j]), with one reduction for each coefficient (docs/decisions.md 349). Where st->ex is
// set, the row's entries are there, and the sums stay in registers. Otherwise each entry is
// sampled from the rho in sk into st->product, and st->sums holds the sums between the entries.
// Returns 1, or 0 when an entry stops at its sampling bound.
static int commit_row(mlds_round *st, const uint8_t *sk, unsigned i) {
#ifdef CH_CPU_RUNTIME
    if (st->ex != NULL) {
        mlds_row(st->cpu, &st->w[i], NULL, &st->ex->a_hat[(size_t)i * MLD_L], st->yz, MLD_L,
                 MLD_ROW_FIRST | MLD_ROW_LAST);
        return 1;
    }
#endif
    for (unsigned j = 0; j < MLD_L; j++) {
        if (!mld_sample_ntt_cpu(st->cpu, &st->product, sk, (uint8_t)j, (uint8_t)i)) {
            return 0;
        }
        mlds_row(st->cpu, &st->w[i], &st->sums, &st->product, &st->yz[j], 1, row_flags(j, 1));
    }
    return 1;
}

// NTT of the polynomial of sk at part, decoded at bits and offset into
// st->s_hat. Returns st->s_hat.
static const mld_poly *decoded_hat(mlds_round *st, const uint8_t *part, unsigned bits,
                                   int32_t offset) {
    mlds_unpack(&st->s_hat, part, bits, offset);
    mlds_ntt(st->cpu, &st->s_hat);
    return &st->s_hat;
}

// NTT(s1[j]): st->ex's copy, or decoded from sk into st->s_hat.
static const mld_poly *s1_hat(mlds_round *st, const uint8_t *sk, unsigned j) {
#ifdef CH_CPU_RUNTIME
    if (st->ex != NULL) {
        return &st->ex->key.s1_hat[j];
    }
#endif
    (void)mlds_unpack_eta(&st->s_hat, sk + MLDS_SK_S1_AT + (size_t)j * MLDS_ETA_BYTES);
    mlds_ntt(st->cpu, &st->s_hat);
    return &st->s_hat;
}

// NTT(s2[i]): st->ex's copy, or decoded from sk into st->s_hat.
static const mld_poly *s2_hat(mlds_round *st, const uint8_t *sk, unsigned i) {
#ifdef CH_CPU_RUNTIME
    if (st->ex != NULL) {
        return &st->ex->key.s2_hat[i];
    }
#endif
    return decoded_hat(st, sk + MLDS_SK_S2_AT + (size_t)i * MLDS_ETA_BYTES, 3, MLDS_ETA);
}

// NTT(t0[i]): st->ex's copy, or decoded from sk into st->s_hat.
static const mld_poly *t0_hat(mlds_round *st, const uint8_t *sk, unsigned i) {
#ifdef CH_CPU_RUNTIME
    if (st->ex != NULL) {
        return &st->ex->key.t0_hat[i];
    }
#endif
    return decoded_hat(st, sk + MLDS_SK_T0_AT + (size_t)i * MLDS_T0_BYTES, 13, 1 << (MLD_D - 1));
}

uint32_t mlds_key_in_range(mlds_round *st, const uint8_t sk[MLDSA87_SK_LEN]) {
    uint32_t ok = 1;
    for (unsigned r = 0; r < MLD_L + MLD_K; r++) {
        ok &= mlds_unpack_eta(&st->s_hat, sk + MLDS_SK_S1_AT + (size_t)r * MLDS_ETA_BYTES);
    }
    return ok;
}

// w1Encode of row i of w, st->w[i] in [0, q), into w1: on the round's lanes where the products
// run on lanes (MLD_VECTOR_ROUND), and through st->product otherwise. *r0 takes the low bits,
// which w1 does not read.
static void commit_w1(mlds_round *st, uint8_t w1[MLD_W1_BYTES], unsigned i, int32_t *r0) {
#if MLD_VECTOR_ROUND
    if (mlds_lanes_run(st->cpu)) {
        mld_vector_w1(w1, &st->w[i]);
        return;
    }
#endif
    for (unsigned n = 0; n < MLD_N; n++) {
        st->product.coeffs[n] = mlds_decompose(st->w[i].coeffs[n], r0);
    }
    mlds_pack(w1, &st->product, 4, 0);
}

int mlds_commit(mlds_round *st, const uint8_t *sk, const uint8_t mu[MLDSA_MU_LEN],
                const uint8_t rho2[64], unsigned kappa) {
    for (unsigned j = 0; j < MLD_L; j += MLDS_STREAM_GROUP) {
        expand_mask_group(st->cpu, &st->yz[j], rho2, (uint16_t)(kappa + j),
                          mlds_group_count(j, MLD_L));
    }
    // NTT(y) takes y's place in st->yz, and mlds_response computes z from it.
    for (unsigned j = 0; j < MLD_L; j++) {
        mlds_ntt(st->cpu, &st->yz[j]);
    }
    for (unsigned i = 0; i < MLD_K; i++) {
        if (!commit_row(st, sk, i)) {
            return 0;
        }
    }
    shake h;
    shake256_init(&h);
    mld_absorb(st->cpu, &h, mu, MLDSA_MU_LEN);
    uint8_t w1[MLD_W1_BYTES];
    int32_t r0 = 0; // the low bits, which w1 does not read
    for (unsigned i = 0; i < MLD_K; i++) {
        mlds_invntt_freeze(st->cpu, &st->w[i]);
        commit_w1(st, w1, i, &r0);
        mld_absorb(st->cpu, &h, w1, sizeof w1);
    }
    mld_squeeze(st->cpu, &h, st->c_tilde, sizeof st->c_tilde);
    ct_wipe(&h, sizeof h);
    ct_wipe(w1, sizeof w1);
    uint32_t placed = mlds_sample_in_ball(st->cpu, &st->c_hat, st->c_tilde);
    mlds_ntt(st->cpu, &st->c_hat);
    // SampleInBall at its bound, which ends the call (FIPS 204 Appendix C).
    CT_DECLASSIFY(&placed, sizeof placed);
    return placed == 1;
}

uint32_t mlds_response(mlds_round *st, const uint8_t *sk) {
    uint32_t reject = 0;
    for (unsigned j = 0; j < MLD_L; j++) {
        mlds_product_plus(st->cpu, &st->yz[j], &st->c_hat, s1_hat(st, sk, j), &st->yz[j]);
        for (unsigned n = 0; n < MLD_N; n++) {
            reject |= mlds_at_least(st->yz[j].coeffs[n], MLD_GAMMA1 - MLD_BETA);
        }
    }
    return reject;
}

// c times the polynomial whose NTT is hat, into st->product.
static void times_c(mlds_round *st, const mld_poly *hat) {
    mlds_product(st->cpu, &st->product, &st->c_hat, hat);
}

uint32_t mlds_hint_row(mlds_round *st, const uint8_t *sk, unsigned i, uint32_t *count) {
    uint32_t reject = 0;
    int32_t r0 = 0;
    int32_t unused = 0; // the low bits, which a hint does not read
    times_c(st, s2_hat(st, sk, i));
#if MLD_VECTOR_ROUND
    // The same two loops on the round's lanes, where the products run on lanes.
    if (mlds_lanes_run(st->cpu)) {
        reject = mld_round_low_check(st->cpu, &st->w[i], &st->product);
        times_c(st, t0_hat(st, sk, i));
        return reject | mld_round_hints(st->cpu, &st->w[i], &st->product, st->hints[i], count);
    }
#endif
    for (unsigned n = 0; n < MLD_N; n++) {
        int32_t r = mlds_freeze(st->w[i].coeffs[n] - st->product.coeffs[n]);
        st->w[i].coeffs[n] = r;
        (void)mlds_decompose(r, &r0);
        reject |= mlds_at_least(r0, MLD_GAMMA2 - MLD_BETA);
    }
    times_c(st, t0_hat(st, sk, i));
    for (unsigned n = 0; n < MLD_N; n++) {
        int32_t ct0 = st->product.coeffs[n];
        reject |= mlds_at_least(ct0, MLD_GAMMA2);
        int32_t before = mlds_decompose(st->w[i].coeffs[n], &unused);
        int32_t after = mlds_decompose(mlds_freeze(st->w[i].coeffs[n] + ct0), &unused);
        uint32_t hint = (mlds_mask_eq((uint32_t)before, (uint32_t)after) & 1U) ^ 1U;
        st->hints[i][n / 8] |= (uint8_t)(hint << (n % 8));
        *count += hint;
    }
    return reject;
}

void mlds_encode(uint8_t sig[MLDSA87_SIG_LEN], const mlds_round *st) {
    for (unsigned b = 0; b < MLDSA87_CTILDE_LEN; b++) {
        sig[b] = st->c_tilde[b];
    }
    for (unsigned j = 0; j < MLD_L; j++) {
        mlds_pack(sig + MLDS_SIG_Z_AT + (size_t)j * MLD_Z_BYTES, &st->yz[j], 20, MLD_GAMMA1);
    }
    // The round passed with at most omega hints, so every position fits
    // the omega bytes. The write tests the count all the same, so that no
    // hint past omega writes past them, whatever the round's verdict.
    uint8_t y[MLD_HINT_BYTES] = {0};
    unsigned count = 0;
    for (unsigned i = 0; i < MLD_K; i++) {
        for (unsigned n = 0; n < MLD_N; n++) {
            if ((st->hints[i][n / 8] >> (n % 8)) & 1U) {
                if (count < MLD_OMEGA) {
                    y[count] = (uint8_t)n;
                }
                count++;
            }
        }
        y[MLD_OMEGA + i] = (uint8_t)count;
    }
    for (unsigned b = 0; b < MLD_HINT_BYTES; b++) {
        sig[MLDS_SIG_HINT_AT + b] = y[b];
    }
}

// Samples the group of s2 that row i starts, when row i starts one, into st->s2. A group of one
// starts at every row. Returns 1 when row i starts no group, and mlds_sample_eta_group's verdict
// when it starts one.
static uint32_t keygen_sample_s2(mlds_keygen_state *st, unsigned i) {
#if MLDS_STREAM_GROUP > 1
    if (i % MLDS_STREAM_GROUP != 0) {
        return 1;
    }
#endif
    return mlds_sample_eta_group(st->cpu, st->s2, st->seeds + 32, (uint16_t)(MLD_L + i),
                                 mlds_group_count(i, MLD_K));
}

uint32_t mlds_keygen_row(mlds_keygen_state *st, uint8_t *sk, uint8_t *pk, unsigned i) {
    uint32_t ok = (uint32_t)mlds_matrix_row(st->cpu, &st->row, st->buffer, &st->sums, st->seeds, i,
                                            st->s1_hat);
    // Row i reads s2[i] from the group of s2 that the first row of the group sampled.
    ok &= keygen_sample_s2(st, i);
    mld_poly *s2 = &st->s2[mlds_group_at(i)];
    mlds_pack(sk + MLDS_SK_S2_AT + (size_t)i * MLDS_ETA_BYTES, s2, 3, MLDS_ETA);
    // t1 takes row's place and t0 takes s2's, each coefficient once read.
    for (unsigned n = 0; n < MLD_N; n++) {
        int32_t t = mlds_freeze(st->row.coeffs[n] + s2->coeffs[n]);
        st->row.coeffs[n] = mlds_power2round(t, &s2->coeffs[n]);
    }
    mlds_pack(pk + MLD_RHO_BYTES + (size_t)i * MLD_T1_BYTES, &st->row, 10, 0);
    mlds_pack(sk + MLDS_SK_T0_AT + (size_t)i * MLDS_T0_BYTES, s2, 13, 1 << (MLD_D - 1));
    return ok;
}
