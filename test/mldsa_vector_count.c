// mldsa_vector.h's five entries as counts over mldsa_poly.c's loops
// (test/mldsa_vector_count.h). bin/mldsa_runtime_test links this file in
// place of mldsa_vector.c.
#include "mldsa_vector_count.h"

#include "mldsa_sign_pack.h"
#include "mldsa_sign_poly.h"
#include "mldsa_vector.h"

mldsa_vector_calls mldsa_vector_counted;
unsigned long mldsa_eta_counted;

#if MLD_VECTOR_ETA

uint32_t mld_vector_eta_entries(uint16_t *entries, const uint8_t *stream, size_t bytes) {
    mldsa_eta_counted++;
    return mlds_eta_entries(entries, stream, 0, bytes, 0);
}

#endif

unsigned long mldsa_eta_avx2_counted;

#if MLD_VECTOR_ETA && defined(__x86_64__)

uint32_t mld_vector_eta_entries_avx2(uint16_t *entries, const uint8_t *stream, size_t bytes) {
    mldsa_eta_avx2_counted++;
    return mlds_eta_entries(entries, stream, 0, bytes, 0);
}

#endif

unsigned long mldsa_eta_passes_counted;

int mldsa_eta_as_expected(uint32_t cpu, unsigned long entries) {
    unsigned long passes = 0;
#if MLD_VECTOR_ETA_PASSES
    passes = mld_vector_eta_passes_run(cpu) ? entries : 0;
#else
    (void)cpu;
#endif
    // On x86-64 the entries run on AVX2 where the passes do (docs/decisions.md 336).
    unsigned long wide = 0;
#if MLD_VECTOR_ETA && defined(__x86_64__)
    wide = passes;
#endif
    return mldsa_eta_counted == entries - wide && mldsa_eta_avx2_counted == wide &&
           mldsa_eta_passes_counted == passes;
}

#if MLD_VECTOR_ETA_PASSES

// The coefficients of the entries by what a move is: the kept entry at position i lands at
// position i less its move. A position no entry lands on gives -2. This loop branches on the
// entries, which a test may do.
void mld_vector_eta_coefficients(mld_poly *p, uint16_t entries[MLD_VECTOR_ETA_ROOM]) {
    mldsa_eta_passes_counted++;
    uint8_t code[MLD_N] = {0};
    for (uint32_t i = 0; i < MLD_VECTOR_ETA_HALVES; i++) {
        uint32_t kept = entries[i] & 7U;
        uint32_t to = i - ((uint32_t)entries[i] >> MLD_VECTOR_ETA_MOVE_AT);
        if (kept != 0 && to < MLD_N) {
            code[to] = (uint8_t)kept;
        }
        // The call overwrites the entries (mldsa_vector.h), as the lanes' passes do.
        entries[i] = 0;
    }
    for (unsigned n = 0; n < MLD_N; n++) {
        p->coeffs[n] = code[n] == 0 ? -MLDS_ETA : (int32_t)code[n] - (MLDS_ETA + 1);
    }
}

#endif

unsigned long mldsa_round_counted;

unsigned long mldsa_round_avx512_counted;
unsigned mldsa_round_avx512_kinds;
unsigned long mldsa_use_hint_avx512_counted;
unsigned long mldsa_use_hint_neon_counted;
unsigned long mldsa_invntt_finish_counted;
unsigned long mldsa_center_freeze_counted;

#if MLD_VECTOR_ROUND && defined(__x86_64__)
int mldsa_round_as_expected(uint32_t cpu, unsigned long signer, unsigned long hint_rows) {
    int wide = (cpu & CH_CPU_AVX512) != 0;
    unsigned kinds = signer != 0 && wide ? 7U : 0U;
    return (mldsa_round_counted != 0) == (signer != 0) && mldsa_round_avx512_kinds == kinds &&
           mldsa_use_hint_avx512_counted == (wide ? hint_rows : 0UL) &&
           mldsa_use_hint_neon_counted == 0 && mldsa_invntt_finish_counted == 0;
}
#elif MLD_VECTOR_ROUND
int mldsa_round_as_expected(uint32_t cpu, unsigned long signer, unsigned long hint_rows) {
    (void)cpu;
    return (mldsa_round_counted != 0) == (signer != 0) && mldsa_round_avx512_kinds == 0 &&
           mldsa_use_hint_avx512_counted == 0 && mldsa_use_hint_neon_counted == hint_rows &&
           (mldsa_invntt_finish_counted != 0) == (signer != 0) && mldsa_center_freeze_counted == 0;
}
#else
int mldsa_round_as_expected(uint32_t cpu, unsigned long signer, unsigned long hint_rows) {
    (void)cpu;
    (void)signer;
    (void)hint_rows;
    return mldsa_round_counted == 0 && mldsa_round_avx512_kinds == 0 &&
           mldsa_use_hint_avx512_counted == 0 && mldsa_use_hint_neon_counted == 0;
}
#endif

#if MLD_VECTOR_ROUND

void mld_vector_center(mld_poly *p) {
    mldsa_round_counted++;
    mldsa_center_freeze_counted++;
    mlds_poly_center(p);
}

void mld_vector_freeze(mld_poly *p) {
    mldsa_round_counted++;
    mldsa_center_freeze_counted++;
    mlds_poly_freeze(p);
}

// An arm64 host object's inverse NTT that ends in the center or the freeze: a count of its own,
// and the counts and the loops of the inverse NTT (docs/decisions.md 352).
void mld_vector_invntt_center(mld_poly *p) {
    mldsa_invntt_finish_counted++;
    mld_vector_invntt_tomont(p);
    mlds_poly_center(p);
}

void mld_vector_invntt_freeze(mld_poly *p) {
    mldsa_invntt_finish_counted++;
    mld_vector_invntt_tomont(p);
    mlds_poly_freeze(p);
}

uint32_t mld_vector_low_check(mld_poly *w, const mld_poly *cs2) {
    mldsa_round_counted++;
    uint32_t reject = 0;
    int32_t r0 = 0;
    for (unsigned n = 0; n < MLD_N; n++) {
        w->coeffs[n] = mlds_freeze(w->coeffs[n] - cs2->coeffs[n]);
        (void)mlds_decompose(w->coeffs[n], &r0);
        reject |= mlds_at_least(r0, MLD_GAMMA2 - MLD_BETA);
    }
    return reject;
}

uint32_t mld_vector_hints(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                          uint32_t *count) {
    mldsa_round_counted++;
    uint32_t reject = 0;
    int32_t unused = 0;
    for (unsigned n = 0; n < MLD_N; n++) {
        reject |= mlds_at_least(ct0->coeffs[n], MLD_GAMMA2);
        int32_t before = mlds_decompose(w->coeffs[n], &unused);
        int32_t after = mlds_decompose(mlds_freeze(w->coeffs[n] + ct0->coeffs[n]), &unused);
        uint32_t hint = (mlds_mask_eq((uint32_t)before, (uint32_t)after) & 1U) ^ 1U;
        hints[n / 8] |= (uint8_t)(hint << (n % 8));
        *count += hint;
    }
    return reject;
}

void mld_vector_w1(uint8_t w1[MLD_W1_BYTES], const mld_poly *w) {
    mldsa_round_counted++;
    mld_poly high;
    int32_t r0 = 0;
    for (unsigned n = 0; n < MLD_N; n++) {
        high.coeffs[n] = mlds_decompose(w->coeffs[n], &r0);
    }
    mlds_pack(w1, &high, 4, 0);
}

void mld_vector_unpack_mask(mld_poly *p, const uint8_t in[MLD_Z_BYTES]) {
    mldsa_round_counted++;
    mlds_unpack(p, in, 20, MLD_GAMMA1);
}

#ifdef __aarch64__
void mld_vector_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                         size_t hint_count) {
    mldsa_use_hint_neon_counted++;
    mld_poly_use_hint(out, w, hints, hint_count);
}
#endif

#endif

#if MLD_VECTOR

void mld_vector_ntt(mld_poly *p) {
    mldsa_vector_counted.ntt++;
    mld_poly_ntt(p);
}

void mld_vector_invntt_tomont(mld_poly *p) {
    mldsa_vector_counted.invntt++;
    mld_poly_invntt_tomont(p);
}

void mld_vector_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    mldsa_vector_counted.pointwise++;
    mld_poly_pointwise(r, a, b);
}

void mld_vector_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                    unsigned count, unsigned flags) {
    mldsa_vector_counted.row++;
    mld_poly_row(r, sum, a, b, count, flags);
}

void mld_vector_product_plus(mld_poly *r, const mld_poly *a, const mld_poly *b,
                             const mld_poly *addend) {
    mldsa_vector_counted.product_plus++;
    for (unsigned n = 0; n < MLD_N; n++) {
        r->coeffs[n] = mlds_mul_plus(a->coeffs[n], b->coeffs[n], addend->coeffs[n]);
    }
}

#ifdef __x86_64__
// The sixteen lanes' entries, each a count of its own beside the count of its kind.
void mld_avx512_ntt(mld_poly *p) {
    mldsa_vector_counted.avx512++;
    mld_vector_ntt(p);
}

void mld_avx512_invntt_tomont(mld_poly *p) {
    mldsa_vector_counted.avx512++;
    mld_vector_invntt_tomont(p);
}

void mld_avx512_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    mldsa_vector_counted.avx512++;
    mld_vector_pointwise(r, a, b);
}

void mld_avx512_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                    unsigned count, unsigned flags) {
    mldsa_vector_counted.avx512++;
    mld_vector_row(r, sum, a, b, count, flags);
}

void mld_avx512_product_plus(mld_poly *r, const mld_poly *a, const mld_poly *b,
                             const mld_poly *addend) {
    mldsa_vector_counted.avx512++;
    mld_vector_product_plus(r, a, b, addend);
}

// The round's calls and UseHint on sixteen lanes, each a count beside the call of eight lanes
// or the loop (docs/decisions.md 329).
void mld_avx512_center(mld_poly *p) {
    mldsa_round_avx512_counted++;
    mldsa_round_avx512_kinds |= 1U;
    mld_vector_center(p);
}

uint32_t mld_avx512_low_check(mld_poly *w, const mld_poly *cs2) {
    mldsa_round_avx512_counted++;
    mldsa_round_avx512_kinds |= 2U;
    return mld_vector_low_check(w, cs2);
}

uint32_t mld_avx512_hints(const mld_poly *w, const mld_poly *ct0, uint8_t hints[MLD_N / 8],
                          uint32_t *count) {
    mldsa_round_avx512_counted++;
    mldsa_round_avx512_kinds |= 4U;
    return mld_vector_hints(w, ct0, hints, count);
}

void mld_avx512_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                         size_t hint_count) {
    mldsa_use_hint_avx512_counted++;
    mld_poly_use_hint(out, w, hints, hint_count);
}
#endif

#endif
