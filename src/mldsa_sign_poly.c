// The constant-time ring arithmetic of ML-DSA-87 signing. Contract in
// mldsa_sign_poly.h. The transforms are mldsa_poly.c's, layer for layer and
// twiddle for twiddle, with each product on mlds_barrett_mul: the same values
// and the same bounds, so mldsa_poly.c's comments hold here. Each loop's
// count is a constant, and no coefficient decides a branch or an index.
#include "mldsa_sign_poly.h"

#include "mldsa_zetas.h"

static void mlds_poly_reduce(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i++) {
        p->coeffs[i] = mlds_reduce32(p->coeffs[i]);
    }
}

void mlds_poly_ntt(mld_poly *p) {
    int32_t *w = p->coeffs;
    mlds_poly_reduce(p);
    unsigned m = 0;
    for (unsigned len = 128; len >= 1; len >>= 1) {
        for (unsigned start = 0; start < MLD_N; start += 2 * len) {
            m++;
            int32_t zeta = MLD_ZETAS[m];
            int32_t zeta_twisted = MLD_ZETAS_TWISTED[m];
            for (unsigned j = start; j < start + len; j++) {
                int32_t t = mlds_barrett_mul(w[j + len], zeta, zeta_twisted);
                w[j + len] = w[j] - t;
                w[j] = w[j] + t;
            }
        }
    }
}

void mlds_poly_invntt_tomont(mld_poly *p) {
    int32_t *w = p->coeffs;
    unsigned m = MLD_N;
    for (unsigned len = 1; len < MLD_N / 2; len <<= 1) {
        for (unsigned start = 0; start < MLD_N; start += 2 * len) {
            m--;
            int32_t zeta = -MLD_ZETAS[m];
            int32_t zeta_twisted = -MLD_ZETAS_TWISTED[m];
            for (unsigned j = start; j < start + len; j++) {
                int32_t t = w[j];
                w[j] = t + w[j + len];
                w[j + len] = mlds_barrett_mul(t - w[j + len], zeta, zeta_twisted);
            }
        }
    }
    for (unsigned j = 0; j < MLD_N / 2; j++) {
        int32_t t = w[j];
        w[j] = mlds_barrett_mul(t + w[j + MLD_N / 2], MLD_INVNTT_FACTOR, MLD_INVNTT_FACTOR_TWISTED);
        w[j + MLD_N / 2] = mlds_barrett_mul(t - w[j + MLD_N / 2], MLD_ZETA_LAST_SCALED,
                                            MLD_ZETA_LAST_SCALED_TWISTED);
    }
}

void mlds_poly_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i++) {
        r->coeffs[i] = mlds_mul_reduced(a->coeffs[i], b->coeffs[i]);
    }
}

// One entry of a row that starts, continues or ends a sum, each in a loop over the
// coefficients alone. A device object makes every call of a row this way, and so does a host
// object where no wide sampler runs. The flags are public (docs/decisions.md 349).
static void mlds_row_entry(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                           unsigned flags) {
    if (flags == MLD_ROW_FIRST) {
        for (unsigned i = 0; i < MLD_N; i++) {
            sum->coeffs[i] = mlds_row_product(a->coeffs[i], b->coeffs[i]);
        }
    } else if (flags == MLD_ROW_LAST) {
        for (unsigned i = 0; i < MLD_N; i++) {
            r->coeffs[i] =
                mlds_row_reduce(sum->coeffs[i] + mlds_row_product(a->coeffs[i], b->coeffs[i]));
        }
    } else {
        for (unsigned i = 0; i < MLD_N; i++) {
            sum->coeffs[i] += mlds_row_product(a->coeffs[i], b->coeffs[i]);
        }
    }
}

// mld_poly_row's loop on the signer's product and reduction, with one entry that starts,
// continues or ends a sum in mlds_row_entry. flags and count are public.
void mlds_poly_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                   unsigned count, unsigned flags) {
    if (count == 1 && flags != (MLD_ROW_FIRST | MLD_ROW_LAST)) {
        mlds_row_entry(r, sum, a, b, flags);
        return;
    }
    for (unsigned i = 0; i < MLD_N; i++) {
        int64_t s = (flags & MLD_ROW_FIRST) != 0 ? 0 : sum->coeffs[i];
        for (unsigned k = 0; k < count; k++) {
            s += mlds_row_product(a[k].coeffs[i], b[k].coeffs[i]);
        }
        if ((flags & MLD_ROW_LAST) != 0) {
            r->coeffs[i] = mlds_row_reduce(s);
        } else {
            sum->coeffs[i] = s;
        }
    }
}

void mlds_poly_product(mld_poly *r, const mld_poly *a_hat, const mld_poly *b_hat) {
    mlds_poly_pointwise(r, a_hat, b_hat);
    mlds_poly_invntt_tomont(r);
    for (unsigned i = 0; i < MLD_N; i++) {
        r->coeffs[i] = mlds_center(r->coeffs[i]);
    }
}

// Each coefficient reads its three operands before it writes r, so r may be any of them.
void mlds_poly_product_plus(mld_poly *r, const mld_poly *a_hat, const mld_poly *b_hat,
                            const mld_poly *addend_hat) {
    for (unsigned i = 0; i < MLD_N; i++) {
        r->coeffs[i] = mlds_mul_plus(a_hat->coeffs[i], b_hat->coeffs[i], addend_hat->coeffs[i]);
    }
    mlds_poly_invntt_tomont(r);
    for (unsigned i = 0; i < MLD_N; i++) {
        r->coeffs[i] = mlds_center(r->coeffs[i]);
    }
}

void mlds_poly_invntt_freeze(mld_poly *p) {
    mlds_poly_invntt_tomont(p);
    for (unsigned i = 0; i < MLD_N; i++) {
        p->coeffs[i] = mlds_freeze(p->coeffs[i]);
    }
}

#if MLD_VECTOR
// The last loops of mlds_poly_product and mlds_poly_invntt_freeze, which
// the dispatchers run after the lanes. An object without the lanes holds
// neither, so its code stays as the device specs and the harnesses read it.
void mlds_poly_center(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i++) {
        p->coeffs[i] = mlds_center(p->coeffs[i]);
    }
}

void mlds_poly_freeze(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i++) {
        p->coeffs[i] = mlds_freeze(p->coeffs[i]);
    }
}
#endif
