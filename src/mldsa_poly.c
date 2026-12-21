// The polynomial layer of ML-DSA-87 verification: the NTT and its
// inverse, the products in the NTT domain, the unpacking of t1 and z, the
// hints, and the two samplers (FIPS 204 sections 7.1 to 7.6). The zetas in
// mldsa_zetas.h are FIPS 204's twiddle factors, and each product with one is
// Barrett's, mld_barrett_mul, which leaves no 2^-32 factor. Every input is
// public.
#include "mldsa_poly.h"

#include "mldsa_zetas.h"
#include "sha3.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
#include <arm_neon.h>
#endif

void mld_poly_reduce(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i++) {
        p->coeffs[i] = mld_reduce32(p->coeffs[i]);
    }
}

// Cooley-Tukey, eight layers, the span halving from 128 to 1. The inputs
// are under 6291200 after the reduction, and each layer adds a product
// under q, so the output is under 6291200 + 8q, below 2^27.
void mld_poly_ntt(mld_poly *p) {
    int32_t *w = p->coeffs;
    mld_poly_reduce(p);
    unsigned m = 0;
    for (unsigned len = 128; len >= 1; len >>= 1) {
        for (unsigned start = 0; start < MLD_N; start += 2 * len) {
            m++;
            int32_t zeta = MLD_ZETAS[m];
            int32_t zeta_twisted = MLD_ZETAS_TWISTED[m];
            for (unsigned j = start; j < start + len; j++) {
                int32_t t = mld_barrett_mul(w[j + len], zeta, zeta_twisted);
                w[j + len] = w[j] - t;
                w[j] = w[j] + t;
            }
        }
    }
}

// Gentleman-Sande, eight layers, the span doubling from 1 to 128, with
// FIPS 204's negated twiddles. The inputs lie within MLD_INVERSE_MAX's
// bound, [-2^23, 2^23), and none is reduced first (docs/decisions.md 154
// as amended). A sum doubles its bound each layer, so after seven it lies
// in [-2^30, 2^30 - 128], and the last layer's sum and difference lie in
// [-2^31, 2^31 - 128]. A difference is multiplied by a twiddle, and so is
// under q. Every coefficient is then multiplied by MLD_INVNTT_FACTOR =
// 2^32 / 256 mod q: the 1/256 of eight layers, and the 2^32 that the
// pointwise product's 2^-32 takes away. The last layer does that multiply
// itself. Its sum takes a product with MLD_INVNTT_FACTOR, and its
// difference one product with MLD_ZETA_LAST_SCALED in place of two, so each
// output is congruent to FIPS 204's and under q (docs/decisions.md 351 and
// 360).
void mld_poly_invntt_tomont(mld_poly *p) {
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
                w[j + len] = mld_barrett_mul(t - w[j + len], zeta, zeta_twisted);
            }
        }
    }
    for (unsigned j = 0; j < MLD_N / 2; j++) {
        int32_t t = w[j];
        w[j] = mld_barrett_mul(t + w[j + MLD_N / 2], MLD_INVNTT_FACTOR, MLD_INVNTT_FACTOR_TWISTED);
        w[j + MLD_N / 2] = mld_barrett_mul(t - w[j + MLD_N / 2], MLD_ZETA_LAST_SCALED,
                                           MLD_ZETA_LAST_SCALED_TWISTED);
    }
}

void mld_poly_pointwise(mld_poly *r, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i++) {
        r->coeffs[i] = mld_mul_reduced(a->coeffs[i], b->coeffs[i]);
    }
}

// acc is under 7q and the product under q, so the sum is under 8q, below 2^26.
void mld_poly_pointwise_acc(mld_poly *acc, const mld_poly *a, const mld_poly *b) {
    for (unsigned i = 0; i < MLD_N; i++) {
        int32_t product = mld_mul_bounded(a->coeffs[i], b->coeffs[i]);
        acc->coeffs[i] = acc->coeffs[i] + product;
    }
}

// Each coefficient's products are read before r is written, so r may be an operand.
void mld_poly_row(mld_poly *r, mld_row_sums *sum, const mld_poly *a, const mld_poly *b,
                  unsigned count, unsigned flags) {
    for (unsigned i = 0; i < MLD_N; i++) {
        int64_t s = (flags & MLD_ROW_FIRST) != 0 ? 0 : sum->coeffs[i];
        for (unsigned k = 0; k < count; k++) {
            s += mld_row_product(a[k].coeffs[i], b[k].coeffs[i]);
        }
        if ((flags & MLD_ROW_LAST) != 0) {
            r->coeffs[i] = mld_row_reduce(s);
        } else {
            sum->coeffs[i] = s;
        }
    }
}

// The reduction comes first, so the negation of a value at most 6291200 fits int32_t.
void mld_poly_negate(mld_poly *p) {
    for (unsigned i = 0; i < MLD_N; i++) {
        p->coeffs[i] = -mld_reduce32(p->coeffs[i]);
    }
}

// Four 10-bit coefficients from each five bytes, the low bits first.
void mld_poly_unpack_t1_shifted(mld_poly *p, const uint8_t in[MLD_T1_BYTES]) {
    for (size_t i = 0; i < MLD_N / 4; i++) {
        const uint8_t *b = in + 5 * i;
        uint32_t c0 = ((uint32_t)b[0] | (uint32_t)b[1] << 8) & 0x3ffU;
        uint32_t c1 = ((uint32_t)b[1] >> 2 | (uint32_t)b[2] << 6) & 0x3ffU;
        uint32_t c2 = ((uint32_t)b[2] >> 4 | (uint32_t)b[3] << 4) & 0x3ffU;
        uint32_t c3 = ((uint32_t)b[3] >> 6 | (uint32_t)b[4] << 2) & 0x3ffU;
        p->coeffs[4 * i] = (int32_t)(c0 << MLD_D);
        p->coeffs[4 * i + 1] = (int32_t)(c1 << MLD_D);
        p->coeffs[4 * i + 2] = (int32_t)(c2 << MLD_D);
        p->coeffs[4 * i + 3] = (int32_t)(c3 << MLD_D);
    }
}

// Two 20-bit values from each five bytes, the low bits first. Each
// coefficient is gamma1 minus its value, in -2^19 + 1 .. 2^19.
int mld_poly_unpack_z(mld_poly *p, const uint8_t in[MLD_Z_BYTES]) {
    const int32_t bound = MLD_GAMMA1 - MLD_BETA;
    int under = 1;
    for (size_t i = 0; i < MLD_N / 2; i++) {
        const uint8_t *b = in + 5 * i;
        uint32_t v0 = ((uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16) & 0xfffffU;
        uint32_t v1 = ((uint32_t)b[2] >> 4 | (uint32_t)b[3] << 4 | (uint32_t)b[4] << 12) & 0xfffffU;
        int32_t z0 = MLD_GAMMA1 - (int32_t)v0;
        int32_t z1 = MLD_GAMMA1 - (int32_t)v1;
        p->coeffs[2 * i] = z0;
        p->coeffs[2 * i + 1] = z1;
        if (z0 >= bound || z0 <= -bound || z1 >= bound || z1 <= -bound) {
            under = 0;
        }
    }
    return under;
}

// The hint of coefficient c is 1 when the next position in the list is c.
// The list's positions increase, so one pass over the coefficients reads
// it whole. A list out of order leaves its later positions unread, and
// mldsa.c refuses such a list before it calls this.
void mld_poly_use_hint(uint8_t out[MLD_W1_BYTES], const mld_poly *w, const uint8_t *hints,
                       size_t hint_count) {
    size_t next = 0;
    for (unsigned i = 0; i < MLD_W1_BYTES; i++) {
        uint32_t nibble[2];
        for (unsigned half = 0; half < 2; half++) {
            unsigned c = 2 * i + half;
            uint32_t hint = 0;
            if (next < hint_count && hints[next] == c) {
                hint = 1;
                next++;
            }
            nibble[half] = mld_use_hint_coefficient(w->coeffs[c], hint);
        }
        out[i] = (uint8_t)(nibble[0] | nibble[1] << 4);
    }
}

unsigned mld_sample_groups(mld_poly *p, unsigned j, const uint8_t *buf, size_t groups) {
    for (size_t group = 0; group < groups && j < MLD_N; group++) {
        const uint8_t *b = buf + 3 * group;
        uint32_t candidate = (uint32_t)b[0] | (uint32_t)b[1] << 8 | ((uint32_t)b[2] & 0x7fU) << 16;
        if (candidate < MLD_Q) {
            p->coeffs[j] = (int32_t)candidate;
            j++;
        }
    }
    return j;
}

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

// The 32-bit lanes that hold the candidates of four groups, from the 16 bytes at a load: lane g
// takes bytes 3g, 3g + 1 and 3g + 2 of group g, the first byte low, and TBL writes zero into its
// high byte for the index 0xff. The first load reads bytes 0 to 15 of a step's 24, whose bytes 0
// to 11 hold groups 0 to 3. The second reads bytes 8 to 23, whose bytes 4 to 15 hold groups 4 to
// 7. So the two read the step's bytes and no other.
static const uint8_t MLD_CANDIDATE_BYTES[2][16] = {
    {0, 1, 2, 0xff, 3, 4, 5, 0xff, 6,  7,  8,  0xff, 9,  10, 11, 0xff},
    {4, 5, 6, 0xff, 7, 8, 9, 0xff, 10, 11, 12, 0xff, 13, 14, 15, 0xff},
};

// The four candidates of four groups, candidate g in lane g, in the order mld_sample_groups reads
// them. The AND clears bit 23, so each lane holds b0 | b1 << 8 | (b2 & 0x7f) << 16, the value
// CoeffFromThreeBytes reads (FIPS 204 Algorithm 14).
static inline uint32x4_t mld_candidates_neon(const uint8_t *at, uint8x16_t bytes) {
    uint32x4_t lanes = vreinterpretq_u32_u8(vqtbl1q_u8(vld1q_u8(at), bytes));
    return vandq_u32(lanes, vdupq_n_u32(0x7fffffU));
}

unsigned mld_sample_groups_neon(mld_poly *p, unsigned j, const uint8_t *buf, size_t groups) {
    const uint8x16_t first = vld1q_u8(MLD_CANDIDATE_BYTES[0]);
    const uint8x16_t second = vld1q_u8(MLD_CANDIDATE_BYTES[1]);
    const uint32x4_t q = vdupq_n_u32(MLD_Q);
    size_t group = 0;
    for (; group + 8 <= groups && j <= MLD_N - 8; group += 8) {
        const uint8_t *step = buf + 3 * group;
        uint32x4_t low = mld_candidates_neon(step, first);
        uint32x4_t high = mld_candidates_neon(step + 8, second);
        uint32x4_t below = vandq_u32(vcltq_u32(low, q), vcltq_u32(high, q));
        if (vminvq_u32(below) != 0) {
            vst1q_s32(&p->coeffs[j], vreinterpretq_s32_u32(low));
            vst1q_s32(&p->coeffs[j + 4], vreinterpretq_s32_u32(high));
            j += 8;
        } else {
            j = mld_sample_groups(p, j, step, 8);
        }
    }
    return mld_sample_groups(p, j, buf + 3 * group, groups - group);
}

#endif // CH_CPU_RUNTIME && __aarch64__

int mld_sample_ntt(mld_poly *p, const uint8_t rho[MLD_RHO_BYTES], uint8_t s, uint8_t r) {
    return mld_sample_ntt_cpu(0, p, rho, s, r);
}

int mld_sample_ntt_cpu(uint32_t cpu, mld_poly *p, const uint8_t rho[MLD_RHO_BYTES], uint8_t s,
                       uint8_t r) {
    const uint8_t index[2] = {s, r};
    uint8_t block[SHAKE128_RATE];
    shake xof;
    // rho and the two indices are public, so no wipe follows a squeeze of this stream
    // (docs/decisions.md 236, INV-71).
    shake128_init_public(&xof);
    mld_absorb(cpu, &xof, rho, MLD_RHO_BYTES);
    mld_absorb(cpu, &xof, index, sizeof index);
    unsigned j = 0;
    for (unsigned n = 0; n < MLD_SAMPLE_BLOCKS && j < MLD_N; n++) {
        mld_squeeze(cpu, &xof, block, sizeof block);
#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
        j = mld_sample_groups_neon(p, j, block, MLD_SAMPLE_BLOCK_GROUPS);
#else
        j = mld_sample_groups(p, j, block, MLD_SAMPLE_BLOCK_GROUPS);
#endif
    }
    return j == MLD_N;
}

// The first 8 bytes give 64 sign bits, the low bit first, and the sampler
// uses the first tau. Each later byte is a position j, kept when j <= i.
// Then c[i] takes c[j], and c[j] takes the next sign.
int mld_sample_in_ball(mld_poly *c, const uint8_t c_tilde[64]) {
    return mld_sample_in_ball_cpu(0, c, c_tilde);
}

int mld_sample_in_ball_cpu(uint32_t cpu, mld_poly *c, const uint8_t c_tilde[64]) {
    uint8_t stream[MLD_BALL_BYTES];
    shake xof;
    shake256_init(&xof);
    mld_absorb(cpu, &xof, c_tilde, 64);
    mld_squeeze(cpu, &xof, stream, sizeof stream);
    uint64_t signs = 0;
    for (unsigned b = 0; b < 8; b++) {
        signs |= (uint64_t)stream[b] << (8 * b);
    }
    for (unsigned n = 0; n < MLD_N; n++) {
        c->coeffs[n] = 0;
    }
    unsigned i = MLD_N - MLD_TAU;
    for (unsigned at = 8; at < MLD_BALL_BYTES && i < MLD_N; at++) {
        unsigned j = stream[at];
        if (j > i) {
            continue;
        }
        c->coeffs[i] = c->coeffs[j];
        c->coeffs[j] = 1 - 2 * (int32_t)(signs & 1U);
        signs >>= 1;
        i++;
    }
    return i == MLD_N;
}
