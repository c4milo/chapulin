#include "mlkem_vector.h"

// The whole file compiles only in a host object (mlkem_vector.h).
#ifdef CH_CPU_RUNTIME

#include "mlkem_lanes.h"
#include "mlkem_lanes_sums.h"
#include "mlkem_zetas.h"
#include "mlkem_zetas_lanes.h"

// A twiddle factor for each lane, beside its twisted value in the form lanes_barrett_mul takes
// (mlkem_zetas.h, docs/decisions.md 345).
typedef struct {
    lanes zeta;
    lanes zeta_twisted;
} twiddle;

static inline twiddle twiddle_of(lanes zeta, lanes zeta_twisted) {
    twiddle w;
    w.zeta = zeta;
    w.zeta_twisted = lanes_twisted(zeta_twisted);
    return w;
}

// mlk_poly_ntt's butterfly on eight pairs: lo + zeta*hi and lo - zeta*hi.
static inline void butterfly(lanes *lo, lanes *hi, twiddle w) {
    lanes t = lanes_barrett_mul(*hi, w.zeta, w.zeta_twisted);
    *hi = lanes_sub(*lo, t);
    *lo = lanes_add(*lo, t);
}

// mlk_invntt_layer's butterfly on eight pairs: lo + hi, Barrett-reduced when reduce is set, and
// zeta*(hi - lo). reduce is MLK_INVNTT_REDUCED of the layer's span, a constant at each call.
static inline void butterfly_inverse(lanes *lo, lanes *hi, twiddle w, int reduce) {
    lanes t = *lo;
    lanes sum = lanes_add(t, *hi);
    *lo = reduce ? lanes_barrett_reduce(sum) : sum;
    *hi = lanes_barrett_mul(lanes_sub(*hi, t), w.zeta, w.zeta_twisted);
}

// The four vectors at p, p + span, p + 2*span and p + 3*span.
typedef struct {
    lanes v[4];
} four;

static inline four four_load(const int16_t *p, size_t span) {
    four f;
    f.v[0] = lanes_load(p);
    f.v[1] = lanes_load(p + span);
    f.v[2] = lanes_load(p + 2 * span);
    f.v[3] = lanes_load(p + 3 * span);
    return f;
}

static inline void four_store(int16_t *p, size_t span, four f) {
    lanes_store(p, f.v[0]);
    lanes_store(p + span, f.v[1]);
    lanes_store(p + 2 * span, f.v[2]);
    lanes_store(p + 3 * span, f.v[3]);
}

// Two forward layers on four vectors span coefficients apart: the layer of
// span 2*span pairs vectors 0 and 2 and vectors 1 and 3 under wide, then
// the layer of span span pairs vectors 0 and 1 under low and vectors 2 and
// 3 under high.
static inline four four_forward(four f, twiddle wide, twiddle low, twiddle high) {
    butterfly(&f.v[0], &f.v[2], wide);
    butterfly(&f.v[1], &f.v[3], wide);
    butterfly(&f.v[0], &f.v[1], low);
    butterfly(&f.v[2], &f.v[3], high);
    return f;
}

// The same two layers inverted, in the inverse order: the layer of span, then the layer of
// 2 * span, each with its sums Barrett-reduced when MLK_INVNTT_REDUCED names its span.
static inline four four_inverse(four f, twiddle low, twiddle high, twiddle wide, size_t span) {
    butterfly_inverse(&f.v[0], &f.v[1], low, MLK_INVNTT_REDUCED(span));
    butterfly_inverse(&f.v[2], &f.v[3], high, MLK_INVNTT_REDUCED(span));
    butterfly_inverse(&f.v[0], &f.v[2], wide, MLK_INVNTT_REDUCED(2 * span));
    butterfly_inverse(&f.v[1], &f.v[3], wide, MLK_INVNTT_REDUCED(2 * span));
    return f;
}

static inline twiddle twiddle_at(size_t k) {
    return twiddle_of(lanes_broadcast(MLK_ZETAS[k]), lanes_broadcast(MLK_ZETAS_TWISTED[k]));
}

// Entry i of mlkem_zetas_lanes.h, whose two arrays a pass loads as they are: the factor in each
// lane, and its twisted value already in the form lanes_barrett_mul takes (docs/decisions.md 348).
static inline twiddle twiddle_lanes(size_t i) {
    twiddle w;
    w.zeta = lanes_load(MLK_NTT_LANES[i].zeta);
    w.zeta_twisted = lanes_load(MLK_NTT_LANES[i].zeta_twisted);
    return w;
}

// The forward layers of span 8, 4 and 2 on the 16 coefficients at p, the
// block-th 16 of the polynomial, and the Barrett reduction mlk_poly_ntt
// ends with. mlk_poly_ntt reads twiddle 16 + block for the span 8 layer,
// 32 + 2*block and the one after it for span 4, and 64 + 4*block and the
// three after it for span 2: entries 15 + 3*block to 17 + 3*block of
// mlkem_zetas_lanes.h, each in the lanes the layer pairs.
static inline void forward_last_layers(int16_t *p, size_t block) {
    lanes a = lanes_load(p);
    lanes b = lanes_load(p + 8);
    lanes lo;
    lanes hi;
    butterfly(&a, &b, twiddle_lanes(15 + 3 * block));
    lanes_split_quads(a, b, &lo, &hi);
    butterfly(&lo, &hi, twiddle_lanes(16 + 3 * block));
    lanes_join_quads(lo, hi, &a, &b);
    lanes_split_pairs(a, b, &lo, &hi);
    butterfly(&lo, &hi, twiddle_lanes(17 + 3 * block));
    lanes_join_pairs(lo, hi, &a, &b);
    lanes_store(p, lanes_barrett_reduce(a));
    lanes_store(p + 8, lanes_barrett_reduce(b));
}

// The inverse layers of span 2, 4 and 8 on the 16 coefficients at p, the
// block-th 16 of the polynomial, with the Barrett reduction of the span 8
// layer's sums. mlk_poly_invntt reads its twiddles from the top of the
// table down: 127 - 4*block and the three below it for span 2, 63 - 2*block
// and the one below it for span 4, and 31 - block for span 8.
static inline void inverse_first_layers(int16_t *p, size_t block) {
    lanes a = lanes_load(p);
    lanes b = lanes_load(p + 8);
    lanes lo;
    lanes hi;
    lanes_split_pairs(a, b, &lo, &hi);
    butterfly_inverse(&lo, &hi,
                      twiddle_of(lanes_pairs_reversed(&MLK_ZETAS[124 - 4 * block]),
                                 lanes_pairs_reversed(&MLK_ZETAS_TWISTED[124 - 4 * block])),
                      MLK_INVNTT_REDUCED(2U));
    lanes_join_pairs(lo, hi, &a, &b);
    lanes_split_quads(a, b, &lo, &hi);
    butterfly_inverse(&lo, &hi,
                      twiddle_of(lanes_quads_reversed(&MLK_ZETAS[62 - 2 * block]),
                                 lanes_quads_reversed(&MLK_ZETAS_TWISTED[62 - 2 * block])),
                      MLK_INVNTT_REDUCED(4U));
    lanes_join_quads(lo, hi, &a, &b);
    butterfly_inverse(&a, &b, twiddle_at(31 - block), MLK_INVNTT_REDUCED(8U));
    lanes_store(p, a);
    lanes_store(p + 8, b);
}

// The forward layers of span 128 and 64, under twiddle 1, then 2 and 3: entries 0, 1 and 2 of
// mlkem_zetas_lanes.h.
static void forward_first_layers(int16_t r[MLKEM_N]) {
    twiddle wide = twiddle_lanes(0);
    twiddle low = twiddle_lanes(1);
    twiddle high = twiddle_lanes(2);
    for (size_t j = 0; j < 64; j += 8) {
        four_store(r + j, 64, four_forward(four_load(r + j, 64), wide, low, high));
    }
}

// The forward layers of span 32 and 16 in each block of 64 coefficients,
// under twiddle 4 + block, then 8 + 2*block and 9 + 2*block: entries
// 3 + 3*block to 5 + 3*block of mlkem_zetas_lanes.h.
static void forward_middle_layers(int16_t r[MLKEM_N]) {
    for (size_t block = 0; block < 4; block++) {
        twiddle wide = twiddle_lanes(3 + 3 * block);
        twiddle low = twiddle_lanes(4 + 3 * block);
        twiddle high = twiddle_lanes(5 + 3 * block);
        for (size_t j = 64 * block; j < 64 * block + 16; j += 8) {
            four_store(r + j, 16, four_forward(four_load(r + j, 16), wide, low, high));
        }
    }
}

// mlk_poly_ntt's seven layers in three passes over the polynomial, with
// the Barrett reduction it ends with in the last pass.
void mlk_vector_ntt(mlk_poly *p) {
    forward_first_layers(p->coeffs);
    forward_middle_layers(p->coeffs);
    for (size_t block = 0; block < 16; block++) {
        forward_last_layers(p->coeffs + 16 * block, block);
    }
}

// The inverse layers of span 16 and 32 in each block of 64 coefficients,
// under twiddles 15 - 2*block and 14 - 2*block, then 7 - block, with the
// Barrett reduction of the span 32 layer's sums.
static void inverse_middle_layers(int16_t r[MLKEM_N]) {
    for (size_t block = 0; block < 4; block++) {
        twiddle low = twiddle_at(15 - 2 * block);
        twiddle high = twiddle_at(14 - 2 * block);
        twiddle wide = twiddle_at(7 - block);
        for (size_t j = 64 * block; j < 64 * block + 16; j += 8) {
            four_store(r + j, 16, four_inverse(four_load(r + j, 16), low, high, wide, 16));
        }
    }
}

// The inverse layers of span 64 and 128, under twiddles 3 and 2, then 1,
// and the product by MLK_INVNTT_FACTOR that mlk_poly_invntt ends with.
static void inverse_last_layers(int16_t r[MLKEM_N]) {
    twiddle low = twiddle_at(3);
    twiddle high = twiddle_at(2);
    twiddle wide = twiddle_at(1);
    twiddle factor =
        twiddle_of(lanes_broadcast(MLK_INVNTT_FACTOR), lanes_broadcast(MLK_INVNTT_FACTOR_TWISTED));
    for (size_t j = 0; j < 64; j += 8) {
        four f = four_inverse(four_load(r + j, 64), low, high, wide, 64);
        f.v[0] = lanes_barrett_mul(f.v[0], factor.zeta, factor.zeta_twisted);
        f.v[1] = lanes_barrett_mul(f.v[1], factor.zeta, factor.zeta_twisted);
        f.v[2] = lanes_barrett_mul(f.v[2], factor.zeta, factor.zeta_twisted);
        f.v[3] = lanes_barrett_mul(f.v[3], factor.zeta, factor.zeta_twisted);
        four_store(r + j, 64, f);
    }
}

// mlk_poly_invntt's seven layers in the reverse order, in three passes.
void mlk_vector_invntt(mlk_poly *p) {
    for (size_t block = 0; block < 16; block++) {
        inverse_first_layers(p->coeffs + 16 * block, block);
    }
    inverse_middle_layers(p->coeffs);
    inverse_last_layers(p->coeffs);
}

// mlk_poly_mulcache_compute's entries for block block of 16 coefficients, through lanes_mulcache
// in mlkem_lanes_sums.h. mlk_poly_mulcache_compute reads twiddle 64 + i for the first pair of its
// group i of four coefficients and the negation for the second, so the eight pairs of block take
// entries 64 + 4*block to 67 + 4*block, each twice, with alternate signs: pair i's factor is lane
// i, and its twisted value the same lane of the twisted table's entries, whose negations are the
// negated factors' twisted values. The block's entries are the cache's entries 8*block to
// 8*block + 7.
void mlk_vector_mulcache_compute(mlk_poly_mulcache *cache, const mlk_poly *b) {
    lanes signs = lanes_alternate_signs();
    for (size_t block = 0; block < 16; block++) {
        twiddle w =
            twiddle_of(lanes_mul_low(lanes_pairs(&MLK_ZETAS[64 + 4 * block]), signs),
                       lanes_mul_low(lanes_pairs(&MLK_ZETAS_TWISTED[64 + 4 * block]), signs));
        lanes_mulcache(cache->coeffs + 8 * block, b->coeffs + 16 * block, w.zeta, w.zeta_twisted);
    }
}

// mlk_poly_basemul_sums's term on each block of 16 coefficients, through lanes_sums_basemul:
// written into the block's 16 sums for the first term of a row and added to them for each later
// one. first is a constant at each call, so the compiler writes the loop once for each value.
static inline void basemul_sums_row(mlk_poly_sums *sums, const mlk_poly *a, const mlk_poly *b,
                                    const mlk_poly_mulcache *cache, int first) {
    for (size_t block = 0; block < 16; block++) {
        size_t at = 16 * block;
        lanes_sums_basemul(sums->coeffs + at, a->coeffs + at, b->coeffs + at,
                           cache->coeffs + 8 * block, first);
    }
}

void mlk_vector_basemul_sums(mlk_poly_sums *sums, const mlk_poly *a, const mlk_poly *b,
                             const mlk_poly_mulcache *cache, unsigned j) {
    if (j == 0) {
        basemul_sums_row(sums, a, b, cache, 1);
    } else {
        basemul_sums_row(sums, a, b, cache, 0);
    }
}

// mlk_poly_sums_reduce on 16 coefficients a step: the reduction of the block's eight even sums
// and of its eight odd ones, put back in the order of the pairs.
void mlk_vector_sums_reduce(mlk_poly *r, const mlk_poly_sums *sums) {
    for (size_t block = 0; block < 16; block++) {
        const int32_t *in = sums->coeffs + 16 * block;
        lanes low;
        lanes high;
        lanes_join_even_odd(lanes_sums_reduce(lanes_sums_load(in)),
                            lanes_sums_reduce(lanes_sums_load(in + 8)), &low, &high);
        lanes_store(r->coeffs + 16 * block, low);
        lanes_store(r->coeffs + 16 * block + 8, high);
    }
}

// Eight coefficients a step: both loads come before the store, so r may be
// a or b. gcc 13 at -O2 kept mlk_poly_add's loop one coefficient a step,
// because r may overlap a there, and the sums took 5.9% of an ML-KEM-768
// encapsulation (docs/decisions.md 214).
void mlk_vector_add(mlk_poly *r, const mlk_poly *a, const mlk_poly *b) {
    for (size_t at = 0; at < MLKEM_N; at += 8) {
        lanes sum = lanes_add(lanes_load(a->coeffs + at), lanes_load(b->coeffs + at));
        lanes_store(r->coeffs + at, sum);
    }
}

// mlk_poly_reduce on eight coefficients a step.
void mlk_vector_reduce(mlk_poly *p) {
    for (size_t at = 0; at < MLKEM_N; at += 8) {
        lanes_store(p->coeffs + at, lanes_barrett_reduce(lanes_load(p->coeffs + at)));
    }
}

// One byte of the message a step, eight coefficients. mlk_poly_frommsg reads
// each bit through a volatile object, so that no compiler builds a branch on
// it (docs/decisions.md 125), and under gcc 13.3 took 266 ns of an
// encapsulation on a Xeon 8573C.
void mlk_vector_frommsg(mlk_poly *p, const uint8_t msg[32]) {
    for (size_t i = 0; i < 32; i++) {
        lanes_message(p->coeffs + 8 * i, msg[i]);
    }
}

// Sixteen bytes of the stream a step, 32 coefficients. gcc 13 at -O2 kept
// mlk_sample_cbd's inner loop over the eight coefficients of a 32-bit word,
// with a shift by a register for each of them (docs/decisions.md 202 and
// 225). lanes_noise stores each vector into p itself: given an array of
// four vectors to fill, gcc 15 for arm64 kept the array in a stack slot,
// and the last 32 coefficients of the noise stayed in it after the call.
void mlk_vector_noise(mlk_poly *p, const uint8_t in[MLK_CBD_BYTES]) {
    for (size_t at = 0; at < MLK_CBD_BYTES; at += 16) {
        lanes_noise(p->coeffs + 2 * at, in + at);
    }
}

#endif // CH_CPU_RUNTIME
