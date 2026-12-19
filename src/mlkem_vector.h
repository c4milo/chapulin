// A host object's ML-KEM NTT arithmetic: mlkem_poly.c's forward and
// inverse transforms, its base multiplication and its sum on eight 16-bit
// lanes at a time, NEON on arm64 and SSE2 on x86-64. mlkem.c calls them in
// place of mlk_poly_ntt, mlk_poly_invntt, mlk_poly_mulcache_compute, mlk_poly_basemul_sums,
// mlk_poly_sums_reduce and mlk_poly_add in a host object (-DCH_CPU_RUNTIME, cpu_cfg.h), and
// mlkem_poly.c's loops stay the reference and a device object's path:
// bin/mlkem_vector_equiv_test compares the two over the same inputs.
//
// Each lane computes the value mlkem_poly.c's loops compute for its
// coefficient: the same Montgomery and Barrett reductions, to the same
// int16 result, for every int16 input. mlkem_vector.c shows why each lane
// formula is exact.
//
// It is constant time: adds, subtracts, 16x16 multiplies and fixed lane
// shuffles, each on every lane, with no branch on a coefficient and no
// address computed from one. Only the loop indices, which are public,
// choose which coefficients and which twiddle factors a step reads.
#ifndef CH_MLKEM_VECTOR_H
#define CH_MLKEM_VECTOR_H

// cpu_cfg.h refuses CH_CPU_RUNTIME for a target with neither NEON nor
// SSE2, so mlkem_vector.c picks between the two on __ARM_NEON alone. The
// compiler's own macros are the whole detection, as in chacha20_vector.h:
// every AArch64 core has NEON and every x86-64 core has SSE2.
#include "cpu_cfg.h"
#include "mlkem_poly.h"

// Everything below exists only in a host object, the way
// chacha20_vector.h's ChaCha20 does.
#ifdef CH_CPU_RUNTIME

// mlk_poly_ntt's transform of p, the Barrett reduction at its end
// included, over the same twiddle factors (mlkem_zetas.h).
void mlk_vector_ntt(mlk_poly *p);

// mlk_poly_invntt's transform of p, the product by MLK_INVNTT_FACTOR at its
// end included.
void mlk_vector_invntt(mlk_poly *p);

// mlk_poly_mulcache_compute's cache of b, to the same int16 entries.
void mlk_vector_mulcache_compute(mlk_poly_mulcache *cache, const mlk_poly *b);
// mlk_poly_basemul_sums's term j of a row, a o b with b's cache, into sums, to the same int32
// sums, under the bounds mlkem_poly.h states (docs/decisions.md 344).
void mlk_vector_basemul_sums(mlk_poly_sums *sums, const mlk_poly *a, const mlk_poly *b,
                             const mlk_poly_mulcache *cache, unsigned j);
// mlk_poly_sums_reduce of sums into r, to the same int16 values.
void mlk_vector_sums_reduce(mlk_poly *r, const mlk_poly_sums *sums);

// mlk_poly_add's sum of a and b into r, each coefficient modulo 2^16. r may
// be a or b.
void mlk_vector_add(mlk_poly *r, const mlk_poly *a, const mlk_poly *b);

// mlk_poly_reduce of p: each coefficient Barrett-reduced, to the same int16 value.
void mlk_vector_reduce(mlk_poly *p);

// mlk_poly_frommsg of msg into p: Decompress_1 of each bit, (q + 1) / 2 for
// a set bit and 0 for a clear one.
void mlk_vector_frommsg(mlk_poly *p, const uint8_t msg[32]);

// The noise mlk_sample_cbd writes into p for the MLK_CBD_BYTES bytes of its
// PRF stream at in: the centered binomial step of FIPS 203's
// SamplePolyCBD_2, which mlkem_poly.c's loop runs after the stream.
void mlk_vector_noise(mlk_poly *p, const uint8_t in[MLK_CBD_BYTES]);

#endif // CH_CPU_RUNTIME

#endif
