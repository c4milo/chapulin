// The noise of ML-KEM's K-PKE calls, which mlkem.c alone includes: mlk_noise, the noise of one
// nonce on one SHAKE256 state, and the noise source through which a K-PKE call draws each noise
// polynomial (docs/decisions.md 312). Each function is static, so each copy of mlkem.c holds
// its own. mlkem_avx2.c defines CH_MLKEM_AVX2_COPY and gives its copy a source of its own, so
// this header's source compiles where that define is absent alone.
#ifndef CH_MLKEM_NOISE_H
#define CH_MLKEM_NOISE_H

#include <stdint.h>

#include "ct.h"
#include "mlkem_poly.h"
#include "mlkem_vector.h"
#include "sha3.h"

// The noise of nonce into p: SamplePolyCBD_2 of PRF(seed, nonce) (FIPS 203
// Algorithm 8). A device object runs mlk_sample_cbd. A host object
// squeezes the same PRF stream as mlk_sample_cbd and runs the centered
// binomial step on lanes (mlk_vector_noise, docs/decisions.md 225). The
// stream and the sponge hold the secret seed's output, so both are wiped.
static void mlk_noise(mlk_poly *p, const uint8_t seed[32], uint8_t nonce) {
#ifdef CH_CPU_RUNTIME
    shake s;
    uint8_t stream[MLK_CBD_BYTES];
    shake256_init(&s);
    shake_absorb(&s, seed, 32);
    shake_absorb(&s, &nonce, 1);
    shake_squeeze(&s, stream, sizeof stream);
    mlk_vector_noise(p, stream);
    ct_wipe(stream, sizeof stream);
    ct_wipe(&s, sizeof s);
#else
    mlk_sample_cbd(p, seed, nonce);
#endif
}

// The noise source of one K-PKE call: what mlk_noise_draw reads to write
// the noise of a nonce. mlk_noise_start starts it for the seed and the
// count nonces 0 to count - 1 the call draws, and mlk_noise_end ends it.
// Here it holds the seed alone, and each draw runs mlk_noise on one state.
// mlkem_avx2.c gives its copy a source of its own, which squeezes up to
// four PRF streams at once on the four-way Keccak.
#ifndef CH_MLKEM_AVX2_COPY
typedef struct {
    const uint8_t *seed;
} mlk_noise_source;

static void mlk_noise_start(mlk_noise_source *source, uint32_t cpu, const uint8_t seed[32],
                            unsigned count) {
    (void)cpu;
    (void)count;
    source->seed = seed;
}

static void mlk_noise_draw(mlk_noise_source *source, mlk_poly *p, uint8_t nonce) {
    mlk_noise(p, source->seed, nonce);
}

static void mlk_noise_end(mlk_noise_source *source) {
    (void)source;
}
#endif // CH_MLKEM_AVX2_COPY

#endif // CH_MLKEM_NOISE_H
