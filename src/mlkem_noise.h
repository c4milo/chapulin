// The noise of ML-KEM's K-PKE calls, which mlkem.c alone includes: mlk_noise, the noise of one
// nonce on one SHAKE256 state, and the noise source through which a K-PKE call draws each noise
// polynomial (docs/decisions.md 312). Each function is static, so each copy of mlkem.c holds
// its own. mlkem_avx2.c defines CH_MLKEM_AVX2_COPY and gives its copy a source of its own, so
// this header's portable source compiles where that define is absent alone. An arm64 host object
// takes the source below that squeezes three streams at once (docs/decisions.md 357).
#ifndef CH_MLKEM_NOISE_H
#define CH_MLKEM_NOISE_H

#include <stdint.h>
#include <string.h>

#include "ct.h"
#include "mlkem_neon.h"
#include "mlkem_poly.h"
#include "mlkem_vector.h"
#include "sha3.h"

// The noise of nonce into p: SamplePolyCBD_2 of PRF(seed, nonce) (FIPS 203
// Algorithm 8). A device object runs mlk_sample_cbd. A host object
// squeezes the same PRF stream as mlk_sample_cbd and runs the centered
// binomial step on lanes (mlk_vector_noise, docs/decisions.md 225). The
// stream and the sponge hold the secret seed's output, so both are wiped.
// cpu is the session's ch_cfg.cpu, which picks the path of each SHAKE call
// (docs/decisions.md 339).
static void mlk_noise(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t nonce) {
#ifdef CH_CPU_RUNTIME
    shake s;
    uint8_t stream[MLK_CBD_BYTES];
    shake256_init(&s);
    shake_absorb_cpu(cpu, &s, seed, 32);
    shake_absorb_cpu(cpu, &s, &nonce, 1);
    shake_squeeze_cpu(cpu, &s, stream, sizeof stream);
    mlk_vector_noise(p, stream);
    ct_wipe(stream, sizeof stream);
    ct_wipe(&s, sizeof s);
#else
    mlk_sample_cbd(cpu, p, seed, nonce);
#endif
}

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)
// The noise source of one K-PKE call in an arm64 host object, on the three Keccak states of
// mlk_shake256_neon (docs/decisions.md 357). stream holds the PRF streams of the nonces first to
// first + held - 1, one SHAKE256 block each, of which SamplePolyCBD_2 reads the first
// MLK_CBD_BYTES, and input the three inputs of the last refill, each the 32-byte seed and a
// nonce. seed is the secret seed, count the nonces the call draws, 0 to count - 1, and cpu the
// session's ch_cfg.cpu, which picks the three states where mlk_noise_streams_run holds and the
// form of their permutation. The streams and the inputs are secret, so mlk_noise_end wipes the
// source. The source lies in the frame of the K-PKE call, so no frame below it keeps an input,
// and that frame takes STACK_BUDGET_KEX_HYBRID_NEON.
typedef struct {
    uint8_t stream[MLK_NEON_STREAMS][SHAKE256_RATE];
    uint8_t input[MLK_NEON_STREAMS][33];
    const uint8_t *seed;
    uint32_t cpu;
    unsigned count;
    unsigned first;
    unsigned held;
} mlk_noise_source;

_Static_assert(MLK_CBD_BYTES <= SHAKE256_RATE, "one SHAKE256 block holds a PRF stream");

static void mlk_noise_start(mlk_noise_source *source, uint32_t cpu, const uint8_t seed[32],
                            unsigned count) {
    source->seed = seed;
    source->cpu = cpu;
    source->count = count;
    source->first = 0;
    source->held = 0;
}

// The PRF streams of the nonces from nonce on into source->stream, up to three on the three
// Keccak states, where the session's value names them and two or more of the call's nonces are
// left. The states past the last nonce run the last nonce's stream again, and nothing reads them.
// Where one nonce is left, or the value names no three states, the source holds no stream. The
// nonces, the count and the value are public.
static void mlk_noise_refill(mlk_noise_source *source, unsigned nonce) {
    unsigned left = source->count - nonce;
    source->first = nonce;
    source->held = 0;
    if (left < 2 || !mlk_noise_streams_run(source->cpu)) {
        return;
    }
    unsigned streams = left < MLK_NEON_STREAMS ? left : MLK_NEON_STREAMS;
    for (unsigned k = 0; k < MLK_NEON_STREAMS; k++) {
        unsigned of = k < streams ? k : streams - 1;
        memcpy(source->input[k], source->seed, 32);
        source->input[k][32] = (uint8_t)(nonce + of);
    }
    uint8_t *const out[MLK_NEON_STREAMS] = {source->stream[0], source->stream[1],
                                            source->stream[2]};
    const uint8_t *const in[MLK_NEON_STREAMS] = {source->input[0], source->input[1],
                                                 source->input[2]};
    mlk_shake256_neon(source->cpu, out, 1, in, sizeof source->input[0]);
    source->held = streams;
}

// The noise of nonce into p: SamplePolyCBD_2 of the stream the source holds for it, after a
// refill where it holds none. A nonce for which a refill holds no stream runs mlk_noise on one
// state, on the path the value picks. A refill holds at most three streams, so an index below held
// is below MLK_NEON_STREAMS. The test of the index against MLK_NEON_STREAMS states that bound to
// clang-tidy's analyzer, which cannot follow held. The nonce and the index are public.
static void mlk_noise_draw(mlk_noise_source *source, mlk_poly *p, uint8_t nonce) {
    unsigned index = (unsigned)nonce - source->first;
    if (nonce < source->first || index >= source->held || index >= MLK_NEON_STREAMS) {
        mlk_noise_refill(source, nonce);
        index = 0;
    }
    if (source->held == 0) {
        mlk_noise(source->cpu, p, source->seed, nonce);
        return;
    }
    mlk_vector_noise(p, source->stream[index]);
}

static void mlk_noise_end(mlk_noise_source *source) {
    ct_wipe(source, sizeof *source);
}

// The noise source of one K-PKE call: what mlk_noise_draw reads to write
// the noise of a nonce. mlk_noise_start starts it for the seed and the
// count nonces 0 to count - 1 the call draws, and mlk_noise_end ends it.
// Here it holds the seed alone, and in a host object the session's value,
// and each draw runs mlk_noise on one state. A device object holds one
// Keccak, so it keeps no value and passes 0. mlkem_avx2.c gives its copy a
// source of its own, which squeezes up to four PRF streams at once on the
// four-way Keccak, and an arm64 host object takes the source above.
#elif !defined(CH_MLKEM_AVX2_COPY)
typedef struct {
    const uint8_t *seed;
#ifdef CH_CPU_RUNTIME
    uint32_t cpu;
#endif
} mlk_noise_source;

static void mlk_noise_start(mlk_noise_source *source, uint32_t cpu, const uint8_t seed[32],
                            unsigned count) {
    (void)count;
    source->seed = seed;
#ifdef CH_CPU_RUNTIME
    source->cpu = cpu;
#else
    (void)cpu;
#endif
}

static void mlk_noise_draw(mlk_noise_source *source, mlk_poly *p, uint8_t nonce) {
#ifdef CH_CPU_RUNTIME
    mlk_noise(source->cpu, p, source->seed, nonce);
#else
    mlk_noise(0, p, source->seed, nonce);
#endif
}

static void mlk_noise_end(mlk_noise_source *source) {
    (void)source;
}
#endif // CH_CPU_RUNTIME && __aarch64__, or !CH_MLKEM_AVX2_COPY

#endif // CH_MLKEM_NOISE_H
