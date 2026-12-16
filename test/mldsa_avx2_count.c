// mldsa_avx2.h's entry as a count over mld_sample_ntt
// (test/mldsa_avx2_count.h). bin/mldsa_runtime_test links this file in
// place of mldsa_avx2.c and keccak_avx2.c. Its SHAKE calls count apart
// (test/mldsa_sha3_count.h): the library makes none for A on this path.
#include "mldsa_avx2_count.h"

#include <string.h>

#include "mldsa_avx2.h"
#include "mldsa_sha3_count.h"
#include "sha3.h"

mldsa_avx2_calls mldsa_avx2_counted;
uint32_t mldsa_avx2_session_cpu;

#if defined(CH_CPU_RUNTIME) && defined(__x86_64__)

int mld_sample_ntt_avx2(mld_poly e[MLD_AVX2_ENTRIES], const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                        unsigned first, unsigned count, uint32_t cpu) {
    mldsa_avx2_counted.calls++;
    mldsa_avx2_counted.other_cpu += cpu != mldsa_avx2_session_cpu;
    int sampled = 1;
    mldsa_sha3_counting_apart = 1;
    for (unsigned k = 0; k < count; k++) {
        mldsa_avx2_counted.entries++;
        sampled &= mld_sample_ntt(&e[k], rho, (uint8_t)(first + k), (uint8_t)i);
    }
    mldsa_sha3_counting_apart = 0;
    return sampled;
}

// Each stream on sha3.c, absorbed in the two calls mlds_expand_mask and
// mlds_sample_eta make, the seed and then the nonce, so the calls count
// apart as many as the portable path makes for the same streams. A state
// whose input repeats the one before it is the signer's padding of a short
// group: it takes a copy of that stream, and makes no SHAKE call.
void mlds_shake256_avx2(uint8_t *const out[MLDS_AVX2_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_AVX2_STREAMS], size_t n, unsigned count,
                        uint32_t cpu) {
    (void)count;
    mldsa_avx2_counted.stream_calls++;
    mldsa_avx2_counted.other_cpu += cpu != mldsa_avx2_session_cpu;
    mldsa_sha3_counting_apart = 1;
    for (unsigned k = 0; k < MLDS_AVX2_STREAMS; k++) {
        if (k > 0 && memcmp(in[k], in[k - 1], n) == 0) {
            memcpy(out[k], out[k - 1], blocks * SHAKE256_RATE);
            continue;
        }
        mldsa_avx2_counted.streams++;
        shake h;
        shake256_init(&h);
        shake_absorb(&h, in[k], n - 2);
        shake_absorb(&h, in[k] + n - 2, 2);
        shake_squeeze(&h, out[k], blocks * SHAKE256_RATE);
    }
    mldsa_sha3_counting_apart = 0;
}

#endif
