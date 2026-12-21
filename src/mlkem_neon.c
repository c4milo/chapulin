// Contract in mlkem_neon.h. On any other target than an arm64 host object this file holds
// nothing: <stdint.h> is there through the header, so it is a translation unit still.
#include "mlkem_neon.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

#include "keccak_neon.h"

_Static_assert(3 * MLK_BLOCK_GROUPS == SHAKE128_RATE, "a SHAKE128 block holds whole groups");

// The first groups groups of the block state k holds, run through mlk_sample_groups_neon into
// e[k], for each state whose entry does not yet hold 256 coefficients. Returns how many of the
// three entries then hold 256.
static unsigned mlk_sample_block(mlk_poly e[MLK_NEON_ENTRIES], unsigned count[MLK_NEON_ENTRIES],
                                 const keccak_x3 *state, size_t groups) {
    uint8_t block[SHAKE128_RATE];
    unsigned sampled = 0;
    for (unsigned k = 0; k < MLK_NEON_ENTRIES; k++) {
        if (count[k] < 256) {
            keccak_neon_block_x3(block, state, k);
            count[k] = mlk_sample_groups_neon(&e[k], count[k], block, groups);
        }
        sampled += count[k] == 256;
    }
    return sampled;
}

// Each block of each stream goes through mlk_sample_groups_neon, as each block of
// mlk_sample_ntt's stream does, until the three entries hold 256 coefficients or the streams have
// given MLK_SAMPLE_GROUPS groups, the cap mlk_sample_ntt reads under. So each entry is the one
// mlk_sample_ntt samples. The streams come from the public seed, so the loop's branches read
// nothing secret, and nothing here is wiped.
void mlk_sample_x3_neon(mlk_poly e[MLK_NEON_ENTRIES], const uint8_t seed[32], unsigned i,
                        int transposed, unsigned first) {
    keccak_x3 state;
    uint8_t x0[MLK_NEON_ENTRIES];
    uint8_t x1[MLK_NEON_ENTRIES];
    unsigned count[MLK_NEON_ENTRIES] = {0};
    for (unsigned k = 0; k < MLK_NEON_ENTRIES; k++) {
        x0[k] = transposed ? (uint8_t)i : (uint8_t)(first + k);
        x1[k] = transposed ? (uint8_t)(first + k) : (uint8_t)i;
    }
    keccak_neon_shake128_start_x3(&state, seed, x0, x1);
    unsigned sampled = 0;
    for (size_t read = 0; read < MLK_SAMPLE_GROUPS && sampled < MLK_NEON_ENTRIES;
         read += MLK_BLOCK_GROUPS) {
        if (read > 0) {
            keccak_neon_permute_x3(&state);
        }
        sampled = mlk_sample_block(e, count, &state, mlk_block_groups(read));
    }
    for (unsigned k = 0; k < MLK_NEON_ENTRIES; k++) {
        mlk_sample_clear_short(&e[k], count[k]);
    }
}

void mlk_shake256_neon(uint32_t cpu, uint8_t *const out[MLK_NEON_STREAMS], size_t blocks,
                       const uint8_t *const in[MLK_NEON_STREAMS], size_t n) {
    keccak_neon_shake256(cpu, out, blocks, in, n);
}

#endif // CH_CPU_RUNTIME && __aarch64__
