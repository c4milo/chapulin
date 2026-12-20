// Contract in mldsa_neon.h. On any other target than an arm64 host object this file holds
// nothing: <stdint.h> is there through the header, so it is a translation unit still.
#include "mldsa_neon.h"

#if defined(CH_CPU_RUNTIME) && defined(__aarch64__)

#include "keccak_neon.h"

_Static_assert(3 * MLD_SAMPLE_BLOCK_GROUPS == SHAKE128_RATE, "a SHAKE128 block holds whole groups");
_Static_assert(MLD_NEON_ENTRIES == 4, "a call samples four entries at most");

// The block state k of the three holds, run through mld_sample_groups_neon into e[k], for each
// state whose entry does not yet hold 256 coefficients. Returns how many of the three entries
// then hold 256.
static unsigned mld_sample_block_x3(mld_poly e[3], unsigned have[3], const keccak_x3 *state) {
    uint8_t block[SHAKE128_RATE];
    unsigned sampled = 0;
    for (unsigned k = 0; k < 3; k++) {
        if (have[k] < MLD_N) {
            keccak_neon_block_x3(block, state, k);
            have[k] = mld_sample_groups_neon(&e[k], have[k], block, MLD_SAMPLE_BLOCK_GROUPS);
        }
        sampled += have[k] == MLD_N;
    }
    return sampled;
}

// The same step for the four states.
static unsigned mld_sample_block_x4(mld_poly e[4], unsigned have[4], const keccak_neon_x4 *state) {
    uint8_t block[SHAKE128_RATE];
    unsigned sampled = 0;
    for (unsigned k = 0; k < 4; k++) {
        if (have[k] < MLD_N) {
            keccak_neon_block_x4(block, state, k);
            have[k] = mld_sample_groups_neon(&e[k], have[k], block, MLD_SAMPLE_BLOCK_GROUPS);
        }
        sampled += have[k] == MLD_N;
    }
    return sampled;
}

// Three entries on the three states, as mld_sample_ntt_neon's contract gives them.
static int mld_sample_x3(mld_poly e[3], const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                         unsigned first) {
    keccak_x3 state;
    const uint8_t x0[3] = {(uint8_t)first, (uint8_t)(first + 1), (uint8_t)(first + 2)};
    const uint8_t x1[3] = {(uint8_t)i, (uint8_t)i, (uint8_t)i};
    unsigned have[3] = {0};
    keccak_neon_shake128_start_x3(&state, rho, x0, x1);
    unsigned sampled = mld_sample_block_x3(e, have, &state);
    for (unsigned n = 1; n < MLD_SAMPLE_BLOCKS && sampled < 3; n++) {
        keccak_neon_permute_x3(&state);
        sampled = mld_sample_block_x3(e, have, &state);
    }
    return sampled == 3;
}

// Four entries on the four states.
static int mld_sample_x4(mld_poly e[4], const uint8_t rho[MLD_RHO_BYTES], unsigned i,
                         unsigned first) {
    keccak_neon_x4 state;
    const uint8_t x0[4] = {(uint8_t)first, (uint8_t)(first + 1), (uint8_t)(first + 2),
                           (uint8_t)(first + 3)};
    const uint8_t x1[4] = {(uint8_t)i, (uint8_t)i, (uint8_t)i, (uint8_t)i};
    unsigned have[4] = {0};
    keccak_neon_shake128_start_x4(&state, rho, x0, x1);
    unsigned sampled = mld_sample_block_x4(e, have, &state);
    for (unsigned n = 1; n < MLD_SAMPLE_BLOCKS && sampled < 4; n++) {
        keccak_neon_permute_x4(&state);
        sampled = mld_sample_block_x4(e, have, &state);
    }
    return sampled == 4;
}

// State k runs the stream of entry first + k. Each block of each stream goes through
// mld_sample_groups_neon, as each block of mld_sample_ntt_cpu's stream does in this object,
// until the entries hold 256 coefficients or the streams have given MLD_SAMPLE_BLOCKS blocks.
// So each entry is the one mld_sample_ntt samples. The streams are public, so the loop's
// branches read nothing secret, and nothing here is wiped.
int mld_sample_ntt_neon(uint32_t cpu, mld_poly e[MLD_NEON_ENTRIES],
                        const uint8_t rho[MLD_RHO_BYTES], unsigned i, unsigned first,
                        unsigned count) {
    if (count == 4) {
        return mld_sample_x4(e, rho, i, first);
    }
    if (count == 3) {
        return mld_sample_x3(e, rho, i, first);
    }
    for (unsigned k = 0; k < count; k++) {
        if (!mld_sample_ntt_cpu(cpu, &e[k], rho, (uint8_t)(first + k), (uint8_t)i)) {
            return 0;
        }
    }
    return 1;
}

void mlds_shake256_neon(uint32_t cpu, uint8_t *const out[MLDS_NEON_STREAMS], size_t blocks,
                        const uint8_t *const in[MLDS_NEON_STREAMS], size_t n, unsigned count) {
    if (count == KECCAK_NEON_STREAMS_X4) {
        keccak_neon_shake256_x4(cpu, out, blocks, in, n);
        return;
    }
    keccak_neon_shake256(cpu, out, blocks, in, n);
}

#endif // CH_CPU_RUNTIME && __aarch64__
