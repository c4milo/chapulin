// ML-KEM's two samplers, the two calls of its polynomial layer that hash: SampleNTT, an entry of
// the matrix from SHAKE128 of the public seed rho, and SamplePolyCBD_2, a noise polynomial from
// SHAKE256 of a secret seed (FIPS 203 Algorithms 7 and 8). Each takes cpu, the session's
// ch_cfg.cpu, first and hands it to sha3.h's SHAKE_ABSORB_CPU and SHAKE_SQUEEZE_CPU, so in a host
// object each SHAKE call runs where the value puts the session's SHA-3 (docs/decisions.md 339). A
// device object never evaluates cpu, and its code is the code these functions had in
// mlkem_poly.c. mlkem_poly.c compiles to the same object with -DCH_CPU_RUNTIME as without it
// (test/widemul-builds.sh), and these two do not, so they have a file of their own.
#include "mlkem_poly.h"

#include "ct.h"
#include "sha3.h"

// Rejection sampling reads three XOF bytes per two candidate coefficients
// and keeps each only if it is below q. The XOF stream derives from the
// public seed rho, so this data-dependent control flow leaks nothing
// secret; matrix A is public by construction.
//
// It squeezes MLK_SAMPLE_CHUNK_GROUPS groups at a time and reads them in
// order, so it reads the same groups a squeeze of three bytes at a time
// would. A squeeze of 24 bytes costs about what one of three bytes does,
// and the sampler needs about 170 groups for each polynomial
// (docs/decisions.md 100).
//
// The stream's input is public, so the context comes from
// shake128_init_public, and an object that wipes the stack below each
// SHA-3 call runs no wipe after these squeezes (docs/decisions.md 236,
// INV-71).
//
// The read is capped at MLK_SAMPLE_GROUPS three-byte groups (1536
// bytes). FIPS 203 reads an unbounded stream; 704 bytes already puts
// the probability of needing more below 2^-128 (C2SP/CCTV's bound), so
// no reachable seed hits the cap — the unluckysample vector, built to
// need over 575 bytes, passes. The cap is what lets the CBMC harness
// unwind this loop with unwinding assertions on. If the cap is ever
// hit the remaining coefficients keep the value the caller's poly held.
_Static_assert(MLK_SAMPLE_CHUNKS *MLK_SAMPLE_CHUNK_GROUPS == MLK_SAMPLE_GROUPS,
               "the chunks read MLK_SAMPLE_GROUPS groups, the cap");

void mlk_sample_ntt(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t x0, uint8_t x1) {
    (void)cpu; // a device object's Keccak takes no description of the CPU (sha3.h)
    shake s;
    const uint8_t idx[2] = {x0, x1};
    uint8_t buf[3 * MLK_SAMPLE_CHUNK_GROUPS];
    shake128_init_public(&s);
    SHAKE_ABSORB_CPU(cpu, &s, seed, 32);
    SHAKE_ABSORB_CPU(cpu, &s, idx, 2);
    unsigned j = 0;
    for (unsigned chunk = 0; chunk < MLK_SAMPLE_CHUNKS && j < 256; chunk++) {
        SHAKE_SQUEEZE_CPU(cpu, &s, buf, sizeof buf);
        j = mlk_sample_groups(p, j, buf, MLK_SAMPLE_CHUNK_GROUPS);
    }
}

// Centered binomial noise, eta=2: each coefficient is (popcount of two
// secret bits) minus (popcount of two more). Reads the PRF stream at
// fixed indices, so it is constant time; the buffer and sponge are wiped.
void mlk_sample_cbd(uint32_t cpu, mlk_poly *p, const uint8_t seed[32], uint8_t nonce) {
    (void)cpu; // as in mlk_sample_ntt
    shake s;
    uint8_t buf[MLK_CBD_BYTES];
    shake256_init(&s);
    SHAKE_ABSORB_CPU(cpu, &s, seed, 32);
    SHAKE_ABSORB_CPU(cpu, &s, &nonce, 1);
    SHAKE_SQUEEZE_CPU(cpu, &s, buf, MLK_CBD_BYTES);
    for (size_t i = 0; i < 32; i++) {
        uint32_t t = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                     ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
        uint32_t d = (t & 0x55555555U) + ((t >> 1) & 0x55555555U);
        for (size_t j = 0; j < 8; j++) {
            int16_t a = (int16_t)((d >> (4 * j)) & 0x3);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3);
            p->coeffs[8 * i + j] = (int16_t)(a - b);
        }
    }
    ct_wipe(buf, sizeof buf);
    ct_wipe(&s, sizeof s);
}
