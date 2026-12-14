// SUPERCOP's crypto_kem over chapulin's ML-KEM-768 (FIPS 203), as a host
// object holds it. bench/supercop.sh copies this file into SUPERCOP's
// crypto_kem/mlkem768/chapulin, with the library's sources in a chapulin
// directory beside it (docs/performance.md, "SUPERCOP").
//
// chapulin's calls take every random byte as an argument. This file draws
// them from SUPERCOP's randombytes in the order the reference
// implementation draws them: d, then z, then m. So SUPERCOP's checksums
// hold the outputs to the reference's. Each call takes the ch_cfg.cpu
// value of cpu_value.h, as bench/primitives.sh's rows do.
#include "chapulin_build.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_declassify.h"
#include "crypto_kem.h"
#include "randombytes.h"

#include "chapulin/ch_assert.h"
#include "chapulin/ct.h"
#include "chapulin/mlkem.h"
#include "chapulin/widemul_answer.h"
#include "cpu_value.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ch_assert: %s at %s:%d\n", cond, file, line);
    exit(134);
}

// FIPS 203 Algorithm 19: dk holds ek after the K-PKE decryption key.
int crypto_kem_keypair(unsigned char *pk, unsigned char *sk) {
    uint8_t d[32];
    uint8_t z[32];
    randombytes(d, sizeof d);
    randombytes(z, sizeof z);
    mlkem_keygen_dk_cpu(supercop_cpu, sk, d, z);
    memcpy(pk, sk + MLKEM_DK_EK_AT, MLKEM_EK_LEN);
    ct_wipe(d, sizeof d);
    ct_wipe(z, sizeof z);
    return 0;
}

// FIPS 203 Algorithm 20. chapulin refuses an ek whose coefficients are
// not below q, and SUPERCOP then reads -1.
int crypto_kem_enc(unsigned char *c, unsigned char *k, const unsigned char *pk) {
    uint8_t m[32];
    randombytes(m, sizeof m);
    int rc = mlkem_encaps_derand_cpu(supercop_cpu, widemul_of_cpu(supercop_cpu), c, k, pk, m);
    ct_wipe(m, sizeof m);
    return rc == 0 ? 0 : -1;
}

// FIPS 203 Algorithm 21, which returns the implicit rejection key for a
// ciphertext that does not match. dk holds ek and H(ek) after the K-PKE
// decryption key. Both are public, but SUPERCOP's TIMECOP marks all of
// sk as secret, so they are marked public here before the call samples
// the matrix from the rho of ek. Outside TIMECOP the call does nothing.
int crypto_kem_dec(unsigned char *k, const unsigned char *c, const unsigned char *sk) {
    crypto_declassify(sk + MLKEM_DK_EK_AT, MLKEM_EK_LEN + 32);
    mlkem_decaps_cpu(supercop_cpu, widemul_of_cpu(supercop_cpu), k, c, sk);
    return 0;
}
