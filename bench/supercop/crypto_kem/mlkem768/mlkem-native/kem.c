/*
 * SUPERCOP's crypto_kem over mlkem-native's ML-KEM-768, at the commit that
 * tools/toolchain.env pins, beside chapulin and beside the older copy of
 * mlkem-native that SUPERCOP carries (docs/decisions.md 310).
 * mlkem_native.c and mlkem_native_asm.S beside this file compile
 * mlkem-native's own two files, which bench/supercop.sh copies into the
 * mlkem directory.
 *
 * This file draws d, then z, then m from SUPERCOP's randombytes, as
 * chapulin's adapter does, and passes them to the derandomized calls. So
 * the two implementations draw the same bytes, and SUPERCOP's checksums
 * hold both to the outputs of its reference implementation.
 */
#define MLK_CONFIG_FILE "supercop_mlkn_config.h"

#include <stdint.h>

#include "crypto_kem.h"
#include "mlkem/mlkem_native.h"
#include "randombytes.h"

#define SEED_LEN 32

// FIPS 203 Algorithm 19: the coins are d and then z.
int crypto_kem_keypair(unsigned char *pk, unsigned char *sk) {
    uint8_t coins[2 * SEED_LEN];
    randombytes(coins, SEED_LEN);
    randombytes(coins + SEED_LEN, SEED_LEN);
    return supercop_mlkn768_keypair_derand(pk, sk, coins) == 0 ? 0 : -1;
}

// FIPS 203 Algorithm 20. mlkem-native refuses an ek whose coefficients are
// not below q, and SUPERCOP then reads -1.
int crypto_kem_enc(unsigned char *c, unsigned char *k, const unsigned char *pk) {
    uint8_t m[SEED_LEN];
    randombytes(m, sizeof m);
    return supercop_mlkn768_enc_derand(c, k, pk, m) == 0 ? 0 : -1;
}

// FIPS 203 Algorithm 21. mlkem-native checks the hash of ek in dk first,
// FIPS 203 §7.3, and SUPERCOP reads -1 for a dk that fails it.
int crypto_kem_dec(unsigned char *k, const unsigned char *c, const unsigned char *sk) {
    return supercop_mlkn768_dec(k, c, sk) == 0 ? 0 : -1;
}
