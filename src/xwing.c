// xwing.h's calls (docs/decisions.md 370). xwing.h states each contract.
// This file expands the decapsulation key and combines the two shared
// secrets as draft-connolly-cfrg-xwing-kem-10 section 5 says. ML-KEM-768,
// X25519 and the two hashes are the ones a session runs. Outside a CH_XWING
// build it holds nothing, and xwing.h's includes keep the unit from being
// empty.
#include "xwing.h"

#ifdef CH_XWING

#include <string.h>

#include "cpu.h"
#include "ct.h"
#include "mlkem.h"
#include "sha3.h"
#include "widemul.h"
#include "x25519.h"

_Static_assert(CH_XWING_ENCAPSULATION_KEY_LEN == MLKEM_EK_LEN_768 + X25519_LEN,
               "xwing.h states the length of the two public keys");
_Static_assert(CH_XWING_CIPHERTEXT_LEN == MLKEM_CT_LEN_768 + X25519_LEN,
               "xwing.h states the length of the two ciphertexts");
_Static_assert(MLKEM_K == MLKEM_RANK_768, "MLKEM_DK_EK_AT is the place at rank 768");
_Static_assert(CH_XWING_SHARED_SECRET_LEN == SHA3_256_LEN,
               "xwing.h states the length of the combiner's hash");

// The bytes SHAKE256 expands a decapsulation key to: ML-KEM's d and z, and
// X25519's scalar (section 5.2).
#define EXPANDED_LEN 96
#define EXPANDED_Z_AT 32
#define EXPANDED_SCALAR_AT 64

// Where the X25519 scalar sits in the caller's random bytes, after
// ML-KEM's message (section 5.4.1).
#define RANDOM_SCALAR_AT 32

// XWingLabel (section 5.3), whose characters draw an X-Wing.
#define LABEL_LEN 6
static const uint8_t LABEL[LABEL_LEN] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

// What a decapsulation key expands to. Every member but x25519_public is
// secret, so each call wipes it whole.
typedef struct {
    uint8_t mlkem[MLKEM_DK_LEN_768];
    uint8_t x25519_scalar[X25519_LEN];
    uint8_t x25519_public[X25519_LEN];
} expanded_key;

// expandDecapsulationKey (section 5.2). ML-KEM's encapsulation key sits
// inside its decapsulation key.
static void expand_key(uint32_t cpu, const uint8_t seed[CH_XWING_DECAPSULATION_KEY_LEN],
                       expanded_key *k) {
    uint8_t expanded[EXPANDED_LEN];
    shake s;
    shake256_init(&s);
    shake_absorb_cpu(cpu, &s, seed, CH_XWING_DECAPSULATION_KEY_LEN);
    shake_squeeze_cpu(cpu, &s, expanded, sizeof expanded);
    ct_wipe(&s, sizeof s);
    mlkem_keygen_dk_rank(cpu, MLKEM_RANK_768, k->mlkem, expanded, expanded + EXPANDED_Z_AT);
    memcpy(k->x25519_scalar, expanded + EXPANDED_SCALAR_AT, X25519_LEN);
    ct_wipe(expanded, sizeof expanded);
    widemul_x25519_base(widemul_of_cpu(cpu), k->x25519_public, k->x25519_scalar);
}

// Combiner (section 5.3): SHA3-256 over the two shared secrets, X25519's
// ciphertext and public key, and the label.
static void combine(uint32_t cpu, const uint8_t mlkem_secret[MLKEM_SS_LEN],
                    const uint8_t x25519_secret[X25519_LEN],
                    const uint8_t x25519_ciphertext[X25519_LEN],
                    const uint8_t x25519_public[X25519_LEN],
                    uint8_t shared_secret[CH_XWING_SHARED_SECRET_LEN]) {
    uint8_t input[MLKEM_SS_LEN + 3 * X25519_LEN + LABEL_LEN];
    memcpy(input, mlkem_secret, MLKEM_SS_LEN);
    memcpy(input + MLKEM_SS_LEN, x25519_secret, X25519_LEN);
    memcpy(input + MLKEM_SS_LEN + X25519_LEN, x25519_ciphertext, X25519_LEN);
    memcpy(input + MLKEM_SS_LEN + 2 * X25519_LEN, x25519_public, X25519_LEN);
    memcpy(input + MLKEM_SS_LEN + 3 * X25519_LEN, LABEL, LABEL_LEN);
    sha3_256_cpu(cpu, input, sizeof input, shared_secret);
    ct_wipe(input, sizeof input);
}

int ch_xwing_encapsulation_key(uint32_t cpu,
                               uint8_t encapsulation_key[CH_XWING_ENCAPSULATION_KEY_LEN],
                               const uint8_t decapsulation_key[CH_XWING_DECAPSULATION_KEY_LEN]) {
    if (!cpu_value_ok(cpu)) {
        return CH_EINVAL;
    }
    expanded_key k;
    expand_key(cpu, decapsulation_key, &k);
    memcpy(encapsulation_key, k.mlkem + MLKEM_DK_EK_AT, MLKEM_EK_LEN_768);
    memcpy(encapsulation_key + MLKEM_EK_LEN_768, k.x25519_public, X25519_LEN);
    ct_wipe(&k, sizeof k);
    return CH_OK;
}

int ch_xwing_encapsulate(uint32_t cpu, uint8_t ciphertext[CH_XWING_CIPHERTEXT_LEN],
                         uint8_t shared_secret[CH_XWING_SHARED_SECRET_LEN],
                         const uint8_t encapsulation_key[CH_XWING_ENCAPSULATION_KEY_LEN],
                         const uint8_t random[CH_XWING_RANDOM_LEN]) {
    if (!cpu_value_ok(cpu)) {
        return CH_EINVAL;
    }
    uint8_t widemul = widemul_of_cpu(cpu);
    const uint8_t *x25519_public = encapsulation_key + MLKEM_EK_LEN_768;
    const uint8_t *scalar = random + RANDOM_SCALAR_AT;
    uint8_t *x25519_ciphertext = ciphertext + MLKEM_CT_LEN_768;
    uint8_t mlkem_secret[MLKEM_SS_LEN] = {0};
    uint8_t x25519_secret[X25519_LEN];
    widemul_x25519_base(widemul, x25519_ciphertext, scalar);
    // RFC 7748 section 6.1's check. The encapsulation key alone decides
    // both answers, and it is public.
    int rc = CH_EINVAL;
    if (widemul_x25519_cpu(cpu, widemul, x25519_secret, scalar, x25519_public) &&
        mlkem_encaps_derand_rank(cpu, widemul, MLKEM_RANK_768, ciphertext, mlkem_secret,
                                 encapsulation_key, random) == 0) {
        combine(cpu, mlkem_secret, x25519_secret, x25519_ciphertext, x25519_public, shared_secret);
        rc = CH_OK;
    } else {
        ct_wipe(ciphertext, CH_XWING_CIPHERTEXT_LEN);
        ct_wipe(shared_secret, CH_XWING_SHARED_SECRET_LEN);
    }
    ct_wipe(mlkem_secret, sizeof mlkem_secret);
    ct_wipe(x25519_secret, sizeof x25519_secret);
    return rc;
}

int ch_xwing_decapsulate(uint32_t cpu, uint8_t shared_secret[CH_XWING_SHARED_SECRET_LEN],
                         const uint8_t ciphertext[CH_XWING_CIPHERTEXT_LEN],
                         const uint8_t decapsulation_key[CH_XWING_DECAPSULATION_KEY_LEN]) {
    if (!cpu_value_ok(cpu)) {
        return CH_EINVAL;
    }
    uint8_t widemul = widemul_of_cpu(cpu);
    const uint8_t *x25519_ciphertext = ciphertext + MLKEM_CT_LEN_768;
    uint8_t mlkem_secret[MLKEM_SS_LEN];
    uint8_t x25519_secret[X25519_LEN];
    expanded_key k;
    expand_key(cpu, decapsulation_key, &k);
    mlkem_decaps_rank(cpu, widemul, MLKEM_RANK_768, mlkem_secret, ciphertext, k.mlkem);
    // RFC 7748 section 6.1's check. A point of low order gives zeros under
    // every scalar, so the answer says nothing about the key.
    int rc = CH_EINVAL;
    if (widemul_x25519_cpu(cpu, widemul, x25519_secret, k.x25519_scalar, x25519_ciphertext)) {
        combine(cpu, mlkem_secret, x25519_secret, x25519_ciphertext, k.x25519_public,
                shared_secret);
        rc = CH_OK;
    } else {
        ct_wipe(shared_secret, CH_XWING_SHARED_SECRET_LEN);
    }
    ct_wipe(&k, sizeof k);
    ct_wipe(mlkem_secret, sizeof mlkem_secret);
    ct_wipe(x25519_secret, sizeof x25519_secret);
    return rc;
}

#endif
