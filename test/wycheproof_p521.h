// The P-521 ECDH suite, which a host server object alone holds
// (docs/decisions.md 261), so it runs in the host binary alone. This file
// uses fail from test/wycheproof_test.c and is included after it, as
// test/wycheproof_p256.h is.
#ifndef CH_WYCHEPROOF_P521_H
#define CH_WYCHEPROOF_P521_H

#ifdef CH_CPU_RUNTIME
#include "p521_ecdh.h"
#include "test_widemul.h"

// One case's verdict under the dispatchers, which TEST_WIDEMUL points at
// the copy the run's CPU value names. Returns the exchange's answer, and
// counts a disagreement between the exchange and the point check.
static int ecdh_p521_case(size_t i, uint8_t out[P521_SECRET_LEN]) {
    const uint8_t *priv = wp_ecdh_p521_data + wp_ecdh_p521[i].off;
    const uint8_t *pub = priv + P521_SCALAR_LEN + P521_SECRET_LEN;
    int ok = widemul_p521_ecdh(TEST_WIDEMUL, priv, pub, out);
    // Every private key here is in range, so the exchange refuses exactly
    // the points the check refuses.
    if (ok != widemul_p521_ecdh_point_valid(TEST_WIDEMUL, pub)) {
        fail("ecdh-p521", wp_ecdh_p521[i].tc, "p521_ecdh and point_valid disagree");
    }
    return ok;
}

// P-521 ECDH over the "ecpoint" suite, as run_ecdh_p256 reads its own: a
// public key that is not 133 bytes fails the length the key-share parser
// holds it to, and a valid case among those is a failure.
static void run_ecdh_p521(void) {
    size_t refused_length = 0;
    size_t rejected = 0;
    size_t accepted_ok = 0;
    for (size_t i = 0; i < COUNT(wp_ecdh_p521); i++) {
        const uint8_t *shared = wp_ecdh_p521_data + wp_ecdh_p521[i].off + P521_SCALAR_LEN;
        uint8_t out[P521_SECRET_LEN];
        if (wp_ecdh_p521[i].pub_len != P521_POINT_LEN) {
            if (wp_ecdh_p521[i].kind == 0) {
                fail("ecdh-p521", wp_ecdh_p521[i].tc, "valid case is not a 133-byte point");
            }
            refused_length++;
            continue;
        }
        int ok = ecdh_p521_case(i, out);
        int matched = ok && memcmp(out, shared, P521_SECRET_LEN) == 0;
        if (wp_ecdh_p521[i].kind == 0 && !matched) {
            fail("ecdh-p521", wp_ecdh_p521[i].tc, "valid case rejected or mismatched");
        } else if (wp_ecdh_p521[i].kind == 1 && ok) {
            fail("ecdh-p521", wp_ecdh_p521[i].tc, "invalid point accepted");
        } else if (wp_ecdh_p521[i].kind == 2 && ok && !matched) {
            fail("ecdh-p521", wp_ecdh_p521[i].tc, "accepted with wrong shared secret");
        }
        rejected += wp_ecdh_p521[i].kind == 1 && !ok;
        accepted_ok += wp_ecdh_p521[i].kind == 2 && matched;
    }
    printf("wycheproof ecdh-p521: %zu cases, %zu invalid rejected, %zu refused by length,"
           " %zu acceptable matched\n",
           COUNT(wp_ecdh_p521), rejected, refused_length, accepted_ok);
}
#endif

#endif
