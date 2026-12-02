// secp521r1's key generation and ECDH with secret scalars (p521_ecdh.c, docs/decisions.md
// 261), under the taint lane's marks (test/ct_taint.h): two key pairs from secret draws and
// the two secrets they agree on, on the copy the answer picks. A host server object alone
// holds P-521, and the lane's binary is a host one.
#include <string.h>

#include "ct_taint.h"
#include "ct_taint_cases.h"
#include "p521_ecdh.h"
#include "p521_vectors.h"
#include "widemul.h"

// Two key pairs from the vectors' third and fourth draws, which keygen takes.
#define DRAW_A 2
#define DRAW_B 3

int ct_taint_p521_case(uint8_t widemul) {
    uint8_t draw_a[P521_SCALAR_LEN];
    uint8_t draw_b[P521_SCALAR_LEN];
    uint8_t priv_a[P521_SCALAR_LEN];
    uint8_t priv_b[P521_SCALAR_LEN];
    uint8_t pub_a[P521_POINT_LEN];
    uint8_t pub_b[P521_POINT_LEN];
    uint8_t shared_a[P521_SECRET_LEN];
    uint8_t shared_b[P521_SECRET_LEN];
    memcpy(draw_a, p521_ecdh_vectors[DRAW_A].draw, sizeof draw_a);
    memcpy(draw_b, p521_ecdh_vectors[DRAW_B].draw, sizeof draw_b);
    CT_SECRET(draw_a, sizeof draw_a);
    CT_SECRET(draw_b, sizeof draw_b);
    int kept_a = widemul_p521_ecdh_keygen(widemul, draw_a, priv_a, pub_a);
    int kept_b = widemul_p521_ecdh_keygen(widemul, draw_b, priv_b, pub_b);
    // Public: whether a draw was in range decides a second draw, which the caller sees; each
    // public key travels in a key share.
    CT_PUBLIC(&kept_a, sizeof kept_a);
    CT_PUBLIC(&kept_b, sizeof kept_b);
    CT_PUBLIC(pub_a, sizeof pub_a);
    CT_PUBLIC(pub_b, sizeof pub_b);
    int ok = kept_a == 1 && kept_b == 1 &&
             memcmp(pub_a, p521_ecdh_vectors[DRAW_A].pub, P521_POINT_LEN) == 0 &&
             memcmp(pub_b, p521_ecdh_vectors[DRAW_B].pub, P521_POINT_LEN) == 0;
    int ok_a = widemul_p521_ecdh(widemul, priv_a, pub_b, shared_a);
    int ok_b = widemul_p521_ecdh(widemul, priv_b, pub_a, shared_b);
    // Public: the verdict is the one the handshake acts on, and the test compares the secrets.
    CT_PUBLIC(&ok_a, sizeof ok_a);
    CT_PUBLIC(&ok_b, sizeof ok_b);
    CT_PUBLIC(shared_a, sizeof shared_a);
    CT_PUBLIC(shared_b, sizeof shared_b);
    return ok && ok_a == 1 && ok_b == 1 && memcmp(shared_a, shared_b, P521_SECRET_LEN) == 0;
}
