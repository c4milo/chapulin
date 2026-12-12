/*
 * SUPERCOP's crypto_sign over mldsa-native's ML-DSA-87, the peer that
 * bench/supercop.sh times beside chapulin, because SUPERCOP carries no
 * ML-DSA-87 (docs/performance.md, "SUPERCOP"). mldsa_native.c and
 * mldsa_native_asm.S beside this file compile mldsa-native's own two
 * files, which bench/supercop.sh copies into the mldsa directory.
 *
 * A signed message is the signature and then the message, the context is
 * empty, and each signature is hedged, as in chapulin's adapter. So the
 * two implementations draw the same bytes from randombytes, and their
 * outputs give the same checksums.
 */
#define MLD_CONFIG_FILE "supercop_mldn_config.h"

#include <string.h>

#include "crypto_sign.h"
#include "mldsa/mldsa_native.h"

#define SIG_LEN 4627
#define PK_LEN 2592

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) {
    return supercop_mldn87_keypair(pk, sk) == 0 ? 0 : -1;
}

/* The message may overlap sm, so the signature is written last. */
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m,
                unsigned long long mlen, const unsigned char *sk) {
    uint8_t sig[SIG_LEN];
    if (supercop_mldn87_signature(sig, m, (size_t)mlen, NULL, 0, sk) != 0) {
        return -1;
    }
    memmove(sm + SIG_LEN, m, (size_t)mlen);
    memcpy(sm, sig, SIG_LEN);
    *smlen = mlen + SIG_LEN;
    return 0;
}

/* The message may overlap sm or pk, so it is written after the check. */
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm,
                     unsigned long long smlen, const unsigned char *pk) {
    if (smlen < SIG_LEN) {
        return -1;
    }
    size_t message_len = (size_t)(smlen - SIG_LEN);
    if (supercop_mldn87_verify(sm, sm + SIG_LEN, message_len, NULL, 0, pk) != 0) {
        return -1;
    }
    memmove(m, sm + SIG_LEN, message_len);
    *mlen = message_len;
    return 0;
}
