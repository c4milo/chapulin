// SUPERCOP's crypto_sign over chapulin's ML-DSA-87 (FIPS 204), as a host
// object holds it. bench/supercop.sh copies this file into SUPERCOP's
// crypto_sign/mldsa87/chapulin, with the library's sources in a chapulin
// directory beside it (docs/performance.md, "SUPERCOP").
//
// A signed message is the signature and then the message, as in the
// reference implementation. The context is empty, and each signature is
// hedged: rnd comes from SUPERCOP's randombytes, as the seed of a key
// does. Each call takes the ch_cfg.cpu value of cpu_value.h, as
// bench/primitives.sh's rows do.
//
// mldsa87_sign_cpu takes pk beside sk, because it verifies each signature
// before it returns it. SUPERCOP's crypto_sign gives sk alone, so
// crypto_sign_keypair keeps the last KEPT_KEYS public keys, each with the
// tr of its sk, and crypto_sign takes the pk whose rho and tr match those
// of sk. SUPERCOP's measure program makes 17 key pairs and then signs with
// each. rho and tr are public: rho starts pk, and tr is the hash of pk.
// So the search compares no secret byte, and it costs less than a
// thousandth of a signature. crypto_sign refuses an sk whose pk it did
// not keep.
#include "chapulin_build.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_declassify.h"
#include "crypto_sign.h"
#include "randombytes.h"

#include "chapulin/ch_assert.h"
#include "chapulin/ct.h"
#include "chapulin/mldsa.h"
#include "chapulin/mldsa_signer.h"
#include "cpu_value.h"

#define KEPT_KEYS 32
// FIPS 204 Algorithm 24: sk is rho, K, tr, s1, s2 and t0, and pk is rho
// and t1.
#define RHO_LEN 32
#define TR_AT 64
#define TR_LEN 64

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ch_assert: %s at %s:%d\n", cond, file, line);
    exit(134);
}

static uint8_t kept_pk[KEPT_KEYS][MLDSA87_PK_LEN];
static uint8_t kept_tr[KEPT_KEYS][TR_LEN];
static unsigned kept_count;
static unsigned kept_next;

static void keep_key_pair(const uint8_t *sk, const uint8_t *pk) {
    memcpy(kept_pk[kept_next], pk, MLDSA87_PK_LEN);
    // pk is public. SUPERCOP's TIMECOP marks its own pk public after the call, and not this copy.
    // Outside TIMECOP the call does nothing.
    crypto_declassify(kept_pk[kept_next], MLDSA87_PK_LEN);
    memcpy(kept_tr[kept_next], sk + TR_AT, TR_LEN);
    kept_next = (kept_next + 1) % KEPT_KEYS;
    if (kept_count < KEPT_KEYS) {
        kept_count++;
    }
}

// The kept pk whose rho and tr are those of sk, or NULL. SUPERCOP's
// TIMECOP marks all of sk as secret, so rho and tr are marked public
// before the search compares them. Outside TIMECOP the call does nothing.
static const uint8_t *kept_pk_of(const uint8_t *sk) {
    crypto_declassify(sk, RHO_LEN);
    crypto_declassify(sk + TR_AT, TR_LEN);
    for (unsigned i = 0; i < kept_count; i++) {
        if (memcmp(kept_pk[i], sk, RHO_LEN) == 0 && memcmp(kept_tr[i], sk + TR_AT, TR_LEN) == 0) {
            return kept_pk[i];
        }
    }
    return NULL;
}

// FIPS 204 Algorithm 1, ML-DSA.KeyGen, from a 32-byte seed.
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) {
    uint8_t seed[MLDSA87_SEED_LEN];
    randombytes(seed, sizeof seed);
    int ok = mldsa87_keygen_cpu(supercop_cpu, sk, pk, seed);
    ct_wipe(seed, sizeof seed);
    if (ok != 1) {
        return -1;
    }
    keep_key_pair(sk, pk);
    return 0;
}

// FIPS 204 Algorithm 2, ML-DSA.Sign, hedged, with an empty context. The
// message may overlap sm, so the signature is written last.
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m,
                unsigned long long mlen, const unsigned char *sk) {
    uint8_t sig[MLDSA87_SIG_LEN];
    uint8_t rnd[MLDSA87_RND_LEN];
    const uint8_t *pk = kept_pk_of(sk);
    if (pk == NULL) {
        return -1;
    }
    randombytes(rnd, sizeof rnd);
    int ok = mldsa87_sign_cpu(supercop_cpu, sig, sk, MLDSA87_SK_LEN, pk, MLDSA87_PK_LEN, m,
                              (size_t)mlen, NULL, 0, rnd);
    ct_wipe(rnd, sizeof rnd);
    if (ok != 1) {
        return -1;
    }
    memmove(sm + MLDSA87_SIG_LEN, m, (size_t)mlen);
    memcpy(sm, sig, MLDSA87_SIG_LEN);
    *smlen = mlen + MLDSA87_SIG_LEN;
    return 0;
}

// FIPS 204 Algorithm 3, ML-DSA.Verify, with an empty context. The message
// may overlap sm or pk, so it is written after the check.
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm,
                     unsigned long long smlen, const unsigned char *pk) {
    if (smlen < MLDSA87_SIG_LEN) {
        return -1;
    }
    size_t message_len = (size_t)(smlen - MLDSA87_SIG_LEN);
    if (mldsa87_verify_cpu(supercop_cpu, pk, MLDSA87_PK_LEN, sm + MLDSA87_SIG_LEN, message_len,
                           NULL, 0, sm, MLDSA87_SIG_LEN) != 1) {
        return -1;
    }
    memmove(m, sm + MLDSA87_SIG_LEN, message_len);
    *mlen = message_len;
    return 0;
}
