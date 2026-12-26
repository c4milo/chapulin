// The server's key exchange. srv_kex.h states each contract, the group
// preference and the byte order RFC 10024 fixes; the comments here say
// what the header does not.
//
// Three lines below compute an offset into a fixed layout, where the
// hybrid's second half starts: share + MLKEM_CT_LEN_768, ikm + MLKEM_SS_LEN
// and ch->hybrid_share + MLKEM_EK_LEN_768. They are the concatenations RFC
// 10024 defines, over arrays that hold both halves, and
// handshake_flight.c's kem_secret writes ikm + MLKEM_SS_LEN the same
// way. The third reads peer bytes, and the parser held the client's
// share to exactly CH_HYBRID_CLIENT_SHARE bytes before this file sees
// it, so the x25519 half is the X25519_LEN bytes that end it.
//
// The P-256 and P-521 key pairs are drawn in srv_kex_share and nowhere
// earlier, so a server that selects another group draws none, as it draws
// no encapsulation randomness for a group other than the hybrid.
#include "srv_kex.h"

#ifdef CH_ROLE_SERVER

#include <string.h>

#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "rand_draw.h"
#include "widemul.h"

// FIPS 203's encapsulation takes 32 bytes of randomness, m (mlkem.h).
#define SRV_KEX_ENCAPS_RANDOM 32

// Encapsulates at rank to the client's encapsulation key: the ciphertext
// into share, the ML-KEM shared secret into h->mlkem_ss. The randomness is
// drawn here and nowhere earlier, so a server that selects x25519 draws
// none, and it dies on both exits. key is the encapsulation key: the
// first mlkem_ek_len(rank) bytes of the client's share.
static int encapsulate(handshake_state *h, unsigned rank, const uint8_t *key,
                       uint8_t share[SRV_KEX_SHARE_MAX]) {
    static const uint8_t unwritten[SRV_KEX_ENCAPS_RANDOM] = {0};
    uint8_t m[SRV_KEX_ENCAPS_RANDOM];
    rand_draw(&h->t->cfg, m, sizeof m);
    // rand.h's contract: the draw writes every byte, so all-zero is a hook
    // that returned without writing, which is programmer error.
    CH_ASSERT(!ct_memeq(m, unwritten, sizeof m));
    // mlkem_encaps_derand runs FIPS 203 §7.2's modulus check on the
    // encapsulation key before it writes anything, and answers nonzero
    // when a coefficient is at or above the modulus. The key is public,
    // so the branch on that verdict leaks nothing.
    int refused = mlkem_encaps_derand_rank(CH_CFG_CPU(h->t->cfg), widemul_answer(&h->t->cfg), rank,
                                           share, h->mlkem_ss, key, m);
    ct_wipe(m, sizeof m);
    if (refused != 0) {
        ct_wipe(h->mlkem_ss, sizeof h->mlkem_ss);
        return CH_EPROTO;
    }
    return CH_OK;
}

// The SRV_GROUP_ bits of the groups the caller's set leaves out
// (srv_cfg.h), and 0 for no set. srv_config_ok held a list to 1 to
// SRV_GROUP_COUNT code points of groups this build holds, so the set
// names one group or more.
static uint8_t groups_excluded(const ch_srv_cfg *srv) {
    if (srv->groups == NULL) {
        return 0;
    }
    uint8_t named = 0;
    for (size_t i = 0; i < srv->group_count && i < SRV_GROUP_COUNT; i++) {
        named |= srv_group_bit(srv->groups[i]);
    }
    CH_ASSERT(named != 0);
    return (uint8_t)(SRV_GROUPS_HELD & ~named);
}

#ifdef CH_PROFILE_CNSA2

void srv_kex_begin(handshake_state *h) {
    h->groups_excluded = groups_excluded(&h->t->cfg.srv);
}

// ML-KEM-1024 alone (srv_kex.h). A hello that does not list it shares
// nothing with this server.
uint16_t srv_kex_group(const client_hello *ch, uint8_t excluded) {
    CH_ASSERT((excluded & (uint8_t)~SRV_GROUPS_HELD) == 0);
    uint8_t listed = (uint8_t)(ch->groups & ~excluded);
    return (listed & SRV_GROUP_MLKEM1024) != 0 ? CH_GROUP_MLKEM1024 : 0;
}

int srv_kex_shared(const client_hello *ch, uint16_t group) {
    uint8_t bit = srv_group_bit(group);
    return bit != 0 && (ch->shares & bit) != 0;
}

int srv_kex_share(handshake_state *h, const client_hello *ch, uint16_t group,
                  uint8_t share[SRV_KEX_SHARE_MAX], size_t *share_len) {
    CH_ASSERT(group == CH_GROUP_MLKEM1024 && ch->mlkem_share != NULL);
    int rc = encapsulate(h, MLKEM_RANK_1024, ch->mlkem_share, share);
    if (rc != CH_OK) {
        return rc;
    }
    *share_len = MLKEM_CT_LEN_1024;
    return CH_OK;
}

// The ML-KEM-1024 shared secret is the whole input keying material, as
// handshake_flight.c's kem_secret reads it on the profile's client. It
// cannot be refused: decapsulation is the client's, and the encapsulation
// above already ran the one check the server has to make.
int srv_kex_secret(handshake_state *h, const client_hello *ch, uint16_t group,
                   uint8_t ikm[SRV_KEX_SECRET_MAX], size_t *ikm_len) {
    (void)ch;
    CH_ASSERT(group == CH_GROUP_MLKEM1024);
    memcpy(ikm, h->mlkem_ss, MLKEM_SS_LEN);
    *ikm_len = MLKEM_SS_LEN;
    ct_wipe(h->mlkem_ss, sizeof h->mlkem_ss);
    return CH_OK;
}

#else // !CH_PROFILE_CNSA2

void srv_kex_begin(handshake_state *h) {
    static const uint8_t unwritten[X25519_LEN] = {0};
    h->groups_excluded = groups_excluded(&h->t->cfg.srv);
    rand_draw(&h->t->cfg, h->priv, sizeof h->priv);
    // rand.h's contract: the caller zeroed h, so an all-zero draw is a
    // source that returned without writing.
    CH_ASSERT(!ct_memeq(h->priv, unwritten, sizeof h->priv));
    widemul_x25519_base(widemul_answer(&h->t->cfg), h->pub, h->priv);
}

uint16_t srv_kex_group(const client_hello *ch, uint8_t excluded) {
    CH_ASSERT((excluded & (uint8_t)~SRV_GROUPS_HELD) == 0);
    uint8_t listed = (uint8_t)(ch->groups & ~excluded);
    if ((listed & SRV_GROUP_MLKEM1024) != 0) {
        return CH_GROUP_MLKEM1024;
    }
    if ((listed & SRV_GROUP_X25519MLKEM768) != 0) {
        return CH_GROUP_X25519MLKEM768;
    }
    if ((listed & SRV_GROUP_X25519) != 0) {
        return CH_GROUP_X25519;
    }
    if ((listed & SRV_GROUP_SECP256R1) != 0) {
        return CH_GROUP_SECP256R1;
    }
#ifdef CH_SRV_P521
    if ((listed & SRV_GROUP_SECP521R1) != 0) {
        return CH_GROUP_SECP521R1;
    }
#endif
    return 0;
}

int srv_kex_shared(const client_hello *ch, uint16_t group) {
    uint8_t bit = srv_group_bit(group);
    return bit != 0 && (ch->shares & bit) != 0;
}

// Checks the client's P-256 point, then draws this server's key pair: the
// scalar into h->p256_priv and the uncompressed point into share. The
// point arrived on the wire, so the branch on its verdict leaks nothing,
// and a refused point draws nothing. Each draw is a candidate scalar;
// p256_ecdh_keygen refuses one outside [1, n-1] and zeroes both outputs,
// so the loop draws again, up to P256_ECDH_DRAWS draws in all, and its
// exit reads only whether the last candidate was refused. The candidate
// buffer is zeroed before each draw, so a hook that returns without
// writing leaves the zero candidate, which keygen refuses.
static int p256_share(handshake_state *h, const client_hello *ch,
                      uint8_t share[SRV_KEX_SHARE_MAX]) {
    CH_ASSERT(ch->p256_share != NULL);
    if (!p256_ecdh_point_valid_cpu(CH_CFG_CPU(h->t->cfg), widemul_answer(&h->t->cfg),
                                   ch->p256_share)) {
        return CH_EPROTO;
    }
    uint8_t draw[P256_SCALAR_LEN];
    int drawn = 0;
    for (int i = 0; i < P256_ECDH_DRAWS && !drawn; i++) {
        ct_wipe(draw, sizeof draw);
        rand_draw(&h->t->cfg, draw, sizeof draw);
        drawn = p256_ecdh_keygen_cpu(CH_CFG_CPU(h->t->cfg), widemul_answer(&h->t->cfg), draw,
                                     h->p256_priv, share);
    }
    ct_wipe(draw, sizeof draw);
    // rand.h's contract: a working generator refuses P256_ECDH_DRAWS
    // candidates in a row with probability below 2^-128, so this is a
    // hook that wrote nothing or wrote a constant, which is programmer
    // error.
    CH_ASSERT(drawn);
    return CH_OK;
}

#ifdef CH_SRV_P521
// p256_share's steps for secp521r1 (docs/decisions.md 261): the client's
// point checked first, then up to P521_ECDH_DRAWS candidates of 66 bytes,
// each keeping its low 521 bits, the scalar into h->p521_priv and the
// uncompressed point into share. The same rules hold: a refused point
// draws nothing, and the branches read the point's verdict and the last
// candidate's.
static int p521_share(handshake_state *h, const client_hello *ch,
                      uint8_t share[SRV_KEX_SHARE_MAX]) {
    CH_ASSERT(ch->p521_share != NULL);
    uint8_t widemul = widemul_answer(&h->t->cfg);
    if (!widemul_p521_ecdh_point_valid(widemul, ch->p521_share)) {
        return CH_EPROTO;
    }
    uint8_t draw[P521_SCALAR_LEN];
    int drawn = 0;
    for (int i = 0; i < P521_ECDH_DRAWS && !drawn; i++) {
        ct_wipe(draw, sizeof draw);
        rand_draw(&h->t->cfg, draw, sizeof draw);
        drawn = widemul_p521_ecdh_keygen(widemul, draw, h->p521_priv, share);
    }
    ct_wipe(draw, sizeof draw);
    // rand.h's contract, as p256_share reads it: P521_ECDH_DRAWS refused
    // candidates in a row is a hook that wrote nothing or a constant.
    CH_ASSERT(drawn);
    return CH_OK;
}
#endif

int srv_kex_share(handshake_state *h, const client_hello *ch, uint16_t group,
                  uint8_t share[SRV_KEX_SHARE_MAX], size_t *share_len) {
#ifdef CH_SRV_P521
    if (group == CH_GROUP_SECP521R1) {
        int rc = p521_share(h, ch, share);
        if (rc != CH_OK) {
            return rc;
        }
        *share_len = P521_POINT_LEN;
        return CH_OK;
    }
#endif
    if (group == CH_GROUP_X25519) {
        memcpy(share, h->pub, X25519_LEN);
        *share_len = X25519_LEN;
        return CH_OK;
    }
    if (group == CH_GROUP_SECP256R1) {
        int rc = p256_share(h, ch, share);
        if (rc != CH_OK) {
            return rc;
        }
        *share_len = P256_POINT_LEN;
        return CH_OK;
    }
    if (group == CH_GROUP_MLKEM1024) {
        CH_ASSERT(ch->mlkem_share != NULL);
        int rc = encapsulate(h, MLKEM_RANK_1024, ch->mlkem_share, share);
        if (rc != CH_OK) {
            return rc;
        }
        *share_len = MLKEM_CT_LEN_1024;
        return CH_OK;
    }
    CH_ASSERT(group == CH_GROUP_X25519MLKEM768 && ch->hybrid_share != NULL);
    int rc = encapsulate(h, MLKEM_RANK_768, ch->hybrid_share, share);
    if (rc != CH_OK) {
        return rc;
    }
    memcpy(share + MLKEM_CT_LEN_768, h->pub, X25519_LEN);
    *share_len = CH_HYBRID_SERVER_SHARE;
    return CH_OK;
}

// The x25519 and hybrid arms of srv_kex_secret, which differ only in
// where the x25519 secret lands and whose value it runs against. Returns
// x25519's verdict: 1, or 0 for the all-zero secret.
static int x25519_secret(handshake_state *h, const client_hello *ch, uint16_t group,
                         uint8_t ikm[SRV_KEX_SECRET_MAX], size_t *ikm_len) {
    // Where the x25519 shared secret lands, and whose public value it is
    // computed against.
    uint8_t *ecdhe = ikm;
    const uint8_t *peer = ch->x25519_share;
    *ikm_len = X25519_LEN;
    if (group == CH_GROUP_X25519MLKEM768) {
        CH_ASSERT(ch->hybrid_share != NULL);
        // RFC 10024's order: the ML-KEM shared secret, then the x25519 one.
        memcpy(ikm, h->mlkem_ss, MLKEM_SS_LEN);
        ecdhe = ikm + MLKEM_SS_LEN;
        peer = ch->hybrid_share + MLKEM_EK_LEN_768;
        *ikm_len = SRV_KEX_HYBRID_SECRET;
    }
    CH_ASSERT(peer != NULL);
    ct_wipe(h->mlkem_ss, sizeof h->mlkem_ss);
    return widemul_x25519_cpu(CH_CFG_CPU(h->t->cfg), widemul_answer(&h->t->cfg), ecdhe, h->priv,
                              peer) != 0;
}

// The secp256r1 and secp521r1 arms of srv_kex_secret. Each ECDH call
// checks the point again, which srv_kex_share already did, and zeroes its
// bytes of ikm when it refuses. Returns its verdict: 1, or 0 for a refusal.
static int ecdh_secret(handshake_state *h, const client_hello *ch, uint16_t group,
                       uint8_t ikm[SRV_KEX_SECRET_MAX], size_t *ikm_len) {
#ifdef CH_SRV_P521
    if (group == CH_GROUP_SECP521R1) {
        CH_ASSERT(ch->p521_share != NULL);
        *ikm_len = P521_SECRET_LEN;
        return widemul_p521_ecdh(widemul_answer(&h->t->cfg), h->p521_priv, ch->p521_share, ikm);
    }
#endif
    CH_ASSERT(group == CH_GROUP_SECP256R1 && ch->p256_share != NULL);
    *ikm_len = P256_SECRET_LEN;
    return p256_ecdh_cpu(CH_CFG_CPU(h->t->cfg), widemul_answer(&h->t->cfg), h->p256_priv,
                         ch->p256_share, ikm);
}

int srv_kex_secret(handshake_state *h, const client_hello *ch, uint16_t group,
                   uint8_t ikm[SRV_KEX_SECRET_MAX], size_t *ikm_len) {
    int shared_ok = 1;
    if (group == CH_GROUP_MLKEM1024) {
        // The ML-KEM-1024 shared secret is the whole input keying
        // material, and nothing here can refuse it: decapsulation is the
        // client's, and srv_kex_share ran the one check the server has to make.
        memcpy(ikm, h->mlkem_ss, MLKEM_SS_LEN);
        *ikm_len = MLKEM_SS_LEN;
        ct_wipe(h->mlkem_ss, sizeof h->mlkem_ss);
    } else if (group == CH_GROUP_SECP256R1 || group == CH_GROUP_SECP521R1) {
        shared_ok = ecdh_secret(h, ch, group, ikm, ikm_len);
    } else {
        shared_ok = x25519_secret(h, ch, group, ikm, ikm_len);
    }
    // Both exits, and every group: the x25519 pair srv_begin drew is
    // unused after a secp256r1, secp521r1 or ML-KEM-1024 exchange, and
    // each ECDH scalar stays zero when its group was not selected. The
    // ML-KEM-1024 arm and x25519_secret wipe the ML-KEM secret.
    ct_wipe(h->p256_priv, sizeof h->p256_priv);
#ifdef CH_SRV_P521
    ct_wipe(h->p521_priv, sizeof h->p521_priv);
#endif
    ct_wipe(h->priv, sizeof h->priv);
    ct_wipe(h->pub, sizeof h->pub);
    if (!shared_ok) {
        ct_wipe(ikm, SRV_KEX_SECRET_MAX);
        return CH_EPROTO;
    }
    return CH_OK;
}

#endif // CH_PROFILE_CNSA2

#endif // CH_ROLE_SERVER
