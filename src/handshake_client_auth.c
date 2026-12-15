// A client's own certificate. Contract in handshake_client_auth.h. The slot
// rule mirrors the server's (srv_auth.c), because the two hold one type for
// one job: a chain to present and a key to sign with.
#include "handshake_client_auth.h"

#ifdef CH_CLIENT_PRESENTS

#include <string.h>

#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_auth.h"
#include "handshake_parser.h"
#include "rand_draw.h"
#ifdef CH_CLIENT_SLOT_MLDSA87
#include "mldsa_signer.h"
#else
#include "rsa_sign.h"
#include "widemul.h"
#endif

// The 64-byte uncompressed point X||Y an ECDSA P-256 slot's pub holds
// (srv_cfg_types.h).
#define HCA_P256_PUB_LEN 64

// The smallest RSA modulus a slot holds, 2,048 bits, and the step of its
// length, as rsa_pss_verify admits a modulus (rsa.h).
#define HCA_RSA_MODULUS_MIN 256
#define HCA_RSA_MODULUS_STEP 8

// True when the slot holds no field at all: not provisioned.
static int slot_empty(const ch_identity *id) {
    return id->chain == NULL && id->chain_count == 0 && id->priv == NULL && id->priv_len == 0 &&
           id->pub == NULL && id->pub_len == 0;
}

// True when the caller provisioned the slot: a chain of one entry or more
// and both key pointers. It reads no byte of either key or of the chain.
static int slot_provisioned(const ch_identity *id) {
    return id->chain != NULL && id->chain_count > 0 && id->priv != NULL && id->pub != NULL;
}

// The length of the Certificate message that carries id's chain, its
// header included, in *total. Returns 0 when a certificate is NULL or
// empty, or when the message passes its 3-byte length field. Before each
// sum the total is at most HCA_U24_MAX + 4 and the certificate at most
// HCA_U24_MAX bytes, so no sum can wrap. The slot rule and
// hca_certificate_head run this one sum.
static int chain_total(const ch_identity *id, size_t *total) {
    size_t sum = HCA_CERTIFICATE_HEAD_LEN;
    for (uint8_t i = 0; i < id->chain_count; i++) {
        const ch_cert *cert = &id->chain[i];
        if (cert->der == NULL || cert->len == 0 || cert->len > HCA_U24_MAX) {
            return 0;
        }
        sum += HCA_ENTRY_PREFIX_LEN + cert->len + HCA_ENTRY_SUFFIX_LEN;
        // RFC 9846 §4.5.1: the handshake header's uint24 states what
        // follows its 4 bytes.
        if (sum - 4 > HCA_U24_MAX) {
            return 0;
        }
    }
    *total = sum;
    return 1;
}

// The slot of sigalg, or NULL where the object holds no slot of it: a raw or
// ca client holds the slot of its TRUST value's algorithm alone
// (srv_cfg_types.h).
static const ch_identity *slot_of(const ch_cfg *cfg, uint16_t sigalg) {
#ifdef CH_CLIENT_SLOT_ECDSA_P256
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return &cfg->client_ecdsa_p256;
    }
#endif
#ifdef CH_CLIENT_SLOT_RSA_PSS
    if (sigalg == SIGALG_RSA_PSS_RSAE_SHA256) {
        return &cfg->client_rsa_pss;
    }
#endif
#ifdef CH_CLIENT_SLOT_MLDSA87
    if (sigalg == SIGALG_MLDSA87) {
        return &cfg->client_mldsa87;
    }
#endif
    return NULL;
}

// True when the object holds no slot of sigalg or holds an empty one.
static int slot_absent_or_empty(const ch_cfg *cfg, uint16_t sigalg) {
    const ch_identity *id = slot_of(cfg, sigalg);
    return id == NULL || slot_empty(id);
}

// True when the object holds a provisioned slot of sigalg.
static int slot_present(const ch_cfg *cfg, uint16_t sigalg) {
    const ch_identity *id = slot_of(cfg, sigalg);
    return id != NULL && slot_provisioned(id);
}

// True when the slot's two lengths are its scheme's: what makes the
// pointers safe to pass to the signer, which reads P256_PRIV_LEN bytes, one
// ch_rsa_priv, or MLDSA87_SK_LEN and MLDSA87_PK_LEN bytes whatever the slot
// claims. An RSA-PSS signature is pub_len bytes, so HCA_SIG_MAX bounds the
// modulus.
static int key_lengths_match(const ch_identity *id, uint16_t sigalg) {
#ifdef CH_CLIENT_SLOT_ECDSA_P256
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return id->priv_len == P256_PRIV_LEN && id->pub_len == HCA_P256_PUB_LEN;
    }
#endif
#ifdef CH_CLIENT_SLOT_RSA_PSS
    if (sigalg == SIGALG_RSA_PSS_RSAE_SHA256) {
        return id->priv_len == sizeof(ch_rsa_priv) && id->pub_len >= HCA_RSA_MODULUS_MIN &&
               id->pub_len <= HCA_SIG_MAX && id->pub_len % HCA_RSA_MODULUS_STEP == 0;
    }
#endif
#ifdef CH_CLIENT_SLOT_MLDSA87
    if (sigalg == SIGALG_MLDSA87) {
        return id->priv_len == MLDSA87_SK_LEN && id->pub_len == MLDSA87_PK_LEN;
    }
#endif
    (void)id;
    return 0;
}

// Whether the slot's private key is one its scheme's signer takes: the
// ECDSA and RSA-PSS keys by their signer's key test, which the sessions of
// this configuration run (widemul.h), as a server's slot is tested
// (srv_auth.c). An ML-DSA-87 key is mldsa87_sign's to judge at the flight,
// as a server's mldsa87 slot is (srv_mldsa.h): a test here signs, which on
// a device costs each init call one signature.
static int key_usable(const ch_cfg *cfg, const ch_identity *id, uint16_t sigalg) {
#ifdef CH_CLIENT_SLOT_ECDSA_P256
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return p256_sign_key_ok(id->priv);
    }
#endif
#ifdef CH_CLIENT_SLOT_RSA_PSS
    if (sigalg == SIGALG_RSA_PSS_RSAE_SHA256) {
        return widemul_rsa_pss_sign_key_ok(widemul_answer(cfg), id->priv);
    }
#endif
    (void)cfg;
    (void)id;
#ifdef CH_CLIENT_SLOT_MLDSA87
    return sigalg == SIGALG_MLDSA87;
#else
    return 0;
#endif
}

// Whether one slot follows the rule: empty, or provisioned with lengths,
// a chain and a key the flight can use.
static int slot_ok(const ch_cfg *cfg, const ch_identity *id, uint16_t sigalg) {
    if (slot_empty(id)) {
        return 1;
    }
    size_t total = 0;
    return slot_provisioned(id) && key_lengths_match(id, sigalg) && chain_total(id, &total) &&
           key_usable(cfg, id, sigalg);
}

// Whether the sink of a non-blocking client's last flight is set: 1 for
// tcp-blocking, which writes the flight through its own I/O callbacks.
static int sink_set(const ch_cfg *cfg) {
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
    return cfg->on_record_out != NULL;
#elif defined(CH_TRANSPORT_QUIC_NONBLOCKING)
    return cfg->on_crypto_out != NULL;
#else
    (void)cfg;
    return 1;
#endif
}

// Whether the sink is NULL: always 1 for tcp-blocking, which has none.
static int sink_unset(const ch_cfg *cfg) {
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
    return cfg->on_record_out == NULL;
#elif defined(CH_TRANSPORT_QUIC_NONBLOCKING)
    return cfg->on_crypto_out == NULL;
#else
    (void)cfg;
    return 1;
#endif
}

// Whether the slot of sigalg follows the rule, where the object holds one.
static int held_slot_ok(const ch_cfg *cfg, uint16_t sigalg) {
    const ch_identity *id = slot_of(cfg, sigalg);
    return id == NULL || slot_ok(cfg, id, sigalg);
}

int hca_config_ok(const ch_cfg *cfg) {
    if (!held_slot_ok(cfg, SIGALG_ECDSA_P256_SHA256) ||
        !held_slot_ok(cfg, SIGALG_RSA_PSS_RSAE_SHA256) || !held_slot_ok(cfg, SIGALG_MLDSA87)) {
        return 0;
    }
    // A provisioned slot needs the sink its flight goes through, and an
    // unprovisioned pair leaves it NULL (webpki_cfg.h).
    return hca_slots_empty(cfg) ? sink_unset(cfg) : sink_set(cfg);
}

int hca_slots_empty(const ch_cfg *cfg) {
    return slot_absent_or_empty(cfg, SIGALG_ECDSA_P256_SHA256) &&
           slot_absent_or_empty(cfg, SIGALG_RSA_PSS_RSAE_SHA256) &&
           slot_absent_or_empty(cfg, SIGALG_MLDSA87);
}

uint16_t hca_select(const ch_cfg *cfg, uint8_t offered) {
    // RFC 9846 §4.4.2: the client signs with a scheme the request's
    // signature_algorithms lists (rfc9846.txt:2699-2700).
    if ((offered & HSP_OFFERED_ECDSA_P256) != 0 && slot_present(cfg, SIGALG_ECDSA_P256_SHA256)) {
        return SIGALG_ECDSA_P256_SHA256;
    }
    if ((offered & HSP_OFFERED_RSA_PSS) != 0 && slot_present(cfg, SIGALG_RSA_PSS_RSAE_SHA256)) {
        return SIGALG_RSA_PSS_RSAE_SHA256;
    }
#ifdef CH_CLIENT_SLOT_MLDSA87
    if ((offered & HSP_OFFERED_MLDSA87) != 0 && slot_present(cfg, SIGALG_MLDSA87)) {
        return SIGALG_MLDSA87;
    }
#endif
    return 0;
}

const ch_identity *hca_identity(const ch_cfg *cfg, uint16_t sigalg) {
    CH_ASSERT(sigalg == SIGALG_ECDSA_P256_SHA256 || sigalg == SIGALG_RSA_PSS_RSAE_SHA256 ||
              sigalg == SIGALG_MLDSA87);
    const ch_identity *id = slot_of(cfg, sigalg);
    CH_ASSERT(id != NULL);
    return id;
}

// A 3-byte big-endian length at out.
static void put_u24(uint8_t *out, size_t v) {
    out[0] = (uint8_t)(v >> 16);
    out[1] = (uint8_t)(v >> 8);
    out[2] = (uint8_t)v;
}

int hca_certificate_head(const ch_identity *id, uint8_t out[HCA_CERTIFICATE_HEAD_LEN]) {
    CH_ASSERT(id->chain_count > 0);
    size_t total = 0;
    if (!chain_total(id, &total)) {
        return 0;
    }
    out[0] = HS_CERTIFICATE;
    put_u24(out + 1, total - 4);
    out[4] = 0; // RFC 9846 §4.5.1: the context of a request in the handshake, which is empty
    put_u24(out + 5, total - HCA_CERTIFICATE_HEAD_LEN);
    return 1;
}

void hca_entry_prefix(size_t cert_len, uint8_t out[HCA_ENTRY_PREFIX_LEN]) {
    CH_ASSERT(cert_len > 0 && cert_len <= HCA_U24_MAX);
    put_u24(out, cert_len);
}

#ifdef CH_CLIENT_SLOT_RSA_PSS
// Signs digest with the RSA-PSS slot under a salt and a blind drawn for
// this signature alone, as the server's signer draws them (srv_auth.c).
static int sign_rsa_pss(const ch_cfg *cfg, const ch_identity *id, const uint8_t digest[SHA256_LEN],
                        uint8_t *sig, size_t cap, size_t *sig_len) {
    uint8_t drawn[RSA_PSS_SALT_LEN + RSA_BLIND_LEN];
    rand_draw(cfg, drawn, sizeof drawn);
    int signed_ok =
        widemul_rsa_pss_sign_cpu(CH_CFG_CPU(*cfg), widemul_answer(cfg), id->priv, digest, drawn,
                                 drawn + RSA_PSS_SALT_LEN, sig, cap, sig_len);
    ct_wipe(drawn, sizeof drawn);
    return signed_ok;
}
#endif

#ifdef CH_CLIENT_SLOT_ECDSA_P256
// Signs digest with the ECDSA slot under noise drawn for this signature
// alone. p256_sign_hedged checks k*G and s before it writes a byte
// (docs/decisions.md 153).
static int sign_ecdsa(const ch_cfg *cfg, const ch_identity *id, const uint8_t digest[SHA256_LEN],
                      uint8_t *sig, size_t cap, size_t *sig_len) {
    uint8_t noise[P256_NOISE_LEN];
    rand_draw(cfg, noise, sizeof noise);
#ifdef CH_CPU_RUNTIME
    int signed_ok = p256_sign_hedged_cpu(cfg->cpu, id->priv, digest, noise, sig, cap, sig_len);
#else
    int signed_ok =
        p256_sign_hedged(widemul_answer(cfg), id->priv, digest, noise, sig, cap, sig_len);
#endif
    ct_wipe(noise, sizeof noise);
    return signed_ok;
}
#endif

#ifndef CH_CLIENT_SLOT_MLDSA87
// Signs digest with the slot of sigalg, the one signer the object holds
// for it.
static int sign_digest(const ch_cfg *cfg, uint16_t sigalg, const ch_identity *id,
                       const uint8_t digest[SHA256_LEN], uint8_t *sig, size_t cap,
                       size_t *sig_len) {
#ifdef CH_CLIENT_SLOT_ECDSA_P256
    if (sigalg == SIGALG_ECDSA_P256_SHA256) {
        return sign_ecdsa(cfg, id, digest, sig, cap, sig_len);
    }
#endif
#ifdef CH_CLIENT_SLOT_RSA_PSS
    if (sigalg == SIGALG_RSA_PSS_RSAE_SHA256) {
        return sign_rsa_pss(cfg, id, digest, sig, cap, sig_len);
    }
#endif
    return 0;
}
#endif

// The longest signature the slot writes: the modulus's length for RSA-PSS,
// P256_SIG_MAX for a DER ECDSA signature, whose length its values pick,
// and MLDSA87_SIG_LEN for ML-DSA-87.
static size_t signature_bound(const ch_identity *id, uint16_t sigalg) {
#ifdef CH_CLIENT_SLOT_MLDSA87
    (void)id;
    (void)sigalg;
    return MLDSA87_SIG_LEN;
#else
    return sigalg == SIGALG_ECDSA_P256_SHA256 ? P256_SIG_MAX : id->pub_len;
#endif
}

#ifdef CH_CLIENT_SLOT_MLDSA87
// Signs content whole with the ML-DSA-87 slot, with an empty context and
// rnd drawn for this signature alone, as the profile's server signs its
// own (srv_mldsa.c's sign_content). mldsa87_sign verifies the signature
// under the slot's public key before it returns it, and gives none when
// that check fails. rnd is the hedge, so it is wiped.
static int sign_content(const ch_cfg *cfg, const ch_identity *id, const uint8_t *content, size_t n,
                        uint8_t sig[MLDSA87_SIG_LEN]) {
    uint8_t rnd[MLDSA87_RND_LEN];
    rand_draw(cfg, rnd, sizeof rnd);
    int signed_ok =
        mldsa87_sign(sig, id->priv, id->priv_len, id->pub, id->pub_len, content, n, NULL, 0, rnd);
    ct_wipe(rnd, sizeof rnd);
    return signed_ok;
}

// Signs RFC 9846 §4.5.2's content of the client's direction. The content
// holds the transcript hash, which is derived from secrets, so it is
// wiped.
static int sign_transcript(const ch_cfg *cfg, uint16_t sigalg, const ch_identity *id,
                           const uint8_t *transcript_hash, size_t hash_len, uint8_t *sig,
                           size_t cap, size_t *sig_len) {
    CH_ASSERT(sigalg == SIGALG_MLDSA87 && cap >= MLDSA87_SIG_LEN);
    uint8_t content[HSA_SIGNED_CONTENT_MAX];
    size_t n = hsa_client_signed_content(transcript_hash, hash_len, content);
    int signed_ok = sign_content(cfg, id, content, n, sig);
    ct_wipe(content, sizeof content);
    *sig_len = signed_ok ? MLDSA87_SIG_LEN : 0;
    return signed_ok;
}
#else
// Signs the SHA-256 of RFC 9846 §4.5.2's content: both schemes name
// SHA-256, so the digest is SHA256_LEN bytes (RFC 9846 §4.3.3).
static int sign_transcript(const ch_cfg *cfg, uint16_t sigalg, const ch_identity *id,
                           const uint8_t *transcript_hash, size_t hash_len, uint8_t *sig,
                           size_t cap, size_t *sig_len) {
    uint8_t digest[SHA256_LEN];
    hsa_hash_client_signed_content(CH_CFG_CPU(*cfg), sigalg, transcript_hash, hash_len, digest);
    int signed_ok = sign_digest(cfg, sigalg, id, digest, sig, cap, sig_len);
    // The digest is over a content that holds the transcript hash, which
    // is derived from secrets.
    ct_wipe(digest, sizeof digest);
    return signed_ok;
}
#endif

// A refusal: the alert RFC 9846 §6.2 names for a local fault, and nothing
// usable left in out.
static int refuse(uint8_t *out, size_t cap, size_t *out_len, uint8_t *alert, int rc) {
    ct_wipe(out, cap);
    *out_len = 0;
    *alert = ALERT_INTERNAL_ERROR;
    return rc;
}

int hca_write_certificate_verify(const ch_cfg *cfg, uint16_t sigalg, const uint8_t *transcript_hash,
                                 size_t hash_len, uint8_t *out, size_t cap, size_t *out_len,
                                 uint8_t *alert) {
    const ch_identity *id = hca_identity(cfg, sigalg);
    CH_ASSERT(slot_provisioned(id));
    const size_t head = 4 + 2 + 2;
    if (cap < head || cap - head < signature_bound(id, sigalg)) {
        return refuse(out, cap, out_len, alert, CH_ECAP);
    }
    size_t sig_len = 0;
    int signed_ok = sign_transcript(cfg, sigalg, id, transcript_hash, hash_len, out + head,
                                    cap - head, &sig_len);
    if (!signed_ok) {
        return refuse(out, cap, out_len, alert, CH_EAUTH);
    }
    out[0] = HS_CERTIFICATE_VERIFY;
    put_u24(out + 1, 2 + 2 + sig_len);
    out[4] = (uint8_t)(sigalg >> 8);
    out[5] = (uint8_t)sigalg;
    out[6] = (uint8_t)(sig_len >> 8);
    out[7] = (uint8_t)sig_len;
    *out_len = head + sig_len;
    return CH_OK;
}

#endif
