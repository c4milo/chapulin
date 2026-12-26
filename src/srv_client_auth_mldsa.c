// The device arm of a server of PROFILE=cnsa2 (docs/decisions.md 257).
// srv_client_auth_device.h states the contract. The verdict on a chain is
// x509.c's, compiled for a client's chain under ML-DSA-87
// (x509_client_mldsa.c), and the verdict on a signature mldsa87_verify's
// (srv_mldsa.h). This file holds the rules of the configuration, the pins,
// and the order of the two ways a client passes.
//
// A pin of the profile is the client's whole ML-DSA-87 key, 2,592 bytes,
// and not its SHA-256 (the ruling of 2026-12-06). CNSA 2.0 names SHA-384
// and SHA-512, so a pin of a SHA-256 would make the profile decide with a
// hash it refuses elsewhere. So this file reads the leaf's key before it
// compares the pins, and hashes nothing.
#include "srv_client_auth_device.h"

#if defined(CH_ROLE_SERVER) && defined(CH_PROFILE_CNSA2)

#include "buf.h"
#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_message.h"
#include "mldsa.h"
#include "result.h"
#include "session_report.h"
#include "srv_message.h"
#include "srv_mldsa.h"
#include "x509_client.h"

// The leaf's buffer holds the one key of the profile, and the verifier's
// copy reads entries of the profile's cap.
_Static_assert(X509_CLIENT_KEY_MAX == MLDSA87_PK_LEN, "the leaf's buffer holds an ML-DSA-87 key");

// The most entries the verifier takes in a client's list, the leaf and one
// intermediate (x509.h), and what frames one entry: its 3-byte length and
// its 2-byte empty extensions (RFC 9846 §4.5.1).
#define CLIENT_CHAIN_ENTRIES_MAX 2
#define CLIENT_ENTRY_FRAME 5

// The length a server's buffer needs for the longest Certificate message the
// CA key admits, by cfg.h's count for CH_MIN_RXBUF: the message's head,
// then two entries at CH_X509_DEFAULT_MAX_MLDSA. A TCP object reassembles a
// message in place, so its buffer also holds the record that completes the
// message, REC_OVERHEAD bytes more. A QUIC object's buffer holds the
// message alone.
static size_t client_chain_len_max(void) {
    size_t len_max = SRV_CERT_HEAD_LEN +
                     CLIENT_CHAIN_ENTRIES_MAX * (CH_X509_DEFAULT_MAX_MLDSA + CLIENT_ENTRY_FRAME);
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    len_max += REC_OVERHEAD;
#endif
    return len_max;
}

// The CA key's rule: no key with no length, or an ML-DSA-87 key beside a
// buffer that holds its longest chain. Every 2,592 bytes are a key: the
// encoding of rho and t1 has no value out of range (FIPS 204 §7.2).
static int ca_key_ok(const ch_cfg *cfg) {
    const ch_srv_cfg *srv = &cfg->srv;
    if (srv->client_ca_key == NULL) {
        return srv->client_ca_key_len == 0;
    }
    return srv->client_ca_key_len == MLDSA87_PK_LEN && cfg->buf_len >= client_chain_len_max();
}

int srv_client_device_unset(const ch_srv_cfg *srv) {
    return srv->client_ca_key == NULL && srv->client_ca_key_len == 0 && srv->client_pins == NULL &&
           srv->client_pin_count == 0 && srv->client_leaf == NULL;
}

int srv_client_device_config_ok(const ch_cfg *cfg) {
    const ch_srv_cfg *srv = &cfg->srv;
    if (srv->client_ca_key == NULL && srv->client_pins == NULL) {
        // The arm of a server that asks names a CA key or a pin.
        return 0;
    }
    // Pins and their count are both set or both clear, and the arm keeps
    // the client's leaf in the caller's buffer (docs/decisions.md 324).
    return ca_key_ok(cfg) && (srv->client_pins == NULL) == (srv->client_pin_count == 0) &&
           srv->client_leaf != NULL;
}

size_t srv_client_device_schemes(const ch_srv_cfg *srv,
                                 uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX]) {
    CH_ASSERT(srv->client_ca_key != NULL || srv->client_pins != NULL);
    // A pin and the CA key each name an ML-DSA-87 key, which signs with
    // mldsa87 alone (draft-ietf-tls-mldsa).
    schemes[0] = SIGALG_MLDSA87;
    return 1;
}

// Whether a pin is key. It reads every pin, and on 1 *index is the index of
// the first pin that is key. A pin and a key are both public: each is a
// public key.
static int pin_names(const ch_srv_cfg *srv, const uint8_t key[MLDSA87_PK_LEN], size_t *index) {
    int named = 0;
    const uint8_t *pin = srv->client_pins;
    for (size_t i = 0; i < srv->client_pin_count; i++) {
        if (ct_memeq_public(key, pin, MLDSA87_PK_LEN) != 0 && !named) {
            *index = i;
            named = 1;
        }
        pin += MLDSA87_PK_LEN;
    }
    return named;
}

// What the session reports of the client, once it is connected
// (session_report.h's ch_client_auth). The profile reports no hash.
static void keep_report(ch_tls_priv *t, uint8_t matched, size_t pin_index) {
    t->client_matched = matched;
    t->client_match_index = pin_index;
}

// Whether a pin is the key of the leaf. On 1 ch_srv_cfg.client_leaf holds that key
// and *pin_index the pin's index. A leaf whose key is not an ML-DSA-87 key
// has no pin.
static int leaf_pinned(handshake_state *h, const x509_client_leaf_read *leaf, size_t *pin_index) {
    const ch_srv_cfg *srv = &h->t->cfg.srv;
    if (srv->client_pins == NULL ||
        !x509_client_read_key(leaf->spki, leaf->spki_len, h->t->cfg.srv.client_leaf)) {
        return 0;
    }
    return pin_names(srv, h->t->cfg.srv.client_leaf->key, pin_index);
}

// The chain under the key of the clients' CA. leaf is what the reader read
// of the same list.
static int take_ca_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                         const x509_client_leaf_read *leaf, uint8_t *path_entries) {
    const ch_srv_cfg *srv = &h->t->cfg.srv;
    // The seed of a ca client's check (handshake_auth.c), which the
    // verifier keeps for a list it cannot frame.
    h->alert = ALERT_BAD_CERTIFICATE;
    int rc = x509_verify_client_leaf(CH_CFG_CPU(h->t->cfg), X509_CLIENT_MLDSA87, srv->client_ca_key,
                                     srv->client_ca_key_len, list, list_len,
                                     h->t->cfg.srv.client_leaf, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (leaf->entries > CLIENT_CHAIN_ENTRIES_MAX) {
        // The verifier takes the leaf and one intermediate, so it takes no
        // list of three entries. Fail closed all the same.
        h->alert = ALERT_INTERNAL_ERROR;
        return CH_EAUTH;
    }
    keep_report(h->t, CH_CLIENT_MATCHED_CA_KEY, 0);
    *path_entries = (uint8_t)leaf->entries;
    return CH_OK;
}

int srv_client_device_verify_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                                   uint8_t *path_entries) {
    const ch_srv_cfg *srv = &h->t->cfg.srv;
    CH_ASSERT(srv->client_ca_key != NULL || srv->client_pins != NULL);
    // The reader frames every entry and reads the leaf as far as its key.
    // A list it refuses passes neither way, so its code and alert go out
    // before the pins and the CA key.
    x509_client_leaf_read leaf;
    h->alert = ALERT_BAD_CERTIFICATE;
    int rc = x509_client_read_leaf(CH_CFG_CPU(h->t->cfg), list, list_len, &leaf, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    size_t pin_index = 0;
    if (leaf_pinned(h, &leaf, &pin_index)) {
        keep_report(h->t, CH_CLIENT_MATCHED_PIN, pin_index);
        // The pin vouches for the leaf alone, whatever follows it.
        *path_entries = 1;
        return CH_OK;
    }
    if (srv->client_ca_key != NULL) {
        return take_ca_chain(h, list, list_len, &leaf, path_entries);
    }
    // Pins alone, and no pin is this client's key.
    h->alert = ALERT_BAD_CERTIFICATE;
    return CH_EAUTH;
}

int srv_client_device_verify_signature(handshake_state *h, const uint8_t *body, size_t body_len,
                                       const uint8_t *transcript_hash, size_t hash_len,
                                       uint16_t *scheme) {
    const x509_client_leaf_info *leaf = h->t->cfg.srv.client_leaf;
    CH_ASSERT(leaf->algorithm == X509_CLIENT_MLDSA87 && leaf->key_len == MLDSA87_PK_LEN);
    // RFC 9846 §4.5.2: a SignatureScheme, then a signature behind its
    // 2-byte length, which fills the message.
    rbuf r;
    rb_init(&r, body, body_len);
    uint16_t named = rb_u16(&r);
    size_t sig_len = rb_u16(&r);
    const uint8_t *sig = rb_bytes(&r, sig_len);
    if (r.err || sig == NULL || rb_left(&r) != 0) {
        h->alert = ALERT_DECODE_ERROR;
        return CH_EPROTO;
    }
    if (named != SIGALG_MLDSA87) {
        // RFC 9846 §4.5.2: a client signs with a scheme of the
        // CertificateRequest's signature_algorithms, which listed mldsa87
        // alone.
        h->alert = ALERT_HANDSHAKE_FAILURE;
        return CH_EAUTH;
    }
    if (!srv_mldsa_verify_client(&h->t->cfg, leaf->key, transcript_hash, hash_len, sig, sig_len)) {
        h->alert = ALERT_DECRYPT_ERROR;
        return CH_EAUTH;
    }
    *scheme = named;
    return CH_OK;
}

#endif // CH_ROLE_SERVER && CH_PROFILE_CNSA2
