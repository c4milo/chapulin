// The device arm of a server's authentication of its client
// (docs/decisions.md 257). srv_client_auth_device.h states the contract.
// The verdict on a chain is x509.c's, compiled for a client's chain
// (x509_client.h). The verdict on a signature is p256.c's or rsa.c's, or in
// a host server mldsa.c's through srv_mldsa.c (docs/decisions.md 297). This
// file holds the rules of the configuration, the pins, and the order of the
// two ways a client passes. A server of PROFILE=cnsa2 takes the calls from
// srv_client_auth_mldsa.c instead.
#include "srv_client_auth_device.h"

#if defined(CH_ROLE_SERVER) && !defined(CH_PROFILE_CNSA2)

#include <string.h>

#include "buf.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_message.h"
#include "p256.h"
#include "rsa.h"
#include "session_report.h"
#include "sha256.h"
#include "srv_auth.h"
#include "srv_message.h"
#include "x509_client.h"
#ifdef CH_SIGN_MLDSA
#include "mldsa.h"
#include "srv_mldsa.h"
#endif

// srv_cfg_types.h's values for the algorithm of the clients' CA are
// x509_client.h's, so the configuration's value goes to the verifier as it
// is.
_Static_assert(CH_CLIENT_CA_ECDSA_P256 == X509_CLIENT_ECDSA_P256, "one value names ECDSA P-256");
_Static_assert(CH_CLIENT_CA_RSA_PSS == X509_CLIENT_RSA_PSS, "one value names RSA-PSS");
_Static_assert(CH_CLIENT_CA_NONE != X509_CLIENT_ECDSA_P256 &&
                   CH_CLIENT_CA_NONE != X509_CLIENT_RSA_PSS,
               "no algorithm names no key");
_Static_assert(CH_SPKI_PIN_LEN == SHA256_LEN, "a pin is one SHA-256 digest");
#ifdef CH_SIGN_MLDSA
// A host server verifies a client's ML-DSA-87 chain too, and the leaf's buffer
// holds its key (x509_client.h).
_Static_assert(CH_CLIENT_CA_MLDSA87 == X509_CLIENT_MLDSA87, "one value names ML-DSA-87");
_Static_assert(X509_CLIENT_KEY_MAX == MLDSA87_PK_LEN, "the leaf's buffer holds an ML-DSA-87 key");
#define LEAF_ALGORITHM_LAST X509_CLIENT_MLDSA87
#else
#define LEAF_ALGORITHM_LAST X509_CLIENT_RSA_PSS
#endif

// The lengths of the key of a clients' CA (srv_cfg.h): the 64 bytes X
// then Y of a P-256 point, or an RSA modulus of 2,048 to 3,072 bits in
// whole words of 8 bytes, which rsa.h's verifier takes. An ML-DSA-87 key is
// MLDSA87_PK_LEN bytes.
#define CA_KEY_P256_LEN 64
#define CA_KEY_RSA_MIN 256
#define CA_KEY_RSA_MAX 384
#define CA_KEY_RSA_WORD 8

// The most entries the verifier takes in a client's list, the leaf and one
// intermediate (x509.h), and what frames one entry: its 3-byte length and
// its 2-byte empty extensions (RFC 9846 §4.5.1).
#define CLIENT_CHAIN_ENTRIES_MAX 2
#define CLIENT_ENTRY_FRAME 5

// The cap of one entry of a chain under a CA key of this algorithm: the
// default cap of the algorithm's copy of x509.c (x509_client.h).
static size_t client_entry_cap(uint8_t algorithm) {
#ifdef CH_SIGN_MLDSA
    if (algorithm == CH_CLIENT_CA_MLDSA87) {
        return CH_X509_DEFAULT_MAX_MLDSA;
    }
#endif
    return algorithm == CH_CLIENT_CA_ECDSA_P256 ? CH_X509_DEFAULT_MAX_ECDSA
                                                : CH_X509_DEFAULT_MAX_RSA;
}

// The length a server's buffer needs for the longest Certificate message a
// CA key of this algorithm admits, by cfg.h's count for CH_MIN_RXBUF: the
// message's head, then two entries at the algorithm's cap. A TCP object
// reassembles a message in place, so its buffer also holds the record
// that completes the message, REC_OVERHEAD bytes more. A QUIC object's
// buffer holds the message alone.
static size_t client_chain_len_max(uint8_t algorithm) {
    size_t cap = client_entry_cap(algorithm);
    size_t len_max = SRV_CERT_HEAD_LEN + CLIENT_CHAIN_ENTRIES_MAX * (cap + CLIENT_ENTRY_FRAME);
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    len_max += REC_OVERHEAD;
#endif
    return len_max;
}

// Whether a CA key has the length of its algorithm. Requires a key.
static int ca_key_len_ok(const ch_srv_cfg *srv) {
    size_t len = srv->client_ca_key_len;
    if (srv->client_ca_algorithm == CH_CLIENT_CA_ECDSA_P256) {
        return len == CA_KEY_P256_LEN;
    }
#ifdef CH_SIGN_MLDSA
    if (srv->client_ca_algorithm == CH_CLIENT_CA_MLDSA87) {
        return len == MLDSA87_PK_LEN;
    }
#endif
    if (srv->client_ca_algorithm != CH_CLIENT_CA_RSA_PSS) {
        return 0;
    }
    if (len < CA_KEY_RSA_MIN || len > CA_KEY_RSA_MAX || len % CA_KEY_RSA_WORD != 0) {
        return 0;
    }
    // Every RSA modulus is odd, so an even one is a provisioning mistake
    // (tls.c's rule for a client's pinned key).
    return (srv->client_ca_key[len - 1] & 1) != 0;
}

// The CA key's rule: no key with no length and no algorithm, or a key of
// its algorithm's length beside a buffer that holds its longest chain.
static int ca_key_ok(const ch_cfg *cfg) {
    const ch_srv_cfg *srv = &cfg->srv;
    if (srv->client_ca_key == NULL) {
        return srv->client_ca_key_len == 0 && srv->client_ca_algorithm == CH_CLIENT_CA_NONE;
    }
    return ca_key_len_ok(srv) && cfg->buf_len >= client_chain_len_max(srv->client_ca_algorithm);
}

int srv_client_device_unset(const ch_srv_cfg *srv) {
    return srv->client_ca_key == NULL && srv->client_ca_key_len == 0 &&
           srv->client_ca_algorithm == CH_CLIENT_CA_NONE && srv->client_pins == NULL &&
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
    size_t count = 0;
    // A pin names a key of any algorithm of the object. A chain under the CA
    // key holds a key of the CA key's algorithm alone (x509_client.h).
#ifdef CH_SIGN_MLDSA
    // mldsa87 first, as a host server signs with it first (docs/decisions.md
    // 180 and 297).
    if (srv->client_pins != NULL || srv->client_ca_algorithm == CH_CLIENT_CA_MLDSA87) {
        schemes[count] = SIGALG_MLDSA87;
        count++;
    }
#endif
    if (srv->client_pins != NULL || srv->client_ca_algorithm == CH_CLIENT_CA_ECDSA_P256) {
        schemes[count] = SIGALG_ECDSA_P256_SHA256;
        count++;
    }
    if (srv->client_pins != NULL || srv->client_ca_algorithm == CH_CLIENT_CA_RSA_PSS) {
        schemes[count] = SIGALG_RSA_PSS_RSAE_SHA256;
        count++;
    }
    CH_ASSERT(count >= 1 && count <= SRV_CLIENT_DEVICE_SCHEMES_MAX);
    return count;
}

// Whether a pin holds digest. It reads every pin, and on 1 *index is the
// index of the first pin that holds it. A pin and a digest are both
// public: each is the hash of a public key.
static int pin_names(const ch_srv_cfg *srv, const uint8_t digest[SHA256_LEN], size_t *index) {
    int named = 0;
    const uint8_t *pin = srv->client_pins;
    for (size_t i = 0; i < srv->client_pin_count; i++) {
        if (ct_memeq_public(digest, pin, SHA256_LEN) != 0 && !named) {
            *index = i;
            named = 1;
        }
        pin += SHA256_LEN;
    }
    return named;
}

// What the session reports of the client, once it is connected
// (session_report.h's ch_client_auth).
static void keep_report(ch_tls_priv *t, const x509_client_leaf_read *leaf, uint8_t matched,
                        size_t pin_index) {
    memcpy(t->client_spki_hash, leaf->spki_sha256, sizeof t->client_spki_hash);
    t->client_matched = matched;
    t->client_match_index = pin_index;
}

// The leaf that the pin at pin_index names: its key, for the
// CertificateVerify. A pin holds the hash of a whole
// SubjectPublicKeyInfo, so it can name a key this server verifies no
// signature under.
static int take_pinned_leaf(handshake_state *h, const x509_client_leaf_read *leaf, size_t pin_index,
                            uint8_t *path_entries) {
    if (!x509_client_read_key(leaf->spki, leaf->spki_len, h->t->cfg.srv.client_leaf)) {
        h->alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    keep_report(h->t, leaf, CH_CLIENT_MATCHED_PIN, pin_index);
    // The pin vouches for the leaf alone, whatever follows it in the list.
    *path_entries = 1;
    return CH_OK;
}

// The chain under the key of the clients' CA. leaf is what the reader read
// of the same list.
static int take_ca_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                         const x509_client_leaf_read *leaf, uint8_t *path_entries) {
    const ch_srv_cfg *srv = &h->t->cfg.srv;
    // The seed of a ca client's check (handshake_auth.c), which the
    // verifier keeps for a list it cannot frame.
    h->alert = ALERT_BAD_CERTIFICATE;
    int rc = x509_verify_client_leaf(CH_CFG_CPU(h->t->cfg), srv->client_ca_algorithm,
                                     srv->client_ca_key, srv->client_ca_key_len, list, list_len,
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
    keep_report(h->t, leaf, CH_CLIENT_MATCHED_CA_KEY, 0);
    *path_entries = (uint8_t)leaf->entries;
    return CH_OK;
}

int srv_client_device_verify_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                                   uint8_t *path_entries) {
    const ch_srv_cfg *srv = &h->t->cfg.srv;
    CH_ASSERT(srv->client_ca_key != NULL || srv->client_pins != NULL);
    // The reader frames every entry and reads the leaf as far as its key,
    // for the pins and for the report. A list it refuses passes neither
    // way, so its code and alert go out before the pins and the CA key.
    x509_client_leaf_read leaf;
    h->alert = ALERT_BAD_CERTIFICATE;
    int rc = x509_client_read_leaf(CH_CFG_CPU(h->t->cfg), list, list_len, &leaf, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    size_t pin_index = 0;
    if (pin_names(srv, leaf.spki_sha256, &pin_index)) {
        return take_pinned_leaf(h, &leaf, pin_index, path_entries);
    }
    if (srv->client_ca_key != NULL) {
        return take_ca_chain(h, list, list_len, &leaf, path_entries);
    }
    // Pins alone, and no pin names this client's key.
    h->alert = ALERT_BAD_CERTIFICATE;
    return CH_EAUTH;
}

// Whether this server's CertificateRequest listed scheme.
static int scheme_listed(const ch_srv_cfg *srv, uint16_t scheme) {
    uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX];
    size_t count = srv_client_device_schemes(srv, schemes);
    int listed = 0;
    for (size_t i = 0; i < count; i++) {
        listed |= schemes[i] == scheme;
    }
    return listed;
}

// The scheme a key of this algorithm signs a CertificateVerify with.
static uint16_t leaf_scheme(uint8_t algorithm) {
#ifdef CH_SIGN_MLDSA
    if (algorithm == X509_CLIENT_MLDSA87) {
        return SIGALG_MLDSA87;
    }
#endif
    return algorithm == X509_CLIENT_ECDSA_P256 ? SIGALG_ECDSA_P256_SHA256
                                               : SIGALG_RSA_PSS_RSAE_SHA256;
}

// The signature under the leaf's key, by the verifier of its algorithm.
// Each verifier refuses a signature whose length its key does not admit.
// ECDSA P-256 and RSA-PSS verify the SHA-256 digest of the signed content
// of RFC 9846 §4.5.2, and ML-DSA-87 verifies the content whole (srv_mldsa.h).
static int leaf_signature_verifies(const ch_cfg *cfg, const x509_client_leaf_info *leaf,
                                   const uint8_t *transcript_hash, size_t hash_len,
                                   const uint8_t *sig, size_t sig_len) {
#ifdef CH_SIGN_MLDSA
    if (leaf->algorithm == X509_CLIENT_MLDSA87) {
        return leaf->key_len == MLDSA87_PK_LEN &&
               srv_mldsa_verify_client(cfg, leaf->key, transcript_hash, hash_len, sig, sig_len);
    }
#endif
    // A device object has one verifier of each algorithm, and no cpu field.
    (void)cfg;
    uint32_t cpu = CH_CFG_CPU(*cfg);
    (void)cpu;
    uint8_t digest[SHA256_LEN];
    srv_hash_client_signed_content(cpu, transcript_hash, hash_len, digest);
    if (leaf->algorithm == X509_CLIENT_ECDSA_P256) {
        return leaf->key_len == CA_KEY_P256_LEN &&
               P256_ECDSA_VERIFY_CPU(cpu, leaf->key, digest, sig, sig_len);
    }
    return RSA_PSS_VERIFY_CPU(cpu, leaf->key, leaf->key_len, digest, sig, sig_len);
}

int srv_client_device_verify_signature(handshake_state *h, const uint8_t *body, size_t body_len,
                                       const uint8_t *transcript_hash, size_t hash_len,
                                       uint16_t *scheme) {
    const x509_client_leaf_info *leaf = h->t->cfg.srv.client_leaf;
    CH_ASSERT(leaf->algorithm >= X509_CLIENT_ECDSA_P256 && leaf->algorithm <= LEAF_ALGORITHM_LAST);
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
    if (!scheme_listed(&h->t->cfg.srv, named)) {
        // RFC 9846 §4.5.2: a client signs with a scheme of the
        // CertificateRequest's signature_algorithms.
        h->alert = ALERT_HANDSHAKE_FAILURE;
        return CH_EAUTH;
    }
    if (named != leaf_scheme(leaf->algorithm)) {
        // The client named a scheme its own leaf key cannot produce.
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EAUTH;
    }
    if (!leaf_signature_verifies(&h->t->cfg, leaf, transcript_hash, hash_len, sig, sig_len)) {
        h->alert = ALERT_DECRYPT_ERROR;
        return CH_EAUTH;
    }
    *scheme = named;
    return CH_OK;
}

#endif // CH_ROLE_SERVER && !CH_PROFILE_CNSA2
