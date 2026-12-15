// Server authentication for handshake.c: the Certificate and CertificateVerify flight, the
// pinned-key, pinned-CA and web PKI checks, and the monotonic revocation epoch, with the
// CertificateRequest a server may send before them and the empty Certificate this client answers it
// with. See handshake_auth.h for the entry points the state machine calls.
#include "handshake_auth.h"

#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_message.h"
#include "handshake_parser.h"
#include "handshake_record.h"
#include "session.h"

// Exactly one pinned-mode verifier is linked per build (Makefile TRUST).
#ifdef CH_PIN_ECDSA
#include "p256.h"
#elif defined(CH_PIN_MLDSA)
#include "mldsa.h"
#else
#include "rsa.h"
#endif
#ifdef CH_TRUST_CA
#include "x509.h"
#endif
#ifdef CH_TRUST_WEBPKI
// A webpki object selects no PIN, so it carries every verifier a leaf
// key can need, and the SHA-512 core a P-384 leaf's SHA-384 signed
// content needs (docs/webpki.md, "Algorithms").
#include "p256.h"
#include "p384.h"
#include "peer_chain.h"
#include "sha512.h"
#include "webpki.h"
#include "webpki_pin.h"
#endif

// The signed content of RFC 9846 §4.5.2: 64 spaces, the context string,
// a NUL byte, and the transcript hash. The signature scheme names the
// hash that covers it, SHA-384 for ecdsa_secp384r1_sha384 and SHA-256
// for the other two, while the transcript hash is hash_len bytes, 48
// under TLS_AES_256_GCM_SHA384 and 32 under the other suites, because
// the cipher suite fixes that one. The two hashes are chosen apart, by
// two negotiated values, here and nowhere else in the client. Every
// trust mode calls this one copy.
//
// ctx is one of the two context strings of RFC 9846 §4.5.2, with the NUL
// byte that follows it in the content. The two have one length,
// CONTEXT_LEN, so the content has one layout in either direction.
#define CONTEXT_LEN sizeof "TLS 1.3, server CertificateVerify"
static const char server_context[] = "TLS 1.3, server CertificateVerify";
#ifdef CH_CLIENT_PRESENTS
static const char client_context[] = "TLS 1.3, client CertificateVerify";
_Static_assert(sizeof client_context == CONTEXT_LEN, "the two context strings have one length");
#endif

static void hash_signed_content(const char *ctx, uint16_t scheme, const uint8_t *hash,
                                size_t hash_len, uint8_t *out) {
    uint8_t pad[64];
    memset(pad, ' ', sizeof pad);
#ifdef CH_TRUST_WEBPKI
    if (scheme == SIGALG_ECDSA_P384_SHA384) {
        sha512 s384;
        sha384_init(&s384);
        sha512_update(&s384, pad, sizeof pad);
        sha512_update(&s384, (const uint8_t *)ctx, CONTEXT_LEN); // the length keeps the NUL
        sha512_update(&s384, hash, hash_len);
        sha384_final(&s384, out);
        return;
    }
#else
    // A raw or ca build accepts its one pinned scheme, and that scheme
    // names SHA-256, so only a webpki build reads scheme.
    (void)scheme;
#endif
    sha256 s;
    sha256_init(&s);
    sha256_update(&s, pad, sizeof pad);
    sha256_update(&s, (const uint8_t *)ctx, CONTEXT_LEN);
    sha256_update(&s, hash, hash_len);
    sha256_final(&s, out);
}

void hsa_hash_signed_content(uint16_t scheme, const uint8_t *hash, size_t hash_len, uint8_t *out) {
    hash_signed_content(server_context, scheme, hash, hash_len, out);
}

#ifdef CH_PIN_MLDSA
// The signed content under ctx, one of the two context strings, whole.
static size_t signed_content(const char *ctx, const uint8_t *hash, size_t hash_len,
                             uint8_t out[HSA_SIGNED_CONTENT_MAX]) {
    wbuf w;
    wb_init(&w, out, HSA_SIGNED_CONTENT_MAX);
    for (int i = 0; i < 64; i++) {
        wb_u8(&w, ' ');
    }
    wb_bytes(&w, (const uint8_t *)ctx, CONTEXT_LEN); // the length keeps the NUL
    wb_bytes(&w, hash, hash_len);
    CH_ASSERT(!w.err);
    return w.len;
}

size_t hsa_signed_content(const uint8_t *hash, size_t hash_len,
                          uint8_t out[HSA_SIGNED_CONTENT_MAX]) {
    return signed_content(server_context, hash, hash_len, out);
}

#ifdef CH_CLIENT_SLOT_MLDSA87
size_t hsa_client_signed_content(const uint8_t *hash, size_t hash_len,
                                 uint8_t out[HSA_SIGNED_CONTENT_MAX]) {
    return signed_content(client_context, hash, hash_len, out);
}
#endif
#endif

#ifdef CH_TRUST_WEBPKI
// The one CertificateVerify scheme the leaf's key family can produce.
// RFC 9846 §4.3.3 binds the hash to the curve for ECDSA and requires
// RSA-PSS for an RSA key, so each of the three key families the mode
// admits names exactly one of the three schemes the build accepts.
static uint16_t leaf_scheme(uint8_t alg) {
    if (alg == WEBPKI_KEY_P256) {
        return SIGALG_ECDSA_P256_SHA256;
    }
    if (alg == WEBPKI_KEY_P384) {
        return SIGALG_ECDSA_P384_SHA384;
    }
    return SIGALG_RSA_PSS_RSAE_SHA256;
}

// The signature against the verified leaf key. The scheme matched the
// key family above, so each arm reads the digest length its verifier
// takes: 32 bytes for RSA-PSS and P-256, 48 for P-384. cpu is the
// session's ch_cfg.cpu, which the RSA and P-256 arms hand to rsa.h's
// rsa_pss_verify_cpu and p256.h's p256_ecdsa_verify_cpu in a host object.
static int verify_leaf_signature(uint32_t cpu, const webpki_leaf_info *leaf,
                                 const uint8_t *signed_hash, const uint8_t *sig, size_t sig_len) {
    (void)cpu; // a device object's verifiers take no description of the CPU (rsa.h, p256.h)
    if (leaf->alg == WEBPKI_KEY_P256) {
        return P256_ECDSA_VERIFY_CPU(cpu, leaf->key, signed_hash, sig, sig_len);
    }
    if (leaf->alg == WEBPKI_KEY_P384) {
        return p384_ecdsa_verify(leaf->key, signed_hash, sig, sig_len);
    }
    return RSA_PSS_VERIFY_CPU(cpu, leaf->key, leaf->key_len, signed_hash, sig, sig_len);
}
#endif

#if defined(CH_CLIENT_PRESENTS) && !defined(CH_CLIENT_SLOT_MLDSA87)
// The digest a client signs, and a server checks, in a client's
// CertificateVerify (handshake_auth.h).
void hsa_hash_client_signed_content(uint16_t scheme, const uint8_t *hash, size_t hash_len,
                                    uint8_t *out) {
    hash_signed_content(client_context, scheme, hash, hash_len, out);
}
#endif

#if defined(CH_TRUST_WEBPKI) && defined(CH_ROLE_SERVER)
// What a server checks a client's CertificateVerify with (handshake_auth.h):
// the two other rules above under the names srv_client_auth.c calls.
uint16_t hsa_leaf_scheme(uint8_t alg) {
    return leaf_scheme(alg);
}

int hsa_verify_leaf_signature(uint32_t cpu, const webpki_leaf_info *leaf,
                              const uint8_t *signed_hash, const uint8_t *sig, size_t sig_len) {
    return verify_leaf_signature(cpu, leaf, signed_hash, sig, sig_len);
}
#endif

// CertificateVerify: parse, rebuild the §4.5.2 signed content over the
// hash_len-byte transcript hash, and verify against pin slot A then B.
// The CA and webpki builds swap in the chain's leaf key here. A webpki
// build may run, and PROFILE=cnsa2 runs, a suite whose hash is SHA-384, so
// hash_len is SHA384_LEN there and SHA256_LEN in every other build.
static int check_certificate_verify(handshake_state *h, const uint8_t *hash, size_t hash_len) {
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        return rc;
    }
    if (type != HS_CERTIFICATE_VERIFY) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    const uint8_t *sig = NULL;
    size_t sig_len = 0;
    h->alert = ALERT_DECODE_ERROR;
#ifdef CH_TRUST_WEBPKI
    uint16_t scheme = 0;
    rc = hsp_parse_certificate_verify(raw + 4, raw_len - 4, &scheme, &sig, &sig_len, &h->alert);
#else
    rc = hsp_parse_certificate_verify(raw + 4, raw_len - 4, &sig, &sig_len, &h->alert);
#endif
    if (rc != CH_OK) {
        return rc;
    }

    // All inputs are public, so variable timing leaks nothing.
#ifdef CH_TRUST_WEBPKI
    if (scheme != leaf_scheme(h->leaf.alg)) {
        // The server named a scheme its own leaf key cannot produce:
        // the two messages disagree, so the parameter is illegal.
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EAUTH;
    }
    uint8_t signed_hash[SHA384_LEN];
    hsa_hash_signed_content(scheme, hash, hash_len, signed_hash);
    int sig_ok = verify_leaf_signature(CH_CFG_CPU(h->t->cfg), &h->leaf, signed_hash, sig, sig_len);
#else
#ifdef CH_PIN_MLDSA
    // ML-DSA-87 signs the content itself, under an empty context.
    uint8_t content[HSA_SIGNED_CONTENT_MAX];
    size_t content_len = hsa_signed_content(hash, hash_len, content);
#else
    uint8_t signed_hash[SHA256_LEN];
    hsa_hash_signed_content(CH_PIN_SIGALG, hash, hash_len, signed_hash);
#endif
#ifdef CH_TRUST_CA
    // The chain's leaf key signs the handshake; the pins already
    // vouched for the chain in hsa_server_auth.
    int sig_ok;
#ifdef CH_PIN_ECDSA
    sig_ok = p256_ecdsa_verify(h->leaf.key, signed_hash, sig, sig_len);
#elif defined(CH_PIN_MLDSA)
    sig_ok =
        mldsa87_verify(h->leaf.key, h->leaf.key_len, content, content_len, NULL, 0, sig, sig_len);
#else
    sig_ok =
        RSA_PSS_VERIFY_CPU(h->t->cfg.cpu, h->leaf.key, h->leaf.key_len, signed_hash, sig, sig_len);
#endif
#else
    // Slot A, then slot B: the second attempt covers rotation.
    const uint8_t *keys[2] = {h->t->cfg.server_pubkey, h->t->cfg.server_pubkey2};
    int sig_ok = 0;
    for (int i = 0; i < 2 && !sig_ok && keys[i] != NULL; i++) {
#ifdef CH_PIN_ECDSA
        sig_ok = p256_ecdsa_verify(keys[i], signed_hash, sig, sig_len);
#elif defined(CH_PIN_MLDSA)
        size_t len = i == 0 ? h->t->cfg.server_pubkey_len : h->t->cfg.server_pubkey2_len;
        sig_ok = mldsa87_verify(keys[i], len, content, content_len, NULL, 0, sig, sig_len);
#else
        size_t len = i == 0 ? h->t->cfg.server_pubkey_len : h->t->cfg.server_pubkey2_len;
        sig_ok = RSA_PSS_VERIFY_CPU(h->t->cfg.cpu, keys[i], len, signed_hash, sig, sig_len);
#endif
        if (sig_ok) {
            h->t->pin_slot = (uint8_t)(i + 1);
        }
    }
#endif
#endif
    if (!sig_ok) {
        h->alert = ALERT_DECRYPT_ERROR;
        return CH_EAUTH;
    }
#ifdef CH_TRUST_WEBPKI
    h->t->peer_scheme = scheme; // the scheme of a signature that verified (ch_peer_scheme)
#endif
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, raw, raw_len);
    return CH_OK;
}
// Pinned-key server authentication (RFC 9846 §4.5.1 and §4.5.2): accept the
// Certificate message with minimal framing checks — its contents are
// authenticated by the signature, not by parsing — then require a
// CertificateVerify whose signature (RSA-PSS by default, ECDSA-P256 under
// CH_PIN_ECDSA, ML-DSA-87 under CH_PIN_MLDSA) over the running transcript checks out against either
// provisioned pin slot (slot B holds the staged next key, docs/rotation.md).
#ifdef CH_TRUST_CA
// The monotonic revocation rule (docs/ca.md), a no-op until the caller configures the epoch
// callbacks. A CA-signed certificate is public, so anyone can replay a leaf harvested from a real
// server. Rejecting on the chain verdict alone is safe: it only fails the handshake closed. Raising
// the stored epoch is not, because that outlives the session, so hsa_epoch_commit raises it once
// the peer has proved it holds the leaf key. Below the stored epoch means revoked. A date that is
// not a valid epoch date, or is more than CH_EPOCH_BOUND steps ahead, means a bad issuance or a
// poisoning attempt.
static int epoch_check(handshake_state *h) {
    ch_tls_priv *t = h->t;
    if (t->cfg.epoch_load == NULL) {
        return CH_OK;
    }
    // Set the status on failure too: both paths return CH_EAUTH, so
    // only epoch_status separates revoked from out of range, and
    // each needs a different response.
    t->epoch_seen = h->leaf.epoch_ok ? h->leaf.epoch : 0;
    if (!h->leaf.epoch_ok || h->leaf.epoch > t->epoch + CH_EPOCH_BOUND) {
        t->epoch_status = CH_EPOCH_UNTRUSTED;
        h->alert = ALERT_BAD_CERTIFICATE;
        return CH_EAUTH;
    }
    if (h->leaf.epoch < t->epoch) {
        t->epoch_status = CH_EPOCH_REVOKED;
        h->alert = ALERT_CERTIFICATE_REVOKED;
        return CH_EAUTH;
    }
    t->epoch_status = h->leaf.epoch > t->epoch ? CH_EPOCH_AHEAD : CH_EPOCH_MATCHED;
    return CH_OK;
}

// Raises the stored epoch. Runs only after CertificateVerify proved the peer holds the leaf key and
// Finished covered the transcript, so the recorded epoch came from a real server, not from a copied
// certificate. A PSK handshake never fills h->leaf, and the zeroed epoch_ok stops it here.
// Persisting is best effort: a failed store keeps the session and reports through
// epoch_store_failed, because the connection is authenticated either way.
void hsa_epoch_commit(handshake_state *h) {
    ch_tls_priv *t = h->t;
    // run() calls this once, after expect_finished returned CH_OK. An
    // earlier call is a programmer error, not bad peer input: it would
    // raise state that outlives the session on a certificate anyone can
    // copy. The check sits above the early return on purpose — below
    // it, a commit that repeats the stored epoch returns without
    // running and the mistake would surface only sometimes.
    CH_ASSERT(h->server_finished_ok);
    if (t->cfg.epoch_load == NULL || !h->leaf.epoch_ok || h->leaf.epoch <= t->epoch) {
        return;
    }
    t->epoch = h->leaf.epoch;
    t->epoch_store_failed = t->cfg.epoch_store(t->cfg.epoch_io, h->leaf.epoch) != 0;
}
#endif

#ifdef CH_TRUST_WEBPKI
// The server key, under the certificate type the EncryptedExtensions
// selected (webpki_pin.h). A raw public key needs a pin that names it. A
// chain under pins alone needs a pin that names its leaf's key, and no
// other certificate in it is read (docs/decisions.md 65). A chain under
// anchors must verify up to one of them, at the caller's clock, for the
// caller's hostname (docs/webpki.md, "The chain walk"), and with pins
// configured a pin must also name a key on the path it verified. The key
// copied out then stands in for a pin at CertificateVerify.
static int webpki_server_key(handshake_state *h, const uint8_t *list, size_t list_len) {
    const ch_cfg *cfg = &h->t->cfg;
    h->alert = ALERT_BAD_CERTIFICATE;
    if (h->t->server_cert_type == CH_CERT_TYPE_RAW_PUBLIC_KEY) {
        return webpki_verify_raw_key(list, list_len, cfg, &h->leaf, &h->alert);
    }
    if (cfg->anchor_count == 0) {
        return webpki_verify_leaf_pin(list, list_len, cfg, &h->leaf, &h->alert);
    }
    int rc = webpki_verify_chain(list, list_len, cfg, h->t->now_seconds, &h->leaf, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (cfg->spki_pin_count > 0 && !webpki_path_pinned(list, list_len, cfg, &h->leaf)) {
        h->alert = ALERT_BAD_CERTIFICATE;
        return CH_EAUTH;
    }
    return CH_OK;
}

// Copies the certificates of the path webpki_server_key verified to the
// caller's room, where it gave one (webpki_cfg.h, peer_chain). A raw
// public key is no certificate, so none is copied for it, and
// ch_peer_certificate answers for an X.509 path alone. A room the path
// does not fit is this side's failure, which webpki_cfg.h's rule for the
// room rules out.
static int keep_server_path(handshake_state *h, const uint8_t *list, size_t list_len) {
    const ch_cfg *cfg = &h->t->cfg;
    if (cfg->peer_chain == NULL || h->t->server_cert_type != CH_CERT_TYPE_X509) {
        return CH_OK;
    }
    int rc =
        peer_chain_keep(list, list_len, h->leaf.path_entries, cfg->peer_chain, cfg->peer_chain_cap);
    if (rc != CH_OK) {
        h->alert = ALERT_INTERNAL_ERROR;
    }
    return rc;
}
#endif

// The CertificateRequest a server may send after EncryptedExtensions (RFC
// 9846 §4.4.2, rfc9846.txt:2675-2677). A second one in the handshake is
// unexpected_message: a server that asks sends the request once.
static int take_certificate_request(handshake_state *h, const uint8_t *raw, size_t raw_len) {
    if (h->certificate_requested) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    uint8_t offered = 0;
    int rc = hsp_parse_certificate_request(raw + 4, raw_len - 4, &offered, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, raw, raw_len);
    h->certificate_requested = 1;
    h->requested_schemes = offered;
    return CH_OK;
}

int hsa_server_auth(handshake_state *h) {
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        return rc;
    }
    if (type == HS_CERTIFICATE_REQUEST) {
        rc = take_certificate_request(h, raw, raw_len);
#if defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_TRANSPORT_TCP_NONBLOCKING)
        // One whole message per call: the driver's step stays where it
        // is and reads the server's Certificate in the next call.
        return rc;
#else
        if (rc != CH_OK) {
            return rc;
        }
        rc = hsr_next_msg(h, &type, &raw, &raw_len);
        if (rc != CH_OK) {
            return rc;
        }
#endif
    }
    if (type != HS_CERTIFICATE) {
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    const uint8_t *list = NULL;
    size_t list_len = 0;
    h->alert = ALERT_DECODE_ERROR;
    rc = hsp_parse_certificate(raw + 4, raw_len - 4, &list, &list_len, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
#ifdef CH_TRUST_WEBPKI
    // Web PKI mode: the server key must pass before anything else
    // happens.
    rc = webpki_server_key(h, list, list_len);
    if (rc != CH_OK) {
        return rc;
    }
    rc = keep_server_path(h, list, list_len);
    if (rc != CH_OK) {
        return rc;
    }
#endif
#ifdef CH_TRUST_CA
    // CA mode: the chain must verify up to a pinned CA key before
    // anything else happens; the leaf key then stands in for the
    // pins at CertificateVerify. The raw message is hashed either
    // way — the transcript covers what the server sent.
    h->alert = ALERT_BAD_CERTIFICATE;
    rc = x509_verify_leaf(CH_CFG_CPU(h->t->cfg), list, list_len, h->t->cfg.server_pubkey,
                          h->t->cfg.server_pubkey_len, h->t->cfg.server_pubkey2,
                          h->t->cfg.server_pubkey2_len, &h->leaf, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    h->t->pin_slot = h->leaf.ca_slot;
    rc = epoch_check(h);
    if (rc != CH_OK) {
        return rc;
    }
#endif
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, raw, raw_len);

#if defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_TRANSPORT_TCP_NONBLOCKING)
    // One whole message per call: the QUIC driver returns to its caller
    // here, and hsa_read_certificate_verify reads the next message in
    // the next step. The peer is not authenticated yet.
    return CH_OK;
}

int hsa_read_certificate_verify(handshake_state *h) {
    size_t hash_len = hsr_suite_hash_len(h);
    uint8_t hash[HKDF_HASH_MAX];
    // Recomputed rather than carried from hsa_server_auth. That is
    // correct only while nothing writes h->t->transcript between the
    // two calls, which the step table holds by running them back to
    // back.
    (void)hsr_transcript_hash(h, hash_len, hash);
    return check_certificate_verify(h, hash, hash_len);
}
#else
    size_t hash_len = hsr_suite_hash_len(h);
    uint8_t hash[HKDF_HASH_MAX];
    (void)hsr_transcript_hash(h, hash_len, hash);
    return check_certificate_verify(h, hash, hash_len);
}
#endif

size_t hsa_write_empty_certificate(handshake_state *h, uint8_t out[HSA_EMPTY_CERTIFICATE_LEN]) {
    wbuf w;
    wb_init(&w, out, HSA_EMPTY_CERTIFICATE_LEN);
    wb_u8(&w, HS_CERTIFICATE);
    wb_u24(&w, HSA_EMPTY_CERTIFICATE_LEN - 4);
    // certificate_request_context echoes the request's, which was empty
    // (RFC 9846 §4.5.1, rfc9846.txt:2826-2828).
    wb_u8(&w, 0);
    // An empty certificate_list: this client has no certificate to send
    // (RFC 9846 §4.5.1, rfc9846.txt:2794-2798).
    wb_u24(&w, 0);
    CH_ASSERT(!w.err && w.len == HSA_EMPTY_CERTIFICATE_LEN);
    TRANSCRIPT_UPDATE_CPU(h->t->cfg.cpu, &h->t->transcript, out, w.len);
    return w.len;
}
