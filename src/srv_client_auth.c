// A server's authentication of its client with a certificate
// (docs/decisions.md 257). srv_client_auth.h states the contract. This
// file holds the order: the request, the client's Certificate, its
// CertificateVerify. It holds the host arm too, whose verdict on a chain
// is webpki.c's and on a signature handshake_auth.c's verifiers'. The
// device arm is srv_client_auth_device.c's.
#include "srv_client_auth.h"

#ifdef CH_SRV_CLIENT_AUTH

#include <string.h>

#include "buf.h"
#include "cpu.h"
#include "handshake_message.h"
#include "session_convert.h"
#include "session_report.h"
#include "srv_client_auth_device.h"
#include "srv_message.h"
#include "srv_out.h"
#include "transcript.h"

#ifdef CH_TRUST_WEBPKI
#include "handshake_auth.h"
#include "handshake_parser.h"
#include "peer_chain.h"
#include "sha512.h"
#include "webpki.h"
#include "webpki_crl.h"

// The anchor rule of a server's clients, webpki_cfg.c's rule for a
// client's anchors: 1 or more, each with a non-empty name and a non-empty
// spki, and a certificate whose pointer and length are both set or both
// clear, because the walk reads through every pointer of each anchor.
// Its flags are 0: CH_ANCHOR_RFC5280 holds a server's chain alone, and a
// client's chain keeps its rules (docs/decisions.md 296).
static int client_anchors_ok(const ch_srv_cfg *srv) {
    if (srv->client_anchors == NULL || srv->client_anchor_count == 0) {
        return 0;
    }
    for (size_t i = 0; i < srv->client_anchor_count; i++) {
        const ch_trust_anchor *a = &srv->client_anchors[i];
        if (a->name == NULL || a->name_len == 0 || a->spki == NULL || a->spki_len == 0 ||
            (a->certificate == NULL) != (a->certificate_len == 0) || a->flags != 0) {
            return 0;
        }
    }
    return 1;
}

// The buffer for the client's chain: none, or one that holds any
// Certificate message the session takes (webpki_cfg.h's rule for a
// client's buffer).
static int client_buffer_ok(const ch_cfg *cfg) {
    if (cfg->peer_chain == NULL) {
        return cfg->peer_chain_cap == 0;
    }
    return cfg->peer_chain_cap >= cfg->buf_len;
}

// The CRLs of a server that asks (docs/decisions.md 262): none and no
// scope, or a scope and at least one CRL, each one the reader applies.
static int client_crls_ok(const ch_srv_cfg *srv) {
    if (srv->client_crl_scope == CH_CRL_SCOPE_NONE) {
        return srv->client_crls == NULL && srv->client_crl_count == 0;
    }
    if (srv->client_crl_scope != CH_CRL_SCOPE_LEAF && srv->client_crl_scope != CH_CRL_SCOPE_CHAIN) {
        return 0;
    }
    return srv->client_crls != NULL && srv->client_crl_count > 0 &&
           webpki_crls_ok(srv->client_crls, srv->client_crl_count);
}

// Whether srv sets no field of the host arm: no anchor and no CRL.
static int host_arm_unset(const ch_srv_cfg *srv) {
    return srv->client_anchors == NULL && srv->client_anchor_count == 0 &&
           srv->client_crls == NULL && srv->client_crl_count == 0 &&
           srv->client_crl_scope == CH_CRL_SCOPE_NONE;
}

// Whether srv's host arm holds what a server that asks needs: its
// anchors, and its CRLs or none.
static int host_arm_ok(const ch_srv_cfg *srv) {
    return client_anchors_ok(srv) && client_crls_ok(srv);
}

// Whether cfg gives no buffer for the client's chain.
static int client_buffer_unset(const ch_cfg *cfg) {
    return cfg->peer_chain == NULL && cfg->peer_chain_cap == 0;
}

// Whether the session's server checks its client on the host arm.
// srv_client_auth_config_ok admits anchors beside no field of the device
// arm, so the anchors name the arm.
static int on_host_arm(const ch_srv_cfg *srv) {
    return srv->client_anchors != NULL;
}
#endif // CH_TRUST_WEBPKI

int srv_client_auth_config_ok(const ch_cfg *cfg) {
    const ch_srv_cfg *srv = &cfg->srv;
    if (srv->client_auth == CH_CLIENT_AUTH_NONE) {
        // A server that asks for no certificate judges none: a field of
        // either arm or a buffer beside it is one the caller set by mistake.
#ifdef CH_TRUST_WEBPKI
        if (!host_arm_unset(srv) || !client_buffer_unset(cfg)) {
            return 0;
        }
#endif
        return srv_client_device_unset(srv);
    }
    if (srv->client_auth != CH_CLIENT_AUTH_OPTIONAL &&
        srv->client_auth != CH_CLIENT_AUTH_REQUIRED) {
        return 0;
    }
#ifdef CH_TRUST_WEBPKI
    if (!client_buffer_ok(cfg)) {
        return 0;
    }
    // A server that asks names one arm. With no field of the device arm
    // it is the host arm's rule that decides.
    if (srv_client_device_unset(srv)) {
        return host_arm_ok(srv);
    }
    if (!host_arm_unset(srv)) {
        return 0;
    }
#endif
    // An object without TRUST=webpki holds the device arm alone. The
    // arm's rule refuses a server that names neither a CA key nor a pin.
    return srv_client_device_config_ok(cfg);
}

int srv_client_auth_clock_ok(const ch_cfg *cfg, uint64_t now_seconds) {
#ifdef CH_TRUST_WEBPKI
    // The walk of the host arm judges each certificate's dates at the
    // session's instant, so a server on that arm with no clock, or one
    // whose clock answers 0, cannot ask. The device arm reads no clock.
    return cfg->srv.client_auth == CH_CLIENT_AUTH_NONE || !on_host_arm(&cfg->srv) ||
           now_seconds != 0;
#else
    // The device arm reads no clock, and an object without TRUST=webpki
    // holds no other arm.
    (void)cfg;
    (void)now_seconds;
    return 1;
#endif
}

int srv_client_auth_asks(const handshake_state *h, const selection *sel) {
    // RFC 9846 §4.4.2: a server that authenticates with a PSK sends no
    // CertificateRequest.
    return h->t->cfg.srv.client_auth != CH_CLIENT_AUTH_NONE && !sel->psk_selected;
}

#ifdef CH_TRUST_WEBPKI
// The schemes of the host arm's request, the ones a TRUST=webpki client
// offers a server, in its order: the three that may sign a
// CertificateVerify, then the two PKCS#1 v1.5 schemes, which RFC 9846
// §4.2.3 admits for certificate signatures alone.
static const uint16_t host_schemes[SRV_CERTIFICATE_REQUEST_SCHEMES_MAX] = {
    SIGALG_RSA_PSS_RSAE_SHA256, SIGALG_ECDSA_P256_SHA256, SIGALG_ECDSA_P384_SHA384,
    SIGALG_RSA_PKCS1_SHA256,    SIGALG_RSA_PKCS1_SHA384,
};
#endif

_Static_assert(SRV_CLIENT_DEVICE_SCHEMES_MAX <= SRV_CERTIFICATE_REQUEST_SCHEMES_MAX,
               "the device arm's schemes fit the request");

// The schemes of this server's CertificateRequest, by its arm. Returns
// their count.
static size_t request_schemes(const ch_srv_cfg *srv,
                              uint16_t schemes[SRV_CERTIFICATE_REQUEST_SCHEMES_MAX]) {
#ifdef CH_TRUST_WEBPKI
    if (on_host_arm(srv)) {
        memcpy(schemes, host_schemes, sizeof host_schemes);
        return SRV_CERTIFICATE_REQUEST_SCHEMES_MAX;
    }
#endif
    return srv_client_device_schemes(srv, schemes);
}

int srv_send_certificate_request(handshake_state *h, const selection *sel) {
    ch_tls_priv *t = h->t;
    if (!srv_client_auth_asks(h, sel)) {
        return CH_OK;
    }
    uint16_t schemes[SRV_CERTIFICATE_REQUEST_SCHEMES_MAX];
    size_t scheme_count = request_schemes(&t->cfg.srv, schemes);
    uint8_t msg[SRV_CERTIFICATE_REQUEST_MAX];
    size_t n = srv_build_certificate_request(msg, sizeof msg, schemes, scheme_count);
    if (n == 0) {
        h->alert = ALERT_INTERNAL_ERROR;
        return CH_ECAP;
    }
    TRANSCRIPT_UPDATE_SELECTED_CPU(t->cfg.cpu, &t->transcript, sel->hash_len, msg, n);
    return srv_out_sealed(h, msg, n);
}

// The body of a client's Certificate message (RFC 9846 §4.5.1): the
// certificate_request_context, which must be the empty one this server
// sent, then the CertificateEntry list, which fills the rest and may be
// empty. On CH_OK *list and *list_len name the list.
static int read_certificate_body(const uint8_t *body, size_t n, const uint8_t **list,
                                 size_t *list_len, uint8_t *alert) {
    rbuf r;
    rb_init(&r, body, n);
    if (rb_u8(&r) != 0) {
        // RFC 9846 §4.5.1: the context echoes the request's, which was empty.
        *alert = r.err ? ALERT_DECODE_ERROR : ALERT_ILLEGAL_PARAMETER;
        return CH_EPROTO;
    }
    size_t len = rb_u24(&r);
    if (r.err || len != rb_left(&r)) {
        *alert = ALERT_DECODE_ERROR;
        return CH_EPROTO;
    }
    *list = len == 0 ? body : rb_bytes(&r, len);
    *list_len = len;
    return CH_OK;
}

#ifdef CH_TRUST_WEBPKI
// The copy of the path a check accepted to the caller's buffer, where the
// caller gave one. path_entries is the count of entries the check read.
static int keep_client_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                             uint8_t path_entries) {
    const ch_cfg *cfg = &h->t->cfg;
    if (cfg->peer_chain == NULL) {
        return CH_OK;
    }
    int rc = peer_chain_keep(list, list_len, path_entries, cfg->peer_chain, cfg->peer_chain_cap);
    if (rc != CH_OK) {
        // srv_client_auth_config_ok's rule for the buffer rules this out.
        h->alert = ALERT_INTERNAL_ERROR;
    }
    return rc;
}

// The chain a client presented to a server on the host arm: the walk's
// verdict under the server's anchors and clock, then the copy to the
// caller's buffer. On CH_OK h->leaf holds the leaf's key and the session
// holds what it reports.
static int verify_host_chain(handshake_state *h, const uint8_t *list, size_t list_len) {
    ch_tls_priv *t = h->t;
    const ch_cfg *cfg = &t->cfg;
    const webpki_client_trust trust = {cfg->srv.client_anchors, cfg->srv.client_anchor_count,
                                       CH_CFG_CPU(*cfg)};
    h->alert = ALERT_BAD_CERTIFICATE;
    int rc = webpki_verify_client_chain(list, list_len, &trust, t->now_seconds, &h->leaf,
                                        t->client_spki_hash, &h->alert);
    if (rc == CH_OK && cfg->srv.client_crl_scope != CH_CRL_SCOPE_NONE) {
        // The path the walk verified, against the server's CRLs.
        const webpki_crl_trust crls = {cfg->srv.client_crls, cfg->srv.client_crl_count,
                                       cfg->srv.client_crl_scope, cfg->srv.client_anchors,
                                       CH_CFG_CPU(*cfg)};
        rc = webpki_check_client_crls(list, list_len, &h->leaf, &crls, t->now_seconds, &h->alert);
    }
    if (rc != CH_OK) {
        return rc;
    }
    t->client_matched = CH_CLIENT_MATCHED_ANCHOR;
    t->client_match_index = h->leaf.anchor_index;
    return keep_client_chain(h, list, list_len, h->leaf.path_entries);
}
#endif // CH_TRUST_WEBPKI

// The chain a client presented, by the server's arm. On CH_OK the
// handshake state holds the leaf's key and the session holds what it
// reports.
static int verify_client_chain(handshake_state *h, const uint8_t *list, size_t list_len) {
#ifdef CH_TRUST_WEBPKI
    if (on_host_arm(&h->t->cfg.srv)) {
        return verify_host_chain(h, list, list_len);
    }
#endif
    uint8_t path_entries = 0;
    int rc = srv_client_device_verify_chain(h, list, list_len, &path_entries);
#ifdef CH_TRUST_WEBPKI
    if (rc == CH_OK) {
        rc = keep_client_chain(h, list, list_len, path_entries);
    }
#endif
    return rc;
}

// The answer of a client that sent no certificate (RFC 9846 §4.5.1): a
// server that requires one ends the handshake, and any other server
// records that its buffer holds no certificate.
static int no_client_certificate(handshake_state *h) {
    const ch_cfg *cfg = &h->t->cfg;
    if (cfg->srv.client_auth == CH_CLIENT_AUTH_REQUIRED) {
        // RFC 9846 §6.2: certificate_required.
        h->alert = ALERT_CERTIFICATE_REQUIRED;
        return CH_EAUTH;
    }
#ifdef CH_TRUST_WEBPKI
    if (cfg->peer_chain != NULL) {
        peer_chain_keep_none(cfg->peer_chain, cfg->peer_chain_cap);
    }
#endif
    return CH_OK;
}

int srv_read_client_certificate(handshake_state *h, int *presented) {
    ch_tls_priv *t = h->t;
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        if (rc == CH_ECAP) {
            h->alert = ALERT_INTERNAL_ERROR;
        }
        return rc;
    }
    if (type != HS_CERTIFICATE) {
        // RFC 9846 §4.5.1: a client that got a CertificateRequest sends a
        // Certificate message, with an empty list when it has no certificate.
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    const uint8_t *list = NULL;
    size_t list_len = 0;
    rc = read_certificate_body(raw + 4, raw_len - 4, &list, &list_len, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    rc = list_len != 0 ? verify_client_chain(h, list, list_len) : no_client_certificate(h);
    if (rc != CH_OK) {
        return rc;
    }
    *presented = list_len != 0;
    TRANSCRIPT_UPDATE_SELECTED_CPU(t->cfg.cpu, &t->transcript, t->hash_len, raw, raw_len);
    return CH_OK;
}

#ifdef CH_TRUST_WEBPKI
// The body of a CertificateVerify from a client of the host arm, under
// the key the walk kept in h->leaf. On CH_OK *scheme is the message's.
static int verify_host_signature(handshake_state *h, const uint8_t *body, size_t body_len,
                                 const uint8_t *hash, size_t hash_len, uint16_t *scheme) {
    const uint8_t *sig = NULL;
    size_t sig_len = 0;
    h->alert = ALERT_DECODE_ERROR;
    int rc = hsp_parse_certificate_verify(body, body_len, scheme, &sig, &sig_len, &h->alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (*scheme != hsa_leaf_scheme(h->leaf.alg)) {
        // The client named a scheme its own leaf key cannot produce.
        h->alert = ALERT_ILLEGAL_PARAMETER;
        return CH_EAUTH;
    }
    uint8_t signed_hash[SHA384_LEN];
    hsa_hash_client_signed_content(CH_CFG_CPU(h->t->cfg), *scheme, hash, hash_len, signed_hash);
    if (!hsa_verify_leaf_signature(CH_CFG_CPU(h->t->cfg), &h->leaf, signed_hash, sig, sig_len)) {
        h->alert = ALERT_DECRYPT_ERROR;
        return CH_EAUTH;
    }
    return CH_OK;
}
#endif

// The body of a client's CertificateVerify, by the server's arm.
static int verify_client_signature(handshake_state *h, const uint8_t *body, size_t body_len,
                                   const uint8_t *hash, size_t hash_len, uint16_t *scheme) {
#ifdef CH_TRUST_WEBPKI
    if (on_host_arm(&h->t->cfg.srv)) {
        return verify_host_signature(h, body, body_len, hash, hash_len, scheme);
    }
#endif
    return srv_client_device_verify_signature(h, body, body_len, hash, hash_len, scheme);
}

int srv_read_client_certificate_verify(handshake_state *h) {
    ch_tls_priv *t = h->t;
    size_t hash_len = t->hash_len;
    uint8_t hash[HKDF_HASH_MAX];
    // The transcript through the client's Certificate (RFC 9846 §4.5.2).
    (void)hsr_transcript_hash(h, hash_len, hash);
    uint8_t type = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = hsr_next_msg(h, &type, &raw, &raw_len);
    if (rc != CH_OK) {
        if (rc == CH_ECAP) {
            h->alert = ALERT_INTERNAL_ERROR;
        }
        return rc;
    }
    if (type != HS_CERTIFICATE_VERIFY) {
        // RFC 9846 §4.5.2: a client that sent a certificate sends this next.
        h->alert = ALERT_UNEXPECTED_MESSAGE;
        return CH_EPROTO;
    }
    uint16_t scheme = 0;
    rc = verify_client_signature(h, raw + 4, raw_len - 4, hash, hash_len, &scheme);
    if (rc != CH_OK) {
        return rc;
    }
    TRANSCRIPT_UPDATE_SELECTED_CPU(t->cfg.cpu, &t->transcript, hash_len, raw, raw_len);
    // The client proved it holds the leaf's key. The session reports the
    // client once it is connected, so after the Finished verified too.
    t->client_certified = 1;
#ifdef CH_TRUST_WEBPKI
    t->peer_scheme = scheme;
#endif
    return CH_OK;
}

int ch_client_auth(const ch_tls *t, ch_client_auth_info *out) {
    const ch_tls_priv *p = tls_priv_const(t);
    // client_certified says the chain and the CertificateVerify verified,
    // and the state that the client's Finished did.
    if (out == NULL || p->state != CH_ST_CONNECTED || !p->client_certified) {
        return CH_EINVAL;
    }
    // client_match_index is the index of what matched: an anchor's or a
    // pin's. The other index, and both for a CA key, are 0.
    out->anchor_index = p->client_matched == CH_CLIENT_MATCHED_ANCHOR ? p->client_match_index : 0;
    out->pin_index = p->client_matched == CH_CLIENT_MATCHED_PIN ? p->client_match_index : 0;
    out->matched = p->client_matched;
#ifndef CH_PROFILE_CNSA2
    memcpy(out->spki_sha256, p->client_spki_hash, sizeof out->spki_sha256);
#endif
    return CH_OK;
}

#endif // CH_SRV_CLIENT_AUTH
