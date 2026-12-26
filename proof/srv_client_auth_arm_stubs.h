// Contract stubs for the calls srv_client_auth.c makes for each of its two
// arms (docs/decisions.md 257, INV-86), for proof/srv_client_auth_harness.c,
// which defines the session, its state and the message before it includes
// this file.
//
// Each stub asserts what the file passes it and havocs its outputs within
// what its own harness proves. The host arm, in a TRUST=webpki object:
// webpki_verify_client_chain (webpki_client_chain), webpki_crls_ok and
// webpki_check_client_crls (webpki_crl, webpki_crl_check),
// hsp_parse_certificate_verify (certverify_client), the three
// handshake_auth.h calls, and peer_chain.c's two calls (peer_chain), which
// the device arm makes in that object too. The device arm, in every
// object: srv_client_auth_device.h's five calls (srv_client_auth_device).
#ifndef CH_SRV_CLIENT_AUTH_ARM_STUBS_H
#define CH_SRV_CLIENT_AUTH_ARM_STUBS_H

#include "session_report.h"
#include "srv_client_auth_device.h"

// The list a check of either arm took, the count of entries it read, and
// what each stub saw.
static const uint8_t *checked_list;
static size_t checked_len;
static uint8_t checked_entries;
static size_t device_config_calls;
static int device_config_answer;
static size_t device_scheme_count;
static uint16_t device_schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX];
static size_t device_chain_calls;
static int device_chain_rc;
static size_t device_signature_calls;
static uint16_t device_scheme;

// srv_client_auth_device.h's sentence, because the rule of a server that
// asks nothing and the choice of an arm both rest on its answer.
int srv_client_device_unset(const ch_srv_cfg *srv) {
    return srv->client_ca_key == NULL && srv->client_ca_key_len == 0 &&
           srv->client_ca_algorithm == CH_CLIENT_CA_NONE && srv->client_pins == NULL &&
           srv->client_pin_count == 0 && srv->client_leaf == NULL;
}

// Any verdict, and 1 only for a configuration that names a CA key or a
// pin, and a buffer for the client's leaf: the part of the rule that the
// arm's other calls require.
int srv_client_device_config_ok(const ch_cfg *cfg) {
    __CPROVER_assert(__CPROVER_r_ok(cfg, sizeof *cfg), "device config: cfg readable");
    device_config_calls++;
    device_config_answer = (cfg->srv.client_ca_key != NULL || cfg->srv.client_pins != NULL) &&
                           cfg->srv.client_leaf != NULL && (nondet_u8() & 1);
    return device_config_answer;
}

// What each of the arm's three other calls requires of the configuration.
static void assert_device_arm(const ch_srv_cfg *srv) {
    __CPROVER_assert(srv->client_ca_key != NULL || srv->client_pins != NULL,
                     "device arm: a configuration that names a CA key or a pin");
    __CPROVER_assert(srv->client_leaf != NULL, "device arm: a buffer for the client's leaf");
#ifdef CH_TRUST_WEBPKI
    __CPROVER_assert(srv->client_anchors == NULL, "device arm: a server that names no anchor");
#endif
}

size_t srv_client_device_schemes(const ch_srv_cfg *srv,
                                 uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX]) {
    assert_device_arm(srv);
    __CPROVER_assert(__CPROVER_w_ok(schemes, SRV_CLIENT_DEVICE_SCHEMES_MAX * sizeof *schemes),
                     "device schemes: space for both");
    device_scheme_count = 1 + (size_t)(nondet_u8() & 1);
    for (size_t i = 0; i < device_scheme_count; i++) {
        device_schemes[i] = nondet_u16();
        schemes[i] = device_schemes[i];
    }
    return device_scheme_count;
}

int srv_client_device_verify_chain(handshake_state *h, const uint8_t *list, size_t list_len,
                                   uint8_t *path_entries) {
    assert_device_arm(&h->t->cfg.srv);
    __CPROVER_assert(list_len != 0 && __CPROVER_r_ok(list, list_len),
                     "device chain: the list is readable");
    __CPROVER_assert(__CPROVER_w_ok(path_entries, sizeof *path_entries),
                     "device chain: the count is writable");
    device_chain_calls++;
    checked_list = list;
    checked_len = list_len;
    uint8_t pick = nondet_u8();
    device_chain_rc = pick % 3 == 0 ? CH_OK : pick % 3 == 1 ? CH_EPROTO : CH_EAUTH;
    if (device_chain_rc != CH_OK) {
        h->alert = nondet_u8();
        return device_chain_rc;
    }
    checked_entries = (uint8_t)(1 + (nondet_u8() & 1));
    *path_entries = checked_entries;
    h->t->client_matched = (nondet_u8() & 1) ? CH_CLIENT_MATCHED_PIN : CH_CLIENT_MATCHED_CA_KEY;
    h->t->client_match_index = nondet_size_t();
    fill_nondet(h->t->client_spki_hash, sizeof h->t->client_spki_hash);
    return CH_OK;
}

int srv_client_device_verify_signature(handshake_state *h, const uint8_t *body, size_t body_len,
                                       const uint8_t *transcript_hash, size_t hash_len,
                                       uint16_t *scheme) {
    assert_device_arm(&h->t->cfg.srv);
    __CPROVER_assert(body_len == 0 || __CPROVER_r_ok(body, body_len),
                     "device signature: the body is readable");
    __CPROVER_assert(hash_len <= HKDF_HASH_MAX && __CPROVER_r_ok(transcript_hash, hash_len),
                     "device signature: the transcript hash is readable");
    device_signature_calls++;
    uint8_t pick = nondet_u8();
    int rc = pick % 3 == 0 ? CH_OK : pick % 3 == 1 ? CH_EPROTO : CH_EAUTH;
    if (rc != CH_OK) {
        h->alert = nondet_u8();
        return rc;
    }
    device_scheme = nondet_u16();
    *scheme = device_scheme;
    return CH_OK;
}

#ifdef CH_TRUST_WEBPKI
#include "handshake_auth.h"
#include "handshake_parser.h"
#include "peer_chain.h"
#include "webpki.h"
#include "webpki_crl.h"

static size_t walk_calls;
static int walk_rc;
static size_t walk_anchor;
static size_t keep_calls;
static size_t keep_none_calls;
static int verify_calls;
static int verify_answer;
static uint16_t parsed_scheme;
static uint16_t leaf_scheme_answer;
static size_t crls_ok_calls;
static int crls_ok_answer;
static size_t crl_check_calls;
static int crl_check_rc;

int webpki_verify_client_chain(const uint8_t *list, size_t list_len,
                               const webpki_client_trust *trust, uint64_t now_seconds,
                               webpki_leaf_info *out, uint8_t spki_hash[CH_SPKI_PIN_LEN],
                               uint8_t *alert) {
    (void)now_seconds;
    __CPROVER_assert(list_len != 0 && __CPROVER_r_ok(list, list_len), "walk: the list is readable");
    __CPROVER_assert(
        trust->anchor_count >= 1 &&
            __CPROVER_r_ok(trust->anchors, trust->anchor_count * sizeof *trust->anchors),
        "walk: the anchors are readable");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "walk: out writable");
    __CPROVER_assert(__CPROVER_w_ok(spki_hash, CH_SPKI_PIN_LEN), "walk: the hash is writable");
    __CPROVER_assert(*alert == ALERT_BAD_CERTIFICATE, "walk: the caller seeds bad_certificate");
    walk_calls++;
    checked_list = list;
    checked_len = list_len;
    walk_rc = nondet_int();
    __CPROVER_assume(walk_rc == CH_OK || walk_rc == CH_EPROTO || walk_rc == CH_EAUTH);
    if (walk_rc != CH_OK) {
        uint8_t refusal = nondet_u8();
        __CPROVER_assume(refusal == ALERT_BAD_CERTIFICATE ||
                         refusal == ALERT_UNSUPPORTED_CERTIFICATE ||
                         refusal == ALERT_CERTIFICATE_EXPIRED || refusal == ALERT_UNKNOWN_CA ||
                         refusal == ALERT_UNSUPPORTED_EXTENSION);
        *alert = refusal;
        return walk_rc;
    }
    out->alg = nondet_u8();
    out->path_entries = nondet_u8();
    out->key_len = nondet_size_t();
    out->anchor_index = nondet_size_t();
    __CPROVER_assume(out->alg >= WEBPKI_KEY_RSA && out->alg <= WEBPKI_KEY_P384);
    __CPROVER_assume(out->path_entries >= 1 && out->path_entries <= CH_WEBPKI_CHAIN_MAX);
    __CPROVER_assume(out->key_len <= CH_WEBPKI_KEY_MAX);
    __CPROVER_assume(out->anchor_index < trust->anchor_count);
    walk_anchor = out->anchor_index;
    checked_entries = out->path_entries;
    for (size_t i = 0; i < CH_SPKI_PIN_LEN; i++) {
        spki_hash[i] = nondet_u8();
    }
    return CH_OK;
}

int webpki_crls_ok(const ch_crl *crls, size_t count) {
    __CPROVER_assert(count >= 1 && __CPROVER_r_ok(crls, count * sizeof *crls),
                     "crls_ok: the array is readable");
    crls_ok_calls++;
    crls_ok_answer = (int)(nondet_u8() & 1);
    return crls_ok_answer;
}

int webpki_check_client_crls(const uint8_t *list, size_t list_len, const webpki_leaf_info *path,
                             const webpki_crl_trust *trust, uint64_t now_seconds, uint8_t *alert) {
    (void)now_seconds;
    __CPROVER_assert(walk_calls == 1 && walk_rc == CH_OK,
                     "crl check: only after the walk accepted the chain");
    __CPROVER_assert(list == checked_list && list_len == checked_len,
                     "crl check: the list the walk accepted");
    __CPROVER_assert(path->path_entries >= 1 && path->path_entries <= CH_WEBPKI_CHAIN_MAX,
                     "crl check: the walk's path");
    __CPROVER_assert(trust->scope == CH_CRL_SCOPE_LEAF || trust->scope == CH_CRL_SCOPE_CHAIN,
                     "crl check: one of the two scopes");
    __CPROVER_assert(trust->crl_count >= 1 &&
                         __CPROVER_r_ok(trust->crls, trust->crl_count * sizeof *trust->crls),
                     "crl check: the CRLs are readable");
    __CPROVER_assert(
        __CPROVER_r_ok(trust->anchors, (path->anchor_index + 1) * sizeof *trust->anchors),
        "crl check: the walk's anchor is readable");
    crl_check_calls++;
    crl_check_rc = (nondet_u8() & 1) ? CH_OK : CH_EAUTH;
    if (crl_check_rc != CH_OK) {
        *alert = (nondet_u8() & 1) ? ALERT_CERTIFICATE_REVOKED : ALERT_CERTIFICATE_UNKNOWN;
    }
    return crl_check_rc;
}

int peer_chain_keep(const uint8_t *list, size_t list_len, uint8_t path_entries, uint8_t *buffer,
                    size_t buffer_cap) {
    __CPROVER_assert(list == checked_list && list_len == checked_len,
                     "keep: the list the check accepted");
    __CPROVER_assert(path_entries >= 1 && path_entries == checked_entries,
                     "keep: the entries the check read");
    __CPROVER_assert(buffer_cap != 0 && __CPROVER_w_ok(buffer, buffer_cap),
                     "keep: the buffer is writable");
    keep_calls++;
    int rc = nondet_int();
    __CPROVER_assume(rc == CH_OK || rc == CH_ECAP || rc == CH_EPROTO);
    return rc;
}

void peer_chain_keep_none(uint8_t *buffer, size_t buffer_cap) {
    __CPROVER_assert(buffer_cap == 0 || __CPROVER_w_ok(buffer, buffer_cap),
                     "keep none: the buffer is writable");
    keep_none_calls++;
}

int hsp_parse_certificate_verify(const uint8_t *body, size_t n, uint16_t *scheme,
                                 const uint8_t **sig, size_t *sig_len, uint8_t *alert) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(body, n), "parse: the body is readable");
    int rc = nondet_int();
    __CPROVER_assume(rc == CH_OK || rc == CH_EPROTO || rc == CH_EAUTH);
    if (rc != CH_OK) {
        if (rc == CH_EAUTH) {
            *alert = ALERT_HANDSHAKE_FAILURE;
        }
        return rc;
    }
    size_t off = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= n && off <= n - len);
    parsed_scheme = nondet_u16();
    __CPROVER_assume(parsed_scheme == SIGALG_RSA_PSS_RSAE_SHA256 ||
                     parsed_scheme == SIGALG_ECDSA_P256_SHA256 ||
                     parsed_scheme == SIGALG_ECDSA_P384_SHA384);
    *scheme = parsed_scheme;
    *sig = body + off;
    *sig_len = len;
    return CH_OK;
}

uint16_t hsa_leaf_scheme(uint8_t alg) {
    __CPROVER_assert(alg >= WEBPKI_KEY_RSA && alg <= WEBPKI_KEY_P384,
                     "scheme: a key family the walk wrote");
    return leaf_scheme_answer;
}

void hsa_hash_client_signed_content(uint32_t cpu, uint16_t scheme, const uint8_t *hash,
                                    size_t hash_len, uint8_t *out) {
    __CPROVER_assert(cpu == 0, "content: a device object passes 0");
    __CPROVER_assert(scheme == leaf_scheme_answer, "content: the scheme the leaf's key produces");
    __CPROVER_assert(hash_len <= HKDF_HASH_MAX && __CPROVER_r_ok(hash, hash_len),
                     "content: the transcript hash is readable");
    size_t out_len = scheme == SIGALG_ECDSA_P384_SHA384 ? SHA384_LEN : SHA256_LEN;
    __CPROVER_assert(__CPROVER_w_ok(out, out_len), "content: the digest is writable");
    for (size_t i = 0; i < out_len; i++) {
        out[i] = nondet_u8();
    }
}

int hsa_verify_leaf_signature(uint32_t cpu, const webpki_leaf_info *leaf,
                              const uint8_t *signed_hash, const uint8_t *sig, size_t sig_len) {
    (void)cpu;
    __CPROVER_assert(__CPROVER_r_ok(leaf, sizeof *leaf), "verify: the leaf is readable");
    __CPROVER_assert(__CPROVER_r_ok(signed_hash, SHA256_LEN), "verify: the digest is readable");
    __CPROVER_assert(sig_len == 0 || __CPROVER_r_ok(sig, sig_len),
                     "verify: the signature is readable");
    verify_calls++;
    verify_answer = (int)(nondet_u8() & 1);
    return verify_answer;
}
#endif // CH_TRUST_WEBPKI

#endif // CH_SRV_CLIENT_AUTH_ARM_STUBS_H
