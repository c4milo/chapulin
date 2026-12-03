// Proves: the server's authentication of a client with a certificate
// (srv_client_auth.c, docs/decisions.md 254) is memory-safe and UB-free
// over any message of up to CH_PROOF_MSG_LEN bytes and any configuration
// its own rule admits, and holds srv_client_auth.h's contracts:
//
//   - srv_client_auth_config_ok answers 1 only for a configuration that
//     asks nothing and sets no anchor and no room, or one that asks under
//     one of the two modes with 1 or more anchors and a room that is
//     absent or holds cfg.buf_len bytes;
//   - srv_send_certificate_request sends and hashes nothing where the
//     handshake does not ask, and hashes the message once before it sends
//     it where it does;
//   - srv_read_client_certificate returns CH_OK with *presented 1 only
//     after the chain walk accepted the list it handed over, with
//     *presented 0 only for an empty list under a configuration that does
//     not require a certificate, and adds the message to the transcript
//     exactly once on CH_OK and never on an error. An empty list under a
//     configuration that requires one is CH_EAUTH with
//     certificate_required. The room gets the walk's path, or no
//     certificate, and nothing where the caller gave no room;
//   - srv_read_client_certificate_verify returns CH_OK only when the
//     scheme is the one the leaf's key family produces and the signature
//     verified, and only then records the client and adds the message to
//     the transcript;
//   - ch_client_auth answers CH_OK exactly for a connected session that
//     recorded a client, and writes nothing otherwise.
//
// Layered, the webpki_chain pattern. The calls this file makes are stubs
// that assert what it passes them and havoc their outputs within what
// their own harnesses prove: hsr_next_msg (one whole message of 4 bytes
// or more, or a failure), hsr_transcript_hash, webpki_verify_client_chain
// (webpki_client_chain), peer_chain_keep and peer_chain_keep_none
// (peer_chain), hsp_parse_certificate_verify (certverify_webpki), the
// three handshake_auth.h calls, srv_build_certificate_request
// (srv_message), srv_out_sealed (srv_out) and sha256_update, which stands
// for the transcript and counts its calls.
//
// The configuration's CRLs (docs/decisions.md 259, INV-86): the rule
// admits CRLs only beside a scope, and a scope only beside CRLs the reader
// takes, and srv_read_client_certificate presents a client under a scope
// only after webpki_check_client_crls (webpki_crl_check) passed the path
// the walk accepted. webpki_crls_ok and the check are stubs too.
//
// Not proved here: that a chain or a signature is valid. The stubs answer
// an unconstrained verdict. Spec.Webpki states the walk's soundness, and
// test/srv_client_auth_test.c and test/e2e.sh run whole handshakes.
#include "harness.h"

#include <string.h>

#include "handshake_auth.h"
#include "handshake_parser.h"
#include "handshake_record.h"
#include "peer_chain.h"
#include "session.h"
#include "session_convert.h"
#include "srv_client_auth.h"
#include "srv_message.h"
#include "srv_out.h"
#include "webpki.h"
#include "webpki_crl.h"

int nondet_int(void);
uint64_t nondet_u64(void);
uint16_t nondet_u16(void);

#ifndef CH_PROOF_MSG_LEN
#define CH_PROOF_MSG_LEN 24
#endif
#define CH_PROOF_ANCHORS 2
#define CH_PROOF_CRLS 2
// A room of the least length the rule admits beside a session's buffer.
// No byte of it is read or written here: peer_chain.c's calls are stubs.
#define CH_PROOF_ROOM CH_MIN_RXBUF

// The message hsr_next_msg hands over, and what each stub saw.
static uint8_t message[CH_PROOF_MSG_LEN];
static size_t message_len;
static size_t transcript_updates;
static const uint8_t *hashed;
static size_t hashed_len;
static size_t sends;
static size_t sends_before_hash;
static size_t walk_calls;
static int walk_rc;
static const uint8_t *walked_list;
static size_t walked_len;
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

int hsr_next_msg(handshake_state *h, uint8_t *type, const uint8_t **raw, size_t *raw_len) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "next_msg: state writable");
    int rc = nondet_int();
    __CPROVER_assume(rc == CH_OK || rc == CH_EPROTO || rc == CH_ECAP || rc == CH_EIO ||
                     rc == CH_EAUTH);
    if (rc != CH_OK) {
        return rc;
    }
    __CPROVER_assume(message_len >= 4 && message_len <= sizeof message);
    *type = message[0];
    *raw = message;
    *raw_len = message_len;
    return CH_OK;
}

int hsr_transcript_hash(handshake_state *h, size_t hash_len, uint8_t *out) {
    __CPROVER_assert(__CPROVER_r_ok(h, sizeof *h), "hash: state readable");
    __CPROVER_assert(hash_len <= HKDF_HASH_MAX && __CPROVER_w_ok(out, hash_len),
                     "hash: out holds the hash");
    for (size_t i = 0; i < hash_len; i++) {
        out[i] = nondet_u8();
    }
    return CH_OK;
}

// The transcript: transcript_update_selected's SHA-256 arm.
void sha256_update(sha256 *s, const uint8_t *in, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "transcript: state writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(in, n), "transcript: the message is readable");
    transcript_updates++;
    hashed = in;
    hashed_len = n;
    sends_before_hash = sends;
}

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
    walked_list = list;
    walked_len = list_len;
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
    __CPROVER_assert(list == walked_list && list_len == walked_len,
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

int peer_chain_keep(const uint8_t *list, size_t list_len, uint8_t path_entries, uint8_t *room,
                    size_t room_cap) {
    __CPROVER_assert(list == walked_list && list_len == walked_len,
                     "keep: the list the walk accepted");
    __CPROVER_assert(path_entries >= 1, "keep: the path the walk read");
    __CPROVER_assert(room_cap != 0 && __CPROVER_w_ok(room, room_cap), "keep: the room is writable");
    keep_calls++;
    int rc = nondet_int();
    __CPROVER_assume(rc == CH_OK || rc == CH_ECAP || rc == CH_EPROTO);
    return rc;
}

void peer_chain_keep_none(uint8_t *room, size_t room_cap) {
    __CPROVER_assert(room_cap == 0 || __CPROVER_w_ok(room, room_cap),
                     "keep none: the room is writable");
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

void hsa_hash_client_signed_content(uint16_t scheme, const uint8_t *hash, size_t hash_len,
                                    uint8_t *out) {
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

size_t srv_build_certificate_request(uint8_t *out, size_t cap) {
    __CPROVER_assert(__CPROVER_w_ok(out, cap), "request: out writable");
    if (cap < SRV_CERTIFICATE_REQUEST_LEN || (nondet_u8() & 1)) {
        return 0;
    }
    for (size_t i = 0; i < SRV_CERTIFICATE_REQUEST_LEN; i++) {
        out[i] = nondet_u8();
    }
    return SRV_CERTIFICATE_REQUEST_LEN;
}

int srv_out_sealed(handshake_state *h, const uint8_t *pt, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "send: state writable");
    __CPROVER_assert(n != 0 && __CPROVER_r_ok(pt, n), "send: the message is readable");
    sends++;
    int rc = nondet_int();
    __CPROVER_assume(rc == CH_OK || rc == CH_EIO || rc == CH_ECAP);
    return rc;
}

#include "srv_client_auth.c"

// A session and its state over a configuration the rule admits, with the stubs' records cleared.
static ch_trust_anchor anchors[CH_PROOF_ANCHORS];
static ch_crl crls[CH_PROOF_CRLS];
static uint8_t room[CH_PROOF_ROOM];
static ch_tls_priv session;
static handshake_state state;

static void havoc_session(void) {
    __CPROVER_havoc_object(&session);
    __CPROVER_havoc_object(&state);
    state.t = &session;
    session.client_certified = 0;
    size_t count = nondet_size_t();
    __CPROVER_assume(count <= CH_PROOF_ANCHORS);
    session.cfg.srv.client_anchors = (nondet_u8() & 1) ? anchors : NULL;
    session.cfg.srv.client_anchor_count = count;
    size_t crl_count = nondet_size_t();
    __CPROVER_assume(crl_count <= CH_PROOF_CRLS);
    session.cfg.srv.client_crls = (nondet_u8() & 1) ? crls : NULL;
    session.cfg.srv.client_crl_count = crl_count;
    session.cfg.peer_chain = (nondet_u8() & 1) ? room : NULL;
    __CPROVER_assume(session.cfg.peer_chain_cap <= sizeof room);
    __CPROVER_assume(session.hash_len == SHA256_LEN);
    fill_nondet(message, sizeof message);
    message_len = nondet_size_t();
    transcript_updates = 0;
    sends = 0;
    walk_calls = 0;
    keep_calls = 0;
    keep_none_calls = 0;
    verify_calls = 0;
    crls_ok_calls = 0;
    crl_check_calls = 0;
    leaf_scheme_answer = nondet_u16();
    __CPROVER_assume(leaf_scheme_answer == SIGALG_RSA_PSS_RSAE_SHA256 ||
                     leaf_scheme_answer == SIGALG_ECDSA_P256_SHA256 ||
                     leaf_scheme_answer == SIGALG_ECDSA_P384_SHA384);
}

static void prove_config(void) {
    havoc_session();
    const ch_cfg *cfg = &session.cfg;
    int ok = srv_client_auth_config_ok(cfg);
    __CPROVER_assert(ok == 0 || ok == 1, "config: 0 or 1");
    if (!ok) {
        return;
    }
    if (cfg->srv.client_auth == CH_CLIENT_AUTH_NONE) {
        __CPROVER_assert(cfg->srv.client_anchors == NULL && cfg->srv.client_anchor_count == 0 &&
                             cfg->peer_chain == NULL && cfg->peer_chain_cap == 0,
                         "config: a server that asks nothing sets no anchor and no room");
        __CPROVER_assert(cfg->srv.client_crls == NULL && cfg->srv.client_crl_count == 0 &&
                             cfg->srv.client_crl_scope == CH_CRL_SCOPE_NONE,
                         "config: a server that asks nothing sets no CRL and no scope");
        return;
    }
    if (cfg->srv.client_crl_scope == CH_CRL_SCOPE_NONE) {
        __CPROVER_assert(cfg->srv.client_crls == NULL && cfg->srv.client_crl_count == 0,
                         "config: no CRL without a scope");
    } else {
        __CPROVER_assert(cfg->srv.client_crl_scope == CH_CRL_SCOPE_LEAF ||
                             cfg->srv.client_crl_scope == CH_CRL_SCOPE_CHAIN,
                         "config: one of the two scopes");
        __CPROVER_assert(cfg->srv.client_crls != NULL && cfg->srv.client_crl_count >= 1 &&
                             crls_ok_calls == 1 && crls_ok_answer == 1,
                         "config: a scope beside CRLs that the reader takes");
    }
    __CPROVER_assert(cfg->srv.client_auth == CH_CLIENT_AUTH_OPTIONAL ||
                         cfg->srv.client_auth == CH_CLIENT_AUTH_REQUIRED,
                     "config: one of the two modes that ask");
    __CPROVER_assert(cfg->srv.client_anchors != NULL && cfg->srv.client_anchor_count >= 1,
                     "config: a server that asks has an anchor");
    for (size_t i = 0; i < cfg->srv.client_anchor_count; i++) {
        const ch_trust_anchor *a = &cfg->srv.client_anchors[i];
        __CPROVER_assert((a->certificate == NULL) == (a->certificate_len == 0),
                         "config: an anchor's certificate is NULL with a length of 0, or set with "
                         "one (docs/decisions.md 260)");
    }
    __CPROVER_assert(cfg->peer_chain != NULL ? cfg->peer_chain_cap >= cfg->buf_len
                                             : cfg->peer_chain_cap == 0,
                     "config: no room, or one that holds any message");
}

static void prove_request(void) {
    havoc_session();
    selection sel;
    __CPROVER_havoc_object(&sel);
    __CPROVER_assume(sel.hash_len == SHA256_LEN);
    int asks = srv_client_auth_asks(&state, &sel);
    int rc = srv_send_certificate_request(&state, &sel);
    if (!asks) {
        __CPROVER_assert(rc == CH_OK && sends == 0 && transcript_updates == 0,
                         "request: a handshake that does not ask sends and hashes nothing");
        return;
    }
    __CPROVER_assert(
        session.cfg.srv.client_auth != CH_CLIENT_AUTH_NONE && !sel.psk_selected,
        "request: only a configuration that asks, in a handshake no PSK authenticated");
    __CPROVER_assert(rc == CH_OK || rc == CH_EIO || rc == CH_ECAP, "request: the three results");
    __CPROVER_assert(rc != CH_OK ||
                         (sends == 1 && transcript_updates == 1 && sends_before_hash == 0 &&
                          hashed_len == SRV_CERTIFICATE_REQUEST_LEN),
                     "request: hashed once, whole, before it is sent once");
}

static void prove_certificate(void) {
    havoc_session();
    // What the init call that made the session checked: this file's rule, and srv_config_ok's
    // floor for cfg.buf (srv.h), under which a room the rule admits is not empty.
    __CPROVER_assume(session.cfg.buf_len >= CH_MIN_RXBUF);
    __CPROVER_assume(srv_client_auth_config_ok(&session.cfg));
    __CPROVER_assume(session.cfg.srv.client_auth != CH_CLIENT_AUTH_NONE);
    int presented = 7;
    int rc = srv_read_client_certificate(&state, &presented);
    if (rc != CH_OK) {
        __CPROVER_assert(transcript_updates == 0, "certificate: an error adds nothing");
        __CPROVER_assert(presented == 7, "certificate: an error leaves presented");
        __CPROVER_assert(session.client_certified == 0, "certificate: no client is recorded");
        return;
    }
    __CPROVER_assert(presented == 0 || presented == 1, "certificate: presented is 0 or 1");
    __CPROVER_assert(transcript_updates == 1 && hashed == message && hashed_len == message_len,
                     "certificate: the message is added once, whole");
    __CPROVER_assert(session.client_certified == 0, "certificate: a chain alone records no client");
    if (presented) {
        __CPROVER_assert(walk_calls == 1 && walk_rc == CH_OK,
                         "certificate: presented only after the walk accepted");
        __CPROVER_assert(session.cfg.srv.client_crl_scope == CH_CRL_SCOPE_NONE
                             ? crl_check_calls == 0
                             : crl_check_calls == 1 && crl_check_rc == CH_OK,
                         "certificate: under a scope, presented only after the CRLs passed it");
        __CPROVER_assert(session.client_anchor_index == walk_anchor,
                         "certificate: the session holds the walk's anchor");
        __CPROVER_assert(keep_calls == (session.cfg.peer_chain != NULL ? 1U : 0U) &&
                             keep_none_calls == 0,
                         "certificate: the path goes to the room the caller gave");
        return;
    }
    __CPROVER_assert(walk_calls == 0 && keep_calls == 0,
                     "certificate: an empty list is not walked");
    __CPROVER_assert(session.cfg.srv.client_auth == CH_CLIENT_AUTH_OPTIONAL,
                     "certificate: no certificate passes only where none is required");
    __CPROVER_assert(keep_none_calls == (session.cfg.peer_chain != NULL ? 1U : 0U),
                     "certificate: the room then holds no certificate");
}

static void prove_certificate_verify(void) {
    havoc_session();
    __CPROVER_assume(state.leaf.alg >= WEBPKI_KEY_RSA && state.leaf.alg <= WEBPKI_KEY_P384);
    int rc = srv_read_client_certificate_verify(&state);
    if (rc != CH_OK) {
        __CPROVER_assert(transcript_updates == 0, "verify: an error adds nothing");
        __CPROVER_assert(session.client_certified == 0, "verify: an error records no client");
        return;
    }
    __CPROVER_assert(parsed_scheme == leaf_scheme_answer,
                     "verify: the scheme is the one the leaf's key produces");
    __CPROVER_assert(verify_calls == 1 && verify_answer == 1, "verify: the signature verified");
    __CPROVER_assert(transcript_updates == 1 && hashed == message && hashed_len == message_len,
                     "verify: the message is added once, whole");
    __CPROVER_assert(session.client_certified == 1, "verify: the client is recorded");
}

static void prove_report(void) {
    havoc_session();
    session.client_certified = nondet_u8() & 1;
    ch_client_auth_info info;
    uint8_t before = nondet_u8();
    info.spki_sha256[0] = before;
    ch_client_auth_info *out = (nondet_u8() & 1) ? &info : NULL;
    int rc = ch_client_auth(tls_public_const(&session), out);
    int reports = out != NULL && session.state == CH_ST_CONNECTED && session.client_certified;
    __CPROVER_assert(rc == (reports ? CH_OK : CH_EINVAL),
                     "report: a connected session that recorded a client, and no other");
    __CPROVER_assert(reports || info.spki_sha256[0] == before, "report: a refusal writes nothing");
    __CPROVER_assert(!reports || info.anchor_index == session.client_anchor_index,
                     "report: the session's anchor");
}

int main(void) {
    for (size_t i = 0; i < CH_PROOF_ANCHORS; i++) {
        __CPROVER_havoc_object(&anchors[i]);
    }
    uint8_t part = nondet_u8();
    if (part == 0) {
        prove_config();
    } else if (part == 1) {
        prove_request();
    } else if (part == 2) {
        prove_certificate();
    } else if (part == 3) {
        prove_certificate_verify();
    } else {
        prove_report();
    }
    return 0;
}
