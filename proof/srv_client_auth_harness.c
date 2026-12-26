// Proves: the server's authentication of a client with a certificate
// (srv_client_auth.c, docs/decisions.md 257) is memory-safe and UB-free
// over any message of up to CH_PROOF_MSG_LEN bytes and any configuration
// its own rule admits, on both arms, and holds srv_client_auth.h's
// contracts:
//
//   - srv_client_auth_config_ok answers 1 only for a configuration that
//     asks nothing and sets no field of either arm and no buffer, or one
//     that asks under one of the two modes and names one arm: anchors
//     with their CRLs and no field of the device arm, or a configuration
//     that the device arm's rule took and no anchor and no CRL. A buffer is
//     absent or holds cfg.buf_len bytes;
//   - srv_send_certificate_request sends and hashes nothing where the
//     handshake does not ask, and where it does, builds the request with
//     its arm's schemes, hashes it once and then sends it;
//   - srv_read_client_certificate returns CH_OK with *presented 1 only
//     after the check of the server's arm accepted the list it handed
//     over, with *presented 0 only for an empty list under a
//     configuration that does not require a certificate, and adds the
//     message to the transcript exactly once on CH_OK and never on an
//     error. An empty list under a configuration that requires one is
//     CH_EAUTH with certificate_required. The buffer gets the entries the
//     check read, or no certificate, and nothing where the caller gave no
//     buffer;
//   - srv_read_client_certificate_verify returns CH_OK only when the
//     verifier of the server's arm took the body, and only then records
//     the client and the scheme and adds the message to the transcript;
//   - ch_client_auth answers CH_OK exactly for a connected session that
//     recorded a client, with what matched and the one index that names
//     it, and writes nothing otherwise.
//
// Layered, the webpki_chain pattern. The calls this file makes are stubs.
// proof/srv_client_auth_arm_stubs.h holds the ones of each arm. The ones
// both arms share are here: hsr_next_msg (one whole message of 4 bytes or
// more, or a failure), hsr_transcript_hash, srv_build_certificate_request
// (srv_message), srv_out_sealed (srv_out) and sha256_update, which stands
// for the transcript and counts its calls.
//
// The launch line gives a TRUST=webpki object, which holds both arms.
// srv_client_auth_no_webpki compiles this file for an object that holds
// the device arm alone.
//
// The configuration's CRLs (docs/decisions.md 262, INV-88): the rule
// admits CRLs only beside a scope, and a scope only beside CRLs the reader
// takes, and srv_read_client_certificate presents a client under a scope
// only after webpki_check_client_crls (webpki_crl_check) passed the path
// the walk accepted.
//
// Not proved here: that a chain or a signature is valid. The stubs answer
// an unconstrained verdict. Spec.Webpki states the walk's soundness,
// srv_client_auth_device proves the device arm's two ways to pass, and
// bin/srv_client_auth_test, bin/srv_client_device_test and test/e2e.sh
// run whole handshakes.
#include "harness.h"

#include <string.h>

#include "handshake_record.h"
#include "session.h"
#include "session_convert.h"
#include "srv_client_auth.h"
#include "srv_message.h"
#include "srv_out.h"

int nondet_int(void);
uint16_t nondet_u16(void);

#ifndef CH_PROOF_MSG_LEN
#define CH_PROOF_MSG_LEN 24
#endif
#define CH_PROOF_ANCHORS 2
#define CH_PROOF_CRLS 2
// A buffer of the least length the rule admits beside a session's buffer.
// No byte of it is read or written here: peer_chain.c's calls are stubs.
#define CH_PROOF_CAP CH_MIN_RXBUF

// The session, its state, and the message hsr_next_msg hands over.
static ch_tls_priv session;
static handshake_state state;
// The buffer of the client's leaf, which the configuration names or not.
static ch_client_leaf leaf_buffer;
static uint8_t message[CH_PROOF_MSG_LEN];
static size_t message_len;
// A CA key and a pin of the device arm. No byte of either is read here.
static uint8_t ca_key[1];
static uint8_t pins[CH_SPKI_PIN_LEN];

// What each stub of this file saw.
static size_t transcript_updates;
static const uint8_t *hashed;
static size_t hashed_len;
static size_t sends;
static size_t sends_before_hash;
static size_t built_count;
static uint16_t built_schemes[SRV_CERTIFICATE_REQUEST_SCHEMES_MAX];

#include "srv_client_auth_arm_stubs.h"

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

size_t srv_build_certificate_request(uint8_t *out, size_t cap, const uint16_t *schemes,
                                     size_t scheme_count) {
    __CPROVER_assert(__CPROVER_w_ok(out, cap), "request: out writable");
    __CPROVER_assert(scheme_count >= 1 && scheme_count <= SRV_CERTIFICATE_REQUEST_SCHEMES_MAX &&
                         __CPROVER_r_ok(schemes, scheme_count * sizeof *schemes),
                     "request: 1 to 5 schemes, readable");
    built_count = scheme_count;
    for (size_t i = 0; i < scheme_count; i++) {
        built_schemes[i] = schemes[i];
    }
    size_t n = SRV_CERTIFICATE_REQUEST_LEN(scheme_count);
    if (cap < n || (nondet_u8() & 1)) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        out[i] = nondet_u8();
    }
    return n;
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

#ifdef CH_TRUST_WEBPKI
static ch_trust_anchor anchors[CH_PROOF_ANCHORS];
static ch_crl crls[CH_PROOF_CRLS];
static uint8_t buffer[CH_PROOF_CAP];

// The host arm's fields over the harness's arrays, and its stubs' records.
static void havoc_host_arm(void) {
    size_t count = nondet_size_t();
    __CPROVER_assume(count <= CH_PROOF_ANCHORS);
    session.cfg.srv.client_anchors = (nondet_u8() & 1) ? anchors : NULL;
    session.cfg.srv.client_anchor_count = count;
    size_t crl_count = nondet_size_t();
    __CPROVER_assume(crl_count <= CH_PROOF_CRLS);
    session.cfg.srv.client_crls = (nondet_u8() & 1) ? crls : NULL;
    session.cfg.srv.client_crl_count = crl_count;
    session.cfg.peer_chain = (nondet_u8() & 1) ? buffer : NULL;
    __CPROVER_assume(session.cfg.peer_chain_cap <= sizeof buffer);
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

// Whether the session's server checks its client on the host arm, how
// many times a check that passed wrote the caller's buffer, and whether the
// configuration sets no field of the host arm and no buffer.
#define ON_HOST_ARM (session.cfg.srv.client_anchors != NULL)
#define BUFFER_GIVEN (session.cfg.peer_chain != NULL ? 1U : 0U)
#define HOST_ARM_CLEAR(cfg)                                                                        \
    ((cfg)->srv.client_anchors == NULL && (cfg)->srv.client_anchor_count == 0 &&                   \
     (cfg)->srv.client_crls == NULL && (cfg)->srv.client_crl_count == 0 &&                         \
     (cfg)->srv.client_crl_scope == CH_CRL_SCOPE_NONE)
#define BUFFER_CLEAR(cfg) ((cfg)->peer_chain == NULL && (cfg)->peer_chain_cap == 0)
#define BUFFER_HOLDS(cfg)                                                                          \
    ((cfg)->peer_chain != NULL ? (cfg)->peer_chain_cap >= (cfg)->buf_len                           \
                               : (cfg)->peer_chain_cap == 0)
#else
static void havoc_host_arm(void) {
}
#define ON_HOST_ARM 0
#define BUFFER_GIVEN 0U
#define HOST_ARM_CLEAR(cfg) 1
#define BUFFER_CLEAR(cfg) 1
#define BUFFER_HOLDS(cfg) 1
#endif

// A session and its state over any configuration, with the stubs' records cleared.
static void havoc_session(void) {
    __CPROVER_havoc_object(&session);
    __CPROVER_havoc_object(&state);
    state.t = &session;
    session.client_certified = 0;
    session.cfg.srv.client_ca_key = (nondet_u8() & 1) ? ca_key : NULL;
    session.cfg.srv.client_pins = (nondet_u8() & 1) ? pins : NULL;
    session.cfg.srv.client_leaf = (nondet_u8() & 1) ? &leaf_buffer : NULL;
    havoc_host_arm();
    __CPROVER_assume(session.hash_len == SHA256_LEN);
    fill_nondet(message, sizeof message);
    message_len = nondet_size_t();
    transcript_updates = 0;
    sends = 0;
    built_count = 0;
    device_config_calls = 0;
    device_chain_calls = 0;
    device_signature_calls = 0;
}

// A session whose configuration asks, as the init call that made it checked: this file's rule, and
// srv_config_ok's floor for cfg.buf (srv.h), under which a buffer the rule admits is not empty.
static void havoc_asking_session(void) {
    havoc_session();
    __CPROVER_assume(session.cfg.buf_len >= CH_MIN_RXBUF);
    __CPROVER_assume(srv_client_auth_config_ok(&session.cfg));
    __CPROVER_assume(session.cfg.srv.client_auth != CH_CLIENT_AUTH_NONE);
}

#ifdef CH_TRUST_WEBPKI
// The host arm's rule of a server that asks: 1 anchor or more, each with
// its certificate set whole or not at all, and CRLs only beside a scope.
static void assert_host_arm_config(const ch_cfg *cfg) {
    __CPROVER_assert(cfg->srv.client_anchors != NULL && cfg->srv.client_anchor_count >= 1,
                     "config: a server on the host arm has an anchor");
    for (size_t i = 0; i < cfg->srv.client_anchor_count; i++) {
        const ch_trust_anchor *a = &cfg->srv.client_anchors[i];
        __CPROVER_assert((a->certificate == NULL) == (a->certificate_len == 0),
                         "config: an anchor's certificate is NULL with a length of 0, or set with "
                         "one (docs/decisions.md 263)");
    }
    if (cfg->srv.client_crl_scope == CH_CRL_SCOPE_NONE) {
        __CPROVER_assert(cfg->srv.client_crls == NULL && cfg->srv.client_crl_count == 0,
                         "config: no CRL without a scope");
        return;
    }
    __CPROVER_assert(cfg->srv.client_crl_scope == CH_CRL_SCOPE_LEAF ||
                         cfg->srv.client_crl_scope == CH_CRL_SCOPE_CHAIN,
                     "config: one of the two scopes");
    __CPROVER_assert(cfg->srv.client_crls != NULL && cfg->srv.client_crl_count >= 1 &&
                         crls_ok_calls == 1 && crls_ok_answer == 1,
                     "config: a scope beside CRLs that the reader takes");
}
#endif

static void prove_config(void) {
    havoc_session();
    const ch_cfg *cfg = &session.cfg;
    int ok = srv_client_auth_config_ok(cfg);
    __CPROVER_assert(ok == 0 || ok == 1, "config: 0 or 1");
    if (!ok) {
        return;
    }
    int device_clear = srv_client_device_unset(&cfg->srv);
    if (cfg->srv.client_auth == CH_CLIENT_AUTH_NONE) {
        __CPROVER_assert(
            HOST_ARM_CLEAR(cfg) && device_clear && BUFFER_CLEAR(cfg),
            "config: a server that asks nothing sets no field of either arm and no buffer");
        return;
    }
    __CPROVER_assert(cfg->srv.client_auth == CH_CLIENT_AUTH_OPTIONAL ||
                         cfg->srv.client_auth == CH_CLIENT_AUTH_REQUIRED,
                     "config: one of the two modes that ask");
    __CPROVER_assert(BUFFER_HOLDS(cfg), "config: no buffer, or one that holds any message");
    if (device_clear) {
#ifdef CH_TRUST_WEBPKI
        assert_host_arm_config(cfg);
#else
        __CPROVER_assert(0, "config: an object without anchors asks on the device arm alone");
#endif
        return;
    }
    __CPROVER_assert(HOST_ARM_CLEAR(cfg),
                     "config: a server on the device arm names no anchor and no CRL");
    __CPROVER_assert(device_config_calls == 1 && device_config_answer == 1,
                     "config: the device arm's rule took the configuration");
}

#ifdef CH_TRUST_WEBPKI
// The five schemes of the host arm's request, in a TRUST=webpki client's order.
static void assert_host_schemes(void) {
    __CPROVER_assert(built_count == 5 && built_schemes[0] == SIGALG_RSA_PSS_RSAE_SHA256 &&
                         built_schemes[1] == SIGALG_ECDSA_P256_SHA256 &&
                         built_schemes[2] == SIGALG_ECDSA_P384_SHA384 &&
                         built_schemes[3] == SIGALG_RSA_PKCS1_SHA256 &&
                         built_schemes[4] == SIGALG_RSA_PKCS1_SHA384,
                     "request: the host arm's five schemes");
}
#endif

static void prove_request(void) {
    havoc_session();
    // The rule an init call checked. A session that asks nothing passes it too.
    __CPROVER_assume(srv_client_auth_config_ok(&session.cfg));
    selection sel;
    __CPROVER_havoc_object(&sel);
    __CPROVER_assume(sel.hash_len == SHA256_LEN);
    int asks = srv_client_auth_asks(&state, &sel);
    int rc = srv_send_certificate_request(&state, &sel);
    if (!asks) {
        __CPROVER_assert(rc == CH_OK && sends == 0 && transcript_updates == 0 && built_count == 0,
                         "request: a handshake that does not ask builds, sends and hashes nothing");
        return;
    }
    __CPROVER_assert(
        session.cfg.srv.client_auth != CH_CLIENT_AUTH_NONE && !sel.psk_selected,
        "request: only a configuration that asks, in a handshake no PSK authenticated");
    __CPROVER_assert(rc == CH_OK || rc == CH_EIO || rc == CH_ECAP, "request: the three results");
    if (ON_HOST_ARM) {
#ifdef CH_TRUST_WEBPKI
        assert_host_schemes();
#endif
    } else {
        __CPROVER_assert(built_count == device_scheme_count,
                         "request: the device arm's count of schemes");
        for (size_t i = 0; i < built_count; i++) {
            __CPROVER_assert(built_schemes[i] == device_schemes[i],
                             "request: the device arm's schemes");
        }
    }
    __CPROVER_assert(rc != CH_OK ||
                         (sends == 1 && transcript_updates == 1 && sends_before_hash == 0 &&
                          hashed_len == SRV_CERTIFICATE_REQUEST_LEN(built_count)),
                     "request: hashed once, whole, before it is sent once");
}

#ifdef CH_TRUST_WEBPKI
// A client that the host arm presented: the walk accepted its list, the
// CRLs passed it under a scope, and the session holds the walk's anchor.
static void assert_host_arm_presented(void) {
    __CPROVER_assert(walk_calls == 1 && walk_rc == CH_OK && device_chain_calls == 0,
                     "certificate: presented only after the walk accepted");
    __CPROVER_assert(session.cfg.srv.client_crl_scope == CH_CRL_SCOPE_NONE
                         ? crl_check_calls == 0
                         : crl_check_calls == 1 && crl_check_rc == CH_OK,
                     "certificate: under a scope, presented only after the CRLs passed it");
    __CPROVER_assert(session.client_matched == CH_CLIENT_MATCHED_ANCHOR &&
                         session.client_match_index == walk_anchor,
                     "certificate: the session holds the walk's anchor");
}
#endif

static void prove_certificate(void) {
    havoc_asking_session();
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
    if (!presented) {
        __CPROVER_assert(device_chain_calls == 0, "certificate: an empty list is not checked");
        __CPROVER_assert(session.cfg.srv.client_auth == CH_CLIENT_AUTH_OPTIONAL,
                         "certificate: no certificate passes only where none is required");
#ifdef CH_TRUST_WEBPKI
        __CPROVER_assert(walk_calls == 0 && keep_calls == 0,
                         "certificate: an empty list is not walked");
        __CPROVER_assert(keep_none_calls == BUFFER_GIVEN,
                         "certificate: the buffer then holds no certificate");
#endif
        return;
    }
    if (ON_HOST_ARM) {
#ifdef CH_TRUST_WEBPKI
        assert_host_arm_presented();
#endif
    } else {
        __CPROVER_assert(device_chain_calls == 1 && device_chain_rc == CH_OK,
                         "certificate: presented only after the device arm accepted");
    }
#ifdef CH_TRUST_WEBPKI
    __CPROVER_assert((ON_HOST_ARM || walk_calls == 0) && keep_calls == BUFFER_GIVEN &&
                         keep_none_calls == 0,
                     "certificate: the entries the check read go to the buffer the caller gave");
#endif
}

static void prove_certificate_verify(void) {
    havoc_asking_session();
#ifdef CH_TRUST_WEBPKI
    __CPROVER_assume(state.leaf.alg >= WEBPKI_KEY_RSA && state.leaf.alg <= WEBPKI_KEY_P384);
#endif
    int rc = srv_read_client_certificate_verify(&state);
    if (rc != CH_OK) {
        __CPROVER_assert(transcript_updates == 0, "verify: an error adds nothing");
        __CPROVER_assert(session.client_certified == 0, "verify: an error records no client");
        return;
    }
    __CPROVER_assert(transcript_updates == 1 && hashed == message && hashed_len == message_len,
                     "verify: the message is added once, whole");
    __CPROVER_assert(session.client_certified == 1, "verify: the client is recorded");
    if (!ON_HOST_ARM) {
        __CPROVER_assert(device_signature_calls == 1,
                         "verify: the device arm's verifier took the body");
#ifdef CH_TRUST_WEBPKI
        __CPROVER_assert(verify_calls == 0 && session.peer_scheme == device_scheme,
                         "verify: the session holds the scheme the device arm read");
#endif
        return;
    }
#ifdef CH_TRUST_WEBPKI
    __CPROVER_assert(parsed_scheme == leaf_scheme_answer && device_signature_calls == 0,
                     "verify: the scheme is the one the leaf's key produces");
    __CPROVER_assert(verify_calls == 1 && verify_answer == 1, "verify: the signature verified");
    __CPROVER_assert(session.peer_scheme == parsed_scheme, "verify: the session holds the scheme");
#endif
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
    if (!reports) {
        __CPROVER_assert(out == NULL || info.spki_sha256[0] == before,
                         "report: a refusal writes nothing");
        return;
    }
    uint8_t matched = session.client_matched;
    size_t index = session.client_match_index;
    __CPROVER_assert(info.matched == matched, "report: what the session's client matched");
    __CPROVER_assert(info.anchor_index == (matched == CH_CLIENT_MATCHED_ANCHOR ? index : 0) &&
                         info.pin_index == (matched == CH_CLIENT_MATCHED_PIN ? index : 0),
                     "report: the index of what matched, and 0 for the other index");
    for (size_t i = 0; i < CH_SPKI_PIN_LEN; i++) {
        __CPROVER_assert(info.spki_sha256[i] == session.client_spki_hash[i],
                         "report: the hash of the leaf's key");
    }
}

int main(void) {
#ifdef CH_TRUST_WEBPKI
    for (size_t i = 0; i < CH_PROOF_ANCHORS; i++) {
        __CPROVER_havoc_object(&anchors[i]);
    }
#endif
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
