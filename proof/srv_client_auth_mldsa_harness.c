// Proves: the device arm of a server of PROFILE=cnsa2
// (srv_client_auth_mldsa.c, docs/decisions.md 257) is memory-safe and
// UB-free over any configuration, any pins and any answer of the calls it
// makes, and holds srv_client_auth_device.h's contracts under the profile
// (INV-86):
//
//   - srv_client_device_unset answers 1 exactly for a configuration with
//     no CA key, no key length, no pin and no pin count;
//   - srv_client_device_config_ok answers 1 exactly for a CA key, pins or
//     both, where a CA key is 2,592 bytes beside a buffer that holds two
//     entries at CH_X509_DEFAULT_MAX_MLDSA, and pins have a count;
//   - srv_client_device_schemes writes mldsa87 alone;
//   - srv_client_device_verify_chain returns CH_OK two ways and no other.
//     The key reader took the leaf's key and a pin is that whole key: the
//     session then reports that pin, the first that is the key, and one
//     entry. Or no pin is the key and the verifier took the list under
//     the configuration's CA key: the session then reports the CA key and
//     the reader's count of entries, 1 or 2. A list that the reader
//     refuses reaches no key reader and no verifier. On every error the
//     session's report stays as it was;
//   - srv_client_device_verify_signature returns CH_OK only for a body
//     that is one scheme and a signature that fills the rest, whose
//     scheme is mldsa87, and whose signature the ML-DSA-87 verifier took
//     under the leaf's key over the session's transcript hash. *scheme is
//     written on CH_OK alone.
//
// Layered. The calls this file makes are stubs that assert what it passes
// them and havoc their outputs within what their own harnesses prove:
// x509_client_read_leaf and x509_client_read_key (x509_client_read),
// x509_verify_client_leaf (x509_client) and srv_mldsa_verify_client
// (srv_mldsa). buf.c and ct.c are real, so the comparison of a pin is the
// code's own, over all 2,592 bytes.
//
// Not proved here: that a chain or a signature is valid. The stubs answer
// an unconstrained verdict. bin/srv_client_mldsa_test runs each call on
// real certificates and signatures, and bin/diff_srv_client_mldsa holds
// the chain's verdict to the spec.
#include "harness.h"

#include <string.h>

#include "handshake_message.h"
#include "handshake_record.h"
#include "mldsa.h"
#include "session.h"
#include "srv_client_auth_device.h"
#include "srv_mldsa.h"
#include "x509_client.h"

uint16_t nondet_u16(void);

#define CH_PROOF_PINS 2
#define CH_PROOF_LIST_LEN 16
#define CH_PROOF_BODY_LEN 12

// The numbers docs/server.md states for the buffer of a server of the
// profile that names a CA key.
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define BUFFER_RECORD 0
#else
#define BUFFER_RECORD REC_OVERHEAD
#endif
#define BUFFER_MLDSA (SRV_CERT_HEAD_LEN + 2 * (CH_X509_DEFAULT_MAX_MLDSA + 5) + BUFFER_RECORD)
_Static_assert(BUFFER_MLDSA == 15634 + BUFFER_RECORD, "the buffer docs/server.md states");

static uint8_t ca_key[MLDSA87_PK_LEN];
static uint8_t pins[CH_PROOF_PINS * MLDSA87_PK_LEN];
static uint8_t list[CH_PROOF_LIST_LEN];
static size_t list_len;
static ch_tls_priv session;
static handshake_state state;
// The buffer of the client's leaf, which the configuration names or not.
static ch_client_leaf leaf_buffer;

// What each stub saw and answered.
static size_t read_calls;
static int read_rc;
static uint8_t read_alert;
static const uint8_t *read_spki;
static size_t read_spki_len;
static size_t read_entries;
static size_t key_calls;
static int key_answer;
static size_t chain_calls;
static int chain_rc;
static uint8_t chain_alert;
static size_t verify_calls;
static int verifier_answer;
static const uint8_t *verified_sig;
static size_t verified_sig_len;

// An ML-DSA-87 key, as both of x509_client.h's calls that write a leaf
// leave it under the profile.
static void write_leaf(x509_client_leaf_info *out) {
    __CPROVER_havoc_slice(out->key, sizeof out->key);
    out->key_len = MLDSA87_PK_LEN;
    out->algorithm = X509_CLIENT_MLDSA87;
}

int x509_client_read_leaf(uint32_t cpu, const uint8_t *in, size_t in_len,
                          x509_client_leaf_read *out, uint8_t *alert) {
#ifdef CH_CPU_RUNTIME
    __CPROVER_assert(cpu == session.cfg.cpu, "read leaf: the session's ch_cfg.cpu");
#else
    __CPROVER_assert(cpu == 0, "read leaf: a device object passes 0");
#endif
    __CPROVER_assert(in == list && in_len == list_len, "read leaf: the caller's list");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "read leaf: out writable");
    __CPROVER_assert(*alert == ALERT_BAD_CERTIFICATE,
                     "read leaf: the caller seeds bad_certificate");
    read_calls++;
    read_rc = (nondet_u8() & 1) ? CH_OK : CH_EPROTO;
    if (read_rc != CH_OK || in_len < 2) {
        read_rc = CH_EPROTO;
        read_alert = (nondet_u8() & 1) ? ALERT_BAD_CERTIFICATE : ALERT_UNSUPPORTED_EXTENSION;
        *alert = read_alert;
        return read_rc;
    }
    size_t at = nondet_size_t();
    size_t len = nondet_size_t();
    __CPROVER_assume(len >= 2 && len <= in_len && at <= in_len - len);
    read_spki = in + at;
    read_spki_len = len;
    read_entries = nondet_size_t();
    __CPROVER_assume(read_entries >= 1);
    out->spki = read_spki;
    out->spki_len = len;
    out->entries = read_entries;
    return CH_OK;
}

// The index of the first pin that is the leaf's whole key, or the pin
// count where no pin is. Written on indices, apart from the code.
static size_t first_pin(const ch_srv_cfg *srv) {
    for (size_t i = 0; i < srv->client_pin_count; i++) {
        int same = 1;
        for (size_t j = 0; j < MLDSA87_PK_LEN; j++) {
            same &= pins[i * MLDSA87_PK_LEN + j] == leaf_buffer.key[j];
        }
        if (same) {
            return i;
        }
    }
    return srv->client_pin_count;
}

// first_pin of the key the reader wrote, taken in the stub: the verifier's
// stub writes the leaf again, so a later reading compares another key.
static size_t read_key_first_pin;

int x509_client_read_key(const uint8_t *spki, size_t spki_len, x509_client_leaf_info *out) {
    __CPROVER_assert(read_calls == 1 && read_rc == CH_OK,
                     "read key: after the reader took the list");
    __CPROVER_assert(spki == read_spki && spki_len == read_spki_len,
                     "read key: the SubjectPublicKeyInfo the reader gave");
    __CPROVER_assert(out == &leaf_buffer, "read key: the caller's buffer");
    __CPROVER_assert(session.cfg.srv.client_pins != NULL, "read key: only where a pin is set");
    key_calls++;
    key_answer = (int)(nondet_u8() & 1);
    if (key_answer) {
        write_leaf(out);
        read_key_first_pin = first_pin(&session.cfg.srv);
    }
    return key_answer;
}

int x509_verify_client_leaf(uint32_t cpu, uint8_t algorithm, const uint8_t *key, size_t key_len,
                            const uint8_t *in, size_t in_len, x509_client_leaf_info *out,
                            uint8_t *alert) {
    const ch_srv_cfg *srv = &session.cfg.srv;
#ifdef CH_CPU_RUNTIME
    __CPROVER_assert(cpu == session.cfg.cpu, "chain: the session's ch_cfg.cpu");
#else
    __CPROVER_assert(cpu == 0, "chain: a device object passes 0");
#endif
    __CPROVER_assert(read_calls == 1 && read_rc == CH_OK, "chain: after the reader took the list");
    __CPROVER_assert(algorithm == X509_CLIENT_MLDSA87, "chain: the profile's one algorithm");
    __CPROVER_assert(key == srv->client_ca_key && key != NULL && key_len == srv->client_ca_key_len,
                     "chain: the configuration's CA key");
    __CPROVER_assert(in == list && in_len == list_len, "chain: the caller's list");
    __CPROVER_assert(out == &leaf_buffer, "chain: the caller's buffer");
    __CPROVER_assert(*alert == ALERT_BAD_CERTIFICATE, "chain: the caller seeds bad_certificate");
    chain_calls++;
    uint8_t pick = nondet_u8();
    chain_rc = pick % 3 == 0 ? CH_OK : pick % 3 == 1 ? CH_EPROTO : CH_EAUTH;
    if (chain_rc != CH_OK) {
        chain_alert = nondet_u8();
        *alert = chain_alert;
        return chain_rc;
    }
    write_leaf(out);
    return CH_OK;
}

int srv_mldsa_verify_client(const ch_cfg *cfg, const uint8_t key[MLDSA87_PK_LEN],
                            const uint8_t *transcript_hash, size_t hash_len, const uint8_t *sig,
                            size_t sig_len) {
    __CPROVER_assert(cfg == &session.cfg, "verifier: the session's configuration");
    __CPROVER_assert(key == leaf_buffer.key, "verifier: the leaf's key");
    __CPROVER_assert(hash_len <= HKDF_HASH_MAX && __CPROVER_r_ok(transcript_hash, hash_len),
                     "verifier: the transcript hash is readable");
    __CPROVER_assert(sig_len == 0 || __CPROVER_r_ok(sig, sig_len), "verifier: signature readable");
    verify_calls++;
    verified_sig = sig;
    verified_sig_len = sig_len;
    verifier_answer = (int)(nondet_u8() & 1);
    return verifier_answer;
}

#include "srv_client_auth_mldsa.c"

// A session over any configuration of the device arm, with the stubs'
// records cleared.
static void havoc_session(void) {
    __CPROVER_havoc_object(&session);
    __CPROVER_havoc_object(&state);
    state.t = &session;
    __CPROVER_havoc_object(ca_key);
    __CPROVER_havoc_object(pins);
    session.cfg.srv.client_ca_key = (nondet_u8() & 1) ? ca_key : NULL;
    session.cfg.srv.client_pins = (nondet_u8() & 1) ? pins : NULL;
    __CPROVER_havoc_object(&leaf_buffer);
    session.cfg.srv.client_leaf = (nondet_u8() & 1) ? &leaf_buffer : NULL;
    list_len = nondet_size_t();
    __CPROVER_assume(list_len <= sizeof list);
    read_calls = 0;
    key_calls = 0;
    chain_calls = 0;
    verify_calls = 0;
}

// A session whose configuration the arm's rule took, with pins the
// harness holds.
static void havoc_asking_session(void) {
    havoc_session();
    __CPROVER_assume(session.cfg.srv.client_pin_count <= CH_PROOF_PINS);
    __CPROVER_assume(srv_client_device_config_ok(&session.cfg));
}

static void prove_unset(void) {
    havoc_session();
    const ch_srv_cfg *srv = &session.cfg.srv;
    int clear = srv->client_ca_key == NULL && srv->client_ca_key_len == 0 &&
                srv->client_pins == NULL && srv->client_pin_count == 0 && srv->client_leaf == NULL;
    __CPROVER_assert(srv_client_device_unset(srv) == clear, "unset: exactly no field of the arm");
}

static void prove_config(void) {
    havoc_session();
    const ch_cfg *cfg = &session.cfg;
    const ch_srv_cfg *srv = &cfg->srv;
    int ok = srv_client_device_config_ok(cfg);
    int key_admitted = srv->client_ca_key == NULL ? srv->client_ca_key_len == 0
                                                  : srv->client_ca_key_len == MLDSA87_PK_LEN &&
                                                        cfg->buf_len >= BUFFER_MLDSA;
    int admitted = (srv->client_ca_key != NULL || srv->client_pins != NULL) && key_admitted &&
                   (srv->client_pins == NULL) == (srv->client_pin_count == 0) &&
                   srv->client_leaf != NULL;
    __CPROVER_assert(ok == admitted,
                     "config: exactly a CA key, pins or both, each by its rule, and a buffer");
}

static void prove_schemes(void) {
    havoc_asking_session();
    uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX] = {0};
    size_t count = srv_client_device_schemes(&session.cfg.srv, schemes);
    __CPROVER_assert(count == 1 && schemes[0] == SIGALG_MLDSA87, "schemes: mldsa87 alone");
}

static void assert_report(uint8_t matched, size_t index) {
    __CPROVER_assert(session.client_matched == matched && session.client_match_index == index,
                     "chain: the session reports what matched and its index");
}

// The verdict of a list the reader took, with pins or a CA key.
static void assert_taken(const ch_srv_cfg *srv, int rc, uint8_t path_entries) {
    size_t pin = key_answer && key_calls == 1 ? read_key_first_pin : srv->client_pin_count;
    if (pin < srv->client_pin_count) {
        __CPROVER_assert(chain_calls == 0, "chain: a pinned leaf is not verified");
        __CPROVER_assert(rc == CH_OK && path_entries == 1,
                         "chain: a pin vouches for the leaf alone");
        assert_report(CH_CLIENT_MATCHED_PIN, pin);
        return;
    }
    if (srv->client_ca_key == NULL) {
        __CPROVER_assert(rc == CH_EAUTH && state.alert == ALERT_BAD_CERTIFICATE && chain_calls == 0,
                         "chain: pins alone, and no pin is the key");
        return;
    }
    __CPROVER_assert(chain_calls == 1, "chain: the verifier judges the list once");
    if (chain_rc != CH_OK) {
        __CPROVER_assert(rc == chain_rc && state.alert == chain_alert,
                         "chain: the verifier's code and alert");
        return;
    }
    if (read_entries > 2) {
        __CPROVER_assert(rc == CH_EAUTH && state.alert == ALERT_INTERNAL_ERROR,
                         "chain: no list of three entries passes");
        return;
    }
    __CPROVER_assert(rc == CH_OK && path_entries == read_entries,
                     "chain: the entries the reader counted, 1 or 2");
    assert_report(CH_CLIENT_MATCHED_CA_KEY, 0);
}

static void prove_chain(void) {
    havoc_asking_session();
    const ch_srv_cfg *srv = &session.cfg.srv;
    uint8_t matched = session.client_matched;
    size_t index = session.client_match_index;
    uint8_t path_entries = 7;

    int rc = srv_client_device_verify_chain(&state, list, list_len, &path_entries);

    __CPROVER_assert(read_calls == 1, "chain: the reader frames the list once");
    if (rc != CH_OK) {
        __CPROVER_assert(session.client_matched == matched && session.client_match_index == index,
                         "chain: an error leaves what the session reports");
        __CPROVER_assert(path_entries == 7, "chain: an error writes no count of entries");
    }
    if (read_rc != CH_OK) {
        __CPROVER_assert(rc == read_rc && state.alert == read_alert && key_calls == 0 &&
                             chain_calls == 0,
                         "chain: a list the reader refuses reaches no pin and no CA key");
        return;
    }
    __CPROVER_assert(key_calls == (srv->client_pins != NULL ? 1U : 0U),
                     "chain: the leaf's key is read once where a pin is set");
    assert_taken(srv, rc, path_entries);
}

static void prove_signature(void) {
    havoc_asking_session();
    x509_client_leaf_info *leaf = &leaf_buffer;
    __CPROVER_assume(leaf->algorithm == X509_CLIENT_MLDSA87 && leaf->key_len == MLDSA87_PK_LEN);
    static uint8_t body[CH_PROOF_BODY_LEN];
    __CPROVER_havoc_object(body);
    size_t body_len = nondet_size_t();
    __CPROVER_assume(body_len <= sizeof body);
    uint8_t hash[HKDF_HASH_MAX];
    __CPROVER_havoc_object(hash);
    size_t hash_len = nondet_size_t();
    __CPROVER_assume(hash_len <= sizeof hash);
    uint16_t scheme = 0x7777;

    int rc = srv_client_device_verify_signature(&state, body, body_len, hash, hash_len, &scheme);

    if (rc != CH_OK) {
        __CPROVER_assert(scheme == 0x7777, "signature: an error writes no scheme");
    }
    // RFC 9846 §4.5.2, on indices: a scheme, then a signature behind its
    // 2-byte length, which fills the body.
    if (body_len < 4 || (((size_t)body[2] << 8) | body[3]) != body_len - 4) {
        __CPROVER_assert(rc == CH_EPROTO && state.alert == ALERT_DECODE_ERROR && verify_calls == 0,
                         "signature: a body that is not a scheme and one signature");
        return;
    }
    uint16_t named = (uint16_t)(((uint16_t)body[0] << 8) | body[1]);
    if (named != SIGALG_MLDSA87) {
        __CPROVER_assert(rc == CH_EAUTH && state.alert == ALERT_HANDSHAKE_FAILURE &&
                             verify_calls == 0,
                         "signature: a scheme the request did not list");
        return;
    }
    __CPROVER_assert(verify_calls == 1, "signature: the ML-DSA-87 verifier, once");
    if (!verifier_answer) {
        __CPROVER_assert(rc == CH_EAUTH && state.alert == ALERT_DECRYPT_ERROR,
                         "signature: one that does not verify");
        return;
    }
    __CPROVER_assert(verified_sig == body + 4 && verified_sig_len == body_len - 4,
                     "signature: the verifier saw the body's signature, whole");
    __CPROVER_assert(rc == CH_OK && scheme == named, "signature: CH_OK with the message's scheme");
}

int main(void) {
    uint8_t part = nondet_u8();
    if (part == 0) {
        prove_unset();
    } else if (part == 1) {
        prove_config();
    } else if (part == 2) {
        prove_schemes();
    } else if (part == 3) {
        prove_chain();
    } else {
        prove_signature();
    }
    return 0;
}
