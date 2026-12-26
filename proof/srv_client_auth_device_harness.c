// Proves: the device arm of a server's authentication of its client
// (srv_client_auth_device.c, docs/decisions.md 257) is memory-safe and
// UB-free over any configuration, any pins and any answer of the calls it
// makes, and holds srv_client_auth_device.h's contracts (INV-86):
//
//   - srv_client_device_unset answers 1 exactly for a configuration with
//     no CA key, no key length, no algorithm, no pin and no pin count;
//   - srv_client_device_config_ok answers 1 exactly for a CA key, pins or
//     both, where a CA key has its algorithm's length beside a buffer
//     that holds its longest chain, and pins have a count. It reads the
//     key's last byte only for a length it admits;
//   - srv_client_device_schemes writes the scheme of each algorithm where
//     the server holds a pin, mldsa87 first in a host server, and the
//     scheme of the CA key's algorithm otherwise;
//   - srv_client_device_verify_chain returns CH_OK two ways and no other.
//     A pin holds the hash that the reader gave and the key reader took
//     the leaf's key: the session then reports that pin, the first that
//     holds the hash, and one entry. Or no pin holds the hash and the
//     verifier took the list under the configuration's CA key: the
//     session then reports the CA key and the reader's count of entries,
//     1 or 2. A list that the reader refuses reaches no pin and no
//     verifier. On every error the session's report stays as it was;
//   - srv_client_device_verify_signature returns CH_OK only for a body
//     that is one scheme and a signature that fills the rest, whose
//     scheme the request listed and the leaf's key produces, and whose
//     signature the verifier of the leaf's algorithm took over the
//     digest of the signed content, or in a host server over the content
//     whole for ML-DSA-87. *scheme is written on CH_OK alone.
//
// Layered. The calls this file makes are stubs that assert what it passes
// them and havoc their outputs within what their own harnesses prove:
// x509_client_read_leaf and x509_client_read_key (x509_client_read),
// x509_verify_client_leaf (x509_client), p256_ecdsa_verify, rsa_pss_verify,
// srv_hash_client_signed_content and, in a host server,
// srv_mldsa_verify_client (proof/srv_client_auth_device_stubs.h). buf.c
// and ct.c are real, so the comparison of a pin is the code's own. The
// srv_client_auth_device_host launch line compiles this file under a host
// server's defines (docs/decisions.md 297).
//
// Not proved here: that a chain or a signature is valid. The stubs answer
// an unconstrained verdict. bin/srv_client_device_test runs whole
// handshakes.
#include "harness.h"

#include <string.h>

#include "handshake_message.h"
#include "handshake_record.h"
#ifdef CH_SIGN_MLDSA
#include "mldsa.h"
#include "srv_mldsa.h"
#endif
#include "p256.h"
#include "rsa.h"
#include "session.h"
#include "srv_auth.h"
#include "srv_client_auth_device.h"
#include "x509_client.h"

int nondet_int(void);
uint16_t nondet_u16(void);

#define CH_PROOF_PINS 3
#define CH_PROOF_LIST_LEN 16
#define CH_PROOF_BODY_LEN 12
#define CH_PROOF_KEY_LEN X509_CLIENT_KEY_MAX

// The numbers docs/server.md states for the buffer of a server that names
// a CA key.
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define BUFFER_RECORD 0
#else
#define BUFFER_RECORD REC_OVERHEAD
#endif
#define BUFFER_ECDSA (SRV_CERT_HEAD_LEN + 2 * (CH_X509_DEFAULT_MAX_ECDSA + 5) + BUFFER_RECORD)
#define BUFFER_RSA (SRV_CERT_HEAD_LEN + 2 * (CH_X509_DEFAULT_MAX_RSA + 5) + BUFFER_RECORD)
_Static_assert(BUFFER_ECDSA == 1554 + BUFFER_RECORD && BUFFER_RSA == 3090 + BUFFER_RECORD,
               "the buffers docs/server.md states");
#ifdef CH_SIGN_MLDSA
#define BUFFER_MLDSA (SRV_CERT_HEAD_LEN + 2 * (CH_X509_DEFAULT_MAX_MLDSA + 5) + BUFFER_RECORD)
_Static_assert(BUFFER_MLDSA == 15634 + BUFFER_RECORD, "the buffer docs/server.md states");
#endif

static uint8_t ca_key[CH_PROOF_KEY_LEN];
static uint8_t pins[CH_PROOF_PINS * CH_SPKI_PIN_LEN];
static uint8_t list[CH_PROOF_LIST_LEN];
static size_t list_len;
static ch_tls_priv session;
static handshake_state state;
// The buffer of the client's leaf, which the configuration names or not.
static ch_client_leaf leaf_buffer;

#include "srv_client_auth_device_stubs.h"

#include "srv_client_auth_device.c"

// A session over any configuration of the device arm, with the stubs'
// records cleared.
static void havoc_session(void) {
    __CPROVER_havoc_object(&session);
    __CPROVER_havoc_object(&state);
    state.t = &session;
    fill_nondet(ca_key, sizeof ca_key);
    fill_nondet(pins, sizeof pins);
    session.cfg.srv.client_ca_key = (nondet_u8() & 1) ? ca_key : NULL;
    session.cfg.srv.client_pins = (nondet_u8() & 1) ? pins : NULL;
    __CPROVER_havoc_object(&leaf_buffer);
    session.cfg.srv.client_leaf = (nondet_u8() & 1) ? &leaf_buffer : NULL;
    list_len = nondet_size_t();
    __CPROVER_assume(list_len <= sizeof list);
    read_calls = 0;
    key_calls = 0;
    chain_calls = 0;
    hash_calls = 0;
    ecdsa_calls = 0;
    rsa_calls = 0;
    mldsa_calls = 0;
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
                srv->client_ca_algorithm == CH_CLIENT_CA_NONE && srv->client_pins == NULL &&
                srv->client_pin_count == 0 && srv->client_leaf == NULL;
    __CPROVER_assert(srv_client_device_unset(srv) == clear, "unset: exactly no field of the arm");
}

// srv_client_auth_device.h's rule of a CA key, on the fields.
static int ca_key_admitted(const ch_cfg *cfg) {
    const ch_srv_cfg *srv = &cfg->srv;
    size_t len = srv->client_ca_key_len;
    if (srv->client_ca_key == NULL) {
        return len == 0 && srv->client_ca_algorithm == CH_CLIENT_CA_NONE;
    }
    if (srv->client_ca_algorithm == CH_CLIENT_CA_ECDSA_P256) {
        return len == 64 && cfg->buf_len >= BUFFER_ECDSA;
    }
#ifdef CH_SIGN_MLDSA
    if (srv->client_ca_algorithm == CH_CLIENT_CA_MLDSA87) {
        return len == MLDSA87_PK_LEN && cfg->buf_len >= BUFFER_MLDSA;
    }
#endif
    return srv->client_ca_algorithm == CH_CLIENT_CA_RSA_PSS && len >= 256 && len <= 384 &&
           len % 8 == 0 && (ca_key[len - 1] & 1) != 0 && cfg->buf_len >= BUFFER_RSA;
}

static void prove_config(void) {
    havoc_session();
    const ch_cfg *cfg = &session.cfg;
    const ch_srv_cfg *srv = &cfg->srv;
    int ok = srv_client_device_config_ok(cfg);
    int admitted =
        (srv->client_ca_key != NULL || srv->client_pins != NULL) && ca_key_admitted(cfg) &&
        (srv->client_pins == NULL) == (srv->client_pin_count == 0) && srv->client_leaf != NULL;
    __CPROVER_assert(ok == admitted,
                     "config: exactly a CA key, pins or both, each by its rule, and a buffer");
}

static void prove_schemes(void) {
    havoc_asking_session();
    const ch_srv_cfg *srv = &session.cfg.srv;
    uint16_t schemes[SRV_CLIENT_DEVICE_SCHEMES_MAX] = {0};
    size_t count = srv_client_device_schemes(srv, schemes);
    if (srv->client_pins != NULL) {
        // mldsa87 first in a host server, then ECDSA, then RSA-PSS.
        size_t first = LEAF_ALGORITHM_MAX - X509_CLIENT_RSA_PSS;
        __CPROVER_assert(count == first + 2 && schemes[first] == SIGALG_ECDSA_P256_SHA256 &&
                             schemes[first + 1] == SIGALG_RSA_PSS_RSAE_SHA256 &&
                             (first == 0 || schemes[0] == scheme_of(LEAF_ALGORITHM_MAX)),
                         "schemes: each algorithm's where the server holds a pin");
        return;
    }
    __CPROVER_assert(count == 1 && schemes[0] == scheme_of(srv->client_ca_algorithm),
                     "schemes: the scheme of the CA key's algorithm alone");
}

// The session's report, saved before a call.
typedef struct {
    uint8_t matched;
    size_t index;
    uint8_t hash[CH_SPKI_PIN_LEN];
} report;

static void save_report(report *out) {
    out->matched = session.client_matched;
    out->index = session.client_match_index;
    memcpy(out->hash, session.client_spki_hash, sizeof out->hash);
}

static void assert_report_kept(const report *before) {
    __CPROVER_assert(session.client_matched == before->matched &&
                         session.client_match_index == before->index,
                     "chain: an error leaves what the session reports");
    for (size_t i = 0; i < sizeof before->hash; i++) {
        __CPROVER_assert(session.client_spki_hash[i] == before->hash[i],
                         "chain: an error leaves the hash the session reports");
    }
}

static void assert_report(uint8_t matched, size_t index) {
    __CPROVER_assert(session.client_matched == matched && session.client_match_index == index,
                     "chain: the session reports what matched and its index");
    for (size_t i = 0; i < SHA256_LEN; i++) {
        __CPROVER_assert(session.client_spki_hash[i] == read_digest[i],
                         "chain: the session reports the hash the reader gave");
    }
}

// The index of the first pin that holds the reader's hash, or the pin
// count where no pin holds it. Written on indices, apart from the code.
static size_t first_pin(const ch_srv_cfg *srv) {
    for (size_t i = 0; i < srv->client_pin_count; i++) {
        int same = 1;
        for (size_t j = 0; j < SHA256_LEN; j++) {
            same &= pins[i * SHA256_LEN + j] == read_digest[j];
        }
        if (same) {
            return i;
        }
    }
    return srv->client_pin_count;
}

static void prove_chain(void) {
    havoc_asking_session();
    const ch_srv_cfg *srv = &session.cfg.srv;
    report before;
    save_report(&before);
    uint8_t path_entries = 7;

    int rc = srv_client_device_verify_chain(&state, list, list_len, &path_entries);

    __CPROVER_assert(read_calls == 1, "chain: the reader frames the list once");
    if (rc != CH_OK) {
        assert_report_kept(&before);
        __CPROVER_assert(path_entries == 7, "chain: an error writes no count of entries");
    }
    if (read_rc != CH_OK) {
        __CPROVER_assert(rc == read_rc && state.alert == read_alert && key_calls == 0 &&
                             chain_calls == 0,
                         "chain: a list the reader refuses reaches no pin and no CA key");
        return;
    }
    size_t pin = first_pin(srv);
    if (pin < srv->client_pin_count) {
        __CPROVER_assert(key_calls == 1 && chain_calls == 0,
                         "chain: a pinned leaf is read for its key, and not verified");
        if (!key_answer) {
            __CPROVER_assert(rc == CH_EPROTO && state.alert == ALERT_UNSUPPORTED_CERTIFICATE,
                             "chain: a pinned key of neither algorithm");
            return;
        }
        __CPROVER_assert(rc == CH_OK && path_entries == 1,
                         "chain: a pin vouches for the leaf alone");
        assert_report(CH_CLIENT_MATCHED_PIN, pin);
        return;
    }
    __CPROVER_assert(key_calls == 0, "chain: no key is read for a leaf no pin names");
    if (srv->client_ca_key == NULL) {
        __CPROVER_assert(rc == CH_EAUTH && state.alert == ALERT_BAD_CERTIFICATE && chain_calls == 0,
                         "chain: pins alone, and no pin names the key");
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

static void prove_signature(void) {
    havoc_asking_session();
    const ch_srv_cfg *srv = &session.cfg.srv;
    x509_client_leaf_info *leaf = &leaf_buffer;
    __CPROVER_assume(leaf->algorithm >= X509_CLIENT_ECDSA_P256 &&
                     leaf->algorithm <= LEAF_ALGORITHM_MAX);
    static uint8_t body[CH_PROOF_BODY_LEN];
    fill_nondet(body, sizeof body);
    size_t body_len = nondet_size_t();
    __CPROVER_assume(body_len <= sizeof body);
    uint8_t hash[HKDF_HASH_MAX];
    fill_nondet(hash, sizeof hash);
    size_t hash_len = nondet_size_t();
    __CPROVER_assume(hash_len <= sizeof hash);
    uint16_t scheme = 0x7777;

    int rc = srv_client_device_verify_signature(&state, body, body_len, hash, hash_len, &scheme);

    size_t verifier_calls = ecdsa_calls + rsa_calls + mldsa_calls;
    if (rc != CH_OK) {
        __CPROVER_assert(scheme == 0x7777, "signature: an error writes no scheme");
    }
    // RFC 9846 §4.5.2, on indices: a scheme, then a signature behind its
    // 2-byte length, which fills the body.
    if (body_len < 4 || (((size_t)body[2] << 8) | body[3]) != body_len - 4) {
        __CPROVER_assert(rc == CH_EPROTO && state.alert == ALERT_DECODE_ERROR &&
                             verifier_calls == 0,
                         "signature: a body that is not a scheme and one signature");
        return;
    }
    uint16_t named = (uint16_t)(((uint16_t)body[0] << 8) | body[1]);
    int listed = named == scheme_of(srv->client_ca_algorithm);
    if (srv->client_pins != NULL) {
        listed = named == SIGALG_ECDSA_P256_SHA256 || named == SIGALG_RSA_PSS_RSAE_SHA256 ||
                 named == scheme_of(LEAF_ALGORITHM_MAX);
    }
    if (!listed) {
        __CPROVER_assert(rc == CH_EAUTH && state.alert == ALERT_HANDSHAKE_FAILURE &&
                             verifier_calls == 0,
                         "signature: a scheme the request did not list");
        return;
    }
    if (named != scheme_of(leaf->algorithm)) {
        __CPROVER_assert(rc == CH_EAUTH && state.alert == ALERT_ILLEGAL_PARAMETER &&
                             verifier_calls == 0,
                         "signature: a scheme the leaf's key does not produce");
        return;
    }
    // ML-DSA-87 verifies the content whole, and the other two a digest.
    int whole = leaf->algorithm == LEAF_ALGORITHM_MAX && LEAF_ALGORITHM_MAX != X509_CLIENT_RSA_PSS;
    __CPROVER_assert(hash_calls == (whole ? 0U : 1U),
                     "signature: one digest of the signed content, or none for ML-DSA-87");
    size_t key_len_want = leaf->algorithm == X509_CLIENT_ECDSA_P256 ? 64 : leaf->key_len;
    if (whole) {
        key_len_want = X509_CLIENT_KEY_MAX;
    }
    int key_fits = leaf->key_len == key_len_want;
    size_t own_calls = leaf->algorithm == X509_CLIENT_ECDSA_P256 ? ecdsa_calls
                       : leaf->algorithm == X509_CLIENT_RSA_PSS  ? rsa_calls
                                                                 : mldsa_calls;
    __CPROVER_assert(verifier_calls == (key_fits ? 1U : 0U) && own_calls == verifier_calls,
                     "signature: the verifier of the leaf's algorithm, once, and no other");
    if (!key_fits || !verifier_answer) {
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
