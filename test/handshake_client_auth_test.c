// A TRUST=webpki client's own certificate (handshake_client_auth.[ch],
// docs/decisions.md 257), call by call:
//   - the rule of ch_cfg's two identity slots, each field of a slot
//     changed alone;
//   - the scheme a request's signature_algorithms lets the client sign
//     with, for each set of offered schemes and slots;
//   - the frame of the Certificate that carries a slot's chain, which
//     must be the r2 corpus message byte for byte;
//   - the CertificateVerify of each slot, checked with the verifier a
//     server runs, and its refusals;
//   - the TCP records of the flight under a peer's record_size_limit.
// test/webpki_loop_client_auth.h and test/quic_loop_client_auth.h run the
// flight against this tree's server, and test/e2e.sh against OpenSSL's.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "handshake_auth.h"
#include "handshake_client_auth.h"
#include "handshake_flight.h"
#include "handshake_message.h"
#include "handshake_parser.h"
#include "p256.h"
#include "rand.h"
#include "record.h"
#include "rsa.h"
#include "session.h"
#include "sha256.h"
#include "test_cpu.h"
#include "tls.h"
#include "transcript.h"

#define TEST_R2_IDENTITY
#include "rsa_sign_key.h"
#include "webpki_r2_chain.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// A counter, not entropy, so a failure replays.
void ch_rand_bytes(uint8_t *p, size_t n) {
    static uint8_t counter = 1;
    for (size_t i = 0; i < n; i++) {
        p[i] = counter++;
    }
}

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

// The RSA-2048 key of test/rsa_sign_vectors.h, and its RSA-PSS slot,
// whose chain is the r2 chain: the slot rule reads no certificate's key.
static ch_rsa_priv rsa_priv;
static const test_rsa_sign_key rsa_key = TEST_RSA_SIGN_KEY(2048);

static void rsa_slot(ch_identity *id) {
    test_rsa_sign_key_load(&rsa_priv, &rsa_key);
    memset(id, 0, sizeof *id);
    id->chain = r2_chain;
    id->chain_count = 2;
    id->priv = (const uint8_t *)&rsa_priv;
    id->priv_len = sizeof rsa_priv;
    id->pub = rsa_key.n;
    id->pub_len = rsa_key.n_len;
}

// A client that verifies the r2 chain, with both slots provisioned.
static void both_slots(ch_cfg *cfg) {
    test_cfg_clear(cfg);
    r2_trust(cfg, &webpki_corpus_anchors_root_p384[0], "s3.example.test");
    CHECK(r2_identity(&cfg->client_ecdsa_p256));
    rsa_slot(&cfg->client_rsa_pss);
}

static uint8_t zero_scalar[P256_PRIV_LEN];
static ch_cert empty_cert[1];

// One change to the ECDSA slot of a configuration that passes, and
// whether the rule must still pass it.
typedef struct {
    const char *name;
    void (*change)(ch_identity *id);
    int ok;
} slot_row;

static void no_change(ch_identity *id) {
    (void)id;
}
static void cleared(ch_identity *id) {
    memset(id, 0, sizeof *id);
}
static void chain_count_zero(ch_identity *id) {
    id->chain_count = 0;
}
static void chain_null(ch_identity *id) {
    id->chain = NULL;
}
static void priv_null(ch_identity *id) {
    id->priv = NULL;
}
static void pub_null(ch_identity *id) {
    id->pub = NULL;
}
static void priv_short(ch_identity *id) {
    id->priv_len--;
}
static void pub_short(ch_identity *id) {
    id->pub_len--;
}
static void key_zero(ch_identity *id) {
    id->priv = zero_scalar;
}
static void certificate_empty(ch_identity *id) {
    empty_cert[0] = (ch_cert){r2_chain[0].der, 0};
    id->chain = empty_cert;
    id->chain_count = 1;
}
static void certificate_null(ch_identity *id) {
    empty_cert[0] = (ch_cert){NULL, r2_chain[0].len};
    id->chain = empty_cert;
    id->chain_count = 1;
}
// One certificate of len bytes, which the rule reads no byte of. A
// one-entry message is the 8-byte head, the entry's 5 bytes of frame and
// the certificate, and its 3-byte field states all but the first 4 bytes,
// so HCA_U24_MAX - 9 bytes is the longest certificate it frames.
static void one_certificate(ch_identity *id, size_t len) {
    empty_cert[0] = (ch_cert){r2_chain[0].der, len};
    id->chain = empty_cert;
    id->chain_count = 1;
}
static void certificate_longest(ch_identity *id) {
    one_certificate(id, HCA_U24_MAX - 9);
}
static void certificate_too_long(ch_identity *id) {
    one_certificate(id, HCA_U24_MAX - 8);
}
// A length the sum would wrap to 7 bytes, which a check of the sum alone
// would pass.
static void certificate_wraps(ch_identity *id) {
    one_certificate(id, SIZE_MAX - 5);
}
static void priv_left_in_empty(ch_identity *id) {
    memset(id, 0, sizeof *id);
    id->priv = webpki_corpus_server_priv;
}

static const slot_row slot_rows[] = {
    {"the r2 slot",                                no_change,            1},
    {"an empty slot",                              cleared,              1},
    {"a chain count of 0 beside the other fields", chain_count_zero,     0},
    {"no chain",                                   chain_null,           0},
    {"no private key",                             priv_null,            0},
    {"no public key",                              pub_null,             0},
    {"a private key one byte short",               priv_short,           0},
    {"a public key one byte short",                pub_short,            0},
    {"a zero scalar",                              key_zero,             0},
    {"an empty certificate",                       certificate_empty,    0},
    {"a certificate with no bytes",                certificate_null,     0},
    {"the longest certificate a message frames",   certificate_longest,  1},
    {"a certificate one byte longer",              certificate_too_long, 0},
    {"a certificate length that wraps the sum",    certificate_wraps,    0},
    {"an empty slot that holds a private key",     priv_left_in_empty,   0},
};

static void test_slot_rule(void) {
    ch_cfg cfg;
    for (size_t i = 0; i < sizeof slot_rows / sizeof slot_rows[0]; i++) {
        both_slots(&cfg);
        slot_rows[i].change(&cfg.client_ecdsa_p256);
        if (hca_config_ok(&cfg) != slot_rows[i].ok) {
            failures++;
            (void)fprintf(stderr, "FAIL slot rule: %s\n", slot_rows[i].name);
        }
    }
    // The RSA-PSS slot under its own lengths: an ECDSA key there fails,
    // and so does a modulus that is not a multiple of 8 bytes.
    both_slots(&cfg);
    cfg.client_rsa_pss = cfg.client_ecdsa_p256;
    CHECK(!hca_config_ok(&cfg));
    both_slots(&cfg);
    cfg.client_rsa_pss.pub_len -= 1;
    CHECK(!hca_config_ok(&cfg));
    // Two empty slots are empty, and one provisioned slot is not.
    test_cfg_clear(&cfg);
    CHECK(hca_config_ok(&cfg) && hca_slots_empty(&cfg));
    both_slots(&cfg);
    CHECK(!hca_slots_empty(&cfg));
}

// RFC 9846 §4.4.2: the scheme comes from the request's list, ECDSA first
// where both slots and both schemes are there.
static void test_select(void) {
    ch_cfg cfg;
    const uint8_t both = HSP_OFFERED_ECDSA_P256 | HSP_OFFERED_RSA_PSS;
    both_slots(&cfg);
    CHECK(hca_select(&cfg, both) == SIGALG_ECDSA_P256_SHA256);
    CHECK(hca_select(&cfg, HSP_OFFERED_RSA_PSS) == SIGALG_RSA_PSS_RSAE_SHA256);
    CHECK(hca_select(&cfg, HSP_OFFERED_ECDSA_P256) == SIGALG_ECDSA_P256_SHA256);
    CHECK(hca_select(&cfg, 0) == 0);
    memset(&cfg.client_ecdsa_p256, 0, sizeof cfg.client_ecdsa_p256);
    CHECK(hca_select(&cfg, both) == SIGALG_RSA_PSS_RSAE_SHA256);
    CHECK(hca_select(&cfg, HSP_OFFERED_ECDSA_P256) == 0);
    memset(&cfg.client_rsa_pss, 0, sizeof cfg.client_rsa_pss);
    CHECK(hca_select(&cfg, both) == 0);
    both_slots(&cfg);
    CHECK(hca_identity(&cfg, SIGALG_RSA_PSS_RSAE_SHA256) == &cfg.client_rsa_pss);
    CHECK(hca_identity(&cfg, SIGALG_ECDSA_P256_SHA256) == &cfg.client_ecdsa_p256);
}

// The head and the entries' frames around a slot's chain rebuild the
// corpus message it came from, which test/gen_webpki_corpus.py writes as
// RFC 9846 §4.5.1 frames it.
static void check_certificate_frame(const ch_identity *id, const uint8_t *want, size_t want_len) {
    static uint8_t message[16384];
    CHECK(want_len <= sizeof message && hca_certificate_head(id, message) == 1);
    size_t at = HCA_CERTIFICATE_HEAD_LEN;
    for (uint8_t i = 0; i < id->chain_count && at + id->chain[i].len + 5 <= sizeof message; i++) {
        hca_entry_prefix(id->chain[i].len, message + at);
        at += HCA_ENTRY_PREFIX_LEN;
        memcpy(message + at, id->chain[i].der, id->chain[i].len);
        at += id->chain[i].len;
        message[at++] = 0;
        message[at++] = 0;
    }
    CHECK(at == want_len && memcmp(message, want, at) == 0);
}

// The message length a head states: its 4-byte handshake header and the
// bytes its 3-byte length counts.
static size_t stated_len(const uint8_t head[HCA_CERTIFICATE_HEAD_LEN]) {
    return 4 + ((size_t)head[1] << 16 | (size_t)head[2] << 8 | head[3]);
}

// The r2 chain, and the chain whose 5,558-byte leaf the walk refuses for
// its size: a client does not walk its own chain, so its slot takes that
// leaf, whose key is the slot's public key.
static void test_certificate_frame(void) {
    ch_cfg cfg;
    uint8_t pin[SHA256_LEN];
    test_cfg_clear(&cfg);
    CHECK(r2_identity(&cfg.client_ecdsa_p256));
    check_certificate_frame(&cfg.client_ecdsa_p256, webpki_corpus_message_r2,
                            sizeof webpki_corpus_message_r2);
    CHECK(r2_large_identity(&cfg.client_ecdsa_p256) && r2_large_pin(pin));
    CHECK(hca_config_ok(&cfg));
    check_certificate_frame(&cfg.client_ecdsa_p256, webpki_corpus_message_leaf_over_cert_max,
                            sizeof webpki_corpus_message_leaf_over_cert_max);
}

// The CertificateVerify of the slot of sigalg over a transcript hash:
// its header, and a signature the server's verifier takes over RFC 9846
// §4.5.2's content with the client's context string. A changed hash makes
// the verifier refuse it.
static void check_verify_message(const ch_cfg *cfg, uint16_t sigalg) {
    uint8_t hash[SHA256_LEN] = {0x5a};
    uint8_t digest[SHA256_LEN];
    uint8_t out[HCA_CERTIFICATE_VERIFY_MAX];
    size_t out_len = 0;
    uint8_t alert = 0;
    CHECK(hca_write_certificate_verify(cfg, sigalg, hash, sizeof hash, out, sizeof out, &out_len,
                                       &alert) == CH_OK);
    size_t sig_len = (size_t)out[6] << 8 | out[7];
    CHECK(out_len == 8 + sig_len && out[0] == HS_CERTIFICATE_VERIFY && out[1] == 0 &&
          ((size_t)out[2] << 8 | out[3]) == 4 + sig_len && out[4] == (uint8_t)(sigalg >> 8) &&
          out[5] == (uint8_t)sigalg);
    for (int changed = 0; changed < 2; changed++) {
        hash[1] = (uint8_t)changed;
        hsa_hash_client_signed_content(0, sigalg, hash, sizeof hash, digest);
        const ch_identity *id = hca_identity(cfg, sigalg);
        int verified = sigalg == SIGALG_ECDSA_P256_SHA256
                           ? p256_ecdsa_verify(id->pub, digest, out + 8, sig_len)
                           : rsa_pss_verify(id->pub, id->pub_len, digest, out + 8, sig_len);
        CHECK(verified == !changed);
    }
}

static void test_certificate_verify(void) {
    ch_cfg cfg;
    both_slots(&cfg);
    check_verify_message(&cfg, SIGALG_ECDSA_P256_SHA256);
    check_verify_message(&cfg, SIGALG_RSA_PSS_RSAE_SHA256);
    // A room one byte under the longest message: CH_ECAP, internal_error,
    // and nothing left in the room.
    uint8_t hash[SHA256_LEN] = {0};
    uint8_t out[HCA_CERTIFICATE_VERIFY_MAX];
    size_t out_len = 1;
    uint8_t alert = 0;
    memset(out, 0xa5, sizeof out);
    CHECK(hca_write_certificate_verify(&cfg, SIGALG_RSA_PSS_RSAE_SHA256, hash, sizeof hash, out,
                                       8 + rsa_key.n_len - 1, &out_len, &alert) == CH_ECAP);
    CHECK(out_len == 0 && alert == ALERT_INTERNAL_ERROR && out[0] == 0 &&
          out[8 + rsa_key.n_len - 2] == 0 && out[8 + rsa_key.n_len - 1] == 0xa5);
    // The ECDSA room is P256_SIG_MAX, whatever the signature's length.
    CHECK(hca_write_certificate_verify(&cfg, SIGALG_ECDSA_P256_SHA256, hash, sizeof hash, out,
                                       8 + P256_SIG_MAX - 1, &out_len, &alert) == CH_ECAP);
}

// What hsf_present_records handed the driver: the records, the plaintext
// they carry, how many were marked last, how many before the last were
// not full, and whether the final one was marked last.
static struct {
    size_t count;
    size_t plaintext_len;
    size_t lasts;
    size_t short_before_last;
    int final_was_last;
} cut;

static size_t cut_room;

static int count_record(void *ctx, size_t sealed_len, int last) {
    (void)ctx;
    size_t plaintext_len = sealed_len - REC_HDR - 1 - AEAD_TAG;
    cut.count++;
    cut.plaintext_len += plaintext_len;
    cut.lasts += (size_t)last;
    cut.short_before_last += (size_t)(!last && plaintext_len != cut_room);
    cut.final_was_last = last;
    return CH_OK;
}

// A handshake state after a server Finished that asked for a certificate
// with ecdsa_secp256r1_sha256, under a peer limit of limit bytes.
static void present_state(ch_tls_priv *t, handshake_state *h, uint16_t limit) {
    static const uint8_t secret[SHA256_LEN] = {1};
    memset(t, 0, sizeof *t);
    memset(h, 0, sizeof *h);
    both_slots(&t->cfg);
    transcript_init(&t->transcript);
    rec_dir_init(&t->wr, secret);
    t->peer_limit = limit;
    h->t = t;
    h->server_finished_ok = 1;
    h->certificate_requested = 1;
    h->requested_schemes = HSP_OFFERED_ECDSA_P256;
}

// A peer's record_size_limit of 64 bytes (RFC 8449 §4) cuts the flight
// into records of 64 bytes of plaintext, the last one excepted, and the
// one record marked last is the final one. The flight is the Certificate,
// a CertificateVerify and a Finished. No peer of the loop tests sends a
// limit under the 512 bytes the cut takes by default.
static void test_records(void) {
    static ch_tls_priv t;
    static handshake_state h;
    cut_room = 64;
    present_state(&t, &h, (uint16_t)cut_room);
    uint16_t sigalg = hsf_presented_scheme(&h);
    CHECK(sigalg == SIGALG_ECDSA_P256_SHA256);
    memset(&cut, 0, sizeof cut);
    CHECK(hsf_present_records(&h, sigalg, count_record, NULL) == CH_OK);
    uint8_t head[HCA_CERTIFICATE_HEAD_LEN];
    CHECK(hca_certificate_head(&t.cfg.client_ecdsa_p256, head) == 1);
    size_t least = stated_len(head) + 8 + 4 + SHA256_LEN;
    CHECK(cut.plaintext_len > least && cut.plaintext_len <= least + P256_SIG_MAX);
    CHECK(cut.count == (cut.plaintext_len + cut_room - 1) / cut_room);
    CHECK(cut.lasts == 1 && cut.final_was_last && cut.short_before_last == 0);
    // A request that names no scheme of a slot, or no request, presents
    // nothing.
    h.requested_schemes = 0;
    CHECK(hsf_presented_scheme(&h) == 0);
    h.requested_schemes = HSP_OFFERED_ECDSA_P256;
    h.certificate_requested = 0;
    CHECK(hsf_presented_scheme(&h) == 0);
}

// A chain that changed after the init call: a certificate one byte past
// what the 3-byte fields state. The head refuses it and writes nothing, and
// the flight ends with internal_error before it hands a byte over.
static void test_head_refusal(void) {
    static ch_tls_priv t;
    static handshake_state h;
    cut_room = 64;
    present_state(&t, &h, (uint16_t)cut_room);
    uint8_t head[HCA_CERTIFICATE_HEAD_LEN];
    memset(head, 0xa5, sizeof head);
    one_certificate(&t.cfg.client_ecdsa_p256, HCA_U24_MAX - 9);
    CHECK(hca_certificate_head(&t.cfg.client_ecdsa_p256, head) == 1 &&
          stated_len(head) - 4 == HCA_U24_MAX);
    memset(head, 0xa5, sizeof head);
    one_certificate(&t.cfg.client_ecdsa_p256, HCA_U24_MAX - 8);
    CHECK(hca_certificate_head(&t.cfg.client_ecdsa_p256, head) == 0 && head[0] == 0xa5 &&
          head[HCA_CERTIFICATE_HEAD_LEN - 1] == 0xa5);
    memset(&cut, 0, sizeof cut);
    CHECK(hsf_present_records(&h, SIGALG_ECDSA_P256_SHA256, count_record, NULL) == CH_EINVAL);
    CHECK(h.alert == ALERT_INTERNAL_ERROR && cut.count == 0);
}

int main(int argc, char **argv) {
    test_take_cpu(argc, argv);
    test_slot_rule();
    test_select();
    test_certificate_frame();
    test_certificate_verify();
    test_records();
    test_head_refusal();
    if (failures != 0) {
        (void)fprintf(stderr, "handshake_client_auth_test: %d failures\n", failures);
        return 1;
    }
    (void)printf("handshake_client_auth_test: %zu slot rows, the scheme for each offer, the r2"
                 " Certificate rebuilt byte for byte, and a CertificateVerify of each slot that"
                 " the server's verifier takes, the flight in records of 64 bytes, and a head"
                 " that does not fit refused\n",
                 sizeof slot_rows / sizeof slot_rows[0]);
    return 0;
}
