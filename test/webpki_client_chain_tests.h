// The walk a server runs over the chain a client sent,
// webpki_verify_client_chain (webpki.c, docs/decisions.md 257), over
// every fixture of test/webpki_corpus.h.
//
// The corpus was minted for the walk a client runs over a server's chain.
// Each row here runs both walks with the row's anchors and clock. The two
// must agree on every row but those whose rule is the hostname's, the
// subjectAltName's or the server purpose's: the client walk reads none of
// the three, so it accepts those rows. They also differ on
// issuer_eku_server_only, whose intermediate lists id-kp-serverAuth alone:
// the client walk refuses it (docs/decisions.md 263). One more row is this
// file's own: a leaf whose extendedKeyUsage lacks id-kp-clientAuth, which
// the client walk refuses and the server walk accepts.
//
// Included by test/webpki_loop_test.c, whose binaries hold a server role:
// only an object with one holds the walk.
#ifndef CH_TEST_WEBPKI_CLIENT_CHAIN_TESTS_H
#define CH_TEST_WEBPKI_CLIENT_CHAIN_TESTS_H

#include "sha256.h"
#include "webpki.h"
#include "webpki_corpus.h"

#define CHAIN_HANDSHAKE_CERTIFICATE 11
#define CHAIN_ROW_ANCHORS 12 // a corpus row's anchors: 5 at most
#define CHAIN_SENTINEL 0xa5  // what a hash holds before a walk writes it

// The rows the client walk accepts and the server walk refuses, by the
// rule each row breaks: the three hostname rules, the missing
// subjectAltName, and id-kp-serverAuth missing from the leaf, from the
// intermediate or from the anchor's own certificate.
static const char *const chain_server_only_rules[] = {
    "hostname_mismatch",         "wildcard_two_labels",    "wildcard_public_suffix",
    "no_subject_alt_name",       "no_server_auth_eku",     "issuer_eku_client_only",
    "issuer_no_server_auth_eku", "anchor_eku_client_only",
};

// The row the server walk accepts and the client walk refuses: its
// intermediate lists id-kp-serverAuth alone.
#define CHAIN_CLIENT_REFUSED_ROW "issuer_eku_server_only"

static int chain_server_only_rule(const char *rule) {
    for (size_t i = 0; i < sizeof chain_server_only_rules / sizeof chain_server_only_rules[0];
         i++) {
        if (strcmp(chain_server_only_rules[i], rule) == 0) {
            return 1;
        }
    }
    return 0;
}

// The CertificateEntry list of a corpus row's Certificate message.
static int chain_row_list(const webpki_corpus_chain *row, const uint8_t **list, size_t *list_len) {
    rbuf r;
    rb_init(&r, row->message, row->message_len);
    uint8_t msg_type = rb_u8(&r);
    size_t body_len = rb_u24(&r);
    uint8_t context_len = rb_u8(&r);
    size_t len = rb_u24(&r);
    if (r.err || msg_type != CHAIN_HANDSHAKE_CERTIFICATE || body_len != row->message_len - 4 ||
        context_len != 0 || len != rb_left(&r)) {
        return 0;
    }
    *list = rb_bytes(&r, len);
    *list_len = len;
    return *list != NULL;
}

static size_t chain_row_anchors(const webpki_corpus_chain *row, ch_trust_anchor *anchors) {
    CHECK(row->anchor_count <= CHAIN_ROW_ANCHORS);
    for (size_t i = 0; i < row->anchor_count; i++) {
        anchors[i].name = row->anchors[i].name;
        anchors[i].name_len = row->anchors[i].name_len;
        anchors[i].spki = row->anchors[i].spki;
        anchors[i].spki_len = row->anchors[i].spki_len;
        anchors[i].certificate = row->anchors[i].certificate;
        anchors[i].certificate_len = row->anchors[i].certificate_len;
        anchors[i].flags = 0; // the rows this file compares hold no flag
    }
    return row->anchor_count;
}

// Whether one of the row's anchors holds CH_ANCHOR_RFC5280. Such a row
// tests a server's chain under RFC 5280's rules, which a client's chain
// never takes (docs/decisions.md 296), so the comparison skips it.
static int chain_row_flagged(const webpki_corpus_chain *row) {
    for (size_t i = 0; i < row->anchor_count; i++) {
        if (row->anchors[i].flags != 0) {
            return 1;
        }
    }
    return 0;
}

// What one walk answered.
typedef struct {
    int rc;
    uint8_t alert;
    webpki_leaf_info leaf;
    uint8_t spki_hash[CH_SPKI_PIN_LEN];
} chain_answer;

static void chain_client_walk(const webpki_corpus_chain *row, const uint8_t *list, size_t list_len,
                              chain_answer *out) {
    ch_trust_anchor anchors[CHAIN_ROW_ANCHORS];
    webpki_client_trust trust = {anchors, chain_row_anchors(row, anchors), 0};
    memset(out, 0, sizeof *out);
    memset(out->spki_hash, CHAIN_SENTINEL, sizeof out->spki_hash);
    out->alert = ALERT_BAD_CERTIFICATE;
    out->rc = webpki_verify_client_chain(list, list_len, &trust, row->now_seconds, &out->leaf,
                                         out->spki_hash, &out->alert);
}

static void chain_server_walk(const webpki_corpus_chain *row, const uint8_t *list, size_t list_len,
                              chain_answer *out) {
    ch_trust_anchor anchors[CHAIN_ROW_ANCHORS];
    ch_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.anchors = anchors;
    cfg.anchor_count = chain_row_anchors(row, anchors);
    cfg.hostname = (const uint8_t *)row->hostname;
    cfg.hostname_len = strlen(row->hostname);
    memset(out, 0, sizeof *out);
    out->alert = ALERT_BAD_CERTIFICATE;
    out->rc = webpki_verify_chain(list, list_len, &cfg, row->now_seconds, &out->leaf, &out->alert);
}

static int chain_hash_untouched(const uint8_t *hash) {
    for (size_t i = 0; i < CH_SPKI_PIN_LEN; i++) {
        if (hash[i] != CHAIN_SENTINEL) {
            return 0;
        }
    }
    return 1;
}

// Whether hash is the SHA-256 of the SubjectPublicKeyInfo of the list's
// first certificate, which this reads under the client arm.
static int chain_hash_is_leaf_key(const uint8_t *list, size_t list_len, const uint8_t *hash) {
    rbuf r;
    rb_init(&r, list, list_len);
    size_t cert_len = rb_u24(&r);
    const uint8_t *cert = rb_bytes(&r, cert_len);
    webpki_cert parsed;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    uint8_t want[SHA256_LEN];
    if (cert == NULL || webpki_parse_certificate(cert, cert_len, WEBPKI_ARM_CLIENT_LEAF, &parsed,
                                                 &alert) != CH_OK) {
        return 0;
    }
    sha256 s;
    sha256_init(&s);
    sha256_update(&s, parsed.spki_tlv, parsed.spki_tlv_len);
    sha256_final(&s, want);
    return memcmp(want, hash, SHA256_LEN) == 0;
}

// One row under both walks. Returns 1 when the client walk accepted it.
static int chain_check_row(const webpki_corpus_chain *row) {
    const uint8_t *list = NULL;
    size_t list_len = 0;
    chain_answer from_client;
    chain_answer from_server;
    if (!chain_row_list(row, &list, &list_len)) {
        (void)fprintf(stderr, "FAIL %s does not frame\n", row->name);
        failures++;
        return 0;
    }
    chain_client_walk(row, list, list_len, &from_client);
    chain_server_walk(row, list, list_len, &from_server);
    if (chain_server_only_rule(row->expected)) {
        CHECK(from_server.rc != CH_OK && from_client.rc == CH_OK);
    } else if (strcmp(row->name, CHAIN_CLIENT_REFUSED_ROW) == 0) {
        CHECK(from_server.rc == CH_OK && from_client.rc == CH_EPROTO &&
              from_client.alert == ALERT_UNSUPPORTED_CERTIFICATE);
    } else if (from_client.rc != from_server.rc || from_client.alert != from_server.alert) {
        (void)fprintf(stderr, "FAIL %s (%s): client rc %d alert %u, server rc %d alert %u\n",
                      row->name, row->expected, from_client.rc, from_client.alert, from_server.rc,
                      from_server.alert);
        failures++;
    }
    if (from_client.rc != CH_OK) {
        CHECK(chain_hash_untouched(from_client.spki_hash));
        return 0;
    }
    CHECK(from_client.alert == ALERT_BAD_CERTIFICATE);
    CHECK(chain_hash_is_leaf_key(list, list_len, from_client.spki_hash));
    CHECK(from_client.leaf.alg >= WEBPKI_KEY_RSA && from_client.leaf.alg <= WEBPKI_KEY_P384);
    CHECK(from_client.leaf.path_entries >= 1 &&
          from_client.leaf.path_entries <= CH_WEBPKI_CHAIN_MAX);
    CHECK(from_client.leaf.anchor_index < row->anchor_count);
    if (from_server.rc == CH_OK) {
        // The same path under the same anchors: the two walks report one leaf.
        CHECK(from_client.leaf.alg == from_server.leaf.alg);
        CHECK(from_client.leaf.key_len == from_server.leaf.key_len);
        CHECK(memcmp(from_client.leaf.key, from_server.leaf.key, from_client.leaf.key_len) == 0);
        CHECK(from_client.leaf.path_entries == from_server.leaf.path_entries);
        CHECK(from_client.leaf.anchor_index == from_server.leaf.anchor_index);
    }
    return 1;
}

static void test_client_chain_corpus(void) {
    size_t accepted = 0;
    size_t rows = 0;
    for (size_t i = 0; i < sizeof webpki_corpus_chains / sizeof webpki_corpus_chains[0]; i++) {
        if (chain_row_flagged(&webpki_corpus_chains[i])) {
            continue;
        }
        rows++;
        accepted += (size_t)chain_check_row(&webpki_corpus_chains[i]);
    }
    // The 15 rows the server walk accepts but issuer_eku_server_only, and
    // the 8 it refuses for a rule the client walk does not read.
    CHECK(rows == 56 && accepted == 22);
}

static const webpki_corpus_chain *chain_row_named(const char *name) {
    for (size_t i = 0; i < sizeof webpki_corpus_chains / sizeof webpki_corpus_chains[0]; i++) {
        if (strcmp(webpki_corpus_chains[i].name, name) == 0) {
            return &webpki_corpus_chains[i];
        }
    }
    (void)fprintf(stderr, "FAIL no corpus row %s\n", name);
    failures++;
    return &webpki_corpus_chains[0];
}

// The index in list of id-kp-clientAuth's last content octet in the
// first certificate that names the purpose, or 0 when none does.
static size_t chain_client_auth_at(const uint8_t *list, size_t list_len) {
    static const uint8_t oid[] = {0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
    for (size_t i = 0; i + sizeof oid <= list_len; i++) {
        if (memcmp(list + i, oid, sizeof oid) == 0) {
            return i + sizeof oid - 1;
        }
    }
    return 0;
}

// The captures are the chains of four public servers. Each leaf names
// id-kp-serverAuth and no id-kp-clientAuth, as a public CA writes a
// server's leaf today, so the client walk refuses each one for its
// purpose, before it reads a date.
static void test_client_chain_captures(void) {
    for (size_t i = 0; i < sizeof webpki_capture_chains / sizeof webpki_capture_chains[0]; i++) {
        const webpki_corpus_chain *row = &webpki_capture_chains[i];
        const uint8_t *list = NULL;
        size_t list_len = 0;
        chain_answer from_client;
        CHECK(chain_row_list(row, &list, &list_len) && list_len > 3);
        // The first entry alone: an intermediate may name both purposes.
        size_t leaf_len = ((size_t)list[0] << 16) | ((size_t)list[1] << 8) | list[2];
        CHECK(leaf_len <= list_len - 3 && chain_client_auth_at(list + 3, leaf_len) == 0);
        chain_client_walk(row, list, list_len, &from_client);
        CHECK(from_client.rc == CH_EPROTO && from_client.alert == ALERT_UNSUPPORTED_CERTIFICATE);
        CHECK(chain_hash_untouched(from_client.spki_hash));
    }
}

// A leaf whose extendedKeyUsage names id-kp-serverAuth and no
// id-kp-clientAuth: the r2 leaf with the second purpose changed to
// id-kp-codeSigning. The client walk refuses it before it checks a
// signature, and the server walk reaches the signature, which the change
// broke.
static void test_client_chain_no_client_auth(void) {
    static uint8_t changed[2 * CH_WEBPKI_CERT_MAX];
    const webpki_corpus_chain *r2 = chain_row_named("r2");
    const uint8_t *list = NULL;
    size_t list_len = 0;
    chain_answer from_client;
    chain_answer from_server;
    CHECK(chain_row_list(r2, &list, &list_len) && list_len <= sizeof changed);
    memcpy(changed, list, list_len);
    size_t at = chain_client_auth_at(changed, list_len);
    CHECK(at != 0);
    changed[at] = 0x03;
    chain_client_walk(r2, changed, list_len, &from_client);
    CHECK(from_client.rc == CH_EPROTO && from_client.alert == ALERT_UNSUPPORTED_CERTIFICATE);
    CHECK(chain_hash_untouched(from_client.spki_hash));
    chain_server_walk(r2, changed, list_len, &from_server);
    CHECK(from_server.rc == CH_EAUTH && from_server.alert == ALERT_BAD_CERTIFICATE);
}

// The walk ends at the anchors it was handed and at no others: with no
// anchor, and with another root's, the chain reaches none.
static void test_client_chain_anchors(void) {
    const webpki_corpus_chain *r2 = chain_row_named("r2");
    const webpki_corpus_chain *aws = chain_row_named("aws");
    const uint8_t *list = NULL;
    size_t list_len = 0;
    ch_trust_anchor anchors[CHAIN_ROW_ANCHORS];
    webpki_leaf_info leaf;
    uint8_t hash[CH_SPKI_PIN_LEN];
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    CHECK(chain_row_list(r2, &list, &list_len));
    webpki_client_trust none = {NULL, 0, 0};
    memset(hash, CHAIN_SENTINEL, sizeof hash);
    CHECK(webpki_verify_client_chain(list, list_len, &none, r2->now_seconds, &leaf, hash, &alert) ==
          CH_EAUTH);
    CHECK(alert == ALERT_UNKNOWN_CA && chain_hash_untouched(hash));
    webpki_client_trust other = {anchors, chain_row_anchors(aws, anchors), 0};
    alert = ALERT_BAD_CERTIFICATE;
    CHECK(webpki_verify_client_chain(list, list_len, &other, r2->now_seconds, &leaf, hash,
                                     &alert) == CH_EAUTH);
    CHECK(alert == ALERT_UNKNOWN_CA && chain_hash_untouched(hash));
    // An empty list is refused as the server walk refuses it.
    alert = 0;
    CHECK(webpki_verify_client_chain(list, 0, &other, r2->now_seconds, &leaf, hash, &alert) ==
          CH_EPROTO);
    CHECK(alert == ALERT_BAD_CERTIFICATE && chain_hash_untouched(hash));
}

static void test_client_chain(void) {
    test_client_chain_corpus();
    test_client_chain_captures();
    test_client_chain_no_client_auth();
    test_client_chain_anchors();
}

#endif
