// The CRLs a server checks its client's chain against (webpki_crl.c,
// docs/decisions.md 262): the reader over each row
// test/gen_webpki_crl_vectors.py writes, the serial numbers a CRL lists, and
// the check of the r2 chain's path under each scope.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ch_assert.h"
#include "handshake_message.h"
#include "rand.h"
#include "webpki.h"
#include "webpki_crl.h"

#include "webpki_corpus.h"
#include "webpki_crl_vectors.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// A counter, not entropy: the object links the handshake, which draws, and
// no case here runs one. Never a source outside tests.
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

// The CRL of the vectors named name.
static ch_crl row(const char *name) {
    for (size_t i = 0; i < sizeof webpki_crl_rows / sizeof webpki_crl_rows[0]; i++) {
        if (strcmp(webpki_crl_rows[i].name, name) == 0) {
            return (ch_crl){webpki_crl_rows[i].der, webpki_crl_rows[i].len};
        }
    }
    (void)fprintf(stderr, "no CRL row %s\n", name);
    abort();
}

// Each row reads as the generator says, and a CRL cut short by one byte,
// or holding one more, reads as none.
static void test_reader(void) {
    static uint8_t longer[1024];
    for (size_t i = 0; i < sizeof webpki_crl_rows / sizeof webpki_crl_rows[0]; i++) {
        webpki_crl crl;
        int reads = webpki_crl_read(webpki_crl_rows[i].der, webpki_crl_rows[i].len, &crl);
        CHECK(reads == webpki_crl_rows[i].reads);
        if (reads != webpki_crl_rows[i].reads) {
            (void)fprintf(stderr, "  row %s\n", webpki_crl_rows[i].name);
        }
        CHECK(!webpki_crl_read(webpki_crl_rows[i].der, webpki_crl_rows[i].len - 1, &crl));
        if (webpki_crl_rows[i].len < sizeof longer) {
            memcpy(longer, webpki_crl_rows[i].der, webpki_crl_rows[i].len);
            CHECK(!webpki_crl_read(longer, webpki_crl_rows[i].len + 1, &crl));
        }
    }
}

// The serial numbers each CRL lists: leaf_r2's is 0x15 and int_r2_p256's
// 0x09, and int_other lists 0x7f11 alone.
static void test_lists(void) {
    static const uint8_t leaf_serial[] = {0x15};
    static const uint8_t other[] = {0x7f, 0x11};
    static const uint8_t near[] = {0x16};
    webpki_crl crl;
    ch_crl c = row("int_revokes_leaf");
    CHECK(webpki_crl_read(c.der, c.len, &crl));
    CHECK(webpki_crl_lists(&crl, leaf_serial, sizeof leaf_serial));
    CHECK(webpki_crl_lists(&crl, other, sizeof other));
    CHECK(!webpki_crl_lists(&crl, near, sizeof near));
    // A serial number and the same bytes with one more: no match.
    CHECK(!webpki_crl_lists(&crl, other, 1));
    c = row("int_other");
    CHECK(webpki_crl_read(c.der, c.len, &crl));
    CHECK(!webpki_crl_lists(&crl, leaf_serial, sizeof leaf_serial));
    c = row("int_none");
    CHECK(webpki_crl_read(c.der, c.len, &crl));
    CHECK(crl.revoked == NULL && crl.revoked_len == 0);
    CHECK(!webpki_crl_lists(&crl, leaf_serial, sizeof leaf_serial));
}

// The r2 chain, verified as a server verifies a client's, at now_seconds.
static const uint8_t *r2_list;
static size_t r2_list_len;
static ch_trust_anchor anchors[1];
static webpki_leaf_info path;

static void verify_r2(void) {
    r2_list = webpki_corpus_message_r2 + 8;
    r2_list_len = sizeof webpki_corpus_message_r2 - 8;
    const webpki_corpus_anchor *root = &webpki_corpus_anchors_root_p384[0];
    anchors[0] =
        (ch_trust_anchor){root->name, root->name_len, root->spki, root->spki_len, NULL, 0, 0};
    const webpki_client_trust trust = {anchors, 1, 0};
    uint8_t spki_hash[CH_SPKI_PIN_LEN];
    uint8_t alert = 0;
    int rc = webpki_verify_client_chain(r2_list, r2_list_len, &trust, WEBPKI_CRL_NOW, &path,
                                        spki_hash, &alert);
    CHECK(rc == CH_OK && path.path_entries == 2 && path.anchor_index == 0);
}

// The check's alert for the CRLs named, under scope, at now, or 0 for CH_OK.
static uint8_t check(uint8_t scope, uint64_t now, const char *a, const char *b, const char *c) {
    ch_crl crls[3];
    size_t count = 0;
    const char *names[3] = {a, b, c};
    for (size_t i = 0; i < 3; i++) {
        if (names[i] != NULL) {
            crls[count++] = row(names[i]);
        }
    }
    const webpki_crl_trust trust = {crls, count, scope, anchors, 0};
    uint8_t alert = 0xff;
    int rc = webpki_check_client_crls(r2_list, r2_list_len, &path, &trust, now, &alert);
    if (rc == CH_OK) {
        return alert == 0xff ? 0 : 0xfe;
    }
    return rc == CH_EAUTH ? alert : 0xfd;
}

static void test_chain(void) {
    const uint8_t chain = CH_CRL_SCOPE_CHAIN;
    const uint8_t leaf = CH_CRL_SCOPE_LEAF;
    const uint64_t now = WEBPKI_CRL_NOW;
    CHECK(check(chain, now, "int_none", "root_none", NULL) == 0);
    CHECK(check(chain, now, "int_other", "root_none", NULL) == 0);
    CHECK(check(chain, now, "int_revokes_leaf", "root_none", NULL) == ALERT_CERTIFICATE_REVOKED);
    CHECK(check(chain, now, "int_v1_revokes_leaf", "root_none", NULL) == ALERT_CERTIFICATE_REVOKED);
    CHECK(check(chain, now, "int_none", "root_revokes_int", NULL) == ALERT_CERTIFICATE_REVOKED);
    // One CRL that applies and lists the leaf beside one that does not.
    CHECK(check(chain, now, "int_none", "int_revokes_leaf", "root_none") ==
          ALERT_CERTIFICATE_REVOKED);
    // The scope: the leaf alone needs the intermediate's CRL, and the chain
    // needs the root's too.
    CHECK(check(leaf, now, "int_none", NULL, NULL) == 0);
    CHECK(check(chain, now, "int_none", NULL, NULL) == ALERT_CERTIFICATE_UNKNOWN);
    CHECK(check(leaf, now, "root_none", NULL, NULL) == ALERT_CERTIFICATE_UNKNOWN);
    CHECK(check(leaf, now, "root_revokes_int", "int_none", NULL) == 0);
    // CRLs that do not apply: out of date, not yet current, signed by a
    // key that is not the issuer's, and naming another issuer.
    CHECK(check(leaf, now, "int_expired", NULL, NULL) == ALERT_CERTIFICATE_UNKNOWN);
    CHECK(check(leaf, now, "int_not_yet", NULL, NULL) == ALERT_CERTIFICATE_UNKNOWN);
    CHECK(check(leaf, now + 1, "int_not_yet", NULL, NULL) == 0);
    CHECK(check(leaf, now, "int_wrong_signer", NULL, NULL) == ALERT_CERTIFICATE_UNKNOWN);
    // The intermediate's key under the root's name: the signature would
    // verify under the leaf's issuer, and the names differ.
    CHECK(check(leaf, now, "int_named_root", NULL, NULL) == ALERT_CERTIFICATE_UNKNOWN);
}

// The boundaries of a CRL's dates: int_none's thisUpdate is one day before
// now and its nextUpdate thirty days after, both ends taken.
static void test_dates(void) {
    const uint8_t leaf = CH_CRL_SCOPE_LEAF;
    const uint64_t day = 86400;
    CHECK(check(leaf, WEBPKI_CRL_NOW - day, "int_none", NULL, NULL) == 0);
    CHECK(check(leaf, WEBPKI_CRL_NOW - day - 1, "int_none", NULL, NULL) ==
          ALERT_CERTIFICATE_UNKNOWN);
    CHECK(check(leaf, WEBPKI_CRL_NOW + 30 * day, "int_none", NULL, NULL) == 0);
    CHECK(check(leaf, WEBPKI_CRL_NOW + 30 * day + 1, "int_none", NULL, NULL) ==
          ALERT_CERTIFICATE_UNKNOWN);
}

// The configuration's rule: every CRL of an array is one the reader takes.
static void test_crls_ok(void) {
    ch_crl crls[2] = {row("int_none"), row("root_none")};
    CHECK(webpki_crls_ok(crls, 2));
    crls[1] = row("int_delta");
    CHECK(!webpki_crls_ok(crls, 2));
    crls[1] = (ch_crl){NULL, 0};
    CHECK(!webpki_crls_ok(crls, 2));
}

int main(void) {
    test_reader();
    test_lists();
    verify_r2();
    test_chain();
    test_dates();
    test_crls_ok();
    if (failures > 0) {
        (void)fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    (void)printf("webpki_crl_test: every CRL row reads as written, each serial number is found, "
                 "and the r2 chain's path is judged under both scopes\n");
    return 0;
}
