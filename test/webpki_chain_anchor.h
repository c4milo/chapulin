// Unit tests of an anchor that carries its certificate (docs/decisions.md
// 263): a certificate of another subject or key, the fields its parse
// does not judge, and the order in which the walk reads several anchors
// under one Name.
//
// Included by test/webpki_chain_test.c after its helpers: row_named,
// row_list and the ROW_ indexes.
#ifndef CH_TEST_WEBPKI_CHAIN_ANCHOR_H
#define CH_TEST_WEBPKI_CHAIN_ANCHOR_H

#include <stdint.h>
#include <string.h>

#include "handshake_message.h"
#include "result.h"
#include "webpki.h"
#include "webpki_anchor_variants.h"

#define ROW_ANCHOR_CERTIFICATE 35
#define ROW_ANCHOR_EXPIRED 36
// Above the corpus anchors' 516 bytes and a rewrite's 4.
#define ANCHOR_CERTIFICATE_ROOM 600

// The offset of the last copy of needle in haystack, or haystack_len
// when it holds none.
static size_t last_copy(const uint8_t *haystack, size_t haystack_len, const uint8_t *needle,
                        size_t needle_len) {
    size_t found = haystack_len;
    for (size_t i = 0; needle_len <= haystack_len && i <= haystack_len - needle_len; i++) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            found = i;
        }
    }
    return found;
}

// Anchor index of row, as row_cfg copies it.
static ch_trust_anchor anchor_of(const webpki_corpus_chain *row, size_t index) {
    CHECK(index < row->anchor_count);
    ch_trust_anchor anchor = {row->anchors[index].name,
                              row->anchors[index].name_len,
                              row->anchors[index].spki,
                              row->anchors[index].spki_len,
                              row->anchors[index].certificate,
                              row->anchors[index].certificate_len,
                              0};
    return anchor;
}

// One walk of row's own list under anchors, at row's clock and hostname.
// Returns the return code and writes the alert the walk left.
static int walk_anchors(const webpki_corpus_chain *row, const ch_trust_anchor *anchors,
                        size_t anchor_count, uint8_t *alert) {
    const uint8_t *list = NULL;
    size_t list_len = 0;
    CHECK(row_list(row, &list, &list_len));
    ch_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.anchors = anchors;
    cfg.anchor_count = anchor_count;
    cfg.hostname = (const uint8_t *)row->hostname;
    cfg.hostname_len = strlen(row->hostname);
    webpki_leaf_info leaf;
    *alert = ALERT_BAD_CERTIFICATE;
    return webpki_verify_chain(list, list_len, &cfg, row->now_seconds, &leaf, alert);
}

// The anchor of the anchor_certificate row, with its certificate copied
// to copy and one byte of the copy's subject or key changed. A root
// names itself twice, so its subject is the last copy of the anchor's
// Name, and its key is the one copy of the anchor's SPKI.
static ch_trust_anchor changed_anchor(uint8_t *copy, int change_key) {
    const webpki_corpus_chain *row = row_named(ROW_ANCHOR_CERTIFICATE, "anchor_certificate");
    ch_trust_anchor anchor = anchor_of(row, 0);
    CHECK(anchor.certificate_len <= ANCHOR_CERTIFICATE_ROOM);
    memcpy(copy, anchor.certificate, anchor.certificate_len);
    const uint8_t *field = change_key ? anchor.spki : anchor.name;
    size_t field_len = change_key ? anchor.spki_len : anchor.name_len;
    size_t at = last_copy(copy, anchor.certificate_len, field, field_len);
    CHECK(at < anchor.certificate_len);
    CHECK(change_key || last_copy(copy, at, field, field_len) < at);
    // The last byte of the subject is a letter of its last value, and
    // the last byte of the key is a coordinate's: either changes nothing
    // the parser judges.
    uint8_t *last = &copy[at + field_len - 1];
    *last = *last == 'X' ? 'Y' : 'X';
    anchor.certificate = copy;
    return anchor;
}

// A certificate of another subject or key is not the anchor's: the walk
// ends with unknown_ca, and the unchanged certificate still admits.
static void test_anchor_certificate_names(void) {
    const webpki_corpus_chain *row = row_named(ROW_ANCHOR_CERTIFICATE, "anchor_certificate");
    static uint8_t copy[ANCHOR_CERTIFICATE_ROOM];
    uint8_t alert = 0;
    for (int change_key = 0; change_key <= 1; change_key++) {
        ch_trust_anchor anchor = changed_anchor(copy, change_key);
        CHECK(walk_anchors(row, &anchor, 1, &alert) == CH_EAUTH && alert == ALERT_UNKNOWN_CA);
    }
    ch_trust_anchor anchor = anchor_of(row, 0);
    CHECK(walk_anchors(row, &anchor, 1, &alert) == CH_OK);
}

// A serial of zero, a signature algorithm the walk refuses, an outer
// signature field that differs from the TBS field and dates as
// GeneralizedTime before 2050 each make webpki_parse_certificate refuse
// the anchor's certificate. The anchor parse reads the same subject, key
// and dates, and the walk ends at the anchor.
static void test_anchor_fields_not_judged(void) {
    const webpki_corpus_chain *row = row_named(ROW_ANCHOR_CERTIFICATE, "anchor_certificate");
    ch_trust_anchor anchor = anchor_of(row, 0);
    webpki_cert root;
    uint8_t alert = 0;
    CHECK(webpki_parse_certificate(anchor.certificate, anchor.certificate_len, WEBPKI_ARM_ISSUER,
                                   &root, &alert) == CH_OK);
    static uint8_t copy[ANCHOR_CERTIFICATE_ROOM];
    for (int variant = 0; variant < ANCHOR_VARIANT_COUNT; variant++) {
        size_t copy_len =
            anchor_variant(anchor.certificate, anchor.certificate_len, variant, copy, sizeof copy);
        CHECK(copy_len >= anchor.certificate_len);
        webpki_cert cert;
        CHECK(webpki_parse_certificate(copy, copy_len, WEBPKI_ARM_ISSUER, &cert, &alert) ==
              CH_EPROTO);
        CHECK(webpki_parse_anchor_certificate(copy, copy_len, WEBPKI_ARM_ISSUER, &cert, &alert) ==
                  CH_OK &&
              cert.sigalg == WEBPKI_SIG_NOT_READ);
        CHECK(cert.not_before == root.not_before && cert.not_after == root.not_after &&
              cert.path_len == root.path_len);
        ch_trust_anchor carried = anchor;
        carried.certificate = copy;
        carried.certificate_len = copy_len;
        CHECK(walk_anchors(row, &carried, 1, &alert) == CH_OK);
    }
}

// Every anchor that names the issuer is tried in order. One whose key
// does not verify is passed over, one that admits ends the walk, and
// when none admits, the first refusal of an anchor that verified is the
// walk's.
static void test_anchor_order(void) {
    const webpki_corpus_chain *row = row_named(ROW_ANCHOR_CERTIFICATE, "anchor_certificate");
    const webpki_corpus_chain *expired = row_named(ROW_ANCHOR_EXPIRED, "anchor_expired");
    const webpki_corpus_chain *impostor = row_named(ROW_ANCHOR_KEY_MISMATCH, "anchor_key_mismatch");
    static uint8_t copy[ANCHOR_CERTIFICATE_ROOM];
    ch_trust_anchor anchors[3] = {anchor_of(impostor, 0), anchor_of(expired, 0), anchor_of(row, 0)};
    uint8_t alert = 0;
    CHECK(walk_anchors(row, anchors, 2, &alert) == CH_EAUTH && alert == ALERT_CERTIFICATE_EXPIRED);
    CHECK(walk_anchors(row, anchors, 3, &alert) == CH_OK);
    anchors[2].certificate = NULL;
    anchors[2].certificate_len = 0;
    CHECK(walk_anchors(row, anchors, 3, &alert) == CH_OK);
    anchors[0] = changed_anchor(copy, 0);
    CHECK(walk_anchors(row, anchors, 2, &alert) == CH_EAUTH && alert == ALERT_UNKNOWN_CA);
    anchors[2] = anchors[0];
    CHECK(walk_anchors(row, anchors + 1, 2, &alert) == CH_EAUTH &&
          alert == ALERT_CERTIFICATE_EXPIRED);
}

#endif
