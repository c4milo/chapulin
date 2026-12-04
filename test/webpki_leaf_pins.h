// SPKI pins alone against an X.509 chain (docs/decisions.md 65): a
// configuration with pins and no anchors accepts a chain only when a pin
// names the leaf's SubjectPublicKeyInfo, and then verifies
// CertificateVerify under the leaf's key. The chain above the leaf, the
// dates and the names are not read, because there is no anchor, clock or
// hostname to check them against.
//
// Through hsa_server_auth: every CertificateVerify row of
// test/webpki_auth_vectors.h under a pin on its leaf gets the row's
// verdict, so a signature the leaf key did not make is refused with
// decrypt_error; a pin on the intermediate, on the row's anchor key or on
// nothing is refused with bad_certificate. Through webpki_verify_leaf_pin
// directly: leaves the walk refuses for a name, an extension, a date or
// their size are accepted, a key or a signature algorithm the reader
// refuses is not, only entry 0 counts, the framing refuses what the
// walk's framing refuses but for the count and the size of the entries,
// and CH_WEBPKI_LEAF_PIN_CERT_MAX bounds every entry.
//
// Included by test/webpki_auth_test.c after webpki_auth_pins.h, whose
// helpers it reads.
#ifndef CH_TEST_WEBPKI_LEAF_PINS_H
#define CH_TEST_WEBPKI_LEAF_PINS_H

// A row's chain with no anchor, as pins alone configure it.
static webpki_corpus_chain unanchored(const webpki_corpus_chain *row) {
    webpki_corpus_chain bare = *row;
    bare.anchor_count = 0;
    return bare;
}

// One CertificateVerify row under pins alone: a pin on the leaf gives the
// row's own verdict, and a pin on the intermediate, on the anchor's key or
// on nothing gives bad_certificate before any signature is checked.
static void test_leaf_pin_flight(const webpki_auth_vector *v) {
    const webpki_corpus_chain *row = chain_named(v->chain);
    if (row == NULL) {
        return;
    }
    webpki_corpus_chain bare = unanchored(row);
    const verdict *want = verdict_for(v->expected);
    pin_set pins;
    handshake_state h;
    pin_of_nothing(pins[0]);
    CHECK(entry_pin(row->message, row->message_len, 0, pins[1]));
    int rc = chain_flight(v, &bare, row->message, row->message_len, pins, 2, &h);
    check_refusal(v->name, rc, rc == CH_OK ? 0 : h.alert, want->rc, want->alert);
    if (rc == CH_OK) {
        CHECK(h.leaf.alg == scheme_family(v->scheme));
        CHECK(h.leaf.path_entries == 1 && h.leaf.anchor_index == 0);
    }
    CHECK(entry_pin(row->message, row->message_len, 1, pins[0]));
    rc = chain_flight(v, &bare, row->message, row->message_len, pins, 1, &h);
    check_refusal("intermediate pin without anchors", rc, h.alert, CH_EAUTH, ALERT_BAD_CERTIFICATE);
    sha256_of(row->anchors[0].spki, row->anchors[0].spki_len, pins[0]);
    rc = chain_flight(v, &bare, row->message, row->message_len, pins, 1, &h);
    check_refusal("anchor pin without anchors", rc, h.alert, CH_EAUTH, ALERT_BAD_CERTIFICATE);
    pin_of_nothing(pins[0]);
    rc = chain_flight(v, &bare, row->message, row->message_len, pins, 1, &h);
    check_refusal("no pin without anchors", rc, h.alert, CH_EAUTH, ALERT_BAD_CERTIFICATE);
}

// webpki_verify_leaf_pin over one CertificateEntry list, under one pin,
// with the caller's bad_certificate seeded. Returns the code and leaves
// the alert in *alert.
static int leaf_pin_list_call(const uint8_t *list, size_t list_len, const uint8_t *pin,
                              uint8_t *alert) {
    ch_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.spki_pins = pin;
    cfg.spki_pin_count = 1;
    webpki_leaf_info leaf;
    *alert = ALERT_BAD_CERTIFICATE;
    return webpki_verify_leaf_pin(list, list_len, &cfg, &leaf, alert);
}

// The same over one Certificate message's list.
static int leaf_pin_call(const uint8_t *message, size_t message_len, const uint8_t *pin,
                         uint8_t *alert) {
    rbuf list;
    message_list(message, message_len, &list);
    size_t list_len = rb_left(&list);
    return leaf_pin_list_call(rb_bytes(&list, list_len), list_len, pin, alert);
}

// The verdict under a pin on a corpus row's leaf, read by the same reader
// the call uses, or on nothing when that reader refuses the leaf.
static int corpus_leaf_pin(const char *name, uint8_t *alert) {
    const webpki_corpus_chain *row = chain_named(name);
    if (row == NULL) {
        return CH_EINVAL;
    }
    uint8_t pin[SHA256_LEN];
    pin_of_nothing(pin);
    const uint8_t *cert = NULL;
    size_t cert_len = 0;
    webpki_cert parsed;
    uint8_t ignored = ALERT_BAD_CERTIFICATE;
    if (message_entry(row->message, row->message_len, 0, &cert, &cert_len) &&
        webpki_read_certificate_key(cert, cert_len, &parsed, &ignored) == CH_OK) {
        sha256_of(parsed.spki_tlv, parsed.spki_tlv_len, pin);
    }
    return leaf_pin_call(row->message, row->message_len, pin, alert);
}

// The leaf is read only as far as its key. Rows the walk refuses for the
// leaf's name, extensions, dates or size pass under a pin on its key; a
// row whose leaf key the reader refuses does not, and its alert is the
// reader's.
static void test_leaf_read_as_far_as_its_key(void) {
    static const char *const accepted[] = {
        "no_subject_alt_name",
        "key_usage_no_digital_signature",
        "no_server_auth_eku",
        "leaf_asserts_ca",
        "expired",
        "not_yet_valid",
        "hostname_mismatch",
        "intermediate_not_ca",
        "issuer_no_server_auth_eku",
        "noncritical_name_constraints",
        "leaf_over_cert_max",
    };
    uint8_t alert = 0;
    for (size_t i = 0; i < sizeof accepted / sizeof accepted[0]; i++) {
        int rc = corpus_leaf_pin(accepted[i], &alert);
        check_refusal(accepted[i], rc, alert, CH_OK, ALERT_BAD_CERTIFICATE);
    }
    int rc = corpus_leaf_pin("rsa_1024_leaf", &alert);
    check_refusal("rsa_1024_leaf without anchors", rc, alert, CH_EPROTO,
                  ALERT_UNSUPPORTED_CERTIFICATE);
}

// Only entry 0 counts. The r2 chain with its entries swapped puts the
// intermediate first: a pin on the leaf, now entry 1, names nothing, and
// a pin on the intermediate names the key of a certificate the reader
// takes as the leaf.
static void test_leaf_is_entry_zero(void) {
    const webpki_corpus_chain *r2 = chain_named("r2");
    if (r2 == NULL) {
        return;
    }
    const uint8_t *leaf = NULL;
    size_t leaf_len = 0;
    const uint8_t *issuer = NULL;
    size_t issuer_len = 0;
    CHECK(message_entry(r2->message, r2->message_len, 0, &leaf, &leaf_len));
    CHECK(message_entry(r2->message, r2->message_len, 1, &issuer, &issuer_len));
    static uint8_t list[PIN_MESSAGE_MAX];
    static uint8_t message[PIN_MESSAGE_MAX];
    wbuf w;
    wb_init(&w, list, sizeof list);
    put_entry(&w, issuer, issuer_len, 0);
    put_entry(&w, leaf, leaf_len, 0);
    size_t message_len = certificate_message(message, list, w.len);
    uint8_t pin[SHA256_LEN];
    uint8_t alert = 0;
    CHECK(entry_pin(r2->message, r2->message_len, 0, pin));
    int rc = leaf_pin_call(message, message_len, pin, &alert);
    check_refusal("leaf pin on entry 1", rc, alert, CH_EAUTH, ALERT_BAD_CERTIFICATE);
    CHECK(entry_pin(r2->message, r2->message_len, 1, pin));
    CHECK(leaf_pin_call(message, message_len, pin, &alert) == CH_OK);
}

// The framing refuses what the walk's framing refuses: an extensions
// vector on an entry after the leaf and a leaf one byte short.
static void test_leaf_pin_framing(void) {
    const webpki_corpus_chain *r2 = chain_named("r2");
    if (r2 == NULL) {
        return;
    }
    const uint8_t *leaf = NULL;
    size_t leaf_len = 0;
    CHECK(message_entry(r2->message, r2->message_len, 0, &leaf, &leaf_len));
    uint8_t pin[SHA256_LEN];
    CHECK(entry_pin(r2->message, r2->message_len, 0, pin));
    static uint8_t list[PIN_MESSAGE_MAX];
    static uint8_t message[PIN_MESSAGE_MAX];
    uint8_t alert = 0;
    wbuf w;
    wb_init(&w, list, sizeof list);
    put_entry(&w, leaf, leaf_len, 0);
    put_entry(&w, leaf, leaf_len, 1);
    size_t message_len = certificate_message(message, list, w.len);
    int rc = leaf_pin_call(message, message_len, pin, &alert);
    check_refusal("extension after the leaf", rc, alert, CH_EPROTO, ALERT_UNSUPPORTED_EXTENSION);
    wb_init(&w, list, sizeof list);
    put_entry(&w, leaf, leaf_len - 1, 0);
    message_len = certificate_message(message, list, w.len);
    rc = leaf_pin_call(message, message_len, pin, &alert);
    check_refusal("leaf one byte short", rc, alert, CH_EPROTO, ALERT_BAD_CERTIFICATE);
}

// The leaf of the row named leaf_row under count - 1 copies of the r2
// intermediate, the last of them with an extensions vector of
// extensions_len bytes, cut short by cut bytes, under a pin on the r2
// leaf's key, which every leaf here carries; the call's code, with the
// alert in *alert.
static int leaf_under_entries(const char *leaf_row, size_t count, size_t extensions_len, size_t cut,
                              uint8_t *alert) {
    const webpki_corpus_chain *r2 = chain_named("r2");
    const webpki_corpus_chain *row = chain_named(leaf_row);
    if (r2 == NULL || row == NULL) {
        return CH_EINVAL;
    }
    const uint8_t *leaf = NULL;
    size_t leaf_len = 0;
    const uint8_t *issuer = NULL;
    size_t issuer_len = 0;
    CHECK(message_entry(row->message, row->message_len, 0, &leaf, &leaf_len));
    CHECK(message_entry(r2->message, r2->message_len, 1, &issuer, &issuer_len));
    uint8_t pin[SHA256_LEN];
    CHECK(entry_pin(r2->message, r2->message_len, 0, pin));
    static uint8_t list[PIN_MESSAGE_MAX];
    static uint8_t message[PIN_MESSAGE_MAX];
    wbuf w;
    wb_init(&w, list, sizeof list);
    put_entry(&w, leaf, leaf_len, 0);
    for (size_t i = 1; i < count; i++) {
        put_entry(&w, issuer, issuer_len, i + 1 == count ? extensions_len : 0);
    }
    CHECK(!w.err);
    size_t message_len = certificate_message(message, list, w.len - cut);
    return leaf_pin_call(message, message_len, pin, alert);
}

// Pins alone store no entry after the leaf, so the walk's
// CH_WEBPKI_FLIGHT_ENTRIES does not bound them (docs/decisions.md 65):
// one entry past it passes, and so do nine, a leaf under the eight
// intermediates the QUIC Interop Runner's amplificationlimit case sends.
// Every entry is still framed: the ninth refuses an extensions vector and
// a list one byte short.
static void test_leaf_pin_entry_count(void) {
    uint8_t alert = 0;
    int rc = leaf_under_entries("r2", CH_WEBPKI_FLIGHT_ENTRIES + 1, 0, 0, &alert);
    check_refusal("one entry past the walk's cap", rc, alert, CH_OK, ALERT_BAD_CERTIFICATE);
    rc = leaf_under_entries("r2", 9, 0, 0, &alert);
    check_refusal("a leaf under eight intermediates", rc, alert, CH_OK, ALERT_BAD_CERTIFICATE);
    rc = leaf_under_entries("r2", 9, 1, 0, &alert);
    check_refusal("extension on the ninth entry", rc, alert, CH_EPROTO,
                  ALERT_UNSUPPORTED_EXTENSION);
    rc = leaf_under_entries("r2", 9, 0, 1, &alert);
    check_refusal("ninth entry one byte short", rc, alert, CH_EPROTO, ALERT_BAD_CERTIFICATE);
}

// The largest list the size rows frame: the r2 leaf, then an entry one
// byte past CH_WEBPKI_LEAF_PIN_CERT_MAX.
#define LEAF_PIN_LIST_MAX (2 * ((size_t)CH_WEBPKI_LEAF_PIN_CERT_MAX + 6))

// The r2 leaf rebuilt at size bytes into out: its TBSCertificate fields
// through the key, an extensions [3] TLV holding a SEQUENCE of zero
// bytes, which webpki_read_certificate_key frames and does not read, then
// its signatureAlgorithm and signature. Every header it writes takes the
// four-byte form, which holds from 256 zero bytes up. These are the bytes
// spec/lean/Spec/WebpkiPin.lean's r2LeafOfSize builds. Returns size, or 0
// when the r2 leaf does not read.
static size_t r2_leaf_of_size(uint8_t *out, size_t cap, size_t size) {
    const webpki_corpus_chain *r2 = chain_named("r2");
    const uint8_t *leaf = NULL;
    size_t leaf_len = 0;
    webpki_cert parsed;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    int found = r2 != NULL && message_entry(r2->message, r2->message_len, 0, &leaf, &leaf_len) &&
                webpki_read_certificate_key(leaf, leaf_len, &parsed, &alert) == CH_OK;
    CHECK(found);
    if (!found) {
        return 0;
    }
    size_t fields_len = (size_t)(parsed.spki_tlv - parsed.tbs) + parsed.spki_tlv_len;
    const uint8_t *tail = parsed.tbs + parsed.tbs_len;
    size_t tail_len = leaf_len - (size_t)(tail - leaf);
    int fits = size >= 16 + fields_len + tail_len + 256;
    CHECK(fits);
    if (!fits) {
        return 0;
    }
    size_t zeros = size - 16 - fields_len - tail_len;
    wbuf w;
    wb_init(&w, out, cap);
    wb_u8(&w, 0x30);
    wb_u8(&w, 0x82);
    wb_u16(&w, (uint16_t)(size - 4));
    wb_u8(&w, 0x30);
    wb_u8(&w, 0x82);
    wb_u16(&w, (uint16_t)(fields_len + 8 + zeros));
    wb_bytes(&w, parsed.tbs, fields_len);
    wb_u8(&w, 0xa3);
    wb_u8(&w, 0x82);
    wb_u16(&w, (uint16_t)(4 + zeros));
    wb_u8(&w, 0x30);
    wb_u8(&w, 0x82);
    wb_u16(&w, (uint16_t)zeros);
    for (size_t i = 0; i < zeros; i++) {
        wb_u8(&w, 0);
    }
    wb_bytes(&w, tail, tail_len);
    CHECK(!w.err && w.len == size);
    return w.len;
}

// The verdict on a list whose entry 0 is leaf and, when after_len is not
// 0, whose entry 1 is the after_len bytes at after, under a pin on the r2
// leaf's key, which every leaf here carries.
static int leaf_then(const uint8_t *leaf, size_t leaf_len, const uint8_t *after, size_t after_len,
                     uint8_t *alert) {
    const webpki_corpus_chain *r2 = chain_named("r2");
    uint8_t pin[SHA256_LEN];
    pin_of_nothing(pin);
    CHECK(r2 != NULL && entry_pin(r2->message, r2->message_len, 0, pin));
    static uint8_t list[LEAF_PIN_LIST_MAX];
    wbuf w;
    wb_init(&w, list, sizeof list);
    put_entry(&w, leaf, leaf_len, 0);
    if (after_len > 0) {
        put_entry(&w, after, after_len, 0);
    }
    CHECK(!w.err);
    return leaf_pin_list_call(list, w.len, pin, alert);
}

// CH_WEBPKI_LEAF_PIN_CERT_MAX, the largest certificate a Certificate
// message carries, bounds every entry under pins alone in place of the
// walk's CH_WEBPKI_CERT_MAX (docs/decisions.md 65). The corpus leaf over
// CH_WEBPKI_CERT_MAX passes under the eight intermediates the QUIC
// Interop Runner's amplificationlimit case sends, and as the entry after
// the r2 leaf. The r2 leaf rebuilt at the cap passes as entry 0 and as
// the entry after the r2 leaf, and one byte longer it is refused in both
// places. Filler after the leaf passes at the cap and is refused one
// byte over it.
static void test_leaf_pin_entry_size(void) {
    const webpki_corpus_chain *r2 = chain_named("r2");
    const webpki_corpus_chain *large = chain_named("leaf_over_cert_max");
    if (r2 == NULL || large == NULL) {
        return;
    }
    uint8_t alert = 0;
    int rc = leaf_under_entries("leaf_over_cert_max", 9, 0, 0, &alert);
    check_refusal("the large leaf under eight intermediates", rc, alert, CH_OK,
                  ALERT_BAD_CERTIFICATE);
    const uint8_t *leaf = NULL;
    size_t leaf_len = 0;
    const uint8_t *large_leaf = NULL;
    size_t large_len = 0;
    CHECK(message_entry(r2->message, r2->message_len, 0, &leaf, &leaf_len));
    CHECK(message_entry(large->message, large->message_len, 0, &large_leaf, &large_len));
    CHECK(large_len > CH_WEBPKI_CERT_MAX);
    rc = leaf_then(leaf, leaf_len, large_leaf, large_len, &alert);
    check_refusal("the large leaf after the leaf", rc, alert, CH_OK, ALERT_BAD_CERTIFICATE);

    static uint8_t big[CH_WEBPKI_LEAF_PIN_CERT_MAX + 1];
    size_t big_len = r2_leaf_of_size(big, sizeof big, CH_WEBPKI_LEAF_PIN_CERT_MAX);
    rc = leaf_then(big, big_len, NULL, 0, &alert);
    check_refusal("a leaf at the cap", rc, alert, CH_OK, ALERT_BAD_CERTIFICATE);
    rc = leaf_then(leaf, leaf_len, big, big_len, &alert);
    check_refusal("an entry at the cap after the leaf", rc, alert, CH_OK, ALERT_BAD_CERTIFICATE);
    big_len = r2_leaf_of_size(big, sizeof big, CH_WEBPKI_LEAF_PIN_CERT_MAX + 1);
    rc = leaf_then(big, big_len, NULL, 0, &alert);
    check_refusal("a leaf one byte over the cap", rc, alert, CH_EPROTO, ALERT_BAD_CERTIFICATE);
    rc = leaf_then(leaf, leaf_len, big, big_len, &alert);
    check_refusal("an entry one byte over the cap after the leaf", rc, alert, CH_EPROTO,
                  ALERT_BAD_CERTIFICATE);

    static const uint8_t filler[CH_WEBPKI_LEAF_PIN_CERT_MAX + 1] = {0};
    rc = leaf_then(leaf, leaf_len, filler, CH_WEBPKI_LEAF_PIN_CERT_MAX, &alert);
    check_refusal("filler at the cap after the leaf", rc, alert, CH_OK, ALERT_BAD_CERTIFICATE);
    rc = leaf_then(leaf, leaf_len, filler, CH_WEBPKI_LEAF_PIN_CERT_MAX + 1, &alert);
    check_refusal("filler one byte over the cap after the leaf", rc, alert, CH_EPROTO,
                  ALERT_BAD_CERTIFICATE);
}

static void test_leaf_pins(void) {
    for (size_t i = 0; i < sizeof webpki_auth_vectors / sizeof webpki_auth_vectors[0]; i++) {
        test_leaf_pin_flight(&webpki_auth_vectors[i]);
    }
    test_leaf_read_as_far_as_its_key();
    test_leaf_is_entry_zero();
    test_leaf_pin_framing();
    test_leaf_pin_entry_count();
    test_leaf_pin_entry_size();
}

#endif
