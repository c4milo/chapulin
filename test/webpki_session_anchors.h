// The anchor rule of ch_connect (webpki_cfg.h), over the mock server and
// valid_cfg of test/webpki_session_test.c. Included by that file only,
// after both exist.
#ifndef CH_WEBPKI_SESSION_ANCHORS_H
#define CH_WEBPKI_SESSION_ANCHORS_H

// The anchor rule at its boundaries: 1 entry or more, every field of
// every entry set, a certificate whose two fields go together, and the
// one flag. No
// cap bounds the count, so TEST_ANCHORS entries pass.
static void test_webpki_cfg_anchors(void) {
    mock_server s;
    ch_cfg cfg = valid_cfg(&s);
    CHECK(sends_client_hello(&cfg));
    cfg = valid_cfg(&s);
    cfg.anchors = NULL;
    CHECK(refused(&cfg));
    cfg = valid_cfg(&s);
    cfg.anchor_count = 0;
    CHECK(refused(&cfg));
    cfg = valid_cfg(&s);
    cfg.anchor_count = 1;
    CHECK(sends_client_hello(&cfg));
    // The count of 13, which the cap of 12 refused before
    // docs/decisions.md 131, and a count past what one byte holds.
    cfg = valid_cfg(&s);
    cfg.anchor_count = 13;
    CHECK(sends_client_hello(&cfg));
    cfg = valid_cfg(&s);
    cfg.anchor_count = TEST_ANCHORS;
    CHECK(sends_client_hello(&cfg));
    // One field of the last entry of a full table set to NULL or 0, so
    // the rule reads every entry and not only the first.
    for (int field = 0; field < 4; field++) {
        cfg = valid_cfg(&s);
        cfg.anchor_count = TEST_ANCHORS;
        ch_trust_anchor *last = &anchors[TEST_ANCHORS - 1];
        last->name = field == 0 ? NULL : last->name;
        last->name_len = field == 1 ? 0 : last->name_len;
        last->spki = field == 2 ? NULL : last->spki;
        last->spki_len = field == 3 ? 0 : last->spki_len;
        CHECK(refused(&cfg));
    }
    // A certificate's pointer and length go together (webpki_cfg.h). Either
    // one alone is refused, and both pass, as both clear do above.
    for (int field = 0; field < 3; field++) {
        cfg = valid_cfg(&s);
        cfg.anchor_count = TEST_ANCHORS;
        ch_trust_anchor *last = &anchors[TEST_ANCHORS - 1];
        last->certificate = field == 1 ? NULL : anchor_der;
        last->certificate_len = field == 0 ? 0 : sizeof anchor_der;
        CHECK(field == 2 ? sends_client_hello(&cfg) : refused(&cfg));
    }
    // The flags hold CH_ANCHOR_RFC5280 or nothing (docs/decisions.md 296):
    // the bit passes on the last entry, and each other bit is refused.
    const uint32_t flags[] = {CH_ANCHOR_RFC5280, CH_ANCHOR_RFC5280 << 1, UINT32_C(0x80000000),
                              CH_ANCHOR_RFC5280 | (CH_ANCHOR_RFC5280 << 1)};
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        cfg = valid_cfg(&s);
        cfg.anchor_count = TEST_ANCHORS;
        anchors[TEST_ANCHORS - 1].flags = flags[i];
        CHECK(i == 0 ? sends_client_hello(&cfg) : refused(&cfg));
    }
}

#endif
