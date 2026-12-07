// The resumption rows of test/webpki_resume_test.c: the binding's
// layout, the shape of a presented ticket, the hostname and anchors it
// names, and a resumed handshake from end to end. Included after
// webpki_resume_session.h. The rows where the server declines the ticket
// are test/webpki_decline_cases.h.
#ifndef CH_TEST_WEBPKI_RESUME_CASES_H
#define CH_TEST_WEBPKI_RESUME_CASES_H

static uint8_t rxbuf[CH_MIN_RXBUF];
static mock_server mock;
static const uint8_t anchor_der[] = {0x30, 0x00};
static const uint8_t other_spki[] = {0x30, 0x01, 0x00};
static ch_trust_anchor anchors[3];
static const uint8_t host[] = {'s', '3', '.', 'e', 'x', 'a', 'm', 'p',
                               'l', 'e', '.', 't', 'e', 's', 't'};
static const uint8_t host_capitals[] = {'S', '3', '.', 'E', 'x', 'a', 'm', 'p',
                                        'l', 'e', '.', 'T', 'E', 'S', 'T'};
static const uint8_t other_host[] = {'s', '3', '.', 'e', 'x', 'a', 'm',
                                     'p', 'l', 'e', '.', 'o', 'r', 'g'};
static uint8_t ticket_psk[SHA256_LEN + 1]; // 0x00..0x20; the byte past SHA256_LEN is a length row
static uint8_t ticket_id[CH_TICKET_ID_MAX + 1];

// The binding of ticket_psk under base_cfg's hostname, two anchors with no
// certificate and no flag, and no SPKI pins, computed outside this tree:
// Python's hashlib and hmac over the layout webpki_ticket.h states.
static const uint8_t known_binding[SHA256_LEN] = {
    0x56, 0x31, 0x35, 0x88, 0x09, 0xb6, 0x45, 0x84, 0x5a, 0x58, 0xf7, 0x41, 0x93, 0xf2, 0x0a, 0xb3,
    0xc9, 0xd6, 0x58, 0x2d, 0x57, 0x2c, 0x78, 0xf5, 0xce, 0x77, 0xe1, 0xf1, 0xbd, 0xdb, 0xdf, 0x8c};

// A valid TRUST=webpki config with no PSK: two anchors, a hostname and a
// clock. It resets the mock and the received ticket.
static ch_cfg base_cfg(void) {
    for (size_t i = 0; i < sizeof anchors / sizeof anchors[0]; i++) {
        anchors[i] = (ch_trust_anchor){
            anchor_der, sizeof anchor_der, anchor_der, sizeof anchor_der, NULL, 0, 0};
    }
    for (size_t i = 0; i < sizeof ticket_psk; i++) {
        ticket_psk[i] = (uint8_t)i;
    }
    memset(ticket_id, 'i', sizeof ticket_id);
    memset(&mock, 0, sizeof mock);
    memset(&received, 0, sizeof received);
    ch_cfg cfg = {0};
    cfg.buf = rxbuf;
    cfg.buf_len = sizeof rxbuf;
#ifndef CH_TRANSPORT_TCP_NONBLOCKING
    // A tcp-nonblocking session sends through no send and reads through no
    // recv, and its init refuses either one (tcp_nonblocking.h).
    cfg.send = mock_send;
    cfg.recv = mock_recv;
#endif
    cfg.io = &mock;
    cfg.on_ticket = keep_ticket;
    cfg.anchors = anchors;
    cfg.anchor_count = 2;
    cfg.hostname = host;
    cfg.hostname_len = sizeof host;
    test_clock_set(&cfg, test_client_seconds(), 1789000000U);
    return cfg;
}

// The ticket present writes, which ch_cfg.ticket points at. A row that
// presents a changed ticket writes this after the call.
static ch_saved_ticket presented;

// Presents a ticket: psk as the PSK, an eight-byte identity, binding, and
// a lifetime of seven days, CH_TICKET_LIFETIME_MAX seconds.
static void present(ch_cfg *cfg, const uint8_t *psk, const uint8_t *binding) {
    test_ticket_fill(&presented, psk, SHA256_LEN, ticket_id, 8, CH_TICKET_LIFETIME_MAX);
    memcpy(presented.ticket.binding, binding, SHA256_LEN);
    cfg->ticket = &presented;
}

// Whether the config was refused before a byte left: CH_EINVAL, no send.
static int refused(const ch_cfg *cfg) {
    return connect_session(cfg) == CH_EINVAL && mock.sends == 0;
}

// Whether the config passed and the handshake resumed under server_psk.
static int resumes(const ch_cfg *cfg, const uint8_t *server_psk) {
    memcpy(mock.psk, server_psk, SHA256_LEN);
    return connect_session(cfg) == CH_OK;
}

static void test_binding_known_answer(void) {
    ch_cfg cfg = base_cfg();
    uint8_t hash[SHA256_LEN];
    uint8_t binding[SHA256_LEN];
    webpki_ticket_config_hash(0, &cfg, hash);
    webpki_ticket_binding(0, ticket_psk, SHA256_LEN, hash, binding);
    CHECK(memcmp(binding, known_binding, SHA256_LEN) == 0);
    // Capitals hash as their lower case, so the binding does not move.
    cfg.hostname = host_capitals;
    webpki_ticket_config_hash(0, &cfg, hash);
    webpki_ticket_binding(0, ticket_psk, SHA256_LEN, hash, binding);
    CHECK(memcmp(binding, known_binding, SHA256_LEN) == 0);
}

static void test_ticket_shape(void) {
    ch_cfg cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    CHECK(resumes(&cfg, ticket_psk));
    // The PSK is the SHA256_LEN bytes ks_res_psk writes, no fewer or more.
    // Each row carries the binding of its own length, so only the length
    // check refuses it.
    const size_t wrong_lens[] = {SHA256_LEN - 1, SHA256_LEN + 1};
    for (size_t i = 0; i < sizeof wrong_lens / sizeof wrong_lens[0]; i++) {
        uint8_t hash[SHA256_LEN];
        uint8_t binding[SHA256_LEN];
        cfg = base_cfg();
        webpki_ticket_config_hash(0, &cfg, hash);
        webpki_ticket_binding(0, ticket_psk, wrong_lens[i], hash, binding);
        present(&cfg, ticket_psk, binding);
        presented.ticket.psk_len = wrong_lens[i];
        CHECK(refused(&cfg));
    }
    // The identity is 1 to CH_TICKET_ID_MAX bytes.
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    memcpy(presented.identity, ticket_id, CH_TICKET_ID_MAX);
    presented.ticket.identity_len = CH_TICKET_ID_MAX;
    CHECK(resumes(&cfg, ticket_psk));
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    presented.ticket.identity_len = CH_TICKET_ID_MAX + 1;
    CHECK(refused(&cfg));
    presented.ticket.identity_len = 0;
    CHECK(refused(&cfg));
    // An external PSK, so no ticket and no hostname, and an external PSK
    // beside the ticket.
    cfg = base_cfg();
    cfg.psk = ticket_psk;
    cfg.psk_len = SHA256_LEN;
    cfg.psk_id = ticket_id;
    cfg.psk_id_len = 8;
    CHECK(refused(&cfg));
    present(&cfg, ticket_psk, known_binding);
    CHECK(refused(&cfg));
    // A ticket of lifetime 0, which RFC 9846 §4.7.1 says to discard.
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    presented.ticket.lifetime_s = 0;
    CHECK(refused(&cfg));
}

// The ticket's age against its lifetime, judged with the shape rows above
// before a byte leaves (handshake_post.h): each pair is the last age
// offered and the first refused.
static void test_ticket_age(void) {
    // An hour's lifetime.
    ch_cfg cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    presented.ticket.lifetime_s = 3600;
    cfg.ticket_age_ms = 3600000U;
    CHECK(resumes(&cfg, ticket_psk));
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    presented.ticket.lifetime_s = 3600;
    cfg.ticket_age_ms = 3600001U;
    CHECK(refused(&cfg));
    // A lifetime of 7 days, CH_TICKET_LIFETIME_MAX seconds.
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    cfg.ticket_age_ms = (uint64_t)CH_TICKET_LIFETIME_MAX * 1000U;
    CHECK(resumes(&cfg, ticket_psk));
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    cfg.ticket_age_ms = (uint64_t)CH_TICKET_LIFETIME_MAX * 1000U + 1U;
    CHECK(refused(&cfg));
}

static void test_ticket_names_its_config(void) {
    ch_cfg cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    cfg.hostname = other_host;
    cfg.hostname_len = sizeof other_host;
    CHECK(refused(&cfg));
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    cfg.hostname = host_capitals;
    CHECK(resumes(&cfg, ticket_psk));
    // Other anchors: one more, or one whose key differs.
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    cfg.anchor_count = 3;
    CHECK(refused(&cfg));
    cfg.anchor_count = 2;
    anchors[1].spki = other_spki;
    anchors[1].spki_len = sizeof other_spki;
    CHECK(refused(&cfg));
    // An anchor that carries its certificate: a ticket bound under the
    // anchor alone is refused, and one bound under the certificate too
    // resumes, so a certificate that would refuse the chain cannot resume
    // a session the anchor alone judged (docs/decisions.md 263).
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    anchors[1].certificate = anchor_der;
    anchors[1].certificate_len = sizeof anchor_der;
    CHECK(refused(&cfg));
    uint8_t hash[SHA256_LEN];
    uint8_t bound[SHA256_LEN];
    webpki_ticket_config_hash(0, &cfg, hash);
    webpki_ticket_binding(0, ticket_psk, SHA256_LEN, hash, bound);
    present(&cfg, ticket_psk, bound);
    CHECK(resumes(&cfg, ticket_psk));
    // An anchor that holds CH_ANCHOR_RFC5280: a ticket bound under the web
    // profile is refused, and one bound under the flag resumes
    // (docs/decisions.md 296).
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    anchors[1].flags = CH_ANCHOR_RFC5280;
    CHECK(refused(&cfg));
    webpki_ticket_config_hash(0, &cfg, hash);
    webpki_ticket_binding(0, ticket_psk, SHA256_LEN, hash, bound);
    present(&cfg, ticket_psk, bound);
    CHECK(resumes(&cfg, ticket_psk));
    // Another SPKI pin set: a ticket bound under no pins is refused under
    // one, so a pin change cannot resume a session the old pins judged.
    static const uint8_t pin[1][SHA256_LEN] = {{0x70}};
    cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    cfg.spki_pins = (const uint8_t *)pin;
    cfg.spki_pin_count = 1;
    CHECK(refused(&cfg));
    // The binding of another ticket, and a binding one bit off.
    cfg = base_cfg();
    uint8_t other_psk[SHA256_LEN];
    memcpy(other_psk, ticket_psk, SHA256_LEN);
    other_psk[0] ^= 1;
    present(&cfg, other_psk, known_binding);
    CHECK(refused(&cfg));
    uint8_t flipped[SHA256_LEN];
    memcpy(flipped, known_binding, SHA256_LEN);
    flipped[SHA256_LEN - 1] ^= 1;
    present(&cfg, ticket_psk, flipped);
    CHECK(refused(&cfg));
}

// The extension order the resuming hello keeps: signature_algorithms, and
// server_certificate_type when it is sent, before pre_shared_key, which
// is last, because the binder covers every byte before the binders list
// (RFC 9846 §4.3.11, rfc9846.txt:2564-2565).
static int certificate_path_then_ticket(const uint8_t *hello, size_t n, int cert_types) {
    int count = 0;
    int sigalgs = hello_ext_index(hello, n, EXT_SIGNATURE_ALGORITHMS, NULL);
    int types = hello_ext_index(hello, n, EXT_SERVER_CERTIFICATE_TYPE, NULL);
    int psk = hello_ext_index(hello, n, EXT_PRE_SHARED_KEY, &count);
    uint16_t schemes[8] = {0};
    return hello_sigalgs(hello, n, schemes, 8) == 5 && schemes[0] == SIGALG_RSA_PSS_RSAE_SHA256 &&
           schemes[4] == SIGALG_RSA_PKCS1_SHA384 && sigalgs >= 0 && sigalgs < psk &&
           (cert_types ? types > sigalgs && types < psk : types < 0) && psk == count - 1;
}

static void test_resumed_handshake(void) {
    ch_cfg cfg = base_cfg();
    present(&cfg, ticket_psk, known_binding);
    CHECK(resumes(&cfg, ticket_psk));
    // The resumed hello names the host and offers the ticket, and offers
    // the certificate path beside it, the five signature schemes ahead of
    // pre_shared_key, so a server that declines the ticket can still
    // authenticate (docs/decisions.md 55).
    CHECK(hello_first_ext(mock.hello, mock.hello_len) >= 0);
    size_t len = 0;
    const uint8_t *sni = hello_ext(mock.hello, mock.hello_len, EXT_SERVER_NAME, &len);
    CHECK(sni != NULL && len == 5 + sizeof host && memcmp(sni + 5, host, sizeof host) == 0);
    const uint8_t *offer = hello_ext(mock.hello, mock.hello_len, EXT_PRE_SHARED_KEY, &len);
    CHECK(offer != NULL && len > 12 && offer[2] == 0 && offer[3] == 8 &&
          memcmp(offer + 4, ticket_id, 8) == 0);
    CHECK(certificate_path_then_ticket(mock.hello, mock.hello_len, 0));
    CHECK(session_tls()->psk_selected == 1 && mock.binders_ok == 1);

    // The session's ticket arrives bound to the same hostname and anchors.
    push_ticket(&mock);
    uint8_t got[8];
    CHECK(test_read(tls_public(session_tls()), got, sizeof got) == 2 && memcmp(got, "ok", 2) == 0);
    CHECK(received.count == 1 && received.identity_len == 8 &&
          memcmp(received.identity, "ticket-2", 8) == 0);
    uint8_t hash[SHA256_LEN];
    uint8_t binding[SHA256_LEN];
    webpki_ticket_config_hash(0, &cfg, hash);
    webpki_ticket_binding(0, received.psk, received.psk_len, hash, binding);
    CHECK(memcmp(binding, received.binding, SHA256_LEN) == 0);

    // It resumes the next session under the same name, and no other.
    uint8_t next_psk[SHA256_LEN];
    uint8_t next_binding[SHA256_LEN];
    memcpy(next_psk, received.psk, SHA256_LEN);
    memcpy(next_binding, received.binding, SHA256_LEN);
    cfg = base_cfg();
    present(&cfg, next_psk, next_binding);
    CHECK(resumes(&cfg, next_psk));
    cfg = base_cfg();
    present(&cfg, next_psk, next_binding);
    cfg.hostname = other_host;
    cfg.hostname_len = sizeof other_host;
    CHECK(refused(&cfg));
}

#endif
