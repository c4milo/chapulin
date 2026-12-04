// A server whose caller chooses the protocol from the client's ALPN list
// (srv_cfg.h, choose_alpn; docs/decisions.md 258), against this tree's
// TRUST=webpki client, which offers two protocols. Whole handshakes, so
// each case reads what the client was told: the index in its own list of
// the name the EncryptedExtensions carried. test/webpki_loop_test.c
// includes this file, and test/srv_alpn_tests.h holds the cases of one
// call.
#ifndef CH_TEST_WEBPKI_LOOP_ALPN_H
#define CH_TEST_WEBPKI_LOOP_ALPN_H

#include "alert.h"
#include "session_report.h"

// The client's offer, in its own order.
static const uint8_t loop_alpn_h2[] = {'h', '2'};
static const uint8_t loop_alpn_http[] = {'h', 't', 't', 'p', '/', '1', '.', '1'};
static const uint8_t loop_alpn_h3[] = {'h', '3'};
static const ch_alpn_protocol loop_alpn_offer[2] = {
    {loop_alpn_h2,   sizeof loop_alpn_h2  },
    {loop_alpn_http, sizeof loop_alpn_http}
};
// What the server's caller may choose. The last one is not in the offer.
static const ch_alpn_protocol loop_alpn_choices[3] = {
    {loop_alpn_h2,   sizeof loop_alpn_h2  },
    {loop_alpn_http, sizeof loop_alpn_http},
    {loop_alpn_h3,   sizeof loop_alpn_h3  }
};

// What choose_alpn answers, and what it was given.
static struct {
    int calls;
    int answer;
    const ch_alpn_protocol *choice;
    uint8_t offered[16];
    size_t offered_len;
} loop_alpn;

static int loop_choose_alpn(void *io, const uint8_t *offered, size_t offered_len,
                            const ch_alpn_protocol **choice) {
    (void)io;
    loop_alpn.calls++;
    loop_alpn.offered_len = offered_len;
    if (offered_len <= sizeof loop_alpn.offered) {
        memcpy(loop_alpn.offered, offered, offered_len);
    }
    if (loop_alpn.choice != NULL) {
        *choice = loop_alpn.choice;
    }
    return loop_alpn.answer;
}

// One handshake: the client offers its two protocols, or none, and the
// server's caller answers with choice and answer. Returns what run
// returns.
static int alpn_handshake(const ch_alpn_protocol *choice, int answer, int client_offers,
                          int present) {
    ch_cfg scfg;
    ch_cfg ccfg;
    server_config(&scfg, ticket_key);
    scfg.srv.choose_alpn = loop_choose_alpn;
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    if (client_offers) {
        ccfg.alpn_protocols = loop_alpn_offer;
        ccfg.alpn_count = 2;
    }
    if (present) {
        present_kept(&ccfg);
    }
    memset(&loop_alpn, 0, sizeof loop_alpn);
    loop_alpn.choice = choice;
    loop_alpn.answer = answer;
    return run(&ccfg, &scfg);
}

// The index each end reports: the client's in its own list, and the
// server's in a list of its one choice.
static uint8_t client_alpn(void) {
    return ch_alpn_selected(ch_tcp_tls(tcp_public(&client)));
}

static uint8_t server_alpn(void) {
    return ch_alpn_selected(ch_tcp_tls(tcp_public(&server)));
}

// The server failed its handshake with alert, and the client reads it.
static void check_alpn_alert(uint8_t alert) {
    CHECK(ch_tcp_state(tcp_public(&server)) == CH_ST_FAILED);
    CHECK(ch_alert_sent(ch_tcp_tls(tcp_public(&server))) == alert);
    CHECK(!server_to_client());
    CHECK(ch_alert_received(ch_tcp_tls(tcp_public(&client))) == alert);
}

static void check_alpn_choice(void) {
    static const uint8_t offered[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    // The caller chooses the client's second protocol, and the client is
    // told so. The server's own order plays no part.
    size_t tickets = kept.count;
    CHECK(alpn_handshake(&loop_alpn_choices[1], 0, 1, 0));
    CHECK(loop_alpn.calls == 1 && loop_alpn.offered_len == sizeof offered);
    CHECK(memcmp(loop_alpn.offered, offered, sizeof offered) == 0);
    CHECK(client_alpn() == 1 && server_alpn() == 0);
    CHECK(kept.count == tickets + 1);

    // The ticket of that session seals the name the caller chose. It
    // resumes where the caller chooses that name again.
    CHECK(alpn_handshake(&loop_alpn_choices[1], 0, 1, 1));
    CHECK(loop_alpn.calls == 1 && client_alpn() == 1);
    CHECK(client.t.psk_selected == 1 && server.t.psk_selected == 1);
    // Where the caller chooses another name, the server declines the
    // ticket, and the connection completes as a full handshake.
    CHECK(alpn_handshake(&loop_alpn_choices[0], 0, 1, 1));
    CHECK(client_alpn() == 0 && server_alpn() == 0);
    CHECK(client.t.psk_selected == 0 && server.t.psk_selected == 0);

    // No protocol: the handshake completes and neither end reports one.
    CHECK(alpn_handshake(NULL, 0, 1, 0));
    CHECK(loop_alpn.calls == 1);
    CHECK(client_alpn() == CH_ALPN_NONE && server_alpn() == CH_ALPN_NONE);

    // A client that offers no protocol asks the caller nothing.
    CHECK(alpn_handshake(&loop_alpn_choices[0], 0, 0, 0));
    CHECK(loop_alpn.calls == 0);
    CHECK(client_alpn() == CH_ALPN_NONE && server_alpn() == CH_ALPN_NONE);

    // A refusal is no_application_protocol (RFC 7301 §3.2).
    CHECK(!alpn_handshake(&loop_alpn_choices[0], 1, 1, 0));
    CHECK(loop_alpn.calls == 1);
    check_alpn_alert(ALERT_NO_APPLICATION_PROTOCOL);

    // A name the client did not offer is the caller's failure.
    CHECK(!alpn_handshake(&loop_alpn_choices[2], 0, 1, 0));
    CHECK(loop_alpn.calls == 1);
    check_alpn_alert(ALERT_INTERNAL_ERROR);

    // A caller sets a choose_alpn or a list, and never both.
    ch_cfg scfg;
    server_config(&scfg, ticket_key);
    scfg.srv.choose_alpn = loop_choose_alpn;
    scfg.alpn_protocols = loop_alpn_offer;
    scfg.alpn_count = 2;
    CHECK(ch_srv_tcp_init(tcp_public(&server), &scfg) == CH_EINVAL);
}

#endif
