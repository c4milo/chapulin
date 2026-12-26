// A client that reads the certificates its session verified
// (session_report.h, ch_peer_certificate; docs/decisions.md 259), over
// whole handshakes with this tree's server and the r2 chain.
// test/webpki_loop_test.c includes this file, and
// test/webpki_chain_path.h holds the cases of the copy alone.
#ifndef CH_TEST_WEBPKI_LOOP_PEER_CHAIN_H
#define CH_TEST_WEBPKI_LOOP_PEER_CHAIN_H

#include "session_report.h"

// The caller's buffer: as long as the client's handshake buffer, which is
// the least webpki_cfg.h takes.
static uint8_t chain_buffer[sizeof cli_buf];

// The certificate at index, as the client's session reports it.
static int peer_certificate(size_t index, const uint8_t **der, size_t *der_len) {
    return ch_peer_certificate(ch_tcp_tls(tcp_public(&client)), index, der, der_len);
}

// The client's configuration under the P-384 root, with the buffer.
static void chain_client(ch_cfg *ccfg, int present) {
    client_config(ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", present);
    ccfg->peer_chain = chain_buffer;
    ccfg->peer_chain_cap = sizeof chain_buffer;
}

// The buffer's first certificates are the server's own chain, byte for
// byte, and the path ends where the walk stopped.
static void check_reported_chain(const ch_identity *identity, size_t path_entries) {
    const uint8_t *der = NULL;
    size_t der_len = 0;
    CHECK(path_entries <= identity->chain_count);
    for (size_t i = 0; i < path_entries; i++) {
        CHECK(peer_certificate(i, &der, &der_len) == CH_OK);
        CHECK(der_len == identity->chain[i].len &&
              memcmp(der, identity->chain[i].der, der_len) == 0);
        CHECK(der > chain_buffer && der + der_len <= chain_buffer + sizeof chain_buffer);
    }
    der = NULL;
    CHECK(peer_certificate(path_entries, &der, &der_len) == CH_EINVAL && der == NULL);
}

static void check_peer_chain(void) {
    ch_cfg scfg;
    ch_cfg ccfg;
    const uint8_t *der = NULL;
    size_t der_len = 0;
    // A full handshake: the walk read the r2 leaf and its issuer.
    server_config(&scfg, ticket_key);
    chain_client(&ccfg, 0);
    memset(chain_buffer, 0xaa, sizeof chain_buffer);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 0);
    check_reported_chain(&scfg.srv.ecdsa_p256, 2);
    // The r2 leaf's key is P-256, so the server signed under that scheme,
    // and the server asked for no client certificate (docs/decisions.md 282).
    CHECK(ch_peer_scheme(ch_tcp_tls(tcp_public(&client))) == CH_SCHEME_ECDSA_SECP256R1_SHA256);
    CHECK(ch_peer_scheme(ch_tcp_tls(tcp_public(&server))) == 0);
    CHECK(peer_certificate(0, NULL, &der_len) == CH_EINVAL);
    CHECK(peer_certificate(0, &der, NULL) == CH_EINVAL);

    // A resumed session read no certificate. The buffer still holds the
    // bytes of the handshake before it, and the session reports none.
    chain_client(&ccfg, 1);
    CHECK(run(&ccfg, &scfg));
    CHECK(client.t.psk_selected == 1 && chain_buffer[0] == 2);
    CHECK(peer_certificate(0, &der, &der_len) == CH_EINVAL);
    CHECK(ch_peer_scheme(ch_tcp_tls(tcp_public(&client))) == 0);

    // A session that is not connected reports none: a new one, whose buffer
    // holds an earlier path, and one that refused the server's name, which
    // copied nothing.
    chain_client(&ccfg, 0);
    CHECK(ch_tcp_init(tcp_public(&client), &ccfg) == CH_OK);
    CHECK(peer_certificate(0, &der, &der_len) == CH_EINVAL);
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "other.example.test", 0);
    ccfg.peer_chain = chain_buffer;
    ccfg.peer_chain_cap = sizeof chain_buffer;
    memset(chain_buffer, 0xaa, sizeof chain_buffer);
    CHECK(!run(&ccfg, &scfg));
    CHECK(chain_buffer[0] == 0xaa);
    CHECK(peer_certificate(0, &der, &der_len) == CH_EINVAL);
    CHECK(ch_peer_scheme(ch_tcp_tls(tcp_public(&client))) == 0);

    // A client that gave no buffer connects and reports none.
    client_config(&ccfg, webpki_corpus_anchors_root_p384, "s3.example.test", 0);
    CHECK(run(&ccfg, &scfg));
    CHECK(peer_certificate(0, &der, &der_len) == CH_EINVAL);

    // Under pins alone the session read the leaf alone, so it has that one.
    CHECK(r2_pin(0));
    pins_alone_config(&ccfg, 0);
    ccfg.peer_chain = chain_buffer;
    ccfg.peer_chain_cap = sizeof chain_buffer;
    CHECK(run(&ccfg, &scfg));
    check_reported_chain(&scfg.srv.ecdsa_p256, 1);

    // The buffer's rule: at least buf_len bytes, and a pointer with its length.
    chain_client(&ccfg, 0);
    ccfg.peer_chain_cap = sizeof cli_buf - 1;
    CHECK(ch_tcp_init(tcp_public(&client), &ccfg) == CH_EINVAL);
    ccfg.peer_chain = NULL;
    CHECK(ch_tcp_init(tcp_public(&client), &ccfg) == CH_EINVAL);
    ccfg.peer_chain = chain_buffer;
    ccfg.peer_chain_cap = 0;
    CHECK(ch_tcp_init(tcp_public(&client), &ccfg) == CH_EINVAL);
    // A server reads no certificate, so its configuration takes no buffer.
    scfg.peer_chain = chain_buffer;
    scfg.peer_chain_cap = sizeof chain_buffer;
    CHECK(ch_srv_tcp_init(tcp_public(&server), &scfg) == CH_EINVAL);
}

#endif
