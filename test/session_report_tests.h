// session_report.h's read calls: each one answers its own field of ch_tls and no other. The
// test writes a different value into every field a call reads, so a call that read a
// neighbour's field answers that neighbour's value. Included by test/unit_test.c, the webpki
// session test, the server flight test and the QUIC driver test, so every arm of the header
// runs under a build that declares it. Each includer defines CHECK.
#ifndef CH_TEST_SESSION_REPORT_TESTS_H
#define CH_TEST_SESSION_REPORT_TESTS_H

#include <string.h>

#include "session_convert.h"
#include "session_report.h"

#ifdef CH_TRUST_WEBPKI
// ch_peer_certificate answers only for a session that wrote its buffer: one
// that is connected, read an X.509 chain and selected no PSK. The buffer
// here is written by hand, one certificate of two bytes (peer_chain.h),
// so each refusal is the session's and not the buffer's.
static void test_peer_certificate_report(void) {
    static ch_tls_priv t;
    static uint8_t buffer[] = {1, 0, 0, 2, 0x30, 0x00};
    const uint8_t *cert = NULL;
    size_t der_len = 0;
    memset(&t, 0, sizeof t);
    t.cfg.peer_chain = buffer;
    t.cfg.peer_chain_cap = sizeof buffer;
    t.state = CH_ST_CONNECTED;
    t.server_cert_type = CH_CERT_TYPE_X509;
    CHECK(ch_peer_certificate(tls_public(&t), 0, &cert, &der_len) == CH_OK);
    CHECK(cert == buffer + 4 && der_len == 2);
    CHECK(ch_peer_certificate(tls_public(&t), 1, &cert, &der_len) == CH_EINVAL);
    CHECK(ch_peer_certificate(tls_public(&t), 0, NULL, &der_len) == CH_EINVAL);
    CHECK(ch_peer_certificate(tls_public(&t), 0, &cert, NULL) == CH_EINVAL);
    for (uint8_t state = 0; state < UINT8_MAX; state++) {
        t.state = state;
        CHECK(state == CH_ST_CONNECTED ||
              ch_peer_certificate(tls_public(&t), 0, &cert, &der_len) == CH_EINVAL);
    }
    t.state = CH_ST_CONNECTED;
    t.psk_selected = 1;
    CHECK(ch_peer_certificate(tls_public(&t), 0, &cert, &der_len) == CH_EINVAL);
    t.psk_selected = 0;
    t.server_cert_type = CH_CERT_TYPE_RAW_PUBLIC_KEY;
    CHECK(ch_peer_certificate(tls_public(&t), 0, &cert, &der_len) == CH_EINVAL);
    t.server_cert_type = CH_CERT_TYPE_X509;
    t.cfg.peer_chain = NULL;
    t.cfg.peer_chain_cap = 0;
    CHECK(ch_peer_certificate(tls_public(&t), 0, &cert, &der_len) == CH_EINVAL);
}
#endif

static void test_session_report(void) {
    static ch_tls_priv t;
    memset(&t, 0, sizeof t);
    t.state = CH_ST_CONNECTED;
    t.group = CH_GROUP_X25519MLKEM768;
    t.psk_selected = 1;
    t.pin_slot = 2;
    t.epoch = 101;
    t.epoch_seen = 102;
    t.epoch_status = CH_EPOCH_AHEAD;
    t.epoch_store_failed = 1;
    CHECK(ch_state(tls_public(&t)) == CH_ST_CONNECTED);
    CHECK(ch_group(tls_public(&t)) == CH_GROUP_X25519MLKEM768);
    CHECK(ch_psk_selected(tls_public(&t)) == 1);
    CHECK(ch_pin_slot(tls_public(&t)) == 2);
    CHECK(ch_epoch(tls_public(&t)) == 101);
    CHECK(ch_epoch_seen(tls_public(&t)) == 102);
    CHECK(ch_epoch_status(tls_public(&t)) == CH_EPOCH_AHEAD);
    CHECK(ch_epoch_store_failed(tls_public(&t)) == 1);
#ifdef CH_SUITE_AES_GCM
    t.suite = CH_TLS_AES_256_GCM_SHA384;
    CHECK(ch_suite(tls_public(&t)) == CH_TLS_AES_256_GCM_SHA384);
#else
    CHECK(ch_suite(tls_public(&t)) == CH_TLS_CHACHA20_POLY1305_SHA256);
#endif
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)
    t.alpn_selected = 3;
    CHECK(ch_alpn_selected(tls_public(&t)) == 3);
#endif
#ifdef CH_TRUST_WEBPKI
    t.server_cert_type = CH_CERT_TYPE_RAW_PUBLIC_KEY;
    t.peer_scheme = CH_SCHEME_ECDSA_SECP384R1_SHA384;
    CHECK(ch_server_cert_type(tls_public(&t)) == CH_CERT_TYPE_RAW_PUBLIC_KEY);
    CHECK(ch_peer_scheme(tls_public(&t)) == CH_SCHEME_ECDSA_SECP384R1_SHA384);
    test_peer_certificate_report();
#endif
#ifdef CH_ROLE_SERVER
    t.sni_len = 17;
    CHECK(ch_sni_len(tls_public(&t)) == 17);
#endif
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    t.read_closed = 1;
    t.peer_limit = 1000;
    CHECK(ch_read_closed(tls_public(&t)) == 1);
    CHECK(ch_peer_limit(tls_public(&t)) == 1000);
#endif
}

#endif
