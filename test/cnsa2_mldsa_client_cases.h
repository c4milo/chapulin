// The client half of mutual TLS in the TRUST=raw-mldsa and TRUST=ca-mldsa
// builds of test/cnsa2_test.c (docs/decisions.md 257): the rule of the
// client_mldsa87 slot, whole handshakes where the mock asks for a
// certificate and verifies the client's ML-DSA-87 CertificateVerify, the
// answer to a request that names no scheme of the slot, a key the signer
// refuses, the buffer the CertificateVerify takes, and the content it signs.
// Include it after test/cnsa2_mldsa_cases.h. Not a standalone translation
// unit.
#ifndef CH_CNSA2_MLDSA_CLIENT_CASES_H
#define CH_CNSA2_MLDSA_CLIENT_CASES_H

#include "handshake_client_auth.h"
#include "mldsa_signer.h"

// The client's key, which the library's key generation expands from a
// fixed seed, and its leaf under the root, whose one purpose is
// clientAuth.
static uint8_t client_sk[MLDSA87_SK_LEN];
static uint8_t client_pk[MLDSA87_PK_LEN];
static uint8_t client_leaf[CH_X509_MAX + 64];
static ch_cert client_chain[1];

static void client_identity_ready(void) {
    uint8_t seed[MLDSA87_SEED_LEN] = {5};
    CHECK(mldsa87_keygen(client_sk, client_pk, seed) == 1);
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    size_t n =
        mldsa_cert_build(client_leaf, client_pk, "device-07", &root_key, "fleet-root", &shape);
    CHECK(n > 0 && n <= CH_X509_MAX);
    client_chain[0] = (ch_cert){client_leaf, n};
}

#ifdef CH_TRANSPORT_TCP_NONBLOCKING
// A tcp-nonblocking client writes the records before its last one through
// on_record_out, and the mock reads them as it reads ch_tcp_out's.
static int client_sink(void *io, const uint8_t *p, size_t n) {
    return mock_send(io, p, n) == (int)n ? 0 : -1;
}
#endif

// A pinned config whose client_mldsa87 slot holds the client's leaf and
// keys, with the mock set to verify under the client's key.
static ch_cfg presenting_cfg(mock_server *s) {
    ch_cfg cfg = pinned_cfg(s);
    cfg.client_mldsa87 =
        (ch_identity){client_chain, 1, client_sk, sizeof client_sk, client_pk, sizeof client_pk};
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
    cfg.on_record_out = client_sink;
#endif
    s->m.client_pk = client_pk;
    return cfg;
}

// The slot is empty or whole: a chain, a 4896-byte secret key and a
// 2592-byte public key. One byte fewer or more in either length is
// refused before a byte is sent, and so is a chain of no entry or of an
// empty certificate. A tcp-nonblocking client needs on_record_out beside
// a whole slot, and refuses it beside an empty one.
static void test_mldsa_client_cfg(void) {
    mock_server s;
    ch_cfg cfg = presenting_cfg(&s);
    CHECK(sends_client_hello(&cfg));
    static const size_t sk_lens[] = {MLDSA87_SK_LEN - 1, MLDSA87_SK_LEN + 1};
    static const size_t pk_lens[] = {MLDSA87_PK_LEN - 1, MLDSA87_PK_LEN + 1};
    for (size_t i = 0; i < 2; i++) {
        cfg = presenting_cfg(&s);
        cfg.client_mldsa87.priv_len = sk_lens[i];
        CHECK(refused(&cfg));
        cfg = presenting_cfg(&s);
        cfg.client_mldsa87.pub_len = pk_lens[i];
        CHECK(refused(&cfg));
    }
    cfg = presenting_cfg(&s);
    cfg.client_mldsa87.chain_count = 0;
    CHECK(refused(&cfg));
    static const ch_cert empty_chain[1] = {
        {client_leaf, 0}
    };
    cfg = presenting_cfg(&s);
    cfg.client_mldsa87.chain = empty_chain;
    CHECK(refused(&cfg));
    cfg = presenting_cfg(&s);
    cfg.client_mldsa87.priv = NULL;
    CHECK(refused(&cfg));
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
    cfg = presenting_cfg(&s);
    cfg.on_record_out = NULL;
    CHECK(refused(&cfg));
    cfg = pinned_cfg(&s);
    cfg.on_record_out = client_sink;
    CHECK(refused(&cfg));
#endif
}

// A request that lists mldsa87, alone or after a scheme the client lacks,
// gets the leaf and a CertificateVerify under mldsa87 that verifies under
// the client's key. The handshake then ends as one with no request does.
static void test_mldsa_client_presents(void) {
    static const uint16_t alone[] = {SIGALG_MLDSA87};
    static const uint16_t after[] = {0x0905, SIGALG_ECDSA_P256_SHA256, SIGALG_MLDSA87};
    static const struct {
        const uint16_t *schemes;
        size_t count;
    } requests[] = {
        {alone, 1},
        {after, 3},
    };
    for (size_t i = 0; i < 2; i++) {
        mock_server s;
        ch_cfg cfg = presenting_cfg(&s);
        s.m.cr_schemes = requests[i].schemes;
        s.m.cr_count = requests[i].count;
        ch_tls_priv *t = NULL;
        CHECK(pinned_handshake(&s, &cfg, &t) == CH_OK);
        CHECK(s.m.client_entries == 1);
        CHECK(s.m.client_cv_scheme == SIGALG_MLDSA87 && s.m.client_cv_ok);
        test_close(tls_public(t));
    }
}

// A request that names no scheme of the slot, or a client whose slot is
// empty, gets an empty Certificate and no CertificateVerify (RFC 9846
// §4.5.1), and the handshake completes.
static void test_mldsa_client_empty(void) {
    static const uint16_t others[] = {SIGALG_ECDSA_P256_SHA256, SIGALG_RSA_PSS_RSAE_SHA256, 0x0905};
    static const uint16_t mldsa[] = {SIGALG_MLDSA87};
    for (int empty_slot = 0; empty_slot < 2; empty_slot++) {
        mock_server s;
        ch_cfg cfg = empty_slot ? pinned_cfg(&s) : presenting_cfg(&s);
        s.m.cr_schemes = empty_slot ? mldsa : others;
        s.m.cr_count = empty_slot ? 1 : 3;
        s.m.client_entries = MOCK_CLIENT_ENTRIES_MAX;
        ch_tls_priv *t = NULL;
        CHECK(pinned_handshake(&s, &cfg, &t) == CH_OK);
        CHECK(s.m.client_entries == 0 && s.m.client_cv_scheme == 0);
        test_close(tls_public(t));
    }
}

// A secret key whose s1 holds a coefficient outside [-2, 2] passes the
// slot rule, since the signer judges the key, and mldsa87_sign refuses
// it at the flight: the handshake fails with CH_EAUTH and
// internal_error, and the mock reads no CertificateVerify.
static void test_mldsa_client_bad_key(void) {
    static uint8_t bad_sk[MLDSA87_SK_LEN];
    memcpy(bad_sk, client_sk, sizeof bad_sk);
    // rho, K and tr take the first 128 bytes; s1's first 3-bit field, 7,
    // decodes to 2 - 7 = -5 (FIPS 204 Algorithm 17).
    bad_sk[128] = 0xff;
    mock_server s;
    ch_cfg cfg = presenting_cfg(&s);
    cfg.client_mldsa87.priv = bad_sk;
    static const uint16_t mldsa[] = {SIGALG_MLDSA87};
    s.m.cr_schemes = mldsa;
    s.m.cr_count = 1;
    ch_tls_priv *t = NULL;
    CHECK(pinned_handshake(&s, &cfg, &t) == CH_EAUTH);
    CHECK(ch_alert_sent(tls_public(t)) == ALERT_INTERNAL_ERROR);
    CHECK(s.m.client_cv_scheme == 0 && !s.m.client_finished_ok);
}

// hca_write_certificate_verify takes a buffer of 8 bytes and the 4627-byte
// signature, and refuses one byte less with CH_ECAP: it writes zero to
// each byte of that buffer and to no byte after it. The signature covers
// hsa_client_signed_content's bytes: 64 spaces, the client's context
// string with its NUL, and the hash.
static void test_mldsa_client_certificate_verify(void) {
    mock_server s;
    ch_cfg cfg = presenting_cfg(&s);
    uint8_t hash[MOCK_HASH_LEN];
    for (size_t i = 0; i < sizeof hash; i++) {
        hash[i] = (uint8_t)(i * 3 + 2);
    }
    static uint8_t out[HCA_CERTIFICATE_VERIFY_MAX];
    CHECK(HCA_CERTIFICATE_VERIFY_MAX >= 8 + MLDSA87_SIG_LEN);
    size_t out_len = 1;
    uint8_t alert = 0;
    memset(out, 0xa5, sizeof out);
    const size_t short_cap = 8 + MLDSA87_SIG_LEN - 1;
    CHECK(hca_write_certificate_verify(&cfg, SIGALG_MLDSA87, hash, sizeof hash, out, short_cap,
                                       &out_len, &alert) == CH_ECAP);
    CHECK(out_len == 0 && alert == ALERT_INTERNAL_ERROR);
    size_t nonzero = 0;
    for (size_t i = 0; i < short_cap; i++) {
        nonzero += out[i] != 0;
    }
    CHECK(nonzero == 0 && out[short_cap] == 0xa5);
    CHECK(hca_write_certificate_verify(&cfg, SIGALG_MLDSA87, hash, sizeof hash, out,
                                       8 + MLDSA87_SIG_LEN, &out_len, &alert) == CH_OK);
    CHECK(out_len == 8 + MLDSA87_SIG_LEN && out[0] == HS_CERTIFICATE_VERIFY);
    CHECK(out[4] == 0x09 && out[5] == 0x06);
    uint8_t content[HSA_SIGNED_CONTENT_MAX];
    size_t n = hsa_client_signed_content(hash, sizeof hash, content);
    static const char context[] = "TLS 1.3, client CertificateVerify";
    CHECK(n == 64 + sizeof context + sizeof hash && content[0] == ' ' && content[63] == ' ');
    CHECK(memcmp(content + 64, context, sizeof context) == 0);
    CHECK(memcmp(content + 64 + sizeof context, hash, sizeof hash) == 0);
    CHECK(mldsa87_verify(client_pk, sizeof client_pk, content, n, NULL, 0, out + 8,
                         MLDSA87_SIG_LEN) == 1);
}

static void test_cnsa2_mldsa_client(void) {
    fixture_keys();
    client_identity_ready();
    list_flat(&served, 0);
    test_mldsa_client_cfg();
    test_mldsa_client_presents();
    test_mldsa_client_empty();
    test_mldsa_client_bad_key();
    test_mldsa_client_certificate_verify();
}

#endif
