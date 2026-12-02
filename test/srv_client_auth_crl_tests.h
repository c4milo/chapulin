// A server that checks its client's chain against CRLs (docs/decisions.md
// 262), over test/srv_client_auth_test.c's scripted client, which presents
// the r2 chain: leaf_r2, issued by int_r2_p256, issued by root_p384. The
// CRLs are test/webpki_crl_vectors.h's, and their dates are set from the
// r2 row's instant, the server's clock in each case. Included by that file
// alone, after its refused().
#ifndef CH_TEST_SRV_CLIENT_AUTH_CRL_TESTS_H
#define CH_TEST_SRV_CLIENT_AUTH_CRL_TESTS_H

#include "webpki_crl_vectors.h"

// The CRL of the vectors named name.
static ch_crl crl_row(const char *name) {
    for (size_t i = 0; i < sizeof webpki_crl_rows / sizeof webpki_crl_rows[0]; i++) {
        if (strcmp(webpki_crl_rows[i].name, name) == 0) {
            return (ch_crl){webpki_crl_rows[i].der, webpki_crl_rows[i].len};
        }
    }
    (void)fprintf(stderr, "no CRL row %s\n", name);
    abort();
}

static ch_crl script_crls[2];

// The presenting client against a server holding the CRLs named, the
// second NULL for one, under scope.
static script with_crls(const char *first, const char *second, uint8_t scope) {
    script s = presenting();
    script_crls[0] = crl_row(first);
    if (second != NULL) {
        script_crls[1] = crl_row(second);
    }
    s.crls = script_crls;
    s.crl_count = second != NULL ? 2 : 1;
    s.crl_scope = scope;
    return s;
}

// The verdicts of the check: a chain the CRLs cover and do not list, a
// leaf and an intermediate one lists, and a path one certificate of which
// no CRL covers.
static void test_crl_verdicts(void) {
    script s = with_crls("int_none", "root_none", CH_CRL_SCOPE_CHAIN);
    CHECK(run_case(&s, CH_CLIENT_AUTH_REQUIRED) == CH_OK && server.state == CH_ST_CONNECTED);
    ch_client_auth_info who;
    CHECK(ch_client_auth(tls_public(&server), &who) == CH_OK);
    s = with_crls("int_revokes_leaf", "root_none", CH_CRL_SCOPE_CHAIN);
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_CERTIFICATE_REVOKED);
    s = with_crls("int_none", "root_revokes_int", CH_CRL_SCOPE_CHAIN);
    REFUSED(&s, CH_CLIENT_AUTH_OPTIONAL, CH_EAUTH, ALERT_CERTIFICATE_REVOKED);
    s = with_crls("int_none", NULL, CH_CRL_SCOPE_CHAIN);
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_CERTIFICATE_UNKNOWN);
    s = with_crls("int_none", NULL, CH_CRL_SCOPE_LEAF);
    CHECK(run_case(&s, CH_CLIENT_AUTH_REQUIRED) == CH_OK && server.state == CH_ST_CONNECTED);
    // The intermediate's CRL out of date at the server's clock.
    s = with_crls("int_expired", "root_none", CH_CRL_SCOPE_CHAIN);
    REFUSED(&s, CH_CLIENT_AUTH_REQUIRED, CH_EAUTH, ALERT_CERTIFICATE_UNKNOWN);
    // A client with no certificate meets no CRL: a server that does not
    // require one connects it.
    s = with_crls("int_revokes_leaf", "root_none", CH_CRL_SCOPE_CHAIN);
    s.list_len = 0;
    s.send_verify = 0;
    CHECK(run_case(&s, CH_CLIENT_AUTH_OPTIONAL) == CH_OK && server.state == CH_ST_CONNECTED);
}

// The CRL configurations every init call refuses, each one field away from
// one it takes.
static void test_crl_configurations(void) {
    static ch_tls_priv refused_session;
    ch_cfg cfg;
    ch_crl crls[2] = {crl_row("int_none"), crl_row("root_none")};
    server_config(&cfg, CH_CLIENT_AUTH_OPTIONAL, 0);
    cfg.recv = read_to_server;
    cfg.srv.client_crls = crls;
    cfg.srv.client_crl_count = 2;
    cfg.srv.client_crl_scope = CH_CRL_SCOPE_CHAIN;
    memset(&to_server, 0, sizeof to_server);
#define REFUSES(change)                                                                            \
    do {                                                                                           \
        ch_cfg changed = cfg;                                                                      \
        change;                                                                                    \
        CHECK(ch_srv_accept(tls_public(&refused_session), &changed) == CH_EINVAL);                 \
    } while (0)
    REFUSES(changed.srv.client_crl_scope = CH_CRL_SCOPE_NONE);
    REFUSES(changed.srv.client_crl_scope = 3);
    REFUSES(changed.srv.client_crl_count = 0);
    REFUSES(changed.srv.client_crls = NULL);
    REFUSES(crls[1] = crl_row("int_delta"));
    crls[1] = crl_row("root_none");
    REFUSES((crls[0] = (ch_crl){NULL, 0}));
    crls[0] = crl_row("int_none");
    // A server that asks for nothing holds no CRL.
    REFUSES(changed.srv.client_auth = CH_CLIENT_AUTH_NONE; changed.srv.client_anchors = NULL;
            changed.srv.client_anchor_count = 0; changed.peer_chain = NULL;
            changed.peer_chain_cap = 0);
#undef REFUSES
    CHECK(ch_srv_accept(tls_public(&refused_session), &cfg) != CH_EINVAL);
}

#endif
