// What the layer gives chapulin for one connection: the ch_cfg of an
// SSL, built from its settings when its handshake starts. Contract in
// ssl_calls.h.
//
// This is where the layer refuses what chapulin cannot do
// (docs/decisions.md 256). Each refusal comes before chapulin's session
// starts, so the connection has sent no byte, and each queues an error
// that names the setting.
#include "ssl_calls.h"

#include <string.h>
#include <strings.h>

#include "cpu_statement.h"
#include "error_queue.h"
#include "host_system.h"
#include "key_security.h"
#include "ssl_settings.h"

// The records chapulin pushes: a server's first flight, through
// cfg.srv.on_record_out, and the flight of a client that presents a
// certificate, through cfg.on_record_out. The SSL's output holds a whole
// flight (ssl_object.c), so a record that does not fit is the layer's own
// failure, and chapulin then fails the handshake with internal_error.
static int queue_record(void *io, const uint8_t *p, size_t n) {
    return transport_queue(io, p, n) ? 0 : -1;
}

// What both roles set: the clock, the random source, the CPU, the
// handshake buffer, the ALPN list and the cipher suites.
static void fill_common(SSL *s, ch_cfg *cfg) {
    memset(cfg, 0, sizeof *cfg);
    cfg->io = s;
    cfg->buf = s->handshake;
    cfg->buf_len = SSL_HANDSHAKE_CAP;
    cfg->now_seconds = host_seconds;
    cfg->rand_bytes = host_random;
    cfg->cpu = cpu_statement_value();
    cfg->alpn_count = alpn_list_names(&s->alpn, s->alpn_names);
    cfg->alpn_protocols = cfg->alpn_count != 0 ? s->alpn_names : NULL;
}

// The settings neither role runs under. Returns 1 when none is set.
static int common_settings_ok(SSL *s) {
    if (s->rbio == NULL || s->wbio == NULL) {
        return failure_refuse(s, SSL_R_BIO_NOT_SET, "the SSL has no BIO: call SSL_set_fd");
    }
    if (s->ctx->role != SSL_ROLE_UNSET && s->role != s->ctx->role) {
        return failure_refuse(s, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
                              "the context's method runs the other role");
    }
    if (!settings_tls13_allowed(s->options, s->min_version, s->max_version)) {
        return failure_refuse(s, SSL_R_NO_PROTOCOLS_AVAILABLE,
                              "TLS 1.3 is the one version, and the settings leave it out");
    }
    return 1;
}

// The one name a client sends and verifies: SSL_set1_host's, or else
// SSL_set_tlsext_host_name's. Returns NULL after a refusal.
static const char *client_name(SSL *s) {
    int has_verify_name = s->verify_name[0] != '\0';
    int has_server_name = s->server_name[0] != '\0';
    if (has_verify_name && has_server_name && strcasecmp(s->verify_name, s->server_name) != 0) {
        (void)failure_refuse(s, SSL_R_INVALID_CONFIG,
                             "SSL_set1_host and SSL_set_tlsext_host_name name two hosts: "
                             "chapulin sends the name it verifies");
        return NULL;
    }
    if (!has_verify_name && !has_server_name) {
        s->verify_result = X509_V_ERR_INVALID_CALL;
        (void)failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED,
                             "no host name to verify: call SSL_set1_host");
        return NULL;
    }
    return has_verify_name ? s->verify_name : s->server_name;
}

// The roots of store that end a path: each one under
// X509_V_FLAG_PARTIAL_CHAIN, and without it the ones OpenSSL calls
// self-signed (docs/decisions.md 263). A client's roots hold
// CH_ANCHOR_RFC5280, as OpenSSL holds a server's chain to RFC 5280's rules
// under every root, and a server's roots for its clients hold no bit
// (docs/decisions.md 296). *count becomes 0 for a NULL store.
static const ch_trust_anchor *store_anchors(const X509_STORE *store, int client, size_t *count) {
    if (store == NULL) {
        *count = 0;
        return NULL;
    }
    const trust_roots *roots = &store->roots;
    if ((store->flags & X509_V_FLAG_PARTIAL_CHAIN) != 0) {
        *count = roots->count;
        return client ? roots->anchors_rfc5280 : roots->anchors;
    }
    *count = roots->self_signed_count;
    return client ? roots->self_signed_rfc5280 : roots->self_signed;
}

// Refuses s for a store with no root that ends a path. A store whose
// roots OpenSSL does not call self-signed gets its own text. Returns 0.
static int refuse_no_root(SSL *s, const char *role_text) {
    s->verify_result = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    if (s->store != NULL && s->store->roots.count != 0) {
        return failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED,
                              "no root of the store signs itself, and without "
                              "X509_V_FLAG_PARTIAL_CHAIN only such a root ends a path");
    }
    return failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED, role_text);
}

// A client verifies under every verify mode, SSL_VERIFY_NONE too, so it
// needs a root under every mode (openssl/ssl_ctx.h, "Verification").
static int client_settings_ok(SSL *s) {
    size_t anchor_count = 0;
    (void)store_anchors(s->store, 1, &anchor_count);
    if (anchor_count == 0) {
        return refuse_no_root(s, "the context trusts no root, and a client verifies under every "
                                 "verify mode: call SSL_CTX_load_verify_locations or "
                                 "SSL_CTX_set_default_verify_paths");
    }
    // chapulin's client checks no revocation list (docs/decisions.md 262).
    if ((s->store->flags & X509_V_FLAG_CRL_CHECK) != 0) {
        return failure_refuse(s, ERR_R_UNSUPPORTED,
                              "X509_V_FLAG_CRL_CHECK on a client: chapulin's client checks no "
                              "certificate revocation list");
    }
    // chapulin's client offers its own groups (docs/decisions.md 260).
    if (s->groups.count != 0) {
        return failure_refuse(s, ERR_R_PASSED_INVALID_ARGUMENT,
                              "a client takes no group list: chapulin's client offers "
                              "X25519MLKEM768, X25519 and P-256 in its own order");
    }
    return 1;
}

// 1 when this client keeps the tickets it receives (openssl/ssl_ctx.h).
static int client_keeps_tickets(const SSL *s) {
    return (s->ctx->session_cache_mode & SSL_SESS_CACHE_CLIENT) != 0 &&
           (s->options & SSL_OP_NO_TICKET) == 0;
}

// The certificate a client presents when its server asks: the ECDSA
// P-256 and the RSA-PSS identities of the SSL or its context. chapulin's
// client presents no ML-DSA-87 chain (docs/decisions.md 257), and a
// client that holds one would send an empty Certificate where OpenSSL
// sends that chain, so the layer refuses it. Returns 1, or 0 after a
// refusal.
static int fill_own_certificate(SSL *s, ch_cfg *cfg) {
    const own_identity *identity = ssl_identity(s);
    if (own_identity_has_mldsa(identity)) {
        return failure_refuse(s, SSL_R_INVALID_CONFIG,
                              "an ML-DSA-87 certificate on a client: chapulin's client presents "
                              "an ECDSA P-256 or an RSA-PSS one");
    }
    if (own_identity_fill_client(identity, cfg)) {
        cfg->on_record_out = queue_record;
    }
    return 1;
}

static int start_client(SSL *s) {
    const char *name = NULL;
    if (!client_settings_ok(s)) {
        return 0;
    }
    name = client_name(s);
    if (name == NULL) {
        return 0;
    }
    ch_cfg *cfg = &s->cfg;
    fill_common(s, cfg);
    cfg->anchors = store_anchors(s->store, 1, &cfg->anchor_count);
    cfg->hostname = (const uint8_t *)name;
    cfg->hostname_len = strlen(name);
    cfg->cipher_suites = s->suites.count != 0 ? s->suites.suites : NULL;
    cfg->cipher_suite_count = s->suites.count;
    cfg->on_ticket = client_keeps_tickets(s) ? session_on_ticket : NULL;
    cfg->peer_chain = s->peer_buffer;
    cfg->peer_chain_cap = SSL_HANDSHAKE_CAP;
    if (!fill_own_certificate(s, cfg)) {
        return 0;
    }
    // OpenSSL's client offers no session it marked not resumable.
    if (s->offered != NULL && !s->offered->not_resumable) {
        uint64_t now_ms = host_milliseconds();
        cfg->ticket = &s->offered->ticket;
        cfg->ticket_age_ms =
            now_ms > s->offered->received_ms ? now_ms - s->offered->received_ms : 0;
    }
    int rc = ch_tcp_init(&s->session, cfg);
    if (rc != CH_OK && cfg->ticket != NULL) {
        // chapulin refuses a ticket that is too old or of another
        // configuration before it sends a byte. A full handshake needs no
        // ticket, so the client goes on without this one, as OpenSSL does.
        cfg->ticket = NULL;
        cfg->ticket_age_ms = 0;
        rc = ch_tcp_init(&s->session, cfg);
    }
    if (rc != CH_OK) {
        return failure_refuse(s, SSL_R_INVALID_CONFIG,
                              "chapulin refused the client's configuration: the host name's "
                              "shape, a cipher suite this CPU does not run, or a certificate "
                              "it cannot sign with");
    }
    return 1;
}

// 1 when this server issues tickets (openssl/ssl_ctx.h): the program did
// not turn them off, and did not ask for a shorter life than chapulin's
// tickets have.
static int server_issues_tickets(const SSL *s) {
    return (s->options & SSL_OP_NO_TICKET) == 0 && s->ctx->num_tickets != 0 &&
           s->ctx->timeout >= SSL_TICKET_LIFETIME;
}

// 1 when this server asks its client for a certificate: SSL_VERIFY_PEER
// (openssl/ssl_ctx.h, "Verification").
static int server_asks(const SSL *s) {
    return s->role == SSL_ROLE_SERVER && (s->verify_mode & SSL_VERIFY_PEER) != 0;
}

// The settings a server that asks cannot run under. Returns 1 when none
// is set. chapulin verifies the client's chain against roots, so a
// server with none could verify no client, and chapulin's server asks
// inside the handshake alone (docs/decisions.md 257).
static int server_asks_ok(SSL *s) {
    if ((s->verify_mode & SSL_VERIFY_POST_HANDSHAKE) != 0) {
        return failure_refuse(s, SSL_R_INVALID_CONFIG,
                              "SSL_VERIFY_POST_HANDSHAKE asks for a certificate after the "
                              "handshake, and chapulin's server asks inside it alone");
    }
    size_t anchor_count = 0;
    (void)store_anchors(s->store, 0, &anchor_count);
    if (anchor_count == 0) {
        return refuse_no_root(s, "the context trusts no root, and a server with SSL_VERIFY_PEER "
                                 "verifies its client's certificate: call "
                                 "SSL_CTX_load_verify_locations");
    }
    if ((s->store->flags & X509_V_FLAG_CRL_CHECK) != 0 && s->store->roots.crl_count == 0) {
        s->verify_result = X509_V_ERR_UNABLE_TO_GET_CRL;
        return failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED,
                              "X509_V_FLAG_CRL_CHECK with no revocation list: load one with "
                              "X509_STORE_load_locations");
    }
    return 1;
}

// The scope of the check against the revocation lists: none without
// X509_V_FLAG_CRL_CHECK, the client's whole path with
// X509_V_FLAG_CRL_CHECK_ALL beside it, and its leaf otherwise, as OpenSSL
// reads the two flags.
static uint8_t crl_scope(const X509_STORE *store) {
    if ((store->flags & X509_V_FLAG_CRL_CHECK) == 0) {
        return CH_CRL_SCOPE_NONE;
    }
    return (store->flags & X509_V_FLAG_CRL_CHECK_ALL) != 0 ? CH_CRL_SCOPE_CHAIN : CH_CRL_SCOPE_LEAF;
}

// What a server that asks gives chapulin: whether a client with no
// certificate may connect, the roots a client's chain must reach, and the
// space for the certificates of that chain (srv_cfg.h).
static void fill_client_auth(const SSL *s, ch_cfg *cfg) {
    int required = (s->verify_mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0;
    cfg->srv.client_auth = required ? CH_CLIENT_AUTH_REQUIRED : CH_CLIENT_AUTH_OPTIONAL;
    cfg->srv.client_anchors = store_anchors(s->store, 0, &cfg->srv.client_anchor_count);
    cfg->srv.client_crl_scope = crl_scope(s->store);
    if (cfg->srv.client_crl_scope != CH_CRL_SCOPE_NONE) {
        cfg->srv.client_crls = s->store->roots.crls;
        cfg->srv.client_crl_count = s->store->roots.crl_count;
    }
    cfg->peer_chain = s->peer_buffer;
    cfg->peer_chain_cap = SSL_HANDSHAKE_CAP;
}

static int start_server(SSL *s) {
    if (server_asks(s) && !server_asks_ok(s)) {
        return 0;
    }
    if (!own_identity_is_set(ssl_identity(s))) {
        return failure_refuse(s, SSL_R_NO_CERTIFICATE_ASSIGNED,
                              "the server has no certificate chain with its key");
    }
    ch_cfg *cfg = &s->cfg;
    fill_common(s, cfg);
    own_identity_fill_server(ssl_identity(s), &cfg->srv);
    cfg->srv.cookie_key = s->ctx->cookie_key;
    cfg->srv.ticket_key = server_issues_tickets(s) ? s->ctx->ticket_key : NULL;
    cfg->srv.sni_buf = (uint8_t *)s->server_name;
    cfg->srv.sni_cap = TLSEXT_MAXLEN_host_name;
    cfg->srv.cipher_suites = s->suites.count != 0 ? s->suites.suites : NULL;
    cfg->srv.cipher_suite_count = s->suites.count;
    cfg->srv.groups = s->groups.count != 0 ? s->groups.groups : NULL;
    cfg->srv.group_count = s->groups.count;
    cfg->srv.on_record_out = queue_record;
    if (server_asks(s)) {
        fill_client_auth(s, cfg);
    }
    if (s->ctx->alpn_select_cb != NULL) {
        // The callback chooses from the client's list, so the server holds
        // no list of its own: chapulin takes one or the other (srv_cfg.h).
        cfg->alpn_protocols = NULL;
        cfg->alpn_count = 0;
        cfg->srv.choose_alpn = alpn_choose;
    }
    if (ch_srv_tcp_init(&s->session, cfg) != CH_OK) {
        return failure_refuse(s, SSL_R_INVALID_CONFIG,
                              "chapulin refused the server's configuration: an identity it "
                              "cannot sign with, a cipher suite this CPU does not run, or a "
                              "root it cannot verify a client under");
    }
    return 1;
}

// 1 when s is a client whose context's store holds no root that ends a
// path, on its first handshake call. s then waits for the next call.
static int client_waits_for_roots(SSL *s) {
    size_t anchor_count = 0;
    if (s->role != SSL_ROLE_CLIENT || s->roots_waited) {
        return 0;
    }
    (void)store_anchors(s->ctx->store, 1, &anchor_count);
    if (anchor_count != 0) {
        return 0;
    }
    s->roots_waited = 1;
    s->want = SSL_WRITING;
    s->last_error = SSL_ERROR_WANT_WRITE;
    return 1;
}

// Takes the context's store for s: the session points into its roots
// and lists from here on, so the store takes no more of either.
static void take_store(SSL *s) {
    s->store = s->ctx->store;
    if (s->store != NULL) {
        (void)X509_STORE_up_ref(s->store);
        atomic_store(&s->store->in_use, 1);
    }
}

int config_start(SSL *s) {
    if (s->ctx->store != NULL && s->ctx->store->refused) {
        return failure_refuse(s, SSL_R_INVALID_CONFIG,
                              "X509_STORE_set_flags asked the context's store for a check that "
                              "chapulin does not make");
    }
    if (s->security_level > KEY_SECURITY_LEVEL) {
        // OpenSSL's level 3 asks for RSA keys of 3072 bits from the
        // peer, and chapulin takes 2048 (docs/openssl.md, "Security
        // levels").
        return failure_refuse(s, SSL_R_INVALID_CONFIG,
                              "chapulin checks keys at OpenSSL's level 2: "
                              "SSL_CTX_set_security_level asked for a higher level");
    }
    if (!common_settings_ok(s)) {
        return CONFIG_REFUSED;
    }
    if (client_waits_for_roots(s)) {
        return CONFIG_WAITS;
    }
    take_store(s);
    s->handshake = OPENSSL_malloc(SSL_HANDSHAKE_CAP);
    // The buffer for the peer's certificates is as long as the handshake
    // buffer, the least chapulin takes (webpki_cfg.h). A client has one,
    // and a server that asks its client for a certificate.
    int keeps_peer = s->role == SSL_ROLE_CLIENT || server_asks(s);
    s->peer_buffer = keeps_peer ? OPENSSL_malloc(SSL_HANDSHAKE_CAP) : NULL;
    if (s->handshake == NULL || (keeps_peer && s->peer_buffer == NULL)) {
        return failure_refuse(s, ERR_R_MALLOC_FAILURE, NULL);
    }
    if (s->role == SSL_ROLE_SERVER) {
        // chapulin writes the client's server_name here, with no terminator.
        memset(s->server_name, 0, sizeof s->server_name);
    }
    int started = s->role == SSL_ROLE_SERVER ? start_server(s) : start_client(s);
    if (started) {
        // The callback gets the start while the state still reads as
        // before the handshake, as with OpenSSL.
        info_report(s, SSL_CB_HANDSHAKE_START, 1);
        s->phase = SSL_PHASE_HANDSHAKE;
    }
    return started ? CONFIG_STARTED : CONFIG_REFUSED;
}
