// What the layer gives chapulin for one connection: the ch_cfg of an
// SSL, built from its settings when its handshake starts. Contract in
// ssl_calls.h.
//
// This is where the layer refuses what chapulin cannot do
// (docs/decisions.md 253). Each refusal comes before chapulin's session
// starts, so the connection has sent no byte, and each queues an error
// that names the setting.
#include "ssl_calls.h"

#include <string.h>
#include <strings.h>

#include "cpu_statement.h"
#include "error_queue.h"
#include "host_system.h"
#include "ssl_settings.h"

// A server's records, as chapulin pushes them: cfg.srv.on_record_out.
// The SSL's output holds a whole flight (ssl_object.c), so a record that
// does not fit is the layer's own failure, and chapulin then fails the
// handshake with internal_error.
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

// A client verifies under every verify mode, SSL_VERIFY_NONE too, so it
// needs a root under every mode (openssl/ssl_ctx.h, "Verification").
static int client_settings_ok(SSL *s) {
    if (s->ctx->roots.count == 0) {
        s->verify_result = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
        return failure_refuse(s, SSL_R_CERTIFICATE_VERIFY_FAILED,
                              "the context trusts no root, and a client verifies under every "
                              "verify mode: call SSL_CTX_load_verify_locations or "
                              "SSL_CTX_set_default_verify_paths");
    }
    return 1;
}

// 1 when this client keeps the tickets it receives (openssl/ssl_ctx.h).
static int client_keeps_tickets(const SSL *s) {
    return (s->ctx->session_cache_mode & SSL_SESS_CACHE_CLIENT) != 0 &&
           (s->options & SSL_OP_NO_TICKET) == 0;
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
    cfg->anchors = s->ctx->roots.anchors;
    cfg->anchor_count = s->ctx->roots.count;
    cfg->hostname = (const uint8_t *)name;
    cfg->hostname_len = strlen(name);
    cfg->cipher_suites = s->suites.count != 0 ? s->suites.suites : NULL;
    cfg->cipher_suite_count = s->suites.count;
    cfg->on_ticket = client_keeps_tickets(s) ? session_on_ticket : NULL;
    cfg->peer_chain = s->peer_room;
    cfg->peer_chain_cap = SSL_HANDSHAKE_CAP;
    if (s->offered != NULL) {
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
                              "shape, or a cipher suite this CPU does not run");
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

static int start_server(SSL *s) {
    if (s->verify_mode & SSL_VERIFY_PEER) {
        return failure_refuse(s, SSL_R_INVALID_CONFIG,
                              "SSL_VERIFY_PEER on a server asks for a client certificate, and "
                              "chapulin's server asks for none");
    }
    if (!server_identity_is_set(&s->ctx->identity)) {
        return failure_refuse(s, SSL_R_NO_CERTIFICATE_ASSIGNED,
                              "the server has no certificate chain with its key");
    }
    ch_cfg *cfg = &s->cfg;
    fill_common(s, cfg);
    server_identity_fill(&s->ctx->identity, &cfg->srv);
    cfg->srv.cookie_key = s->ctx->cookie_key;
    cfg->srv.ticket_key = server_issues_tickets(s) ? s->ctx->ticket_key : NULL;
    cfg->srv.sni_buf = (uint8_t *)s->server_name;
    cfg->srv.sni_cap = TLSEXT_MAXLEN_host_name;
    cfg->srv.cipher_suites = s->suites.count != 0 ? s->suites.suites : NULL;
    cfg->srv.cipher_suite_count = s->suites.count;
    cfg->srv.on_record_out = queue_record;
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
                              "cannot sign with, or a cipher suite this CPU does not run");
    }
    return 1;
}

int config_start(SSL *s) {
    if (!common_settings_ok(s)) {
        return 0;
    }
    s->handshake = OPENSSL_malloc(SSL_HANDSHAKE_CAP);
    // A client's room for the server's certificates is as long as the
    // handshake buffer, the least chapulin takes (webpki_cfg.h).
    s->peer_room = s->role == SSL_ROLE_CLIENT ? OPENSSL_malloc(SSL_HANDSHAKE_CAP) : NULL;
    if (s->handshake == NULL || (s->role == SSL_ROLE_CLIENT && s->peer_room == NULL)) {
        return failure_refuse(s, ERR_R_MALLOC_FAILURE, NULL);
    }
    if (s->role == SSL_ROLE_SERVER) {
        // chapulin writes the client's server_name here, with no terminator.
        memset(s->server_name, 0, sizeof s->server_name);
    }
    int started = s->role == SSL_ROLE_SERVER ? start_server(s) : start_client(s);
    if (started) {
        s->phase = SSL_PHASE_HANDSHAKE;
    }
    return started;
}
