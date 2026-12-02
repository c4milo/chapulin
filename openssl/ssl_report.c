// What a program reads of a connection: the verdict, the version, the
// cipher suite, the ALPN protocol, the names, its own certificate and the
// exporter. Contract in openssl/ssl.h and openssl/tls1.h. Each call but
// SSL_get_certificate reads chapulin's report of the session
// (session_report.h).
#include "ssl_calls.h"

#include <string.h>

#include "cpu_statement.h"
#include "error_queue.h"

long SSL_get_verify_result(const SSL *ssl) {
    return ssl->verify_result;
}

const char *SSL_get_version(const SSL *s) {
    (void)s;
    return "TLSv1.3";
}

int SSL_version(const SSL *ssl) {
    (void)ssl;
    return TLS1_3_VERSION;
}

// The session's report, or NULL before the handshake is complete.
static const ch_tls *report_of(const SSL *s) {
    return s->phase == SSL_PHASE_CONNECTED ? s->report : NULL;
}

const SSL_CIPHER *SSL_get_current_cipher(const SSL *s) {
    const ch_tls *t = report_of(s);
    return t != NULL ? suite_cipher(ch_suite(t)) : NULL;
}

void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char **data, unsigned int *len) {
    const ch_tls *t = report_of(ssl);
    uint8_t selected = t != NULL ? ch_alpn_selected(t) : CH_ALPN_NONE;
    *data = NULL;
    *len = 0;
    if (selected != CH_ALPN_NONE && selected < CH_ALPN_MAX) {
        *data = ssl->alpn_names[selected].name;
        *len = (unsigned int)ssl->alpn_names[selected].name_len;
    }
}

const char *SSL_get_servername(const SSL *s, int type) {
    if (type != TLSEXT_NAMETYPE_host_name) {
        return NULL;
    }
    if (s->role == SSL_ROLE_SERVER) {
        const ch_tls *t = report_of(s);
        return t != NULL && ch_sni_len(t) != 0 ? s->server_name : NULL;
    }
    return s->server_name[0] != '\0' ? s->server_name : NULL;
}

int SSL_get_servername_type(const SSL *s) {
    return SSL_get_servername(s, TLSEXT_NAMETYPE_host_name) != NULL ? TLSEXT_NAMETYPE_host_name
                                                                    : -1;
}

const char *SSL_get0_peername(SSL *s) {
    if (s->role != SSL_ROLE_CLIENT || s->phase != SSL_PHASE_CONNECTED) {
        return NULL;
    }
    return s->verify_name[0] != '\0' ? s->verify_name : s->server_name;
}

X509 *SSL_get_certificate(const SSL *ssl) {
    return ssl != NULL ? server_identity_certificate(&ssl->ctx->identity) : NULL;
}

int SSL_use_PrivateKey_file(SSL *ssl, const char *file, int type) {
    (void)ssl;
    (void)file;
    (void)type;
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED,
             "one connection takes no key of its own: use SSL_CTX_use_PrivateKey_file before "
             "SSL_new");
    return 0;
}

int SSL_check_private_key(const SSL *ctx) {
    return SSL_CTX_check_private_key(ctx->ctx);
}

const COMP_METHOD *SSL_get_current_compression(const SSL *s) {
    (void)s;
    return NULL;
}

int SSL_session_reused(const SSL *s) {
    const ch_tls *t = report_of(s);
    return t != NULL && ch_psk_selected(t) != 0;
}

int SSL_export_keying_material(SSL *s, unsigned char *out, size_t olen, const char *label,
                               size_t llen, const unsigned char *context, size_t contextlen,
                               int use_context) {
    char terminated[CH_EXPORT_LABEL_MAX + 1] = {0};
    (void)use_context;
    if (s->phase != SSL_PHASE_CONNECTED || label == NULL || llen == 0 ||
        llen > CH_EXPORT_LABEL_MAX || memchr(label, 0, llen) != NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT,
                 "the exporter takes a connected session and a label of 1 to 32 bytes");
        return 0;
    }
    memcpy(terminated, label, llen);
    uint64_t entered = cpu_timing_enter();
    int rc = ch_export(ch_tcp_tls(&s->session), terminated, context, contextlen, out, olen);
    cpu_timing_leave(entered);
    if (rc != CH_OK) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_INVALID_ARGUMENT,
                 "the exporter writes 1 to 255 bytes, and takes a context with its length");
        return 0;
    }
    return 1;
}
