// SSL: one connection's object, its BIOs and its settings. Contract in
// openssl/ssl.h. No call here runs TLS.
#include "ssl_calls.h"

#include <stddef.h>
#include <string.h>

#include "error_queue.h"
#include "ssl_settings.h"

// Space in an SSL's output beside the certificates of a flight, in bytes:
// the other messages of the flight, and the header and tag of the records
// that carry them. The largest is ML-KEM-1024's ServerHello, 1.7 kB, and
// an ML-DSA-87 CertificateVerify, 4.7 kB.
#define SSL_FLIGHT_REST_LEN_MAX 8192

// The plaintext of each record of a client's last flight, in bytes, and
// the bytes each record adds: a 5-byte header, the inner content type
// and a 16-byte tag (docs/webpki.md, "A client's own certificate"). A
// server's records carry up to 16 kB, so this bound covers both roles.
#define SSL_FLIGHT_RECORD_PT 512
#define SSL_RECORD_OVERHEAD 22

// The output an SSL of ctx needs: one piece of a write, or a whole flight
// that carries a chain, which chapulin pushes in one call. A server pushes
// its first flight, and a client the flight after the server's Finished.
static size_t output_cap_for(const SSL_CTX *ctx) {
    size_t chain_len = own_identity_chain_len_max(&ctx->identity);
    size_t records = chain_len / SSL_FLIGHT_RECORD_PT;
    size_t flight = chain_len + records * SSL_RECORD_OVERHEAD + SSL_FLIGHT_REST_LEN_MAX;
    return flight > SSL_OUTPUT_CAP ? flight : SSL_OUTPUT_CAP;
}

SSL *SSL_new(SSL_CTX *ctx) {
    if (ctx == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NULL_SSL_CTX, NULL);
        return NULL;
    }
    size_t output_cap = output_cap_for(ctx);
    SSL *s = OPENSSL_malloc(sizeof *s + output_cap);
    if (s == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    memset(s, 0, offsetof(SSL, input));
    atomic_init(&s->references, 1);
    (void)SSL_CTX_up_ref(ctx);
    atomic_store(&ctx->in_use, 1);
    s->ctx = ctx;
    s->output = (uint8_t *)(s + 1);
    s->output_cap = output_cap;
    s->role = ctx->role;
    s->options = ctx->options;
    s->mode = ctx->mode;
    s->read_ahead = ctx->read_ahead;
    s->security_level = ctx->security_level;
    s->verify_mode = ctx->verify_mode;
    s->verify_callback = ctx->verify_callback;
    s->min_version = ctx->min_version;
    s->max_version = ctx->max_version;
    s->alpn = ctx->alpn;
    s->suites = ctx->suites;
    s->groups = ctx->groups;
    s->want = SSL_NOTHING;
    // A client's verdict is a failure until its handshake verifies the server.
    s->verify_result = ctx->role == SSL_ROLE_SERVER ? X509_V_OK : X509_V_ERR_UNSPECIFIED;
    // Last, so each callback of the program's indexes reads a whole SSL.
    (void)CRYPTO_new_ex_data(CRYPTO_EX_INDEX_SSL, s, &s->ex_data);
    return s;
}

int SSL_up_ref(SSL *s) {
    return atomic_fetch_add(&s->references, 1) > 0;
}

void SSL_free(SSL *ssl) {
    if (ssl == NULL || atomic_fetch_sub(&ssl->references, 1) > 1) {
        return;
    }
    // First, so each callback of the program's indexes reads a whole SSL.
    CRYPTO_free_ex_data(CRYPTO_EX_INDEX_SSL, ssl, &ssl->ex_data);
    // chapulin wipes the session's keys and the bytes of the handshake
    // buffer it wrote (ch_tcp_close), and the layer wipes the one secret
    // of its own, the ticket. The two buffers hold records, and the
    // plaintext of the last ones: a program that wants those wiped sets
    // SSL_OP_CLEANSE_PLAINTEXT, as it does with OpenSSL.
    // OpenSSL takes a session out of use when its connection ends with no
    // close_notify sent (ssl_clear_bad_session). The report is read before
    // ch_tcp_close wipes it.
    if (ssl->phase == SSL_PHASE_CONNECTED && (ssl->shutdown & SSL_SENT_SHUTDOWN) == 0) {
        session_mark_not_resumable(ssl);
    }
    if (ssl->phase != SSL_PHASE_NEW) {
        ch_tcp_close(&ssl->session);
    }
    OPENSSL_cleanse(&ssl->ticket, sizeof ssl->ticket);
    if (ssl->options & SSL_OP_CLEANSE_PLAINTEXT) {
        OPENSSL_cleanse(ssl->input, sizeof ssl->input);
        OPENSSL_cleanse(ssl->output, ssl->output_cap);
    }
    ssl_identity_free(ssl);
    OPENSSL_free(ssl->handshake);
    OPENSSL_free(ssl->peer_buffer);
    peer_chain_free(ssl->peer);
    BIO_free_all(ssl->wbio);
    BIO_free_all(ssl->rbio);
    SSL_SESSION_free(ssl->offered);
    SSL_SESSION_free(ssl->ticket_session);
    X509_STORE_free(ssl->store);
    SSL_CTX *ctx = ssl->ctx;
    OPENSSL_free(ssl);
    SSL_CTX_free(ctx);
}

int SSL_set_ex_data(SSL *ssl, int idx, void *data) {
    return CRYPTO_set_ex_data(&ssl->ex_data, idx, data);
}

void *SSL_get_ex_data(const SSL *ssl, int idx) {
    return CRYPTO_get_ex_data(&ssl->ex_data, idx);
}

SSL_CTX *SSL_get_SSL_CTX(const SSL *ssl) {
    return ssl->ctx;
}

void SSL_set0_rbio(SSL *s, BIO *rbio) {
    BIO_free_all(s->rbio);
    s->rbio = rbio;
}

void SSL_set0_wbio(SSL *s, BIO *wbio) {
    BIO_free_all(s->wbio);
    s->wbio = wbio;
}

// The ownership rules are OpenSSL's (SSL_set_bio(3)): the SSL takes one
// reference for each direction it changes, and a BIO passed for both
// directions gives one reference for the two.
void SSL_set_bio(SSL *s, BIO *rbio, BIO *wbio) {
    if (rbio == s->rbio && wbio == s->wbio) {
        return;
    }
    if (rbio != NULL && rbio == wbio) {
        (void)BIO_up_ref(rbio);
    }
    if (rbio == s->rbio) {
        SSL_set0_wbio(s, wbio);
        return;
    }
    if (wbio == s->wbio && s->rbio != s->wbio) {
        SSL_set0_rbio(s, rbio);
        return;
    }
    SSL_set0_rbio(s, rbio);
    SSL_set0_wbio(s, wbio);
}

BIO *SSL_get_rbio(const SSL *s) {
    return s->rbio;
}

BIO *SSL_get_wbio(const SSL *s) {
    return s->wbio;
}

// 1 while s takes a name, an ALPN list or a suite list. From the call
// that starts the handshake, chapulin reads each through a pointer into
// the SSL. A later change would give the session other bytes than the
// ones the layer checked, so the setter refuses it.
static int takes_settings(const SSL *s) {
    if (s->phase == SSL_PHASE_NEW) {
        return 1;
    }
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
             "the handshake started: this connection's names and lists are fixed");
    return 0;
}

static BIO *socket_bio(int fd) {
    BIO *bio = BIO_new(BIO_s_socket());
    if (bio == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_BIO_LIB, NULL);
        return NULL;
    }
    (void)BIO_set_fd(bio, fd, BIO_NOCLOSE);
    return bio;
}

int SSL_set_fd(SSL *s, int fd) {
    BIO *bio = socket_bio(fd);
    if (bio == NULL) {
        return 0;
    }
    SSL_set_bio(s, bio, bio);
    return 1;
}

int SSL_set_rfd(SSL *s, int fd) {
    BIO *bio = socket_bio(fd);
    if (bio == NULL) {
        return 0;
    }
    SSL_set0_rbio(s, bio);
    return 1;
}

int SSL_set_wfd(SSL *s, int fd) {
    BIO *bio = socket_bio(fd);
    if (bio == NULL) {
        return 0;
    }
    SSL_set0_wbio(s, bio);
    return 1;
}

static int descriptor_of(BIO *bio) {
    int fd = -1;
    if (bio == NULL || BIO_get_fd(bio, &fd) < 0) {
        return -1;
    }
    return fd;
}

int SSL_get_rfd(const SSL *s) {
    return descriptor_of(s->rbio);
}

int SSL_get_wfd(const SSL *s) {
    return descriptor_of(s->wbio);
}

int SSL_get_fd(const SSL *s) {
    return SSL_get_rfd(s);
}

long SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg) {
    switch (cmd) {
    case SSL_CTRL_MODE:
        ssl->mode |= larg;
        return ssl->mode;
    case SSL_CTRL_CLEAR_MODE:
        ssl->mode &= ~larg;
        return ssl->mode;
    case SSL_CTRL_SET_MIN_PROTO_VERSION:
        return settings_set_min_version(&ssl->min_version, larg);
    case SSL_CTRL_SET_MAX_PROTO_VERSION:
        return settings_set_max_version(&ssl->max_version, larg);
    case SSL_CTRL_GET_MIN_PROTO_VERSION:
        return ssl->min_version;
    case SSL_CTRL_GET_MAX_PROTO_VERSION:
        return ssl->max_version;
    case SSL_CTRL_SET_TLSEXT_HOSTNAME:
        if (larg != TLSEXT_NAMETYPE_host_name) {
            ERRQ_PUT(ERR_LIB_SSL, SSL_R_BAD_VALUE, "host_name is the one server name type");
            return 0;
        }
        return takes_settings(ssl) && settings_set_name(ssl->server_name, SSL_NAME_LEN_MAX, parg);
    case SSL_CTRL_SET_GROUPS_LIST:
        return takes_settings(ssl) && settings_set_groups(&ssl->groups, parg);
    case SSL_CTRL_SET_SIGALGS_LIST:
        return settings_refuse_sigalgs();
    case SSL_CTRL_GET_NEGOTIATED_GROUP:
        return report_negotiated_group(ssl);
    default:
        return 0;
    }
}

uint64_t SSL_set_options(SSL *s, uint64_t op) {
    s->options |= op;
    return s->options;
}

uint64_t SSL_clear_options(SSL *s, uint64_t op) {
    s->options &= ~op;
    return s->options;
}

uint64_t SSL_get_options(const SSL *s) {
    return s->options;
}

int SSL_get_read_ahead(const SSL *s) {
    return (int)s->read_ahead;
}

void SSL_set_verify(SSL *s, int mode, SSL_verify_cb callback) {
    s->verify_mode = mode;
    s->verify_callback = callback;
}

int SSL_get_verify_mode(const SSL *s) {
    return s->verify_mode;
}

#if CH_OPENSSL_API < 4 || !defined(OPENSSL_NO_DEPRECATED_4_0)
int SSL_set1_host(SSL *s, const char *host) {
    return takes_settings(s) && settings_set_name(s->verify_name, SSL_NAME_LEN_MAX, host);
}

int SSL_add1_host(SSL *s, const char *host) {
    (void)s;
    (void)host;
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED, "chapulin verifies one name: no second name");
    return 0;
}
#endif

#if CH_OPENSSL_API >= 4
int SSL_set1_dnsname(SSL *s, const char *dnsname) {
    return takes_settings(s) && settings_set_name(s->verify_name, SSL_NAME_LEN_MAX, dnsname);
}

int SSL_add1_dnsname(SSL *s, const char *dnsname) {
    (void)s;
    (void)dnsname;
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED, "chapulin verifies one name: no second name");
    return 0;
}

int SSL_set1_ipaddr(SSL *s, const char *ipaddr) {
    (void)s;
    (void)ipaddr;
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED, "chapulin verifies a DNS name, and no IP address");
    return 0;
}

void SSL_get0_alpn_protos(SSL *ssl, const unsigned char **protos, unsigned int *protos_len) {
    *protos = ssl->alpn.wire_len != 0 ? ssl->alpn.wire : NULL;
    *protos_len = (unsigned int)ssl->alpn.wire_len;
}
#endif

// 0 when the list is set, as OpenSSL answers, and 1 when it is not.
int SSL_set_alpn_protos(SSL *ssl, const unsigned char *protos, unsigned int protos_len) {
    return takes_settings(ssl) ? settings_set_alpn(&ssl->alpn, protos, protos_len) : 1;
}

int SSL_set_ciphersuites(SSL *s, const char *str) {
    return takes_settings(s) && settings_set_suites(&s->suites, str);
}

// A role set here holds until the handshake starts. A client's verdict
// is a failure until its handshake verifies, and a server has none.
void SSL_set_connect_state(SSL *s) {
    if (s->phase == SSL_PHASE_NEW) {
        s->role = SSL_ROLE_CLIENT;
        s->verify_result = X509_V_ERR_UNSPECIFIED;
    }
}

void SSL_set_accept_state(SSL *s) {
    if (s->phase == SSL_PHASE_NEW) {
        s->role = SSL_ROLE_SERVER;
        s->verify_result = X509_V_OK;
    }
}

int SSL_is_server(const SSL *s) {
    return s->role == SSL_ROLE_SERVER;
}
