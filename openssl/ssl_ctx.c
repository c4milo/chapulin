// SSL_CTX: the settings connections share. Contracts in
// openssl/ssl_ctx.h and ssl_ctx_identity.h. No call here runs TLS: each
// stores what the program asked, or hands a file to the loaders of
// trust_roots.h and own_identity.h.
#include "ssl_calls.h"

#include <string.h>

#include "cpu_statement.h"
#include "error_queue.h"
#include "evp_pkey.h"
#include "host_system.h"
#include "key_security.h"
#include "ssl_settings.h"

static const SSL_METHOD method_any = {SSL_ROLE_UNSET};
static const SSL_METHOD method_client = {SSL_ROLE_CLIENT};
static const SSL_METHOD method_server = {SSL_ROLE_SERVER};

const SSL_METHOD *TLS_method(void) {
    return &method_any;
}

const SSL_METHOD *TLS_client_method(void) {
    return &method_client;
}

const SSL_METHOD *TLS_server_method(void) {
    return &method_server;
}

SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth) {
    if (meth == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NULL_SSL_METHOD_PASSED, NULL);
        return NULL;
    }
    SSL_CTX *ctx = OPENSSL_zalloc(sizeof *ctx);
    X509_STORE *store = X509_STORE_new();
    // A new context holds a list of no CA name, as OpenSSL's does.
    STACK_OF(X509_NAME) *client_ca_names = sk_X509_NAME_new_null();
    if (ctx == NULL || store == NULL || client_ca_names == NULL) {
        OPENSSL_free(ctx);
        X509_STORE_free(store);
        sk_X509_NAME_free(client_ca_names);
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    atomic_init(&ctx->references, 1);
    ctx->store = store;
    ctx->client_ca_names = client_ca_names;
    ctx->role = meth->role;
    ctx->mode = SSL_MODE_AUTO_RETRY;
    ctx->verify_mode = SSL_VERIFY_NONE;
    ctx->session_cache_mode = SSL_SESS_CACHE_SERVER;
    ctx->session_cache_size = (long)SSL_SESSION_CACHE_MAX_SIZE_DEFAULT;
    ctx->timeout = SSL_TICKET_LIFETIME;
    ctx->num_tickets = 1;
    ctx->security_level = KEY_SECURITY_LEVEL;
    host_random(NULL, ctx->cookie_key, sizeof ctx->cookie_key);
    host_random(NULL, ctx->ticket_key, sizeof ctx->ticket_key);
    // Last, so each callback of the program's indexes reads a whole object.
    (void)CRYPTO_new_ex_data(CRYPTO_EX_INDEX_SSL_CTX, ctx, &ctx->ex_data);
    return ctx;
}

int SSL_CTX_up_ref(SSL_CTX *ctx) {
    return atomic_fetch_add(&ctx->references, 1) > 0;
}

void SSL_CTX_free(SSL_CTX *ctx) {
    if (ctx == NULL || atomic_fetch_sub(&ctx->references, 1) > 1) {
        return;
    }
    CRYPTO_free_ex_data(CRYPTO_EX_INDEX_SSL_CTX, ctx, &ctx->ex_data);
    X509_STORE_free(ctx->store);
    sk_X509_NAME_pop_free(ctx->client_ca_names, X509_NAME_free);
    own_identity_free(&ctx->identity);
    OPENSSL_clear_free(ctx, sizeof *ctx); // the cookie key and the ticket key
}

int SSL_CTX_set_ex_data(SSL_CTX *ssl, int idx, void *data) {
    return CRYPTO_set_ex_data(&ssl->ex_data, idx, data);
}

void *SSL_CTX_get_ex_data(const SSL_CTX *ssl, int idx) {
    return CRYPTO_get_ex_data(&ssl->ex_data, idx);
}

#if CH_OPENSSL_API >= 4
int SSL_CTX_is_server(const SSL_CTX *c) {
    return c->role != SSL_ROLE_CLIENT;
}
#endif

// SSL_CTX_set_tmp_dh's DH parameters. TLS 1.3 reads none (RFC 9846
// §4.2.7), in OpenSSL as here, so the context keeps nothing of them
// (dh_params.c).
static long ctx_take_dh(const void *dh) {
    if (dh == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    return 1;
}

// 1 while the program may still change the identities. A context that
// made an SSL refuses, with an error queued: the sessions of that SSL
// point into them.
static int changeable(const SSL_CTX *ctx) {
    if (atomic_load(&ctx->in_use)) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED,
                 "the context made an SSL: load identities before SSL_new");
        return 0;
    }
    return 1;
}

// SSL_CTX_clear_chain_certs: SSL_CTRL_CHAIN with no stack.
static long ctx_set_chain(SSL_CTX *ctx, const void *stack) {
    if (stack != NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED,
                 "the layer sets no chain from a stack: add each certificate with "
                 "SSL_CTX_add0_chain_cert");
        return 0;
    }
    return changeable(ctx) && own_identity_clear_chain(&ctx->identity);
}

// SSL_CTX_add0_chain_cert, where larg is 0, takes the program's
// reference to x on success, and SSL_CTX_add1_chain_cert leaves it.
static long ctx_add_chain_certificate(SSL_CTX *ctx, long larg, X509 *x) {
    if (x == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    if (!changeable(ctx) || !own_identity_add_chain_certificate(&ctx->identity, x)) {
        return 0;
    }
    if (larg == 0) {
        X509_free(x); // the chain holds a copy of its bytes
    }
    return 1;
}

// SSL_CTX_add_extra_chain_cert. OpenSSL sends such a certificate behind
// each leaf of the context that has no chain of its own. The layer keeps
// each chain with its leaf and no other list, so it refuses, and the
// program keeps its certificate (docs/decisions.md 286).
static long ctx_refuse_extra_chain(void) {
    ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED,
             "the layer keeps no extra chain certificates: add each certificate of a chain "
             "with SSL_CTX_add0_chain_cert before its key");
    return 0;
}

long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg) {
    switch (cmd) {
    case SSL_CTRL_MODE:
        ctx->mode |= larg;
        return ctx->mode;
    case SSL_CTRL_CLEAR_MODE:
        ctx->mode &= ~larg;
        return ctx->mode;
    case SSL_CTRL_SET_MIN_PROTO_VERSION:
        return settings_set_min_version(&ctx->min_version, larg);
    case SSL_CTRL_SET_MAX_PROTO_VERSION:
        return settings_set_max_version(&ctx->max_version, larg);
    case SSL_CTRL_GET_MIN_PROTO_VERSION:
        return ctx->min_version;
    case SSL_CTRL_GET_MAX_PROTO_VERSION:
        return ctx->max_version;
    case SSL_CTRL_SET_SESS_CACHE_MODE: {
        long before = ctx->session_cache_mode;
        ctx->session_cache_mode = larg;
        return before;
    }
    case SSL_CTRL_GET_SESS_CACHE_MODE:
        return ctx->session_cache_mode;
    case SSL_CTRL_SET_SESS_CACHE_SIZE: {
        long before = ctx->session_cache_size;
        ctx->session_cache_size = larg;
        return before;
    }
    case SSL_CTRL_GET_SESS_CACHE_SIZE:
        return ctx->session_cache_size;
    case SSL_CTRL_SET_TMP_DH:
        return ctx_take_dh(parg);
    case SSL_CTRL_CHAIN:
        return ctx_set_chain(ctx, parg);
    case SSL_CTRL_CHAIN_CERT:
        return ctx_add_chain_certificate(ctx, larg, parg);
    case SSL_CTRL_EXTRA_CHAIN_CERT:
        return ctx_refuse_extra_chain();
    case SSL_CTRL_SET_GROUPS_LIST:
        return settings_set_groups(&ctx->groups, parg);
    case SSL_CTRL_SET_SIGALGS_LIST:
        return settings_refuse_sigalgs();
    case SSL_CTRL_SET_MSG_CALLBACK_ARG:
        ctx->msg_callback_arg = parg;
        return 1;
    case SSL_CTRL_GET_READ_AHEAD:
        return ctx->read_ahead;
    case SSL_CTRL_SET_READ_AHEAD: {
        long before = ctx->read_ahead;
        ctx->read_ahead = larg;
        return before;
    }
    default:
        return 0;
    }
}

uint64_t SSL_CTX_set_options(SSL_CTX *ctx, uint64_t op) {
    ctx->options |= op;
    return ctx->options;
}

uint64_t SSL_CTX_clear_options(SSL_CTX *ctx, uint64_t op) {
    ctx->options &= ~op;
    return ctx->options;
}

uint64_t SSL_CTX_get_options(const SSL_CTX *ctx) {
    return ctx->options;
}

void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, SSL_verify_cb callback) {
    ctx->verify_mode = mode;
    ctx->verify_callback = callback;
}

int SSL_CTX_get_verify_mode(const SSL_CTX *ctx) {
    return ctx->verify_mode;
}

// chapulin's client sends no post_handshake_auth extension (RFC 9846
// section 4.3.6), so there is nothing to keep.
void SSL_CTX_set_post_handshake_auth(SSL_CTX *ctx, int val) {
    (void)ctx;
    (void)val;
}

// Each SSL reads into a buffer of SSL_INPUT_CAP bytes, whatever the length
// (ssl_types.h).
void SSL_CTX_set_default_read_buffer_len(SSL_CTX *ctx, size_t len) {
    (void)ctx;
    (void)len;
}

// The context's store, or NULL with an error queued after
// SSL_CTX_set_cert_store took NULL.
static X509_STORE *roots_store(const SSL_CTX *ctx) {
    if (ctx->store == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, "the context holds no store");
    }
    return ctx->store;
}

int SSL_CTX_load_verify_file(SSL_CTX *ctx, const char *CAfile) {
    X509_STORE *store = roots_store(ctx);
    return store != NULL && X509_STORE_load_file(store, CAfile);
}

int SSL_CTX_load_verify_dir(SSL_CTX *ctx, const char *CApath) {
    X509_STORE *store = roots_store(ctx);
    return store != NULL && X509_STORE_load_path(store, CApath);
}

int SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *CAfile, const char *CApath) {
    X509_STORE *store = roots_store(ctx);
    return store != NULL && X509_STORE_load_locations(store, CAfile, CApath);
}

int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx) {
    X509_STORE *store = roots_store(ctx);
    return store != NULL && X509_STORE_set_default_paths(store);
}

int SSL_CTX_use_certificate_chain_file(SSL_CTX *ctx, const char *file) {
    return changeable(ctx) && own_identity_load_chain(&ctx->identity, file);
}

int ssl_filetype_is_pem(int type) {
    if (type != SSL_FILETYPE_PEM) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED, "the layer reads PEM files alone");
        return 0;
    }
    return 1;
}

int SSL_CTX_use_certificate_file(SSL_CTX *ctx, const char *file, int type) {
    return ssl_filetype_is_pem(type) && SSL_CTX_use_certificate_chain_file(ctx, file);
}

int ssl_key_filetype_is_known(int type) {
    if (type != SSL_FILETYPE_PEM && type != SSL_FILETYPE_ASN1) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED, "a key file is PEM or DER");
        return 0;
    }
    return 1;
}

int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *file, int type) {
    if (!ssl_key_filetype_is_known(type) || !changeable(ctx)) {
        return 0;
    }
    // chapulin computes the key's public half and signs with it once, so
    // the call runs under the timing its sessions run under.
    uint64_t entered = cpu_timing_enter();
    int loaded = own_identity_load_key(&ctx->identity, file, type == SSL_FILETYPE_ASN1,
                                       cpu_statement_value());
    cpu_timing_leave(entered);
    return loaded;
}

int SSL_CTX_use_certificate(SSL_CTX *ctx, X509 *x) {
    if (x == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    return changeable(ctx) && own_identity_use_certificate(&ctx->identity, x);
}

int SSL_CTX_use_PrivateKey(SSL_CTX *ctx, EVP_PKEY *pkey) {
    if (pkey == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    if (pkey->pem == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED,
                 "the key holds no private key: chapulin signs with a key that a key read made");
        return 0;
    }
    if (!changeable(ctx)) {
        return 0;
    }
    // chapulin reads the key again with the certificate, and signs with
    // it once, under the timing its sessions run under.
    uint64_t entered = cpu_timing_enter();
    int taken =
        own_identity_take_key(&ctx->identity, pkey->pem, pkey->pem_len, cpu_statement_value());
    cpu_timing_leave(entered);
    return taken;
}

int SSL_CTX_check_private_key(const SSL_CTX *ctx) {
    if (!own_identity_is_set(&ctx->identity)) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NO_CERTIFICATE_ASSIGNED, NULL);
        return 0;
    }
    return 1;
}

int SSL_CTX_use_cert_and_key(SSL_CTX *ctx, X509 *x509, EVP_PKEY *privatekey, STACK_OF(X509) * chain,
                             int override) {
    if (x509 == NULL || privatekey == NULL) {
        // OpenSSL takes a NULL key as the certificate's public key, and
        // fails at the first signature.
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    if (privatekey->pem == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_UNSUPPORTED,
                 "the key holds no private key: chapulin signs with a key that a key read made");
        return 0;
    }
    if (!changeable(ctx)) {
        return 0;
    }
    uint64_t entered = cpu_timing_enter();
    int taken =
        own_identity_use_pair(&ctx->identity, x509, privatekey, (const OPENSSL_STACK *)chain,
                              override, cpu_statement_value());
    cpu_timing_leave(entered);
    return taken;
}

void SSL_CTX_set_security_level(SSL_CTX *ctx, int level) {
    // OpenSSL returns nothing here, so SSL_new copies the level and
    // config_start refuses a level that the layer does not check.
    ctx->security_level = level;
}

void SSL_CTX_set_default_passwd_cb(SSL_CTX *ctx, pem_password_cb *cb) {
    ctx->password_callback = cb;
}

void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX *ctx, void *u) {
    ctx->password_userdata = u;
}

int SSL_CTX_set_alpn_protos(SSL_CTX *ctx, const unsigned char *protos, unsigned int protos_len) {
    return settings_set_alpn(&ctx->alpn, protos, protos_len);
}

#if CH_OPENSSL_API >= 4
void SSL_CTX_get0_alpn_protos(SSL_CTX *ctx, const unsigned char **protos,
                              unsigned int *protos_len) {
    *protos = ctx->alpn.wire_len != 0 ? ctx->alpn.wire : NULL;
    *protos_len = (unsigned int)ctx->alpn.wire_len;
}
#endif

int SSL_CTX_set_ciphersuites(SSL_CTX *ctx, const char *str) {
    return settings_set_suites(&ctx->suites, str);
}

int SSL_CTX_set_cipher_list(SSL_CTX *ctx, const char *str) {
    (void)ctx;
    if (str == NULL || *str == '\0') {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_NO_CIPHER_MATCH, "an empty cipher list");
        return 0;
    }
    return 1;
}

int SSL_CTX_set_session_id_context(SSL_CTX *ctx, const unsigned char *sid_ctx,
                                   unsigned int sid_ctx_len) {
    (void)ctx;
    (void)sid_ctx;
    if (sid_ctx_len > SSL_MAX_SID_CTX_LENGTH) {
        ERRQ_PUT(ERR_LIB_SSL, SSL_R_SSL_SESSION_ID_CONTEXT_TOO_LONG, NULL);
        return 0;
    }
    return 1;
}

long SSL_CTX_set_timeout(SSL_CTX *ctx, long t) {
    long before = ctx->timeout;
    ctx->timeout = t;
    return before;
}

long SSL_CTX_get_timeout(const SSL_CTX *ctx) {
    return ctx->timeout;
}

int SSL_CTX_set_num_tickets(SSL_CTX *ctx, size_t num_tickets) {
    ctx->num_tickets = num_tickets;
    return 1;
}

size_t SSL_CTX_get_num_tickets(const SSL_CTX *ctx) {
    return ctx->num_tickets != 0 ? 1 : 0;
}
