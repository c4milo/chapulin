// The names of the CAs a server takes client certificates from:
// SSL_load_client_CA_file and SSL_CTX_set_client_CA_list. Contracts in
// openssl/ssl_ctx.h.
//
// OpenSSL sends such a list in its CertificateRequest. chapulin's request
// names no CA (docs/decisions.md 254), so the layer keeps the list for
// its owner and sends none of it. chapulin decodes the file, as it
// decodes a file of roots: the layer parses no certificate.
#include "ssl_calls.h"

#include <string.h>

#include "error_queue.h"

// 1 when names holds a name of the same bytes as the tlv_len bytes at tlv.
static int holds_name(const STACK_OF(X509_NAME) * names, const uint8_t *tlv, size_t tlv_len) {
    for (int i = 0; i < sk_X509_NAME_num(names); i++) {
        const X509_NAME *held = sk_X509_NAME_value(names, i);
        if (held->owned_len == tlv_len && memcmp(held->owned, tlv, tlv_len) == 0) {
            return 1;
        }
    }
    return 0;
}

// Adds a copy of each anchor's subject that names does not hold yet.
// Returns 0, with an error queued, when a copy or the list cannot grow.
static int add_names(STACK_OF(X509_NAME) * names, const trust_roots *roots) {
    for (size_t i = 0; i < roots->count; i++) {
        const ch_trust_anchor *anchor = &roots->anchors[i];
        if (holds_name(names, anchor->name, anchor->name_len)) {
            continue;
        }
        X509_NAME *name = x509_name_copy(anchor->name, anchor->name_len);
        if (name == NULL) {
            return 0;
        }
        if (sk_X509_NAME_push(names, name) == 0) {
            X509_NAME_free(name);
            ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
            return 0;
        }
    }
    return 1;
}

STACK_OF(X509_NAME) * SSL_load_client_CA_file(const char *file) {
    trust_roots roots;
    memset(&roots, 0, sizeof roots);
    if (file == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    if (!trust_roots_add_file(&roots, file)) {
        trust_roots_free(&roots); // an array that grew before memory ran out
        return NULL;
    }
    STACK_OF(X509_NAME) *names = sk_X509_NAME_new_null();
    if (names == NULL) {
        ERRQ_PUT(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE, NULL);
    } else if (!add_names(names, &roots)) {
        sk_X509_NAME_pop_free(names, X509_NAME_free);
        names = NULL;
    }
    trust_roots_free(&roots);
    return names;
}

void SSL_CTX_set_client_CA_list(SSL_CTX *ctx, STACK_OF(X509_NAME) * name_list) {
    sk_X509_NAME_pop_free(ctx->client_ca_names, X509_NAME_free);
    ctx->client_ca_names = name_list;
}
