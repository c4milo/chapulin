// The X509 object and the chain a connection holds. Contracts in
// openssl/x509.h and x509_object.h.
#include "x509_object.h"

#include <limits.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "error_queue.h"

// Where an X509's extensions start in its block: after its bytes, at
// their alignment.
static size_t extensions_offset(size_t der_len) {
    size_t end = sizeof(X509) + der_len;
    size_t align = _Alignof(X509_EXTENSION);
    return (end + align - 1) / align * align;
}

X509 *x509_from_der(const uint8_t *der, size_t der_len) {
    int count = x509_extensions_count(der, der_len);
    if (count < 0) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "chapulin's readers do not take these bytes as one certificate");
        return NULL;
    }
    size_t offset = extensions_offset(der_len);
    X509 *x = OPENSSL_zalloc(offset + (size_t)count * sizeof(X509_EXTENSION));
    if (x == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    atomic_init(&x->references, 1);
    x->der_len = der_len;
    memcpy(x->der, der, der_len);
    // The fields are ranges of the X509's own copy, so they live as long
    // as it does. x509_extensions_count read the same bytes.
    // OpenSSL's decoder reads the key's algorithm and its BIT STRING, so
    // the readers hold them too (x509_fields.h).
    ch_x509_public_key key;
    if (ch_x509_fields_read(x->der, x->der_len, &x->fields) != CH_OK ||
        ch_x509_public_key_read(&x->fields.public_key_info, &key) != CH_OK) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "chapulin's readers do not take these bytes as one certificate");
        X509_free(x);
        return NULL;
    }
    x->extension_count = count;
    x->extensions = (X509_EXTENSION *)((uint8_t *)x + offset);
    x509_times_fill(x);
    x509_signature_fill(x);
    x509_public_key_fill(x, &key);
    x->subject = x509_name_read(&x->fields.subject);
    x->issuer = x509_name_read(&x->fields.issuer);
    if (x->subject == NULL || x->issuer == NULL || !x509_serial_read(x) ||
        !x509_extensions_fill(x)) {
        X509_free(x);
        return NULL;
    }
    return x;
}

int X509_up_ref(X509 *x) {
    return atomic_fetch_add(&x->references, 1) > 0;
}

void X509_free(X509 *a) {
    if (a == NULL || atomic_fetch_sub(&a->references, 1) > 1) {
        return;
    }
    X509_NAME_free(a->subject);
    X509_NAME_free(a->issuer);
    OPENSSL_free(a->serial.data);
    OPENSSL_sk_free(a->extension_stack);
    OPENSSL_free(a);
}

long X509_get_version(const X509 *x) {
    return (long)x->fields.version - 1;
}

CH_OPENSSL_API_CONST X509_NAME *X509_get_subject_name(const X509 *a) {
    return a->subject;
}

CH_OPENSSL_API_CONST X509_NAME *X509_get_issuer_name(const X509 *a) {
    return a->issuer;
}

int i2d_X509(const X509 *a, unsigned char **out) {
    if (a == NULL || a->der_len > INT_MAX) {
        return -1;
    }
    if (out == NULL) {
        return (int)a->der_len;
    }
    if (*out == NULL) {
        // The caller frees the copy, as with OpenSSL, and *out stays at
        // its first byte.
        *out = OPENSSL_memdup(a->der, a->der_len);
        if (*out == NULL) {
            ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
            return -1;
        }
        return (int)a->der_len;
    }
    memcpy(*out, a->der, a->der_len);
    *out += a->der_len;
    return (int)a->der_len;
}

int X509_digest(const X509 *data, const EVP_MD *type, unsigned char *md, unsigned int *len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        return 0;
    }
    int done = EVP_DigestInit_ex(ctx, type, NULL) == 1 &&
               EVP_DigestUpdate(ctx, data->der, data->der_len) == 1 &&
               EVP_DigestFinal_ex(ctx, md, len) == 1;
    EVP_MD_CTX_free(ctx);
    return done;
}

peer_chain *peer_chain_from_der(const uint8_t *const *ders, const size_t *der_lens, size_t count) {
    peer_chain *chain = OPENSSL_zalloc(sizeof *chain + count * sizeof chain->certificates[0]);
    if (chain == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    atomic_init(&chain->references, 1);
    chain->count = count;
    chain->stack = OPENSSL_sk_new_null();
    for (size_t i = 0; i < count; i++) {
        chain->certificates[i] = x509_from_der(ders[i], der_lens[i]);
        if (chain->certificates[i] == NULL ||
            OPENSSL_sk_push(chain->stack, chain->certificates[i]) == 0) {
            peer_chain_free(chain);
            return NULL;
        }
        // The stack holds a reference of its own to each certificate, as
        // OpenSSL's does. So a certificate that a program takes off it
        // with sk_X509_pop is the program's to free.
        (void)X509_up_ref(chain->certificates[i]);
    }
    return chain;
}

peer_chain *peer_chain_read(const ch_tls *report, int *failed) {
    const uint8_t *ders[UINT8_MAX];
    size_t der_lens[UINT8_MAX];
    size_t count = 0;
    *failed = 0;
    // A path holds 255 certificates at most (session_report.h).
    while (count < UINT8_MAX &&
           ch_peer_certificate(report, count, &ders[count], &der_lens[count]) == CH_OK) {
        count++;
    }
    if (count == 0) {
        return NULL;
    }
    peer_chain *chain = peer_chain_from_der(ders, der_lens, count);
    *failed = chain == NULL;
    return chain;
}

peer_chain *peer_chain_keep(peer_chain *chain) {
    if (chain != NULL) {
        (void)atomic_fetch_add(&chain->references, 1);
    }
    return chain;
}

void peer_chain_free(peer_chain *chain) {
    if (chain == NULL || atomic_fetch_sub(&chain->references, 1) > 1) {
        return;
    }
    // The references of the stack, for each certificate that it still
    // holds, and then the chain's own.
    for (int i = 0; i < OPENSSL_sk_num(chain->stack); i++) {
        X509_free(OPENSSL_sk_value(chain->stack, i));
    }
    for (size_t i = 0; i < chain->count; i++) {
        X509_free(chain->certificates[i]);
    }
    OPENSSL_sk_free(chain->stack);
    OPENSSL_free(chain);
}
