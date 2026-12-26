// Whether a key is a certificate's: X509_check_private_key. Contract in
// openssl/x509.h.
//
// chapulin's three key calls read a private key with a certificate and
// refuse a key that is not the certificate's (pem_files.h), so the layer
// compares no number of a key itself. Two public keys are equal where
// their certificates hold the same subjectPublicKeyInfo, which
// chapulin's reader found (x509_fields.h).
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include "cpu_statement.h"
#include "error_queue.h"
#include "evp_pkey.h"
#include "own_identity.h"
#include "x509_object.h"

// OpenSSL's type of key: each curve's key is an EC key.
static evp_pkey_kind kind_type(evp_pkey_kind kind) {
    if (kind == EVP_PKEY_KIND_ECDSA_P384 || kind == EVP_PKEY_KIND_ECDSA_P521) {
        return EVP_PKEY_KIND_ECDSA_P256;
    }
    return kind;
}

// The buffer each kind of private key needs beside the ECDSA P-256 buffers
// on the frame, or 0.
static size_t key_buffer_len(evp_pkey_kind kind) {
    if (kind == EVP_PKEY_KIND_RSA) {
        return sizeof(ch_rsa_priv);
    }
    return kind == EVP_PKEY_KIND_MLDSA87 ? IDENTITY_MLDSA_SECRET_LEN + IDENTITY_MLDSA_PUBLIC_LEN
                                         : 0;
}

// Runs chapulin's call of the private key's kind on its text with the
// certificate of der_len bytes at der, under the timing of a session.
// buffer holds key_buffer_len bytes. Returns 1 where the call takes the two.
static int private_key_read(const EVP_PKEY *key, const uint8_t *der, size_t der_len,
                            uint8_t *buffer) {
    uint32_t cpu = cpu_statement_value();
    uint8_t private_key[IDENTITY_ECDSA_PRIVATE_LEN];
    uint8_t public_key[IDENTITY_ECDSA_PUBLIC_LEN];
    int matches = 0;
    uint64_t entered = cpu_timing_enter();
    if (key->kind == EVP_PKEY_KIND_ECDSA_P256) {
        matches = ch_p256_key_from_pem(cpu, key->pem, key->pem_len, der, der_len, private_key,
                                       public_key) == CH_OK;
    } else if (key->kind == EVP_PKEY_KIND_RSA) {
        matches = ch_rsa_key_from_pem(cpu, key->pem, key->pem_len, der, der_len,
                                      (ch_rsa_priv *)buffer) == CH_OK;
    } else if (key->kind == EVP_PKEY_KIND_MLDSA87) {
        matches = ch_mldsa_key_from_pem(cpu, key->pem, key->pem_len, der, der_len, buffer,
                                        buffer + IDENTITY_MLDSA_SECRET_LEN) == CH_OK;
    }
    cpu_timing_leave(entered);
    OPENSSL_cleanse(private_key, sizeof private_key);
    return matches;
}

// 1 where the private key is the certificate's, 0 where it is not, and
// -1 with an error queued where a buffer cannot be allocated. Each buffer is
// wiped.
static int private_key_matches(const EVP_PKEY *key, const X509 *x) {
    size_t buffer_len = key_buffer_len(key->kind);
    uint8_t *buffer = buffer_len != 0 ? OPENSSL_malloc(buffer_len) : NULL;
    if (buffer_len != 0 && buffer == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return -1;
    }
    int matches = private_key_read(key, x->der, x->der_len, buffer);
    OPENSSL_clear_free(buffer, buffer_len);
    return matches;
}

// 1 where the public key of a certificate is x's: the two hold the same
// subjectPublicKeyInfo.
static int public_key_matches(const EVP_PKEY *key, const X509 *x) {
    const ch_x509_range *ours = &x->fields.public_key_info;
    const ch_x509_range *theirs = &key->certificate->fields.public_key_info;
    return ours->len == theirs->len && memcmp(ours->bytes, theirs->bytes, ours->len) == 0;
}

// 1 where key, of the type of x's key, is x's key, 0 where it is not, and
// -1 with an error queued where the layer cannot tell.
static int key_matches(const X509 *x, const EVP_PKEY *key) {
    if (key->pem != NULL) {
        return private_key_matches(key, x);
    }
    if (key->certificate != NULL) {
        return public_key_matches(key, x);
    }
    ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
             "the key holds its kind alone, as SSL_get_privatekey gives it, and no number");
    return -1;
}

int X509_check_private_key(const X509 *cert, const EVP_PKEY *pkey) {
    const EVP_PKEY *certificate_key = X509_get0_pubkey(cert);
    if (certificate_key == NULL) {
        ERRQ_PUT(ERR_LIB_X509, X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY, NULL);
        return 0;
    }
    // OpenSSL's comparison takes a key and itself, and gives 0 for a NULL
    // key.
    if (pkey == certificate_key) {
        return 1;
    }
    if (pkey != NULL && kind_type(pkey->kind) != kind_type(certificate_key->kind)) {
        ERRQ_PUT(ERR_LIB_X509, X509_R_KEY_TYPE_MISMATCH, NULL);
        return 0;
    }
    int matches = pkey != NULL ? key_matches(cert, pkey) : 0;
    if (matches == 0) {
        ERRQ_PUT(ERR_LIB_X509, X509_R_KEY_VALUES_MISMATCH, NULL);
    }
    return matches == 1;
}
