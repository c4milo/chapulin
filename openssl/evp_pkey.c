// The private keys a program reads from memory. Contracts in
// openssl/evp.h, openssl/pem.h, openssl/x509.h and evp_pkey.h.
//
// The layer reads no byte of a key itself. pem_text.c finds the block,
// and chapulin's key calls read its bytes, as they read a key file
// (pem_files.h). A key from DER is written as a block first.
#include "evp_pkey.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "bio_rest.h"
#include "chapulin_object.h"
#include "cpu_statement.h"
#include "error_queue.h"
#include "own_identity.h"
#include "pem_text.h"
#include "pem_write.h"

// Each of the three reads the key into storage of its own, which it
// wipes: the kind is all that the layer keeps of the call.
static int ecdsa_reads(uint32_t cpu, const uint8_t *pem, size_t pem_len) {
    uint8_t private_key[IDENTITY_ECDSA_PRIVATE_LEN];
    uint8_t public_key[IDENTITY_ECDSA_PUBLIC_LEN];
    int read = ch_p256_key_from_pem(cpu, pem, pem_len, NULL, 0, private_key, public_key) == CH_OK;
    OPENSSL_cleanse(private_key, sizeof private_key);
    return read;
}

static int rsa_reads(uint32_t cpu, const uint8_t *pem, size_t pem_len) {
    ch_rsa_priv *key = OPENSSL_malloc(sizeof *key);
    int read = key != NULL && ch_rsa_key_from_pem(cpu, pem, pem_len, NULL, 0, key) == CH_OK;
    OPENSSL_clear_free(key, sizeof *key);
    return read;
}

static int mldsa_reads(uint32_t cpu, const uint8_t *pem, size_t pem_len) {
    size_t keys_len = IDENTITY_MLDSA_SECRET_LEN + IDENTITY_MLDSA_PUBLIC_LEN;
    uint8_t *keys = OPENSSL_malloc(keys_len);
    int read = keys != NULL && ch_mldsa_key_from_pem(cpu, pem, pem_len, NULL, 0, keys,
                                                     keys + IDENTITY_MLDSA_SECRET_LEN) == CH_OK;
    OPENSSL_clear_free(keys, keys_len);
    return read;
}

// The kind of the key in pem, or EVP_PKEY_KIND_NONE for text that chapulin reads as none
// of the three. chapulin computes each key's public half, so the calls
// run under the timing its sessions run under.
static evp_pkey_kind key_kind(const uint8_t *pem, size_t pem_len) {
    uint32_t cpu = cpu_statement_value();
    uint64_t entered = cpu_timing_enter();
    evp_pkey_kind kind = EVP_PKEY_KIND_NONE;
    if (ecdsa_reads(cpu, pem, pem_len)) {
        kind = EVP_PKEY_KIND_ECDSA_P256;
    } else if (rsa_reads(cpu, pem, pem_len)) {
        kind = EVP_PKEY_KIND_RSA;
    } else if (mldsa_reads(cpu, pem, pem_len)) {
        kind = EVP_PKEY_KIND_MLDSA87;
    }
    cpu_timing_leave(entered);
    return kind;
}

EVP_PKEY *evp_pkey_from_der(const char *label, const uint8_t *der, size_t der_len) {
    size_t pem_len = 0;
    uint8_t *pem = pem_write_block(label, der, der_len, &pem_len);
    if (pem == NULL) {
        return NULL;
    }
    evp_pkey_kind kind = key_kind(pem, pem_len);
    EVP_PKEY *key = kind != EVP_PKEY_KIND_NONE ? OPENSSL_malloc(sizeof *key) : NULL;
    if (key == NULL) {
        OPENSSL_clear_free(pem, pem_len);
        if (kind != EVP_PKEY_KIND_NONE) {
            ERRQ_PUT(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE, NULL);
        }
        return NULL;
    }
    key->kind = kind;
    key->pem = pem;
    key->pem_len = pem_len;
    key->certificate = NULL;
    return key;
}

void EVP_PKEY_free(EVP_PKEY *pkey) {
    if (pkey == NULL) {
        return;
    }
    if (pkey->certificate != NULL) {
        // The key is a part of its certificate, which frees it with its
        // last reference: X509_get_pubkey took this one.
        X509_free(pkey->certificate);
        return;
    }
    OPENSSL_clear_free(pkey->pem, pkey->pem_len);
    OPENSSL_clear_free(pkey, sizeof *pkey);
}

// Where x is not NULL, frees the key it points at and writes key there.
static EVP_PKEY *give_key(EVP_PKEY *key, EVP_PKEY **x) {
    if (key != NULL && x != NULL) {
        EVP_PKEY_free(*x);
        *x = key;
    }
    return key;
}

// The labels of the blocks that PEM_read_bio_PrivateKey skips before a
// key: those OpenSSL skips in a file that holds a certificate and its key.
static int skipped_label(const char *label) {
    return strcmp(label, PEM_STRING_X509) == 0 || strcmp(label, PEM_STRING_X509_OLD) == 0 ||
           strcmp(label, PEM_STRING_X509_TRUSTED) == 0 || strcmp(label, PEM_STRING_X509_CRL) == 0 ||
           strcmp(label, PEM_STRING_PUBLIC) == 0;
}

static int key_label(const char *label) {
    return strcmp(label, PEM_STRING_PKCS8INF) == 0 || strcmp(label, PEM_STRING_ECPRIVATEKEY) == 0;
}

// The key of one block that the read took. It wipes the block's bytes.
static EVP_PKEY *block_key(pem_block *block, size_t header_len) {
    EVP_PKEY *key = NULL;
    if (header_len != 0) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                 "the block has a header: the layer reads no key under a password");
    } else {
        key = evp_pkey_from_der(block->label, block->der, block->der_len);
        if (key == NULL) {
            ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                     "not a key chapulin signs with: ECDSA P-256, RSA or ML-DSA-87");
        }
    }
    OPENSSL_clear_free(block->der, block->der_len);
    return key;
}

EVP_PKEY *PEM_read_bio_PrivateKey(BIO *out, EVP_PKEY **x, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    if (out == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    pem_text text;
    pem_block block;
    pem_text_from_bio(&text, out);
    // Each block takes two lines or more, so the text bound ends the loop
    // first.
    for (size_t blocks = 0; blocks < PEM_TEXT_LEN_MAX; blocks++) {
        size_t header_len = 0;
        int read = pem_text_next(&text, &block, &header_len);
        if (read <= 0) {
            if (read == 0) {
                ERRQ_PUT(ERR_LIB_PEM, PEM_R_NO_START_LINE, "Expecting: ANY PRIVATE KEY");
            }
            return NULL;
        }
        if (key_label(block.label)) {
            return give_key(block_key(&block, header_len), x);
        }
        // A block of another label may be a key, such as a PKCS #1 one.
        OPENSSL_clear_free(block.der, block.der_len);
        if (!skipped_label(block.label)) {
            ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                     "a block before the key that is not a certificate, a revocation list or "
                     "a public key");
            return NULL;
        }
    }
    ERRQ_PUT(ERR_LIB_PEM, PEM_R_NO_START_LINE, "Expecting: ANY PRIVATE KEY");
    return NULL;
}

EVP_PKEY *d2i_PrivateKey_bio(BIO *bp, EVP_PKEY **a) {
    if (bp == NULL) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    bio_rest rest;
    if (!bio_rest_read(bp, &rest)) {
        return NULL;
    }
    // chapulin reads DER through its PEM readers, so the bytes are
    // written as a PKCS #8 block, and else as a SEC 1 block.
    EVP_PKEY *key = evp_pkey_from_der(PEM_STRING_PKCS8INF, rest.bytes, rest.len);
    if (key == NULL) {
        key = evp_pkey_from_der(PEM_STRING_ECPRIVATEKEY, rest.bytes, rest.len);
    }
    bio_rest_free(&rest);
    if (key == NULL) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_UNSUPPORTED,
                 "not a PKCS #8 or SEC 1 key chapulin signs with: ECDSA P-256, RSA or ML-DSA-87");
    }
    return give_key(key, a);
}
