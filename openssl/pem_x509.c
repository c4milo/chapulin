// The PEM reads of a certificate, and its write. Contracts in
// openssl/pem.h.
//
// pem_text.c reads the block by OpenSSL's rules. chapulin's readers then
// read its bytes as one certificate (x509_object.h, x509_from_der), as
// they read a peer's. The write gives an X509's bytes as a block
// (pem_write.h).
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "error_queue.h"
#include "pem_text.h"
#include "pem_write.h"
#include "x509_object.h"

// The labels PEM_read_bio_X509 takes. OpenSSL's check_pem takes the
// older label as a certificate's too.
static int certificate_label(const char *label) {
    return strcmp(label, PEM_STRING_X509) == 0 || strcmp(label, PEM_STRING_X509_OLD) == 0;
}

// PEM_read_bio_X509_AUX also takes a trusted certificate's label.
static int trusted_certificate_label(const char *label) {
    return certificate_label(label) || strcmp(label, PEM_STRING_X509_TRUSTED) == 0;
}

// The read both calls make.
static X509 *read_certificate(BIO *bio, int (*wanted)(const char *label), const char *expecting,
                              X509 **x) {
    if (bio == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    pem_text text;
    pem_block block;
    pem_text_from_bio(&text, bio);
    if (!pem_text_read(&text, wanted, expecting, &block)) {
        return NULL;
    }
    X509 *read = NULL;
    if (strcmp(block.label, PEM_STRING_X509_TRUSTED) == 0) {
        // Its bytes hold the certificate's trust settings after the
        // certificate (X509_CERT_AUX), which the layer would drop.
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                 "the layer keeps no trust settings, so it reads no TRUSTED CERTIFICATE block");
    } else {
        read = x509_from_der(block.der, block.der_len);
        if (read == NULL) {
            ERRQ_PUT(ERR_LIB_PEM, ERR_R_ASN1_LIB, NULL);
        }
    }
    OPENSSL_free(block.der);
    if (read != NULL && x != NULL) {
        X509_free(*x);
        *x = read;
    }
    return read;
}

X509 *PEM_read_bio_X509(BIO *out, X509 **x, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    return read_certificate(out, certificate_label, "Expecting: " PEM_STRING_X509, x);
}

X509 *PEM_read_bio_X509_AUX(BIO *out, X509 **x, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    return read_certificate(out, trusted_certificate_label, "Expecting: " PEM_STRING_X509_TRUSTED,
                            x);
}

int PEM_write_bio_X509(BIO *out, const X509 *x) {
    if (out == NULL || x == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return 0;
    }
    size_t pem_len = 0;
    uint8_t *pem = pem_write_lines(PEM_STRING_X509, x->der, x->der_len, &pem_len);
    if (pem == NULL) {
        return 0;
    }
    // A certificate that chapulin's readers take holds 65,535 bytes of
    // content at most (x509_fields.h), so its text's length is an int's.
    int written = BIO_write(out, pem, (int)pem_len);
    OPENSSL_free(pem);
    // A BIO that takes no write queued its own error.
    return written == (int)pem_len;
}
