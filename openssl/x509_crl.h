// What an X509_CRL holds. The x509_, pem_ and trust_ files of the layer
// include this header, and a program sees none of it.
#ifndef CHAPULIN_OPENSSL_X509_CRL_H
#define CHAPULIN_OPENSSL_X509_CRL_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/x509.h>

struct X509_crl_st {
    size_t der_len;
    uint8_t der[]; // der_len bytes: one CertificateList (RFC 5280 section 5.1)
};

// A copy of the der_len bytes at der as an X509_CRL. It takes the list
// that ch_crls_from_pem takes from a file that holds it alone, as
// X509_STORE_load_file reads one (docs/decisions.md 262): the layer
// writes the bytes as one X509 CRL block and hands the block to chapulin,
// which reads the list. Returns NULL with an error queued:
// ERR_R_MALLOC_FAILURE when an allocation fails, and ERR_R_UNSUPPORTED
// for bytes that chapulin does not take as a list its server applies.
X509_CRL *x509_crl_from_der(const uint8_t *der, size_t der_len);

// A copy of the der_len bytes at der as an X509_CRL, with no check: the
// bytes of a list that chapulin took already, as a store holds it.
// Returns NULL with ERR_R_MALLOC_FAILURE queued when the allocation
// fails.
X509_CRL *x509_crl_copy(const uint8_t *der, size_t der_len);

#endif
