// OpenSSL's default security level, 2, for the key of a certificate that
// a context presents. OpenSSL 3.6.5 and 4.0.3 check it in
// ssl_security_cert, for SSL_CTX_use_certificate, the chain file and
// each certificate added to a chain: the key of each certificate must
// give 112 bits of security or more. The layer checks that level at
// each level that SSL_CTX_set_security_level sets, and refuses a
// connection of a context above it (docs/decisions.md 277 and 299). The
// identity calls include this header, and a program sees none of it.
#ifndef CHAPULIN_OPENSSL_KEY_SECURITY_H
#define CHAPULIN_OPENSSL_KEY_SECURITY_H

#include <stddef.h>
#include <stdint.h>

// The level the layer checks, and the highest level a context may set.
#define KEY_SECURITY_LEVEL 2

// The shortest RSA modulus that gives 112 bits of security, in bits (NIST
// SP 800-57 Part 1 section 5.6.1, as OpenSSL's EVP_PKEY_get_security_bits
// counts an RSA key).
#define KEY_SECURITY_RSA_BITS_MIN 2048

// 1 where the certificate of der_len bytes at der has a key at level 2:
// an RSA key of KEY_SECURITY_RSA_BITS_MIN bits or more, or a key of an
// algorithm that ch_x509_public_key_check takes, each of which gives 128
// bits or more (x509_fields.h). chapulin's readers read the key, and the
// layer reads no byte of it itself. Returns 0 with an error queued, as
// OpenSSL queues it: SSL_R_EE_KEY_TOO_SMALL where end_entity is 1, and
// SSL_R_CA_KEY_TOO_SMALL where it is 0. A key that chapulin's readers do
// not take returns 0 too, as OpenSSL's does where its key does not
// decode. So does a key that OpenSSL counts at level 2 and chapulin does
// not take, such as DSA or brainpoolP256r1.
int key_security_level_met(const uint8_t *der, size_t der_len, int end_entity);

#endif
