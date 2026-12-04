// Whether OpenSSL calls a certificate self-signed, which a root of a
// store must be to end a path without X509_V_FLAG_PARTIAL_CHAIN
// (docs/decisions.md 263). chapulin's readers read the certificate
// (x509_fields.h), and issuer_rules.h applies OpenSSL's rules to what
// they give (docs/decisions.md 267): the layer parses no certificate.
#ifndef CHAPULIN_OPENSSL_SELF_SIGNED_H
#define CHAPULIN_OPENSSL_SELF_SIGNED_H

#include <stddef.h>
#include <stdint.h>

// Returns 1 when the der_len bytes at der are one certificate that
// OpenSSL 3 takes as a self-signed issuer, and 0 otherwise. OpenSSL sets
// its EXFLAG_SS when:
//  - its issuer and its subject are equal byte for byte;
//  - an authorityKeyIdentifier's keyIdentifier equals the
//    subjectKeyIdentifier, where both are present;
//  - an authorityKeyIdentifier's serial number equals the certificate's,
//    and the first directoryName of its issuer equals the certificate's
//    issuer, byte for byte, where each is present;
//  - its key decodes, and its signature algorithm names the type of its
//    key, or names RSASSA-PSS beside an rsaEncryption key.
// It takes no certificate as an issuer that it marks invalid (its
// EXFLAG_INVALID). So the call returns 0 too for a certificate that a
// reader refuses, or that issuer_extensions_read marks invalid: one
// extension twice, a value that does not decode, or a proxy certificate
// that is a CA or names an alternative name. OpenSSL compares names in a
// canonical form, decodes fewer extensions and decodes more keys. So the
// call finds fewer certificates self-signed than OpenSSL, never more. It
// verifies no signature: OpenSSL does not either.
int self_signed(const uint8_t *der, size_t der_len);

#endif
