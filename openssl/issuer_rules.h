// OpenSSL's rules on an issuer, which X509_check_issued and the test of
// a self-signed root apply (docs/decisions.md 263 and 267). Each rule is
// OpenSSL 3's and 4's in crypto/x509/v3_purp.c, and reads what chapulin's
// readers give (x509_fields.h): the layer parses no certificate.
#ifndef CHAPULIN_OPENSSL_ISSUER_RULES_H
#define CHAPULIN_OPENSSL_ISSUER_RULES_H

#include <stdint.h>

#include "chapulin_object.h"

// Whether the issuer's subject and the subject's issuer are one Name,
// byte for byte, as ossl_x509_likely_issued asks first. OpenSSL compares
// the names in a canonical form, so the call finds fewer issuers than
// OpenSSL, never more. Returns 1 or 0.
int issuer_names_match(const ch_x509_fields *issuer, const ch_x509_fields *subject);

// Whether two certificates carry one issuer, byte for byte, and one
// serial number: OpenSSL 4 then takes them as one certificate. The
// readers hold both serial numbers to DER, so equal bytes are equal
// values, as ASN1_INTEGER_cmp compares them. Returns 1 or 0.
int issuer_same_serial(const ch_x509_fields *issuer, const ch_x509_fields *subject);

// What OpenSSL's ossl_x509v3_cache_extensions keeps of one certificate
// for the rules below: each field is set where its flag is 1.
typedef struct {
    // subjectKeyIdentifier's keyIdentifier, OpenSSL's skid.
    ch_x509_range subject_key;
    // authorityKeyIdentifier, OpenSSL's akid.
    ch_x509_authority_key_identifier authority;
    // keyUsage's bits, as ch_x509_key_usage_read writes them.
    uint16_t key_usage;
    uint8_t has_subject_key;
    uint8_t has_authority;
    uint8_t has_key_usage;
    // 1 when the certificate carries proxyCertInfo (RFC 3820 section
    // 3.8), OpenSSL's EXFLAG_PROXY.
    uint8_t proxy;
} issuer_extensions;

// Returns 1, with found filled, when OpenSSL does not mark the
// certificate invalid (its EXFLAG_INVALID), and 0 otherwise. The call
// returns 0 for a certificate:
//  - that carries one extnID twice, which RFC 5280 section 4.2 forbids;
//  - with an extension whose value ch_x509_extension_value_check
//    refuses;
//  - with proxyCertInfo beside a basicConstraints of cA TRUE, a
//    subjectAltName or an issuerAltName.
// OpenSSL marks a repeat of the extensions it decodes alone, and decodes
// fewer extensions than the value check knows. So the call refuses more
// certificates than OpenSSL, never fewer.
int issuer_extensions_read(const ch_x509_fields *fields, issuer_extensions *found);

// X509_check_akid: whether the subject's authorityKeyIdentifier names the
// issuer. Returns X509_V_OK where the subject carries none. Returns
// X509_V_ERR_AKID_SKID_MISMATCH where its keyIdentifier differs from the
// issuer's subjectKeyIdentifier and both are present. Returns
// X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH where its serial number differs
// from the issuer's, or its first directoryName from the issuer's issuer.
// OpenSSL compares the names in a canonical form, and the call compares
// their bytes.
int issuer_authority_check(const ch_x509_fields *issuer, const issuer_extensions *issuer_found,
                           const issuer_extensions *subject_found);

// check_sig_alg_match: whether the subject's signature algorithm names
// the type of the issuer's key. Returns X509_V_OK, or:
//  - X509_V_ERR_NO_ISSUER_PUBLIC_KEY where ch_x509_public_key_check
//    refuses the issuer's key, where OpenSSL decodes no key;
//  - X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM where the layer's table
//    has no row for the subject's signature algorithm;
//  - X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH where the algorithm names
//    another type of key. An rsaEncryption key also takes RSASSA-PSS.
int issuer_signature_check(const ch_x509_fields *issuer, const ch_x509_fields *subject);

// ossl_x509_signing_allowed: where the issuer carries a keyUsage, it sets
// keyCertSign, or digitalSignature for a proxy subject. Returns
// X509_V_OK, X509_V_ERR_KEYUSAGE_NO_CERTSIGN or
// X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE.
int issuer_signing_check(const issuer_extensions *issuer_found,
                         const issuer_extensions *subject_found);

// OpenSSL's EXFLAG_SS of a certificate that issuer_extensions_read took:
// issuer_names_match holds of it against itself, its
// authorityKeyIdentifier names itself, and its signature algorithm names
// its own key's type. Returns 1 or 0.
int issuer_self_signed(const ch_x509_fields *fields, const issuer_extensions *found);

#endif
