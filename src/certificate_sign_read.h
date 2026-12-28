// What ch_certificate_sign and ch_ca_certificate_sign read
// (docs/decisions.md 364 and 369): the public key of a certificate request,
// and the names, the end and the key of the authority's certificate. A certificate file (INV-5).
// Bodies in certificate_sign_read.c, in a CH_CERTIFICATE_REQUEST build alone.
#ifndef CH_CERTIFICATE_SIGN_READ_H
#define CH_CERTIFICATE_SIGN_READ_H

#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "p256_ecdh.h"
#include "x509_fields.h"

// Reads the request_len bytes at request as one CertificationRequest in DER
// (RFC 2986 section 4) for a P-256 key and verifies its signature under
// that key. Returns 1 with *point the uncompressed point inside request,
// P256_POINT_LEN bytes, and 0 for anything else.
int certificate_read_request(uint32_t cpu, const uint8_t *request, size_t request_len,
                             const uint8_t **point);

// What a certificate takes from its issuer's. The ranges are inside the
// bytes the caller passed.
typedef struct {
    ch_x509_range subject;        // the Name's whole TLV
    ch_x509_range key_identifier; // subjectKeyIdentifier's content
    uint64_t not_after;           // packed, see webpki_read_time
    int path_len;                 // pathLenConstraint, -1 when absent
} certificate_issuer;

// Reads the authority_len bytes at authority as the certificate of a CA that
// may issue for purpose, a CH_CERTIFICATE_PURPOSE_ value, by the rules of
// webpki_parse_anchor_certificate. Its key must be the P-256 key of point.
// Returns 1 with *issuer written, and 0 for anything else.
int certificate_read_authority(const uint8_t *authority, size_t authority_len, uint8_t purpose,
                               const uint8_t point[P256_POINT_LEN], certificate_issuer *issuer);

#endif

#endif
