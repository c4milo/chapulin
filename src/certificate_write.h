// What the writers of a certificate request (certificate_request.c) and of
// a certificate (tbs_certificate.c, certificate_sign.c and
// ca_certificate_sign.c) share (docs/decisions.md 363, 364 and 369):
// the rule for a name, the DER of a header, a P-256 public key and a
// signature, and the signature itself. Bodies in certificate_write.c, in a
// CH_CERTIFICATE_REQUEST build alone.
#ifndef CH_CERTIFICATE_WRITE_H
#define CH_CERTIFICATE_WRITE_H

#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "p256_ecdh.h"
#include "p256_sign.h"

// The DER tags that a request and a certificate hold (X.690 section 8).
#define CERTIFICATE_TAG_BIT_STRING 0x03
#define CERTIFICATE_TAG_OCTET_STRING 0x04
#define CERTIFICATE_TAG_SEQUENCE 0x30
#define CERTIFICATE_TAG_DNS_NAME 0x82   // [2], an IA5String (RFC 5280 section 4.2.1.6)
#define CERTIFICATE_TAG_ATTRIBUTES 0xa0 // [0], constructed (RFC 2986 section 4.1)

// id-ce-subjectAltName, 2.5.29.17.
#define CERTIFICATE_SUBJECT_ALT_NAME_LEN 5
extern const uint8_t certificate_subject_alt_name[CERTIFICATE_SUBJECT_ALT_NAME_LEN];
// AlgorithmIdentifier of ecdsa-with-SHA256 (RFC 5758 section 3.2).
#define CERTIFICATE_ALGORITHM_LEN 12
extern const uint8_t certificate_algorithm[CERTIFICATE_ALGORITHM_LEN];
// SubjectPublicKeyInfo of a P-256 key (RFC 5480 section 2), the whole TLV:
// the bytes at certificate_public_key_start, then the
// uncompressed point 0x04||X||Y.
#define CERTIFICATE_PUBLIC_KEY_START_LEN 26
#define CERTIFICATE_PUBLIC_KEY_LEN (CERTIFICATE_PUBLIC_KEY_START_LEN + P256_POINT_LEN)
extern const uint8_t certificate_public_key_start[CERTIFICATE_PUBLIC_KEY_START_LEN];

// Whether name is one that certificate_request.h's rule takes: a host name
// of two labels or more, behind "*." or not.
int certificate_name_ok(const ch_dns_name *name);

// Whether the n bytes at random are not zeros alone, which a source that
// wrote nothing gives. n is at most CH_CERTIFICATE_REQUEST_NOISE_LEN.
int certificate_random_ok(const uint8_t *random, size_t n);

// The public point of priv under the caller's CPU value. Returns 0 when
// priv is not from 1 to n-1.
int certificate_public_point(uint32_t cpu, const uint8_t *priv, uint8_t point[P256_POINT_LEN]);

// The length of n bytes of content behind their tag and length (X.690
// section 8.1.3). The caller keeps n below 65,536.
size_t certificate_element_len(size_t n);
// That tag and length.
void certificate_write_header(wbuf *w, uint8_t tag, size_t n);

void certificate_write_public_key(wbuf *w, const uint8_t point[P256_POINT_LEN]);

// SIGNED { ... }, the shape of a request (RFC 2986 section 4.2) and of a
// certificate (RFC 5280 section 4.1): the signed SEQUENCE of info_len bytes
// of content, the algorithm, and the signature's BIT STRING. The first call
// gives the length of that content, and the last writes the part after the
// signed SEQUENCE.
size_t certificate_body_len(size_t info_len, size_t sig_len);
void certificate_write_signature(wbuf *w, const uint8_t *sig, size_t sig_len);

// The ECDSA signature under SHA-256 of the info_len bytes at info, which are
// public. noise is not zeros alone. Returns 0, with no signature, when the
// signer refuses.
int certificate_sign_info(uint32_t cpu, const uint8_t *priv, const uint8_t *noise,
                          const uint8_t *info, size_t info_len, uint8_t sig[P256_SIG_MAX],
                          size_t *sig_len);

#endif

#endif
