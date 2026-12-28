// The readers of ch_certificate_sign and ch_ca_certificate_sign. Contract in
// certificate_sign_read.h. This is a certificate file (INV-5): it reads a request through
// x509_der.c's canonical readers, and the authority's certificate through
// the readers a session's walk uses. Every byte here is public. Outside a
// CH_CERTIFICATE_REQUEST build the file holds nothing.
#include "certificate_sign_read.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "certificate_write.h"
#include "ct.h"
#include "p256.h"
#include "sha256.h"
#include "webpki.h"
#include "x509_der.h"
#include "x509_fields_read.h"

_Static_assert(CH_CERTIFICATE_AUTHORITY_LEN_MAX == CH_WEBPKI_CERT_MAX,
               "certificate_request.h states the walk's cap");

// version: INTEGER 0, v1 (RFC 2986 section 4.1).
static const uint8_t REQUEST_VERSION[] = {0x02, 0x01, 0x00};
// The content of id-ce-subjectKeyIdentifier, 2.5.29.14.
static const uint8_t SUBJECT_KEY_IDENTIFIER[] = {0x55, 0x1d, 0x0e};

// CertificationRequestInfo's content: version, subject, subjectPKInfo and
// attributes. The subject and the attributes are framed and not read.
static int read_info(const uint8_t *info, size_t info_len, const uint8_t **point) {
    rbuf r;
    rb_init(&r, info, info_len);
    if (!x509_read_exact(&r, REQUEST_VERSION, sizeof REQUEST_VERSION) ||
        !x509_skip(&r, CERTIFICATE_TAG_SEQUENCE) ||
        !x509_read_exact(&r, certificate_public_key_start, CERTIFICATE_PUBLIC_KEY_START_LEN)) {
        return 0;
    }
    *point = rb_bytes(&r, P256_POINT_LEN);
    return *point != NULL && (*point)[0] == 0x04 && x509_skip(&r, CERTIFICATE_TAG_ATTRIBUTES) &&
           rb_left(&r) == 0;
}

int certificate_read_request(uint32_t cpu, const uint8_t *request, size_t request_len,
                             const uint8_t **point) {
    rbuf r;
    rb_init(&r, request, request_len);
    size_t len = 0;
    if (!x509_read_header(&r, CERTIFICATE_TAG_SEQUENCE, &len) || len != rb_left(&r)) {
        return 0;
    }
    // The signature covers the info with its header.
    const uint8_t *signed_bytes = request + (request_len - len);
    if (!x509_read_header(&r, CERTIFICATE_TAG_SEQUENCE, &len)) {
        return 0;
    }
    const uint8_t *info = rb_bytes(&r, len);
    const uint8_t *sig = NULL;
    size_t sig_len = 0;
    if (info == NULL || !read_info(info, len, point) ||
        !x509_read_exact(&r, certificate_algorithm, CERTIFICATE_ALGORITHM_LEN) ||
        !x509_read_bitstring(&r, &sig, &sig_len) || rb_left(&r) != 0) {
        return 0;
    }
    uint8_t digest[SHA256_LEN];
    sha256_of_cpu(cpu, signed_bytes, (size_t)(info - signed_bytes) + len, digest);
    // The verifier holds the point to the curve.
    return p256_ecdsa_verify_cpu(cpu, *point + 1, digest, sig, sig_len);
}

// The subjectKeyIdentifier of the certificate, which has one byte or more.
// webpki_parse_anchor_certificate has refused a second extension of one id.
static int read_key_identifier(const uint8_t *authority, size_t authority_len,
                               ch_x509_range *key_identifier) {
    ch_x509_fields fields;
    if (x509_fields_read_uncompared(authority, authority_len, &fields) != CH_OK) {
        return 0;
    }
    ch_x509_extension extension;
    while (x509_extension_next(&fields.extensions, &extension) == 1) {
        if (extension.id.len == sizeof SUBJECT_KEY_IDENTIFIER &&
            ct_memeq_public(extension.id.bytes, SUBJECT_KEY_IDENTIFIER,
                            sizeof SUBJECT_KEY_IDENTIFIER)) {
            return x509_subject_key_identifier_read(&extension.value, key_identifier) == CH_OK &&
                   key_identifier->len != 0;
        }
    }
    return 0;
}

int certificate_read_authority(const uint8_t *authority, size_t authority_len, uint8_t purpose,
                               const uint8_t point[P256_POINT_LEN], certificate_issuer *issuer) {
    webpki_cert cert;
    uint8_t alert = 0; // no session here sends it
    // An extendedKeyUsage of the authority must hold the purpose.
    int arm =
        purpose == CH_CERTIFICATE_PURPOSE_CLIENT ? WEBPKI_ARM_CLIENT_ISSUER : WEBPKI_ARM_ISSUER;
    if (webpki_parse_anchor_certificate(authority, authority_len, arm, &cert, &alert) != CH_OK ||
        !webpki_values_ok(authority, authority_len)) {
        return 0;
    }
    if (cert.spki.alg != WEBPKI_KEY_P256 ||
        !ct_memeq_public(cert.spki.key, point + 1, P256_POINT_LEN - 1)) {
        return 0;
    }
    // A Name of no attribute is its header alone.
    if (cert.subject_len <= 2 ||
        !read_key_identifier(authority, authority_len, &issuer->key_identifier)) {
        return 0;
    }
    issuer->subject = (ch_x509_range){.bytes = cert.subject, .len = cert.subject_len};
    issuer->not_after = cert.not_after;
    issuer->path_len = cert.path_len;
    return 1;
}

#endif
