// ch_ca_certificate_sign (certificate_request.h, docs/decisions.md 369): the
// DER of a CA's certificate, a root that signs itself or an intermediate
// under a root. The private key and the noise pass through to p256_ecdh.c
// and tbs_certificate.c, and this file reads no byte of the key. Every other
// byte is public. Outside a CH_CERTIFICATE_REQUEST build the file holds
// nothing.
#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "certificate_sign_read.h"
#include "certificate_write.h"
#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "p256_ecdh.h"
#include "sha256.h"
#include "tbs_certificate.h"
#include "webpki.h"
#include "webpki_time.h"

#define TAG_SET 0x31
#define TAG_UTF8_STRING 0x0c

// id-at-commonName, 2.5.4.3 (RFC 5280 appendix A.1).
static const uint8_t COMMON_NAME[] = {0x06, 0x03, 0x55, 0x04, 0x03};
// subjectKeyIdentifier (RFC 5280 section 4.2.1.2) but for its last
// KEY_IDENTIFIER_LEN bytes.
#define KEY_IDENTIFIER_LEN 20
static const uint8_t SUBJECT_KEY_IDENTIFIER[] = {0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
                                                 0x0e, 0x04, 0x16, 0x04, 0x14};
// basicConstraints, critical, with cA TRUE, but for the last byte, the
// pathLenConstraint (RFC 5280 section 4.2.1.9).
static const uint8_t BASIC_CONSTRAINTS[] = {0x30, 0x12, 0x06, 0x03, 0x55, 0x1d, 0x13,
                                            0x01, 0x01, 0xff, 0x04, 0x08, 0x30, 0x06,
                                            0x01, 0x01, 0xff, 0x02, 0x01};
// The CA certificates that may follow this one on a path.
#define ROOT_PATH_LEN 1
#define INTERMEDIATE_PATH_LEN 0
// keyUsage, critical, with keyCertSign alone (RFC 5280 section 4.2.1.3).
static const uint8_t KEY_CERT_SIGN[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01,
                                        0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x02, 0x04};

#define EXTENSIONS_LEN                                                                             \
    (sizeof SUBJECT_KEY_IDENTIFIER + KEY_IDENTIFIER_LEN + sizeof BASIC_CONSTRAINTS + 1 +           \
     sizeof KEY_CERT_SIGN)
// The Name around the longest common name: four headers and the identifier.
#define SUBJECT_MAX (8 + sizeof COMMON_NAME + CH_CA_NAME_LEN_MAX)

// 1 to CH_CA_NAME_LEN_MAX printable characters of ASCII, which a UTF8String
// holds as they are.
static int common_name_ok(const uint8_t *name, size_t len) {
    if (name == NULL || len == 0 || len > CH_CA_NAME_LEN_MAX) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (name[i] < ' ' || name[i] > '~') {
            return 0;
        }
    }
    return 1;
}

// A Name of one commonName (RFC 5280 section 4.1.2.4).
static ch_x509_range write_subject(uint8_t subject[SUBJECT_MAX], const uint8_t *name, size_t len) {
    const size_t attribute = sizeof COMMON_NAME + certificate_element_len(len);
    const size_t set = certificate_element_len(attribute);
    wbuf w;
    wb_init(&w, subject, SUBJECT_MAX);
    certificate_write_header(&w, CERTIFICATE_TAG_SEQUENCE, certificate_element_len(set));
    certificate_write_header(&w, TAG_SET, set);
    certificate_write_header(&w, CERTIFICATE_TAG_SEQUENCE, attribute);
    wb_bytes(&w, COMMON_NAME, sizeof COMMON_NAME);
    certificate_write_header(&w, TAG_UTF8_STRING, len);
    wb_bytes(&w, name, len);
    CH_ASSERT(!w.err);
    return (ch_x509_range){.bytes = subject, .len = w.len};
}

// The key identifier is the first 160 bits of the SHA-256 of the public key's
// point (RFC 7093 section 2, method 1).
static ch_x509_range write_ca_extensions(uint32_t cpu, uint8_t extensions[EXTENSIONS_LEN],
                                         const uint8_t *point, uint8_t path_len) {
    uint8_t digest[SHA256_LEN];
    sha256_of_cpu(cpu, point, P256_POINT_LEN, digest);
    wbuf w;
    wb_init(&w, extensions, EXTENSIONS_LEN);
    wb_bytes(&w, SUBJECT_KEY_IDENTIFIER, sizeof SUBJECT_KEY_IDENTIFIER);
    wb_bytes(&w, digest, KEY_IDENTIFIER_LEN);
    wb_bytes(&w, BASIC_CONSTRAINTS, sizeof BASIC_CONSTRAINTS);
    wb_u8(&w, path_len);
    wb_bytes(&w, KEY_CERT_SIGN, sizeof KEY_CERT_SIGN);
    CH_ASSERT(!w.err);
    return (ch_x509_range){.bytes = extensions, .len = w.len};
}

// Whether each pointer of the order is there: the request and the authority's
// certificate both, or neither. common_name_ok refuses a NULL name.
static int pointers_ok(const ch_ca_certificate_order *order) {
    return order != NULL && order->authority_priv != NULL && order->noise != NULL &&
           order->serial != NULL && (order->request == NULL) == (order->authority == NULL);
}

// The parts that come from the root's certificate and the request. The
// certificates under the intermediate are for servers and for clients, so the
// root must be able to issue for both. The two names differ, because a
// verifier looks an issuer up by its name. The two keys differ, because an
// intermediate exists so that the root's key signs rarely. A pathLenConstraint of 0 in the
// root's certificate admits no intermediate, and -1 stands for none.
static int gather_intermediate(uint32_t cpu, const ch_ca_certificate_order *order,
                               const uint8_t *authority_point, tbs_certificate *tbs) {
    certificate_issuer issuer;
    if (!certificate_read_authority(order->authority, order->authority_len,
                                    CH_CERTIFICATE_PURPOSE_SERVER, authority_point, &issuer) ||
        !certificate_read_authority(order->authority, order->authority_len,
                                    CH_CERTIFICATE_PURPOSE_CLIENT, authority_point, &issuer) ||
        !certificate_read_request(cpu, order->request, order->request_len, &tbs->point)) {
        return 0;
    }
    tbs->issuer = issuer.subject;
    tbs->authority_key_identifier = issuer.key_identifier;
    const int same_name =
        issuer.subject.len == tbs->subject.len &&
        ct_memeq_public(issuer.subject.bytes, tbs->subject.bytes, tbs->subject.len);
    const int same_key = ct_memeq_public(authority_point, tbs->point, P256_POINT_LEN);
    return issuer.path_len != 0 && !same_name && !same_key && tbs->not_after <= issuer.not_after;
}

int ch_ca_certificate_sign(uint32_t cpu, const ch_ca_certificate_order *order, uint8_t *der,
                           size_t der_cap, size_t *der_len) {
    *der_len = 0;
    uint8_t authority_point[P256_POINT_LEN];
    if (!cpu_value_ok(cpu) || !pointers_ok(order) ||
        !common_name_ok(order->common_name, order->common_name_len) ||
        !tbs_certificate_order_ok(order->not_before, order->not_after, order->noise,
                                  order->serial) ||
        !certificate_public_point(cpu, order->authority_priv, authority_point)) {
        return CH_EINVAL;
    }
    uint8_t subject[SUBJECT_MAX];
    tbs_certificate tbs = {
        .serial = order->serial,
        .not_before = webpki_pack_seconds(order->not_before),
        .not_after = webpki_pack_seconds(order->not_after),
        .subject = write_subject(subject, order->common_name, order->common_name_len),
    };
    uint8_t path_len = INTERMEDIATE_PATH_LEN;
    if (order->request == NULL) { // a root
        tbs.issuer = tbs.subject;
        tbs.point = authority_point;
        path_len = ROOT_PATH_LEN;
    } else if (!gather_intermediate(cpu, order, authority_point, &tbs)) {
        return CH_EINVAL;
    }
    uint8_t extensions[EXTENSIONS_LEN];
    tbs.extensions = write_ca_extensions(cpu, extensions, tbs.point, path_len);
    return tbs_certificate_sign(cpu, &tbs, order->authority_priv, order->noise, der, der_cap,
                                der_len);
}

#endif
