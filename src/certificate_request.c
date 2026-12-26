// ch_certificate_request_write (certificate_request.h, docs/decisions.md
// 363): the DER of a PKCS #10 request. The names, the public key and the
// signature are public. The private key passes through to p256_ecdh.c and
// p256_sign.c, and this file reads no byte of it. Outside a
// CH_CERTIFICATE_REQUEST build the file holds nothing, and the header's
// includes keep the unit from being empty.
#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "certificate_write.h"
#include "ch_assert.h"
#include "cpu.h"
#include "p256_ecdh.h"
#include "p256_sign.h"

#define TAG_SET 0x31

// INTEGER 0, and a Name of no attribute.
static const uint8_t VERSION_AND_SUBJECT[] = {0x02, 0x01, 0x00, 0x30, 0x00};
// extensionRequest, 1.2.840.113549.1.9.14 (RFC 2985 section 5.4.2).
static const uint8_t EXTENSION_REQUEST[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
                                            0xf7, 0x0d, 0x01, 0x09, 0x0e};

static int names_ok(const ch_dns_name *names, size_t count) {
    if (names == NULL || count == 0 || count > CH_CERTIFICATE_REQUEST_NAMES_MAX) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (!certificate_name_ok(&names[i])) {
            return 0;
        }
    }
    return 1;
}

// The lengths of the content of each constructed value around the names,
// from the inside out. DER writes a length before its content.
typedef struct {
    size_t names;      // GeneralNames
    size_t value;      // the OCTET STRING that holds it
    size_t extension;  // Extension
    size_t extensions; // Extensions
    size_t values;     // the attribute's SET
    size_t attribute;  // Attribute
    size_t attributes; // [0]
    size_t info;       // CertificationRequestInfo
} request_lengths;

// The length of the names' elements.
static size_t names_length(const ch_dns_name *names, size_t count) {
    size_t length = 0;
    for (size_t i = 0; i < count; i++) {
        length += certificate_element_len(names[i].len);
    }
    return length;
}

static request_lengths measure(size_t names) {
    request_lengths n = {.names = names};
    n.value = certificate_element_len(n.names);
    n.extension = CERTIFICATE_SUBJECT_ALT_NAME_LEN + certificate_element_len(n.value);
    n.extensions = certificate_element_len(n.extension);
    n.values = certificate_element_len(n.extensions);
    n.attribute = sizeof EXTENSION_REQUEST + certificate_element_len(n.values);
    n.attributes = certificate_element_len(n.attribute);
    n.info = sizeof VERSION_AND_SUBJECT + CERTIFICATE_PUBLIC_KEY_LEN +
             certificate_element_len(n.attributes);
    return n;
}

// CertificationRequestInfo (RFC 2986 section 4.1), the bytes the key signs.
static void write_info(wbuf *w, const request_lengths *n, const uint8_t point[P256_POINT_LEN],
                       const ch_dns_name *names, size_t count) {
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->info);
    wb_bytes(w, VERSION_AND_SUBJECT, sizeof VERSION_AND_SUBJECT);
    certificate_write_public_key(w, point);
    certificate_write_header(w, CERTIFICATE_TAG_ATTRIBUTES, n->attributes);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->attribute);
    wb_bytes(w, EXTENSION_REQUEST, sizeof EXTENSION_REQUEST);
    certificate_write_header(w, TAG_SET, n->values);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->extensions);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->extension);
    wb_bytes(w, certificate_subject_alt_name, CERTIFICATE_SUBJECT_ALT_NAME_LEN);
    certificate_write_header(w, CERTIFICATE_TAG_OCTET_STRING, n->value);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->names);
    for (size_t i = 0; i < count; i++) {
        certificate_write_header(w, CERTIFICATE_TAG_DNS_NAME, names[i].len);
        wb_bytes(w, names[i].name, names[i].len);
    }
}

int ch_certificate_request_write(uint32_t cpu, const uint8_t priv[32],
                                 const uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN],
                                 const ch_dns_name *names, size_t name_count, uint8_t *der,
                                 size_t der_cap, size_t *der_len) {
    *der_len = 0;
    uint8_t point[P256_POINT_LEN];
    if (!cpu_value_ok(cpu) || !names_ok(names, name_count) ||
        !certificate_random_ok(noise, P256_NOISE_LEN) ||
        !certificate_public_point(cpu, priv, point)) {
        return CH_EINVAL;
    }
    request_lengths n = measure(names_length(names, name_count));
    // The outer header comes first and states the signature's length, which
    // varies. So the info is written once at the start of der, where it is
    // signed, and once more behind the header. The buffer is the longest
    // signature's.
    if (der_cap < certificate_element_len(certificate_body_len(n.info, P256_SIG_MAX))) {
        return CH_ECAP;
    }
    wbuf w;
    wb_init(&w, der, der_cap);
    write_info(&w, &n, point, names, name_count);
    uint8_t sig[P256_SIG_MAX];
    size_t sig_len = 0;
    if (!certificate_sign_info(cpu, priv, noise, der, certificate_element_len(n.info), sig,
                               &sig_len)) {
        return CH_EINVAL;
    }
    wb_init(&w, der, der_cap);
    certificate_write_header(&w, CERTIFICATE_TAG_SEQUENCE, certificate_body_len(n.info, sig_len));
    write_info(&w, &n, point, names, name_count);
    certificate_write_signature(&w, sig, sig_len);
    CH_ASSERT(!w.err);
    *der_len = w.len;
    return CH_OK;
}

#endif
