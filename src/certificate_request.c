// ch_certificate_request_write (certificate_request.h, docs/decisions.md
// 363): the DER of a PKCS #10 request. The names, the public key and the
// signature are public. The private key passes through to p256_ecdh.c and
// p256_sign.c, and this file reads no byte of it. Outside a
// CH_CERTIFICATE_REQUEST build the file holds nothing, and the header's
// includes keep the unit from being empty.
#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "ch_assert.h"
#include "cpu.h"
#include "ct.h"
#include "p256_ecdh.h"
#include "p256_sign.h"
#include "sha256.h"
#include "webpki_name.h"
#include "widemul.h"

_Static_assert(CH_CERTIFICATE_REQUEST_NOISE_LEN == P256_NOISE_LEN,
               "certificate_request.h states the signer's noise length");

// The DER tags of a request (X.690 section 8).
#define TAG_OCTET_STRING 0x04
#define TAG_SEQUENCE 0x30
#define TAG_SET 0x31
#define TAG_BIT_STRING 0x03
#define TAG_ATTRIBUTES 0xa0 // [0], constructed (RFC 2986 section 4.1)
#define TAG_DNS_NAME 0x82   // [2], an IA5String (RFC 5280 section 4.2.1.6)

// INTEGER 0, and a Name of no attribute.
static const uint8_t VERSION_AND_SUBJECT[] = {0x02, 0x01, 0x00, 0x30, 0x00};
// SubjectPublicKeyInfo up to the point: id-ecPublicKey with prime256v1 and
// a BIT STRING with no unused bit (RFC 5480 section 2).
static const uint8_t PUBLIC_KEY_START[] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                                           0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                                           0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};
// extensionRequest, 1.2.840.113549.1.9.14 (RFC 2985 section 5.4.2).
static const uint8_t EXTENSION_REQUEST[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
                                            0xf7, 0x0d, 0x01, 0x09, 0x0e};
// id-ce-subjectAltName, 2.5.29.17.
static const uint8_t SUBJECT_ALT_NAME[] = {0x06, 0x03, 0x55, 0x1d, 0x11};
// AlgorithmIdentifier of ecdsa-with-SHA256 (RFC 5758 section 3.2).
static const uint8_t SIGNATURE_ALGORITHM[] = {0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
                                              0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};

// Whether name is one the header's rule takes: a host name of two labels or
// more, behind "*." or not.
static int name_ok(const ch_dns_name *name) {
    if (name->name == NULL || name->len > CH_DNS_NAME_LEN_MAX) {
        return 0;
    }
    int wildcard = name->len > 2 && name->name[0] == '*' && name->name[1] == '.';
    const uint8_t *host = name->name + (wildcard ? 2 : 0);
    size_t host_len = name->len - (wildcard ? 2 : 0);
    int dots = 0;
    for (size_t i = 0; i < host_len; i++) {
        dots += host[i] == '.';
    }
    return dots >= 1 && webpki_hostname_ok(host, host_len);
}

static int names_ok(const ch_dns_name *names, size_t count) {
    if (names == NULL || count == 0 || count > CH_CERTIFICATE_REQUEST_NAMES_MAX) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (!name_ok(&names[i])) {
            return 0;
        }
    }
    return 1;
}

static int noise_ok(const uint8_t noise[P256_NOISE_LEN]) {
    static const uint8_t zeros[P256_NOISE_LEN] = {0};
    // The return code says whether the noise was zeros alone.
    return ct_memeq_public(noise, zeros, sizeof zeros) == 0;
}

// The bytes of a tag and a length before n bytes of content (X.690 section
// 8.1.3). The names' caps keep n below 65,536.
static size_t header_len(size_t n) {
    if (n < 0x80) {
        return 2;
    }
    return n < 0x100 ? 3 : 4;
}

static void write_header(wbuf *w, uint8_t tag, size_t n) {
    wb_u8(w, tag);
    if (n < 0x80) {
        wb_u8(w, (uint8_t)n);
    } else if (n < 0x100) {
        wb_u8(w, 0x81);
        wb_u8(w, (uint8_t)n);
    } else {
        wb_u8(w, 0x82);
        wb_u16(w, (uint16_t)n);
    }
}

// The length of n bytes of content with their header.
static size_t element_len(size_t n) {
    return header_len(n) + n;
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
        length += element_len(names[i].len);
    }
    return length;
}

static request_lengths measure(size_t names) {
    request_lengths n = {.names = names};
    n.value = element_len(n.names);
    n.extension = sizeof SUBJECT_ALT_NAME + element_len(n.value);
    n.extensions = element_len(n.extension);
    n.values = element_len(n.extensions);
    n.attribute = sizeof EXTENSION_REQUEST + element_len(n.values);
    n.attributes = element_len(n.attribute);
    n.info = sizeof VERSION_AND_SUBJECT + sizeof PUBLIC_KEY_START + P256_POINT_LEN +
             element_len(n.attributes);
    return n;
}

// The length of the CertificationRequest's content: the info, the algorithm
// and the BIT STRING of a signature of sig_len bytes.
static size_t body_len(const request_lengths *n, size_t sig_len) {
    return element_len(n->info) + sizeof SIGNATURE_ALGORITHM + element_len(1 + sig_len);
}

// CertificationRequestInfo (RFC 2986 section 4.1), the bytes the key signs.
static void write_info(wbuf *w, const request_lengths *n, const uint8_t point[P256_POINT_LEN],
                       const ch_dns_name *names, size_t count) {
    write_header(w, TAG_SEQUENCE, n->info);
    wb_bytes(w, VERSION_AND_SUBJECT, sizeof VERSION_AND_SUBJECT);
    wb_bytes(w, PUBLIC_KEY_START, sizeof PUBLIC_KEY_START);
    wb_bytes(w, point, P256_POINT_LEN);
    write_header(w, TAG_ATTRIBUTES, n->attributes);
    write_header(w, TAG_SEQUENCE, n->attribute);
    wb_bytes(w, EXTENSION_REQUEST, sizeof EXTENSION_REQUEST);
    write_header(w, TAG_SET, n->values);
    write_header(w, TAG_SEQUENCE, n->extensions);
    write_header(w, TAG_SEQUENCE, n->extension);
    wb_bytes(w, SUBJECT_ALT_NAME, sizeof SUBJECT_ALT_NAME);
    write_header(w, TAG_OCTET_STRING, n->value);
    write_header(w, TAG_SEQUENCE, n->names);
    for (size_t i = 0; i < count; i++) {
        write_header(w, TAG_DNS_NAME, names[i].len);
        wb_bytes(w, names[i].name, names[i].len);
    }
}

// The signature of the info_len bytes at info. Every byte is public but
// the key and the noise, which p256_sign.c wipes its copies of.
static int sign_info(uint32_t cpu, const uint8_t *priv, const uint8_t *noise, const uint8_t *info,
                     size_t info_len, uint8_t sig[P256_SIG_MAX], size_t *sig_len) {
    uint8_t digest[SHA256_LEN];
    sha256 s;
    sha256_init(&s);
    sha256_update_cpu(cpu, &s, info, info_len);
    sha256_final_cpu(cpu, &s, digest);
    return p256_sign_hedged_cpu(cpu, priv, digest, noise, sig, P256_SIG_MAX, sig_len);
}

// The public point of priv, and 0 when priv is no scalar.
static int public_point(uint32_t cpu, const uint8_t *priv, uint8_t point[P256_POINT_LEN]) {
    uint8_t scalar[P256_SCALAR_LEN];
    int ok = p256_ecdh_keygen_cpu(cpu, widemul_of_cpu(cpu), priv, scalar, point);
    ct_wipe(scalar, sizeof scalar);
    // Public: the return code says whether the key is usable.
    CT_DECLASSIFY(&ok, sizeof ok);
    return ok;
}

int ch_certificate_request_write(uint32_t cpu, const uint8_t priv[32],
                                 const uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN],
                                 const ch_dns_name *names, size_t name_count, uint8_t *der,
                                 size_t der_cap, size_t *der_len) {
    *der_len = 0;
    uint8_t point[P256_POINT_LEN];
    if (!cpu_value_ok(cpu) || !names_ok(names, name_count) || !noise_ok(noise) ||
        !public_point(cpu, priv, point)) {
        return CH_EINVAL;
    }
    request_lengths n = measure(names_length(names, name_count));
    // The outer header comes first and states the signature's length, which
    // varies. So the info is written once at the start of der, where it is
    // signed, and once more behind the header. The room is the longest
    // signature's.
    if (der_cap < element_len(body_len(&n, P256_SIG_MAX))) {
        return CH_ECAP;
    }
    wbuf w;
    wb_init(&w, der, der_cap);
    write_info(&w, &n, point, names, name_count);
    uint8_t sig[P256_SIG_MAX];
    size_t sig_len = 0;
    if (!sign_info(cpu, priv, noise, der, element_len(n.info), sig, &sig_len)) {
        return CH_EINVAL;
    }
    wb_init(&w, der, der_cap);
    write_header(&w, TAG_SEQUENCE, body_len(&n, sig_len));
    write_info(&w, &n, point, names, name_count);
    wb_bytes(&w, SIGNATURE_ALGORITHM, sizeof SIGNATURE_ALGORITHM);
    write_header(&w, TAG_BIT_STRING, 1 + sig_len);
    wb_u8(&w, 0x00);
    wb_bytes(&w, sig, sig_len);
    CH_ASSERT(!w.err);
    *der_len = w.len;
    return CH_OK;
}

#endif
