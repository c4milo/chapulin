// ch_certificate_sign (certificate_request.h, docs/decisions.md 364): the
// DER of the certificate (RFC 5280 section 4.1), a server's or a client's,
// that answers a certificate request. The private key and the noise pass
// through to p256_ecdh.c and p256_sign.c, and this file reads no byte of the
// key. Every other byte is public. Outside a CH_CERTIFICATE_REQUEST build
// the file holds nothing.
#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "certificate_sign_read.h"
#include "certificate_write.h"
#include "ch_assert.h"
#include "cpu.h"
#include "p256_ecdh.h"
#include "p256_sign.h"
#include "webpki.h"
#include "webpki_time.h"

#define TAG_INTEGER 0x02
#define TAG_EXTENSIONS 0xa3     // [3], constructed (RFC 5280 section 4.1)
#define TAG_KEY_IDENTIFIER 0x80 // [0], an OCTET STRING (RFC 5280 section 4.2.1.1)

// [0] INTEGER 2, version 3.
static const uint8_t VERSION[] = {0xa0, 0x03, 0x02, 0x01, 0x02};
static const uint8_t EMPTY_SUBJECT[] = {0x30, 0x00};
// id-ce-authorityKeyIdentifier, 2.5.29.35.
static const uint8_t AUTHORITY_KEY_IDENTIFIER[] = {0x06, 0x03, 0x55, 0x1d, 0x23};
// Two whole Extensions but for their last byte: keyUsage, critical, with
// digitalSignature alone (RFC 5280 section 4.2.1.3), and extendedKeyUsage
// with one id-kp purpose, whose last arc write_extensions writes (section
// 4.2.1.12).
static const uint8_t USAGES[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
                                 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13,
                                 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a,
                                 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03};
#define SERVER_AUTH 0x01 // id-kp-serverAuth, { id-kp 1 }
#define CLIENT_AUTH 0x02 // id-kp-clientAuth, { id-kp 2 }
// critical: BOOLEAN TRUE.
static const uint8_t CRITICAL[] = {0x01, 0x01, 0xff};

// The parts of a certificate that vary.
typedef struct {
    certificate_issuer issuer;
    const uint8_t *serial;
    const uint8_t *point;
    ch_dns_name name;
    uint64_t not_before; // both packed, see webpki_read_time
    uint64_t not_after;
    uint8_t purpose_arc; // the last arc of the id-kp purpose
} certificate_parts;

// The lengths of the content of each constructed value, from the inside
// out. DER writes a length before its content.
typedef struct {
    size_t authority_value;     // AuthorityKeyIdentifier
    size_t authority_octets;    // the OCTET STRING that holds it
    size_t authority_extension; // Extension
    size_t names;               // GeneralNames
    size_t names_octets;        // the OCTET STRING that holds it
    size_t names_extension;     // Extension
    size_t extensions;          // Extensions
    size_t extensions_field;    // [3]
    size_t validity;            // Validity
    size_t info;                // TBSCertificate
} certificate_lengths;

static certificate_lengths measure(const certificate_parts *parts) {
    certificate_lengths n;
    n.authority_value = certificate_element_len(parts->issuer.key_identifier.len);
    n.authority_octets = certificate_element_len(n.authority_value);
    n.authority_extension =
        sizeof AUTHORITY_KEY_IDENTIFIER + certificate_element_len(n.authority_octets);
    n.names = certificate_element_len(parts->name.len);
    n.names_octets = certificate_element_len(n.names);
    n.names_extension = CERTIFICATE_SUBJECT_ALT_NAME_LEN + sizeof CRITICAL +
                        certificate_element_len(n.names_octets);
    n.extensions = certificate_element_len(n.authority_extension) + sizeof USAGES +
                   sizeof parts->purpose_arc + certificate_element_len(n.names_extension);
    n.extensions_field = certificate_element_len(n.extensions);
    n.validity = webpki_time_len(parts->not_before) + webpki_time_len(parts->not_after);
    n.info = sizeof VERSION + certificate_element_len(CH_CERTIFICATE_SERIAL_LEN) +
             CERTIFICATE_ALGORITHM_LEN + parts->issuer.subject.len +
             certificate_element_len(n.validity) + sizeof EMPTY_SUBJECT +
             CERTIFICATE_PUBLIC_KEY_LEN + certificate_element_len(n.extensions_field);
    return n;
}

static void write_extensions(wbuf *w, const certificate_lengths *n,
                             const certificate_parts *parts) {
    certificate_write_header(w, TAG_EXTENSIONS, n->extensions_field);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->extensions);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->authority_extension);
    wb_bytes(w, AUTHORITY_KEY_IDENTIFIER, sizeof AUTHORITY_KEY_IDENTIFIER);
    certificate_write_header(w, CERTIFICATE_TAG_OCTET_STRING, n->authority_octets);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->authority_value);
    certificate_write_header(w, TAG_KEY_IDENTIFIER, parts->issuer.key_identifier.len);
    wb_bytes(w, parts->issuer.key_identifier.bytes, parts->issuer.key_identifier.len);
    wb_bytes(w, USAGES, sizeof USAGES);
    wb_u8(w, parts->purpose_arc);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->names_extension);
    wb_bytes(w, certificate_subject_alt_name, CERTIFICATE_SUBJECT_ALT_NAME_LEN);
    wb_bytes(w, CRITICAL, sizeof CRITICAL);
    certificate_write_header(w, CERTIFICATE_TAG_OCTET_STRING, n->names_octets);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->names);
    certificate_write_header(w, CERTIFICATE_TAG_DNS_NAME, parts->name.len);
    wb_bytes(w, parts->name.name, parts->name.len);
}

// TBSCertificate (RFC 5280 section 4.1), the bytes the authority signs.
static void write_info(wbuf *w, const certificate_lengths *n, const certificate_parts *parts) {
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->info);
    wb_bytes(w, VERSION, sizeof VERSION);
    // The top bits 01 keep the INTEGER positive and in its shortest form.
    certificate_write_header(w, TAG_INTEGER, CH_CERTIFICATE_SERIAL_LEN);
    wb_u8(w, (uint8_t)((parts->serial[0] & 0x3f) | 0x40));
    wb_bytes(w, parts->serial + 1, CH_CERTIFICATE_SERIAL_LEN - 1);
    wb_bytes(w, certificate_algorithm, CERTIFICATE_ALGORITHM_LEN);
    wb_bytes(w, parts->issuer.subject.bytes, parts->issuer.subject.len);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->validity);
    webpki_write_time(w, parts->not_before);
    webpki_write_time(w, parts->not_after);
    wb_bytes(w, EMPTY_SUBJECT, sizeof EMPTY_SUBJECT);
    certificate_write_public_key(w, parts->point);
    write_extensions(w, n, parts);
}

// Whether each pointer of the order is there. certificate_name_ok refuses a
// NULL name.
static int pointers_ok(const ch_certificate_order *order) {
    return order != NULL && order->request != NULL && order->authority != NULL &&
           order->authority_priv != NULL && order->noise != NULL && order->serial != NULL;
}

// The rules that read no certificate and no request.
static int order_ok(const ch_certificate_order *order) {
    return certificate_name_ok(&order->name) && order->not_before < order->not_after &&
           order->not_after <= WEBPKI_SECONDS_MAX &&
           (order->purpose == CH_CERTIFICATE_PURPOSE_SERVER ||
            order->purpose == CH_CERTIFICATE_PURPOSE_CLIENT) &&
           certificate_random_ok(order->noise, CH_CERTIFICATE_REQUEST_NOISE_LEN) &&
           certificate_random_ok(order->serial, CH_CERTIFICATE_SERIAL_LEN);
}

// The certificate's parts, from an order whose own rules hold.
static int gather(uint32_t cpu, const ch_certificate_order *order, certificate_parts *parts) {
    uint8_t authority_point[P256_POINT_LEN];
    if (!certificate_public_point(cpu, order->authority_priv, authority_point) ||
        !certificate_read_authority(order->authority, order->authority_len, order->purpose,
                                    authority_point, &parts->issuer) ||
        !certificate_read_request(cpu, order->request, order->request_len, &parts->point)) {
        return 0;
    }
    parts->serial = order->serial;
    parts->name = order->name;
    parts->purpose_arc =
        order->purpose == CH_CERTIFICATE_PURPOSE_CLIENT ? CLIENT_AUTH : SERVER_AUTH;
    parts->not_before = webpki_pack_seconds(order->not_before);
    parts->not_after = webpki_pack_seconds(order->not_after);
    return parts->not_after <= parts->issuer.not_after;
}

int ch_certificate_sign(uint32_t cpu, const ch_certificate_order *order, uint8_t *der,
                        size_t der_cap, size_t *der_len) {
    *der_len = 0;
    certificate_parts parts;
    if (!cpu_value_ok(cpu) || !pointers_ok(order) || !order_ok(order) ||
        !gather(cpu, order, &parts)) {
        return CH_EINVAL;
    }
    certificate_lengths n = measure(&parts);
    // As ch_certificate_request_write does: the info is written once at the
    // start of der, where it is signed, and once more behind the outer
    // header, which states the signature's length.
    if (der_cap < certificate_element_len(certificate_body_len(n.info, P256_SIG_MAX))) {
        return CH_ECAP;
    }
    wbuf w;
    wb_init(&w, der, der_cap);
    write_info(&w, &n, &parts);
    uint8_t sig[P256_SIG_MAX];
    size_t sig_len = 0;
    if (!certificate_sign_info(cpu, order->authority_priv, order->noise, der,
                               certificate_element_len(n.info), sig, &sig_len)) {
        return CH_EINVAL;
    }
    wb_init(&w, der, der_cap);
    certificate_write_header(&w, CERTIFICATE_TAG_SEQUENCE, certificate_body_len(n.info, sig_len));
    write_info(&w, &n, &parts);
    certificate_write_signature(&w, sig, sig_len);
    CH_ASSERT(!w.err);
    *der_len = w.len;
    return CH_OK;
}

#endif
