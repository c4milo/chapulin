// ch_certificate_sign (certificate_request.h, docs/decisions.md 364): the
// DER of the certificate (RFC 5280 section 4.1), a server's or a client's,
// that answers a certificate request. The private key and the noise pass
// through to p256_ecdh.c and tbs_certificate.c, and this file reads no byte
// of the key. Every other byte is public. Outside a CH_CERTIFICATE_REQUEST
// build the file holds nothing.
#include "certificate_request.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "certificate_sign_read.h"
#include "certificate_write.h"
#include "ch_assert.h"
#include "cpu.h"
#include "p256_ecdh.h"
#include "tbs_certificate.h"
#include "webpki.h"
#include "webpki_time.h"

static const uint8_t EMPTY_SUBJECT[] = {0x30, 0x00};
// Two whole Extensions but for their last byte: keyUsage, critical, with
// digitalSignature alone (RFC 5280 section 4.2.1.3), and extendedKeyUsage
// with one id-kp purpose, whose last arc write_leaf_extensions writes (section
// 4.2.1.12).
static const uint8_t USAGES[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
                                 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13,
                                 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a,
                                 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03};
#define SERVER_AUTH 0x01 // id-kp-serverAuth, { id-kp 1 }
#define CLIENT_AUTH 0x02 // id-kp-clientAuth, { id-kp 2 }
// critical: BOOLEAN TRUE.
static const uint8_t CRITICAL[] = {0x01, 0x01, 0xff};

// What write_leaf_extensions writes around the longest name: USAGES with its last
// byte, and the four headers, the identifier and the critical flag of
// subjectAltName.
#define EXTENSIONS_MAX (sizeof USAGES + 1 + 23 + CH_DNS_NAME_LEN_MAX)

// keyUsage, extendedKeyUsage and subjectAltName. DER writes a length before
// its content, so the lengths come first, from the inside out.
static void write_leaf_extensions(wbuf *w, uint8_t purpose, const ch_dns_name *name) {
    const size_t names = certificate_element_len(name->len);
    const size_t octets = certificate_element_len(names);
    const size_t extension =
        CERTIFICATE_SUBJECT_ALT_NAME_LEN + sizeof CRITICAL + certificate_element_len(octets);
    wb_bytes(w, USAGES, sizeof USAGES);
    wb_u8(w, purpose == CH_CERTIFICATE_PURPOSE_CLIENT ? CLIENT_AUTH : SERVER_AUTH);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, extension);
    wb_bytes(w, certificate_subject_alt_name, CERTIFICATE_SUBJECT_ALT_NAME_LEN);
    wb_bytes(w, CRITICAL, sizeof CRITICAL);
    certificate_write_header(w, CERTIFICATE_TAG_OCTET_STRING, octets);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, names);
    certificate_write_header(w, CERTIFICATE_TAG_DNS_NAME, name->len);
    wb_bytes(w, name->name, name->len);
}

// Whether each pointer of the order is there. certificate_name_ok refuses a
// NULL name.
static int pointers_ok(const ch_certificate_order *order) {
    return order != NULL && order->request != NULL && order->authority != NULL &&
           order->authority_priv != NULL && order->noise != NULL && order->serial != NULL;
}

// The rules that read no certificate and no request.
static int order_ok(const ch_certificate_order *order) {
    return certificate_name_ok(&order->name) &&
           (order->purpose == CH_CERTIFICATE_PURPOSE_SERVER ||
            order->purpose == CH_CERTIFICATE_PURPOSE_CLIENT) &&
           tbs_certificate_order_ok(order->not_before, order->not_after, order->noise,
                                    order->serial);
}

// Every part of the certificate but its extensions, from an order whose own
// rules hold.
static int gather(uint32_t cpu, const ch_certificate_order *order, tbs_certificate *tbs) {
    uint8_t authority_point[P256_POINT_LEN];
    certificate_issuer issuer;
    if (!certificate_public_point(cpu, order->authority_priv, authority_point) ||
        !certificate_read_authority(order->authority, order->authority_len, order->purpose,
                                    authority_point, &issuer) ||
        !certificate_read_request(cpu, order->request, order->request_len, &tbs->point)) {
        return 0;
    }
    tbs->serial = order->serial;
    tbs->issuer = issuer.subject;
    tbs->authority_key_identifier = issuer.key_identifier;
    tbs->subject = (ch_x509_range){.bytes = EMPTY_SUBJECT, .len = sizeof EMPTY_SUBJECT};
    tbs->not_before = webpki_pack_seconds(order->not_before);
    tbs->not_after = webpki_pack_seconds(order->not_after);
    return tbs->not_after <= issuer.not_after;
}

int ch_certificate_sign(uint32_t cpu, const ch_certificate_order *order, uint8_t *der,
                        size_t der_cap, size_t *der_len) {
    *der_len = 0;
    tbs_certificate tbs;
    if (!cpu_value_ok(cpu) || !pointers_ok(order) || !order_ok(order) ||
        !gather(cpu, order, &tbs)) {
        return CH_EINVAL;
    }
    uint8_t extensions[EXTENSIONS_MAX];
    wbuf w;
    wb_init(&w, extensions, sizeof extensions);
    write_leaf_extensions(&w, order->purpose, &order->name);
    CH_ASSERT(!w.err);
    tbs.extensions = (ch_x509_range){.bytes = extensions, .len = w.len};
    return tbs_certificate_sign(cpu, &tbs, order->authority_priv, order->noise, der, der_cap,
                                der_len);
}

#endif
