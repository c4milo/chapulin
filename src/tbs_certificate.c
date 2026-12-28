// The writer of a certificate. Contract in tbs_certificate.h. The private
// key and the noise pass through to p256_sign.c, and this file reads no byte
// of either. Every other byte is public. Outside a CH_CERTIFICATE_REQUEST
// build the file holds nothing.
#include "tbs_certificate.h"

#ifdef CH_CERTIFICATE_REQUEST

#include "buf.h"
#include "certificate_write.h"
#include "ch_assert.h"
#include "p256_ecdh.h"
#include "p256_sign.h"
#include "webpki.h"
#include "webpki_time.h"

#define TAG_INTEGER 0x02
#define TAG_EXTENSIONS 0xa3     // [3], constructed (RFC 5280 section 4.1)
#define TAG_KEY_IDENTIFIER 0x80 // [0], an OCTET STRING (RFC 5280 section 4.2.1.1)

// [0] INTEGER 2, version 3.
static const uint8_t VERSION[] = {0xa0, 0x03, 0x02, 0x01, 0x02};
// id-ce-authorityKeyIdentifier, 2.5.29.35.
static const uint8_t AUTHORITY_KEY_IDENTIFIER[] = {0x06, 0x03, 0x55, 0x1d, 0x23};

// The lengths of the content of each constructed value, from the inside
// out. DER writes a length before its content.
typedef struct {
    size_t authority_value;     // AuthorityKeyIdentifier
    size_t authority_octets;    // the OCTET STRING that holds it
    size_t authority_extension; // Extension
    size_t extensions;          // Extensions
    size_t extensions_field;    // [3]
    size_t validity;            // Validity
    size_t info;                // TBSCertificate
} tbs_lengths;

static tbs_lengths measure(const tbs_certificate *tbs) {
    tbs_lengths n;
    n.authority_value = certificate_element_len(tbs->authority_key_identifier.len);
    n.authority_octets = certificate_element_len(n.authority_value);
    n.authority_extension =
        sizeof AUTHORITY_KEY_IDENTIFIER + certificate_element_len(n.authority_octets);
    n.extensions = tbs->extensions.len;
    if (tbs->authority_key_identifier.len != 0) {
        n.extensions += certificate_element_len(n.authority_extension);
    }
    n.extensions_field = certificate_element_len(n.extensions);
    n.validity = webpki_time_len(tbs->not_before) + webpki_time_len(tbs->not_after);
    n.info = sizeof VERSION + certificate_element_len(CH_CERTIFICATE_SERIAL_LEN) +
             CERTIFICATE_ALGORITHM_LEN + tbs->issuer.len + certificate_element_len(n.validity) +
             tbs->subject.len + CERTIFICATE_PUBLIC_KEY_LEN +
             certificate_element_len(n.extensions_field);
    return n;
}

static void write_extensions(wbuf *w, const tbs_lengths *n, const tbs_certificate *tbs) {
    certificate_write_header(w, TAG_EXTENSIONS, n->extensions_field);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->extensions);
    if (tbs->authority_key_identifier.len != 0) {
        certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->authority_extension);
        wb_bytes(w, AUTHORITY_KEY_IDENTIFIER, sizeof AUTHORITY_KEY_IDENTIFIER);
        certificate_write_header(w, CERTIFICATE_TAG_OCTET_STRING, n->authority_octets);
        certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->authority_value);
        certificate_write_header(w, TAG_KEY_IDENTIFIER, tbs->authority_key_identifier.len);
        wb_bytes(w, tbs->authority_key_identifier.bytes, tbs->authority_key_identifier.len);
    }
    wb_bytes(w, tbs->extensions.bytes, tbs->extensions.len);
}

// The bytes the authority signs.
static void write_info(wbuf *w, const tbs_lengths *n, const tbs_certificate *tbs) {
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->info);
    wb_bytes(w, VERSION, sizeof VERSION);
    // The top bits 01 keep the INTEGER positive and in its shortest form.
    certificate_write_header(w, TAG_INTEGER, CH_CERTIFICATE_SERIAL_LEN);
    wb_u8(w, (uint8_t)((tbs->serial[0] & 0x3f) | 0x40));
    wb_bytes(w, tbs->serial + 1, CH_CERTIFICATE_SERIAL_LEN - 1);
    wb_bytes(w, certificate_algorithm, CERTIFICATE_ALGORITHM_LEN);
    wb_bytes(w, tbs->issuer.bytes, tbs->issuer.len);
    certificate_write_header(w, CERTIFICATE_TAG_SEQUENCE, n->validity);
    webpki_write_time(w, tbs->not_before);
    webpki_write_time(w, tbs->not_after);
    wb_bytes(w, tbs->subject.bytes, tbs->subject.len);
    certificate_write_public_key(w, tbs->point);
    write_extensions(w, n, tbs);
}

int tbs_certificate_order_ok(uint64_t not_before, uint64_t not_after, const uint8_t *noise,
                             const uint8_t *serial) {
    return not_before < not_after && not_after <= WEBPKI_SECONDS_MAX &&
           certificate_random_ok(noise, CH_CERTIFICATE_REQUEST_NOISE_LEN) &&
           certificate_random_ok(serial, CH_CERTIFICATE_SERIAL_LEN);
}

int tbs_certificate_sign(uint32_t cpu, const tbs_certificate *tbs, const uint8_t *priv,
                         const uint8_t *noise, uint8_t *der, size_t der_cap, size_t *der_len) {
    tbs_lengths n = measure(tbs);
    // As ch_certificate_request_write does: the info is written once at the
    // start of der, where it is signed, and once more behind the outer
    // header, which states the signature's length.
    if (der_cap < certificate_element_len(certificate_body_len(n.info, P256_SIG_MAX))) {
        return CH_ECAP;
    }
    wbuf w;
    wb_init(&w, der, der_cap);
    write_info(&w, &n, tbs);
    uint8_t sig[P256_SIG_MAX];
    size_t sig_len = 0;
    if (!certificate_sign_info(cpu, priv, noise, der, certificate_element_len(n.info), sig,
                               &sig_len)) {
        return CH_EINVAL;
    }
    wb_init(&w, der, der_cap);
    certificate_write_header(&w, CERTIFICATE_TAG_SEQUENCE, certificate_body_len(n.info, sig_len));
    write_info(&w, &n, tbs);
    certificate_write_signature(&w, sig, sig_len);
    CH_ASSERT(!w.err);
    *der_len = w.len;
    return CH_OK;
}

#endif
