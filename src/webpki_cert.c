// One certificate for the web PKI trust mode (TRUST=webpki): the
// Certificate SEQUENCE and its TBSCertificate, field by field, with
// each field handed to the reader that owns it. Contract in webpki.h;
// the profile in docs/webpki.md ("The chain walk", steps 2, 3 and 6c).
// x509.c's parse_certificate and parse_tbs are the ca mode's parser
// over the same grammar, and this file keeps their order and their
// exact-fill checks. webpki_read_certificate_key reads the same fields
// as far as the key and stops there, for a leaf an SPKI pin names with no
// anchor to verify it (webpki_pin.h). For a chain entry it records in
// webpki_cert.values whether the two Names hold to x509_extension_name,
// and the walk judges that answer at step 7 (docs/decisions.md 265). The
// walk, the clock and the hostname are the caller's; this file decides
// none of them. Every byte
// here is public, so variable time is fine and deliberate.
#include "webpki.h"

#include "buf.h"
#include "handshake_message.h"
#include "x509_der.h"
#include "x509_extension_check.h"

// DER tags this file reads.
#define TAG_INTEGER 0x02
#define TAG_BIT_STRING 0x03
#define TAG_SEQUENCE 0x30
#define TAG_EXTENSIONS 0xa3        // [3] EXPLICIT Extensions
#define TAG_ISSUER_UNIQUE_ID 0x81  // [1] IMPLICIT UniqueIdentifier, a BIT STRING
#define TAG_SUBJECT_UNIQUE_ID 0x82 // [2] IMPLICIT UniqueIdentifier, a BIT STRING

// version [0] EXPLICIT INTEGER 2: the one admitted v3 encoding
// (RFC 5280 §4.1.2.1).
static const uint8_t version_v3[] = {0xa0, 0x03, 0x02, 0x01, 0x02};

// x509_read_serial admits a positive INTEGER in minimal form of at most
// 21 content octets, the 21st only as the 0x00 pad a top-bit-set value
// needs: at most 20 value octets, the RFC 5280 §4.1.2.2 cap webpki.h
// names. This file states the cap and never enforces it, so the
// assertion fails if CH_WEBPKI_SERIAL_MAX moves off the 20 that reader
// admits. A change inside x509_read_serial itself fails
// test/webpki_cert_test.c's serial boundary instead.
_Static_assert(CH_WEBPKI_SERIAL_MAX == 20, "x509_read_serial admits at most 20 value octets");

// Name: one SEQUENCE TLV, left unread inside. Points *tlv at its bytes,
// header included, through a copy of the reader made before the read,
// because the walk and the anchors compare whole Names byte for byte.
static int read_name(rbuf *r, const uint8_t **tlv, size_t *tlv_len) {
    rbuf start = *r;
    if (!x509_skip(r, TAG_SEQUENCE)) {
        return 0;
    }
    *tlv_len = rb_left(&start) - rb_left(r);
    *tlv = rb_bytes(&start, *tlv_len);
    return *tlv != NULL;
}

// signature AlgorithmIdentifier: webpki_read_sigalg, and the bytes it
// consumed, so the outer signatureAlgorithm can be compared against
// them byte for byte.
static int read_sigalg_tlv(rbuf *r, uint8_t *sigalg, const uint8_t **tlv, size_t *tlv_len) {
    rbuf start = *r;
    if (!webpki_read_sigalg(r, sigalg)) {
        return 0;
    }
    *tlv_len = rb_left(&start) - rb_left(r);
    *tlv = rb_bytes(&start, *tlv_len);
    return *tlv != NULL;
}

// subjectPublicKeyInfo: webpki_read_spki, and the whole TLV it consumed,
// header included, through a copy of the reader made before the read.
// Those bytes are what an SPKI pin hashes (webpki_pin.h).
static int read_spki_tlv(rbuf *t, webpki_cert *out) {
    rbuf start = *t;
    if (!webpki_read_spki(t, &out->spki)) {
        return 0;
    }
    out->spki_tlv_len = rb_left(&start) - rb_left(t);
    out->spki_tlv = rb_bytes(&start, out->spki_tlv_len);
    return out->spki_tlv != NULL;
}

// Validity ::= SEQUENCE { notBefore Time, notAfter Time }, filling its
// length exactly, with notBefore no later than notAfter. Whether the
// caller's clock falls inside is the walk's check. An anchor's dates
// are read by webpki_read_anchor_time.
static int read_validity(rbuf *t, int anchor, webpki_cert *out) {
    size_t validity_len = 0;
    if (!x509_read_header(t, TAG_SEQUENCE, &validity_len)) {
        return 0;
    }
    const uint8_t *validity = rb_bytes(t, validity_len);
    if (validity == NULL) {
        return 0;
    }
    rbuf v;
    rb_init(&v, validity, validity_len);
    int (*read_time)(rbuf *, uint64_t *) = anchor ? webpki_read_anchor_time : webpki_read_time;
    if (!read_time(&v, &out->not_before) || !read_time(&v, &out->not_after)) {
        return 0;
    }
    return !v.err && rb_left(&v) == 0 && out->not_before <= out->not_after;
}

// An anchor's serialNumber and signature fields: each one TLV, framed
// and not judged (webpki_parse_anchor_certificate).
static int read_anchor_serial_sigalg(rbuf *t, uint8_t *sigalg) {
    if (!x509_skip(t, TAG_INTEGER) || !x509_skip(t, TAG_SEQUENCE)) {
        return 0;
    }
    *sigalg = WEBPKI_SIG_NOT_READ;
    return 1;
}

// version, serialNumber and signature: serialNumber under
// x509_read_serial and signature under webpki_read_sigalg, or for an
// anchor both framed alone. Leaves the signature AlgorithmIdentifier's
// bytes in *sigalg_tlv for the outer compare, or for an anchor leaves
// *sigalg_tlv NULL.
static int read_tbs_head(rbuf *t, int anchor, webpki_cert *out, const uint8_t **sigalg_tlv,
                         size_t *sigalg_tlv_len, uint8_t *alert) {
    if (!x509_read_exact(t, version_v3, sizeof version_v3)) {
        return CH_EPROTO;
    }
    if (anchor) {
        return read_anchor_serial_sigalg(t, &out->sigalg) ? CH_OK : CH_EPROTO;
    }
    if (!x509_read_serial(t)) {
        return CH_EPROTO;
    }
    if (!read_sigalg_tlv(t, &out->sigalg, sigalg_tlv, sigalg_tlv_len)) {
        // SHA-1, RSA-PSS, any other algorithm, or a malformed field:
        // webpki_read_sigalg compares whole encodings, so one verdict
        // covers all of them (webpki.h's alert exception).
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    return CH_OK;
}

// The TBSCertificate fields through the subject: read_tbs_head's, then
// issuer, validity and subject.
static int read_tbs_names(rbuf *t, int anchor, webpki_cert *out, const uint8_t **sigalg_tlv,
                          size_t *sigalg_tlv_len, uint8_t *alert) {
    int rc = read_tbs_head(t, anchor, out, sigalg_tlv, sigalg_tlv_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (!read_name(t, &out->issuer, &out->issuer_len) || !read_validity(t, anchor, out) ||
        !read_name(t, &out->subject, &out->subject_len)) {
        return CH_EPROTO;
    }
    return CH_OK;
}

// 1 when the next field is issuerUniqueID or subjectUniqueID
// (RFC 5280 §4.1.2.8). t is not advanced.
static int unique_id_follows(const rbuf *t) {
    rbuf next = *t;
    uint8_t tag = rb_u8(&next);
    return !next.err && (tag == TAG_ISSUER_UNIQUE_ID || tag == TAG_SUBJECT_UNIQUE_ID);
}

// The TBSCertificate fields through subjectPublicKeyInfo: the ones
// read_tbs_names reads, then the key.
static int read_tbs_key(rbuf *t, int anchor, webpki_cert *out, const uint8_t **sigalg_tlv,
                        size_t *sigalg_tlv_len, uint8_t *alert) {
    int rc = read_tbs_names(t, anchor, out, sigalg_tlv, sigalg_tlv_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (!read_spki_tlv(t, out)) {
        // A key algorithm or size the mode refuses, or malformed DER:
        // webpki_read_spki answers one 0 for both (webpki.h's alert
        // exception).
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    return CH_OK;
}

// The TBSCertificate body, first byte to last, exact-fill.
static int read_tbs(const uint8_t *tbs, size_t tbs_len, int arm, int anchor, webpki_cert *out,
                    const uint8_t **sigalg_tlv, size_t *sigalg_tlv_len, uint8_t *alert) {
    rbuf t;
    rb_init(&t, tbs, tbs_len);
    int rc = read_tbs_key(&t, anchor, out, sigalg_tlv, sigalg_tlv_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (unique_id_follows(&t)) {
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    rc = webpki_read_extensions(&t, arm, out, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (t.err || rb_left(&t) != 0) {
        return CH_EPROTO; // nothing follows extensions in a v3 TBSCertificate
    }
    return CH_OK;
}

// x509_read_len reads a length of at most two octets, so it reads the
// content length of a Certificate SEQUENCE at either cap, whose header
// is 4 bytes.
_Static_assert(CH_WEBPKI_CERT_MAX <= CH_WEBPKI_LEAF_PIN_CERT_MAX &&
                   CH_WEBPKI_LEAF_PIN_CERT_MAX - 4 <= 0xffff,
               "x509_read_len reads a Certificate SEQUENCE's length at both caps");

// The Certificate SEQUENCE's header, whose length must fill cert, of at
// most cert_max bytes, and the TBSCertificate's, with out->tbs and
// out->tbs_len naming its content. Leaves r after the TBSCertificate, at
// the outer signatureAlgorithm. webpki_parse_certificate passes the
// walk's CH_WEBPKI_CERT_MAX, and webpki_read_certificate_key passes
// CH_WEBPKI_LEAF_PIN_CERT_MAX, the cap under pins alone.
static int read_certificate_head(const uint8_t *cert, size_t cert_len, size_t cert_max, rbuf *r,
                                 webpki_cert *out) {
    if (cert_len > cert_max) {
        return 0;
    }
    rb_init(r, cert, cert_len);
    size_t body_len = 0;
    if (!x509_read_header(r, TAG_SEQUENCE, &body_len) || body_len != rb_left(r)) {
        return 0;
    }
    size_t tbs_len = 0;
    if (!x509_read_header(r, TAG_SEQUENCE, &tbs_len)) {
        return 0;
    }
    out->tbs = rb_bytes(r, tbs_len);
    out->tbs_len = tbs_len;
    return out->tbs != NULL;
}

int webpki_read_certificate_key(const uint8_t *cert, size_t cert_len, webpki_cert *out,
                                uint8_t *alert) {
    out->values = WEBPKI_VALUES_NOT_READ;
    rbuf r;
    if (!read_certificate_head(cert, cert_len, CH_WEBPKI_LEAF_PIN_CERT_MAX, &r, out)) {
        return CH_EPROTO;
    }
    rbuf t;
    rb_init(&t, out->tbs, out->tbs_len);
    const uint8_t *sigalg_tlv = NULL;
    size_t sigalg_tlv_len = 0;
    int rc = read_tbs_key(&t, 0, out, &sigalg_tlv, &sigalg_tlv_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    // The fields after the key are skipped as whole TLVs and never read:
    // the extensions in the TBSCertificate, then the signatureAlgorithm
    // and the signature in the Certificate. Each container still ends
    // where its last field ends (INV-25).
    if (!x509_skip(&t, TAG_EXTENSIONS) || t.err || rb_left(&t) != 0) {
        return CH_EPROTO;
    }
    if (!x509_skip(&r, TAG_SEQUENCE) || !x509_skip(&r, TAG_BIT_STRING) || r.err ||
        rb_left(&r) != 0) {
        return CH_EPROTO;
    }
    return CH_OK;
}

// The outer signatureAlgorithm. RFC 5280 §4.1.1.2: it MUST equal the TBS
// signature field, whose bytes are tlv. An anchor's is framed alone: the
// walk never verifies an anchor's signature on itself, and the field
// belongs to that signature (webpki_parse_anchor_certificate).
static int read_outer_sigalg(rbuf *r, int anchor, const uint8_t *tlv, size_t tlv_len) {
    return anchor ? x509_skip(r, TAG_SEQUENCE) : x509_read_exact(r, tlv, tlv_len);
}

#ifdef CH_TRUST_WEBPKI
// The issuer's and the subject's Name, each held to x509_extension_name
// (RFC 5280 section 4.1.2.4), for out->values (docs/decisions.md 265).
// Each Name is a whole TLV that read_name framed.
static int names_hold(const webpki_cert *out) {
    const ch_x509_range issuer = {out->issuer, out->issuer_len};
    const ch_x509_range subject = {out->subject, out->subject_len};
    return x509_extension_name(&issuer) && x509_extension_name(&subject);
}
#endif

// webpki_parse_certificate and webpki_parse_anchor_certificate: the
// whole certificate, with anchor naming which one reads it. A chain
// entry's values start as WEBPKI_VALUES_HOLD, and webpki_read_extensions
// and names_hold may change them to WEBPKI_VALUES_REFUSED. No answer
// there refuses the certificate: the walk judges it at step 7, after
// every other rule (docs/decisions.md 265).
static int parse_certificate(const uint8_t *cert, size_t cert_len, int arm, int anchor,
                             webpki_cert *out, uint8_t *alert) {
    out->values = anchor ? WEBPKI_VALUES_NOT_READ : WEBPKI_VALUES_HOLD;
    rbuf r;
    if (!read_certificate_head(cert, cert_len, CH_WEBPKI_CERT_MAX, &r, out)) {
        return CH_EPROTO;
    }
    const uint8_t *sigalg_tlv = NULL;
    size_t sigalg_tlv_len = 0;
    int rc =
        read_tbs(out->tbs, out->tbs_len, arm, anchor, out, &sigalg_tlv, &sigalg_tlv_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (!read_outer_sigalg(&r, anchor, sigalg_tlv, sigalg_tlv_len)) {
        // A byte compare answers one verdict for a different algorithm
        // and for a malformed or missing field (webpki.h's alert
        // exception).
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    if (!x509_read_bitstring(&r, &out->sig, &out->sig_len) || out->sig_len == 0) {
        return CH_EPROTO;
    }
    if (r.err || rb_left(&r) != 0) {
        return CH_EPROTO;
    }
    // x509_extension_name exists in a TRUST=webpki build alone; a test
    // binary of another mode links this file and never runs the walk.
#ifdef CH_TRUST_WEBPKI
    if (out->values == WEBPKI_VALUES_HOLD && !names_hold(out)) {
        out->values = WEBPKI_VALUES_REFUSED;
    }
#endif
    return CH_OK;
}

int webpki_parse_certificate(const uint8_t *cert, size_t cert_len, int arm, webpki_cert *out,
                             uint8_t *alert) {
    return parse_certificate(cert, cert_len, arm, 0, out, alert);
}

int webpki_parse_anchor_certificate(const uint8_t *cert, size_t cert_len, int arm, webpki_cert *out,
                                    uint8_t *alert) {
    return parse_certificate(cert, cert_len, arm, 1, out, alert);
}
