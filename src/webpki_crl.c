// The reader of the certificate revocation lists a server checks its
// client's chain against (docs/decisions.md 262). webpki_crl.h states the
// contract. It holds a CRL to RFC 5280 §5.1's DER and refuses one this
// mode cannot apply. webpki_crl_check.c walks the client's path.
#include "webpki_crl.h"

#if defined(CH_TRUST_WEBPKI) && defined(CH_ROLE_SERVER)

#include "buf.h"
#include "ct.h"
#include "handshake_message.h"
#include "x509_der.h"

#define TAG_INTEGER 0x02
#define TAG_UTC_TIME 0x17
#define TAG_GENERALIZED_TIME 0x18
#define TAG_SEQUENCE 0x30
#define TAG_CRL_EXTENSIONS 0xa0 // [0] EXPLICIT Extensions (rfc5280.txt:3105)

// version v2, the INTEGER 1 (RFC 5280 §5.1.2.1, rfc5280.txt:3216-3218).
static const uint8_t version_v2[] = {TAG_INTEGER, 0x01, 0x01};

// The tag of the next field, or 0 when no byte is left. r is not advanced.
static uint8_t next_tag(const rbuf *r) {
    rbuf next = *r;
    uint8_t tag = rb_u8(&next);
    return next.err ? 0 : tag;
}

// One whole TLV of tag, header included, through a copy of the reader made
// before the read, as webpki_cert.c reads a Name.
static int read_tlv(rbuf *r, uint8_t tag, const uint8_t **tlv, size_t *tlv_len) {
    rbuf start = *r;
    if (!x509_skip(r, tag)) {
        return 0;
    }
    *tlv_len = rb_left(&start) - rb_left(r);
    *tlv = rb_bytes(&start, *tlv_len);
    return *tlv != NULL;
}

// An INTEGER's content in its minimal form (X.690 §8.3.2): one byte at
// least, and no first byte that only repeats the sign of the next one.
// CRL entries may name any serial number, negative ones included, so the
// sign is not judged here: a serial the walk refused is never looked up.
static int read_minimal_integer(rbuf *r, const uint8_t **value, size_t *value_len) {
    size_t len = 0;
    if (!x509_read_header(r, TAG_INTEGER, &len) || len == 0) {
        return 0;
    }
    const uint8_t *v = rb_bytes(r, len);
    if (v == NULL) {
        return 0;
    }
    if (len > 1 && ((v[0] == 0x00 && (v[1] & 0x80) == 0) || (v[0] == 0xff && (v[1] & 0x80) != 0))) {
        return 0;
    }
    *value = v;
    *value_len = len;
    return 1;
}

// An Extensions SEQUENCE that fills exts, len bytes: at least one
// Extension, each well formed and none critical. This mode processes no
// CRL extension, so a critical one makes the CRL one it may not use (RFC
// 5280 §5.2, rfc5280.txt:3324-3326, and §5.3, rfc5280.txt:3822-3825).
static int extensions_ok(const uint8_t *exts, size_t len) {
    rbuf e;
    rb_init(&e, exts, len);
    size_t seq_len = 0;
    if (!x509_read_header(&e, TAG_SEQUENCE, &seq_len) || seq_len == 0 || seq_len != rb_left(&e)) {
        return 0;
    }
    while (rb_left(&e) > 0) {
        x509_extension ext;
        if (!x509_read_extension(&e, rb_left(&e), &ext) || ext.critical) {
            return 0;
        }
    }
    return !e.err;
}

// One revokedCertificates entry: userCertificate, revocationDate, and
// crlEntryExtensions, which only a v2 CRL may carry (rfc5280.txt:3099-3103).
static int entry_ok(rbuf *list, int v2) {
    size_t len = 0;
    if (!x509_read_header(list, TAG_SEQUENCE, &len)) {
        return 0;
    }
    rbuf entry;
    rb_init(&entry, rb_bytes(list, len), len);
    const uint8_t *serial = NULL;
    size_t serial_len = 0;
    uint64_t revoked_at = 0;
    if (list->err || !read_minimal_integer(&entry, &serial, &serial_len) ||
        !webpki_read_time(&entry, &revoked_at)) {
        return 0;
    }
    if (rb_left(&entry) == 0) {
        return 1; // no crlEntryExtensions
    }
    size_t exts_len = rb_left(&entry);
    return v2 && extensions_ok(rb_bytes(&entry, exts_len), exts_len);
}

// revokedCertificates, absent or holding one entry at least: an empty
// list must be absent (RFC 5280 §5.1.2.6, rfc5280.txt:3291-3292).
static int read_revoked(rbuf *t, int v2, webpki_crl *out) {
    out->revoked = NULL;
    out->revoked_len = 0;
    if (next_tag(t) != TAG_SEQUENCE) {
        return 1;
    }
    size_t len = 0;
    if (!x509_read_header(t, TAG_SEQUENCE, &len) || len == 0) {
        return 0;
    }
    out->revoked = rb_bytes(t, len);
    out->revoked_len = len;
    rbuf list;
    rb_init(&list, out->revoked, len);
    while (rb_left(&list) > 0) {
        if (!entry_ok(&list, v2)) {
            return 0;
        }
    }
    return out->revoked != NULL && !list.err && rb_left(&list) == 0;
}

// The TBSCertList fields through nextUpdate: version, signature, issuer,
// thisUpdate, nextUpdate. Leaves the signature AlgorithmIdentifier's bytes
// in *sigalg_tlv for the outer compare, and *v2 at 1 for a v2 CRL.
static int read_tbs_head(rbuf *t, webpki_crl *out, const uint8_t **sigalg_tlv,
                         size_t *sigalg_tlv_len, int *v2) {
    *v2 = next_tag(t) == TAG_INTEGER;
    if (*v2 && !x509_read_exact(t, version_v2, sizeof version_v2)) {
        return 0; // a version other than v2 (rfc5280.txt:3216-3218)
    }
    rbuf start = *t;
    if (!webpki_read_sigalg(t, &out->sigalg)) {
        return 0;
    }
    *sigalg_tlv_len = rb_left(&start) - rb_left(t);
    *sigalg_tlv = rb_bytes(&start, *sigalg_tlv_len);
    if (*sigalg_tlv == NULL || !read_tlv(t, TAG_SEQUENCE, &out->issuer, &out->issuer_len) ||
        !webpki_read_time(t, &out->this_update)) {
        return 0;
    }
    uint8_t tag = next_tag(t);
    if (tag != TAG_UTC_TIME && tag != TAG_GENERALIZED_TIME) {
        // RFC 5280 §5.1.2.5 makes nextUpdate mandatory for a conforming
        // issuer and leaves a CRL without one unspecified
        // (rfc5280.txt:3272-3276), so this mode does not use one.
        return 0;
    }
    return webpki_read_time(t, &out->next_update);
}

// The TBSCertList that fills tbs: read_tbs_head's fields, then
// revokedCertificates and crlExtensions, which only a v2 CRL may carry.
static int read_tbs(webpki_crl *out, const uint8_t **sigalg_tlv, size_t *sigalg_tlv_len) {
    rbuf t;
    rb_init(&t, out->tbs, out->tbs_len);
    int v2 = 0;
    if (!read_tbs_head(&t, out, sigalg_tlv, sigalg_tlv_len, &v2) || !read_revoked(&t, v2, out)) {
        return 0;
    }
    if (next_tag(&t) == TAG_CRL_EXTENSIONS) {
        size_t len = 0;
        if (!v2 || !x509_read_header(&t, TAG_CRL_EXTENSIONS, &len) ||
            !extensions_ok(rb_bytes(&t, len), len)) {
            return 0;
        }
    }
    return !t.err && rb_left(&t) == 0;
}

int webpki_crl_read(const uint8_t *der, size_t len, webpki_crl *out) {
    rbuf r;
    rb_init(&r, der, len);
    size_t body_len = 0;
    size_t tbs_len = 0;
    if (!x509_read_header(&r, TAG_SEQUENCE, &body_len) || body_len != rb_left(&r) ||
        !x509_read_header(&r, TAG_SEQUENCE, &tbs_len)) {
        return 0;
    }
    out->tbs = rb_bytes(&r, tbs_len);
    out->tbs_len = tbs_len;
    const uint8_t *sigalg_tlv = NULL;
    size_t sigalg_tlv_len = 0;
    if (out->tbs == NULL || !read_tbs(out, &sigalg_tlv, &sigalg_tlv_len)) {
        return 0;
    }
    // RFC 5280 §5.1.2.2: the outer signatureAlgorithm equals the TBS's
    // signature field (rfc5280.txt:3226-3228).
    if (!x509_read_exact(&r, sigalg_tlv, sigalg_tlv_len) ||
        !x509_read_bitstring(&r, &out->sig, &out->sig_len) || out->sig_len == 0) {
        return 0;
    }
    return !r.err && rb_left(&r) == 0;
}

int webpki_crl_lists(const webpki_crl *crl, const uint8_t *serial, size_t serial_len) {
    rbuf list;
    rb_init(&list, crl->revoked, crl->revoked_len);
    while (rb_left(&list) > 0) {
        size_t len = 0;
        if (!x509_read_header(&list, TAG_SEQUENCE, &len)) {
            return 0; // webpki_crl_read read every entry, so this is no CRL it filled
        }
        rbuf entry;
        rb_init(&entry, rb_bytes(&list, len), len);
        const uint8_t *value = NULL;
        size_t value_len = 0;
        if (!read_minimal_integer(&entry, &value, &value_len)) {
            return 0;
        }
        // Public bytes, compared through INV-16's comparator all the same.
        if (value_len == serial_len && ct_memeq(value, serial, serial_len) != 0) {
            return 1;
        }
    }
    return 0;
}

int webpki_crls_ok(const ch_crl *crls, size_t count) {
    for (size_t i = 0; i < count; i++) {
        webpki_crl crl;
        if (crls[i].der == NULL || !webpki_crl_read(crls[i].der, crls[i].len, &crl)) {
            return 0;
        }
    }
    return 1;
}

#endif
