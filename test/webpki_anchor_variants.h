// Rewrites of an anchor's own certificate in the fields its parse does
// not judge (docs/decisions.md 263, webpki.h's
// webpki_parse_anchor_certificate): the serial number, the signature
// algorithm in the TBS or the outer field, and the encoding of the
// dates. webpki_parse_certificate refuses each rewrite, and the anchor
// parse reads each one as the certificate it came from. The signature is not made again: the walk
// never verifies an anchor's signature on itself.
//
// Included by test/webpki_chain_test.c through webpki_chain_anchor.h,
// and by test/diff_test.c through diff_webpki_cert_anchor.h.
#ifndef CH_TEST_WEBPKI_ANCHOR_VARIANTS_H
#define CH_TEST_WEBPKI_ANCHOR_VARIANTS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "buf.h"
#include "x509_der.h"

// Every value byte of the serialNumber set to zero, a value RFC 5280
// §4.1.2.2 refuses.
#define ANCHOR_VARIANT_SERIAL_ZERO 0
// The last arc of both signature OIDs changed to one the walk refuses:
// ecdsa-with-SHA512 for an ECDSA signature, sha1WithRSAEncryption for an
// RSA one. Each OID keeps its length.
#define ANCHOR_VARIANT_SIGALG 1
// Both dates written again as GeneralizedTime, which RFC 5280 §4.1.2.5
// refuses for a date through 2049.
#define ANCHOR_VARIANT_GENERALIZED 2
// The outer signature OID alone changed as ANCHOR_VARIANT_SIGALG changes
// it, so the outer field no longer equals the TBS field, which RFC 5280
// §4.1.1.2 refuses.
#define ANCHOR_VARIANT_OUTER_SIGALG 3
#define ANCHOR_VARIANT_COUNT 4

// The bytes a rewrite adds: two Times, each 2 bytes longer.
#define ANCHOR_VARIANT_GROWTH 4

// Offsets of a certificate whose two SEQUENCE headers each take a
// two-byte length, the form of every corpus issuer: the TBS header at 4,
// the version at 8 and the serialNumber's tag at 13.
#define ANCHOR_TBS_AT 4
#define ANCHOR_VERSION_AT 8
#define ANCHOR_SERIAL_AT 13

static const uint8_t anchor_version_v3[] = {0xa0, 0x03, 0x02, 0x01, 0x02};
static const uint8_t anchor_oid_ecdsa[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03};
static const uint8_t anchor_oid_rsa[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01};

// The parts of cert a rewrite reads: where the serial's value, the TBS
// signature field, the Validity and the outer signature field start.
typedef struct {
    size_t serial_len;
    size_t sigalg_at;
    size_t sigalg_len;
    size_t validity_at;
    size_t outer_sigalg_at;
} anchor_layout;

static size_t anchor_length_at(const uint8_t *cert, size_t at) {
    return (size_t)cert[at + 2] << 8 | cert[at + 3];
}

// 1 when cert has the shape a rewrite reads, with *layout filled.
static int anchor_read_layout(const uint8_t *cert, size_t cert_len, anchor_layout *layout) {
    if (cert_len < ANCHOR_SERIAL_AT + 2 || cert[0] != 0x30 || cert[1] != 0x82 ||
        cert[ANCHOR_TBS_AT] != 0x30 || cert[ANCHOR_TBS_AT + 1] != 0x82 ||
        anchor_length_at(cert, 0) + 4 != cert_len ||
        memcmp(cert + ANCHOR_VERSION_AT, anchor_version_v3, sizeof anchor_version_v3) != 0 ||
        cert[ANCHOR_SERIAL_AT] != 0x02 || cert[ANCHOR_SERIAL_AT + 1] >= 0x80) {
        return 0;
    }
    layout->serial_len = cert[ANCHOR_SERIAL_AT + 1];
    layout->sigalg_at = ANCHOR_SERIAL_AT + 2 + layout->serial_len;
    rbuf r;
    rb_init(&r, cert, cert_len);
    rb_skip(&r, layout->sigalg_at);
    if (!x509_skip(&r, 0x30)) {
        return 0;
    }
    layout->sigalg_len = r.off - layout->sigalg_at;
    if (!x509_skip(&r, 0x30)) {
        return 0;
    }
    layout->validity_at = r.off;
    layout->outer_sigalg_at = ANCHOR_TBS_AT + 4 + anchor_length_at(cert, ANCHOR_TBS_AT);
    return !r.err && layout->outer_sigalg_at + layout->sigalg_len <= cert_len &&
           memcmp(cert + layout->sigalg_at, cert + layout->outer_sigalg_at, layout->sigalg_len) ==
               0;
}

// The OID's last byte, and the value the SIGALG rewrite writes there,
// or 0 for a signature algorithm it does not rewrite.
static uint8_t anchor_refused_arc(const uint8_t *sigalg, size_t sigalg_len, size_t *last) {
    if (sigalg_len < 4 || sigalg[2] != 0x06 || (size_t)sigalg[3] + 4 > sigalg_len) {
        return 0;
    }
    const uint8_t *oid = sigalg + 4;
    size_t oid_len = sigalg[3];
    *last = 4 + oid_len - 1;
    if (oid_len == sizeof anchor_oid_ecdsa + 1 &&
        memcmp(oid, anchor_oid_ecdsa, sizeof anchor_oid_ecdsa) == 0) {
        return 0x04; // ecdsa-with-SHA512 (RFC 5758 §3.2)
    }
    if (oid_len == sizeof anchor_oid_rsa + 1 &&
        memcmp(oid, anchor_oid_rsa, sizeof anchor_oid_rsa) == 0) {
        return 0x05; // sha1WithRSAEncryption (RFC 8017 Appendix A.2.4)
    }
    return 0;
}

// Writes one UTCTime at in as a GeneralizedTime at out, with the
// century RFC 5280 §4.1.2.5 gives its two year digits.
static void anchor_generalized_time(const uint8_t *in, uint8_t *out) {
    out[0] = 0x18;
    out[1] = 15;
    int nineteenth = in[2] >= '5';
    out[2] = (uint8_t)(nineteenth ? '1' : '2');
    out[3] = (uint8_t)(nineteenth ? '9' : '0');
    memcpy(out + 4, in + 2, 13);
}

// The GENERALIZED rewrite: a Validity of two UTCTimes, 32 bytes, written
// again 4 bytes longer, with the two SEQUENCE lengths before it.
static size_t anchor_generalized(const uint8_t *cert, size_t cert_len, const anchor_layout *layout,
                                 uint8_t *out, size_t out_cap) {
    static const uint8_t validity_head[] = {0x30, 0x1e, 0x17, 0x0d};
    size_t at = layout->validity_at;
    if (cert_len + ANCHOR_VARIANT_GROWTH > out_cap || at + 32 > cert_len ||
        memcmp(cert + at, validity_head, sizeof validity_head) != 0 || cert[at + 17] != 0x17 ||
        cert[at + 18] != 0x0d) {
        return 0;
    }
    memcpy(out, cert, at);
    size_t outer = anchor_length_at(cert, 0) + ANCHOR_VARIANT_GROWTH;
    size_t tbs = anchor_length_at(cert, ANCHOR_TBS_AT) + ANCHOR_VARIANT_GROWTH;
    out[2] = (uint8_t)(outer >> 8);
    out[3] = (uint8_t)outer;
    out[ANCHOR_TBS_AT + 2] = (uint8_t)(tbs >> 8);
    out[ANCHOR_TBS_AT + 3] = (uint8_t)tbs;
    out[at] = 0x30;
    out[at + 1] = 0x22;
    anchor_generalized_time(cert + at + 2, out + at + 2);
    anchor_generalized_time(cert + at + 17, out + at + 19);
    memcpy(out + at + 36, cert + at + 32, cert_len - at - 32);
    return cert_len + ANCHOR_VARIANT_GROWTH;
}

// Writes the rewrite variant of cert to out, of buffer bytes. Returns its
// length, or 0 when cert does not have the shape the rewrite reads.
static size_t anchor_variant(const uint8_t *cert, size_t cert_len, int variant, uint8_t *out,
                             size_t out_cap) {
    anchor_layout layout;
    if (!anchor_read_layout(cert, cert_len, &layout) || cert_len > out_cap) {
        return 0;
    }
    if (variant == ANCHOR_VARIANT_GENERALIZED) {
        return anchor_generalized(cert, cert_len, &layout, out, out_cap);
    }
    memcpy(out, cert, cert_len);
    if (variant == ANCHOR_VARIANT_SERIAL_ZERO) {
        memset(out + ANCHOR_SERIAL_AT + 2, 0, layout.serial_len);
        return cert_len;
    }
    size_t last = 0;
    uint8_t arc = anchor_refused_arc(cert + layout.sigalg_at, layout.sigalg_len, &last);
    if (arc == 0) {
        return 0;
    }
    if (variant == ANCHOR_VARIANT_SIGALG) {
        out[layout.sigalg_at + last] = arc;
    }
    out[layout.outer_sigalg_at + last] = arc;
    return cert_len;
}

#endif
