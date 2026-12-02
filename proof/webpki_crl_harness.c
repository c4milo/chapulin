// Proves: the reader of a certificate revocation list (webpki_crl.c,
// docs/decisions.md 262) is memory-safe and UB-free over any bytes of up
// to CH_PROOF_CRL_LEN and any answer of the DER primitives it calls, and
// holds webpki_crl.h's contracts:
//
//   - webpki_crl_read answers 1 only with tbs and sig inside the input,
//     issuer and revoked inside tbs, revoked NULL exactly when revoked_len
//     is 0, an issuer of 2 bytes or more, a signature of 1 byte or more,
//     two dates in the packed range and a signature algorithm the walk
//     takes;
//   - webpki_crl_lists, over a CRL the reader filled and any serial of up
//     to 3 bytes, reads inside the CRL and answers 0 or 1;
//   - webpki_crls_ok answers 0 for an entry with no bytes, and 1 for no
//     entries; it reads each other entry through webpki_crl_read.
//
// Layered, the webpki_cert and x509_pem pattern: webpki_read_sigalg and
// webpki_read_time are the contract stubs of proof/webpki_cert_stubs.h,
// which the webpki_sigalg and webpki_time harnesses prove. The DER
// primitives are the stubs of proof/x509_der_layer.h, and
// x509_read_bitstring and x509_read_extension stubs below, each within
// what proof/x509der_harness.c proves. buf.c and ct.c are real. A stub consumes any
// count of bytes its real body could, so the reader's loops, its bounds
// and its pointers are proved for every split of the input that the
// primitives could answer, at a bound where no formula holds the bytes'
// grammar.
//
// Not proved here: that a CRL applies to a certificate or that its
// signature verifies. webpki_crl_check proves the check over a stubbed
// reader, and test/webpki_crl_test.c runs the reader over CRLs that
// OpenSSL signed.
#include "harness.h"

#include "buf.h"
#include "handshake_message.h"
#include "webpki.h"

#include "webpki_cert_stubs.h"
#include "x509_der_layer.h"

// x509_read_bitstring: on success the content lies inside the bytes it
// consumed, a tag, a length and the unused-bits byte at least.
int x509_read_bitstring(rbuf *r, const uint8_t **bytes, size_t *n) {
    __CPROVER_assert(__CPROVER_w_ok(bytes, sizeof *bytes) && __CPROVER_w_ok(n, sizeof *n),
                     "bitstring stub: outputs writable");
    if (r->err || rb_left(r) < 3 || !nondet_int()) {
        return 0;
    }
    size_t take = nondet_size_t();
    __CPROVER_assume(take >= 3 && take <= rb_left(r));
    const uint8_t *start = rb_bytes(r, take);
    __CPROVER_assert(start != NULL, "bitstring stub: the consumed bytes are readable");
    *n = take - 3;
    *bytes = start + 3;
    return 1;
}

// The fewest bytes an Extension takes: a SEQUENCE header, an OID of one
// byte with its header, and an OCTET STRING header.
#define EXTENSION_LEN_MIN 7

// x509_read_extension: on success the OID and the value lie inside the
// bytes it consumed, which hold EXTENSION_LEN_MIN at least, and critical
// is 0 or 1.
int x509_read_extension(rbuf *e, size_t tlv_cap, x509_extension *out) {
    (void)tlv_cap;
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "extension stub: out writable");
    if (e->err || rb_left(e) < EXTENSION_LEN_MIN || !nondet_int()) {
        return 0;
    }
    size_t take = nondet_size_t();
    __CPROVER_assume(take >= EXTENSION_LEN_MIN && take <= rb_left(e));
    const uint8_t *start = rb_bytes(e, take);
    __CPROVER_assert(start != NULL, "extension stub: the consumed bytes are readable");
    size_t oid_off = nondet_size_t();
    size_t value_off = nondet_size_t();
    out->oid_len = nondet_size_t();
    out->value_len = nondet_size_t();
    __CPROVER_assume(out->oid_len >= 1 && out->oid_len <= take && oid_off <= take - out->oid_len);
    __CPROVER_assume(out->value_len <= take && value_off <= take - out->value_len);
    out->oid = start + oid_off;
    out->value = start + value_off;
    out->critical = nondet_u8() & 1;
    return 1;
}

#include "webpki_crl.c"

#ifndef CH_PROOF_CRL_LEN
#define CH_PROOF_CRL_LEN 96
#endif
#define SERIAL_LEN_MAX 3

// Whether the n bytes at p lie inside the base_len bytes at base.
static int inside(const uint8_t *p, size_t n, const uint8_t *base, size_t base_len) {
    return p >= base && n <= base_len && (size_t)(p - base) <= base_len - n;
}

static void check_filled(const webpki_crl *crl, const uint8_t *der, size_t len) {
    __CPROVER_assert(inside(crl->tbs, crl->tbs_len, der, len), "read: tbs inside the input");
    __CPROVER_assert(inside(crl->issuer, crl->issuer_len, crl->tbs, crl->tbs_len) &&
                         crl->issuer_len >= 2,
                     "read: the issuer Name inside tbs");
    __CPROVER_assert((crl->revoked == NULL) == (crl->revoked_len == 0),
                     "read: revoked NULL exactly when empty");
    __CPROVER_assert(crl->revoked == NULL ||
                         inside(crl->revoked, crl->revoked_len, crl->tbs, crl->tbs_len),
                     "read: revoked inside tbs");
    __CPROVER_assert(inside(crl->sig, crl->sig_len, der, len) && crl->sig_len >= 1,
                     "read: the signature inside the input");
    __CPROVER_assert(crl->this_update >= PACKED_MIN && crl->this_update <= PACKED_MAX &&
                         crl->next_update >= PACKED_MIN && crl->next_update <= PACKED_MAX,
                     "read: both dates in the packed range");
    __CPROVER_assert(crl->sigalg >= WEBPKI_SIG_RSA_SHA256 && crl->sigalg <= WEBPKI_SIG_ECDSA_SHA384,
                     "read: a signature algorithm the walk takes");
}

int main(void) {
    uint8_t der[CH_PROOF_CRL_LEN];
    fill_nondet(der, sizeof der);
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= sizeof der);

    webpki_crl crl;
    int read = webpki_crl_read(der, len, &crl);
    __CPROVER_assert(read == 0 || read == 1, "read: answers 0 or 1");
    if (read) {
        check_filled(&crl, der, len);
        uint8_t serial[SERIAL_LEN_MAX];
        fill_nondet(serial, sizeof serial);
        size_t serial_len = nondet_size_t();
        __CPROVER_assume(serial_len >= 1 && serial_len <= sizeof serial);
        int listed = webpki_crl_lists(&crl, serial, serial_len);
        __CPROVER_assert(listed == 0 || listed == 1, "lists: answers 0 or 1");
    }

    // An entry with no bytes is refused before any read, and no entries
    // are none to refuse. A read of bytes is the call proved above.
    ch_crl none = {NULL, len};
    __CPROVER_assert(webpki_crls_ok(&none, 1) == 0, "crls_ok: an entry with no bytes is refused");
    __CPROVER_assert(webpki_crls_ok(&none, 0) == 1, "crls_ok: no entry is none to refuse");
    return 0;
}
