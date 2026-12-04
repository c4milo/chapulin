// Proves: webpki_parse_certificate and webpki_parse_anchor_certificate
// (webpki_cert.c) read no byte outside cert[0..n) and are UB-free for
// every n up to one past CH_WEBPKI_CERT_MAX, every byte cert holds and
// any arm value, and their result contract holds. Each returns CH_OK or
// CH_EPROTO. The anchor parse (docs/decisions.md 260) calls neither
// webpki_read_sigalg nor webpki_read_time, reads its dates with
// webpki_read_anchor_time, and writes WEBPKI_SIG_NOT_READ to sigalg.
// This file proves webpki_parse_certificate, and
// proof/webpki_cert_anchor_harness.c selects the anchor parse in it: one
// formula over both parses passed the runner's memory cap.
// A refusal leaves the alert at the caller's ALERT_BAD_CERTIFICATE or
// sets ALERT_UNSUPPORTED_CERTIFICATE. On CH_OK the alert is untouched,
// the length is at most CH_WEBPKI_CERT_MAX, and every pointer webpki.h
// says points into the caller's buffer does:
//
//   - tbs lies inside the certificate; issuer, subject, the
//     SubjectPublicKeyInfo TLV and san (when not NULL) lie inside tbs; the
//     key lies inside that TLV, which is at most SPKI_MAX bytes, the bytes
//     an SPKI pin hashes; sig lies inside the certificate after tbs and is
//     not empty
//   - issuer and subject are whole TLVs of two bytes or more
//   - notBefore is no later than notAfter
//   - sigalg is one of the four WEBPKI_SIG_* values, or
//     WEBPKI_SIG_NOT_READ for the anchor parse, and spki.alg one of the
//     three WEBPKI_KEY_* values
//   - is_ca is set for the two issuer arms alone, under any value of the arm,
//     and the seen bits hold the required extensions of the arm the value
//     names: a value that names no arm reads as a server's leaf
//   - values is WEBPKI_VALUES_HOLD or WEBPKI_VALUES_REFUSED, and HOLD only
//     when x509_extension_name took both Names, or WEBPKI_VALUES_NOT_READ
//     for the anchor parse, which checks no Name (docs/decisions.md 262)
//
// Layered, the x509parse pattern. The four readers the parser hands
// fields to are stubs (proof/webpki_cert_stubs.h, which
// webpki_cert_key shares) that assert what the parser passes them and
// havoc their outputs within exactly what their own harnesses prove:
// webpki_read_sigalg (webpki_sigalg: 15 or 12 bytes, one of four
// values), webpki_read_time (webpki_time: 15 or 17 bytes, a packed date
// in range), webpki_read_spki (webpki_spki: at most 550 bytes, the key
// inside them, one of three algorithms) and webpki_read_extensions
// (webpki_ext: the arm's bits, is_ca set for the two issuer arms alone,
// path_len from -1 to 32767, san NULL or inside the bytes consumed). Each stub may fail
// at any point, consuming any prefix and setting err, as the real
// readers may. The DER primitives in x509_der.c, rbuf (buf.c) and
// ct_memeq (ct.c) are real: the object under proof is the parser's own
// field order, its exact-fill checks and its pointer arithmetic.
//
// cert is a heap object of exactly n bytes, as in webpki_cert_key, so a
// read at cert[n] is a bounds failure whatever n is. The heap is the
// harness's, not the library's: CBMC gives the object n unconstrained
// bytes. cbmc 6.11 gives each read at a symbolic offset into a
// fixed-size array clauses in proportion to the array's length, and the
// parser reads at offsets its length fields set.
#include "harness.h"

#include <stdlib.h>

#include "buf.h"
#include "handshake_message.h"
#include "webpki.h"

#include "x509_extension_check.h"

#include "webpki_cert_stubs.h"

#include "webpki_cert.c"

// 1 when [inner, inner + inner_len) lies inside [outer, outer + outer_len).
static int inside(const uint8_t *outer, size_t outer_len, const uint8_t *inner, size_t inner_len) {
    return inner != NULL && inner >= outer && inner_len <= outer_len &&
           (size_t)(inner - outer) <= outer_len - inner_len;
}

int main(void) {
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= CH_WEBPKI_CERT_MAX + 1);
    uint8_t *cert = malloc(n);
    __CPROVER_assume(cert != NULL);
    int arm = nondet_int();
    webpki_cert out;
    uint8_t alert = ALERT_BAD_CERTIFICATE;

#ifdef CH_PROOF_ANCHOR_PARSE
    stub_anchor_parse = 1;
    int rc = webpki_parse_anchor_certificate(cert, n, arm, &out, &alert);
#else
    int rc = webpki_parse_certificate(cert, n, arm, &out, &alert);
#endif
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO, "parse: CH_OK or CH_EPROTO");
    if (rc != CH_OK) {
        __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE || alert == ALERT_UNSUPPORTED_CERTIFICATE,
                         "parse: a refusal names one of the two alerts");
        free(cert);
        return 0;
    }
    __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE, "parse: success keeps the alert");
    __CPROVER_assert(n <= CH_WEBPKI_CERT_MAX, "parse: success is at most CH_WEBPKI_CERT_MAX");
    __CPROVER_assert(inside(cert, n, out.tbs, out.tbs_len), "parse: tbs inside the certificate");
    __CPROVER_assert(inside(out.tbs, out.tbs_len, out.issuer, out.issuer_len) &&
                         out.issuer_len >= 2,
                     "parse: issuer is a TLV inside tbs");
    __CPROVER_assert(inside(out.tbs, out.tbs_len, out.subject, out.subject_len) &&
                         out.subject_len >= 2,
                     "parse: subject is a TLV inside tbs");
    __CPROVER_assert(inside(out.tbs, out.tbs_len, out.spki.key, out.spki.key_len),
                     "parse: the key inside tbs");
    __CPROVER_assert(inside(out.tbs, out.tbs_len, out.spki_tlv, out.spki_tlv_len) &&
                         out.spki_tlv_len <= SPKI_MAX,
                     "parse: the SubjectPublicKeyInfo TLV inside tbs");
    __CPROVER_assert(inside(out.spki_tlv, out.spki_tlv_len, out.spki.key, out.spki.key_len),
                     "parse: the key inside its SubjectPublicKeyInfo TLV");
    __CPROVER_assert(inside(cert, n, out.sig, out.sig_len) && out.sig_len >= 1,
                     "parse: a non-empty signature inside the certificate");
    __CPROVER_assert(out.sig >= out.tbs + out.tbs_len, "parse: the signature follows tbs");
    __CPROVER_assert(out.san == NULL || inside(out.tbs, out.tbs_len, out.san, out.san_len),
                     "parse: san is NULL or inside tbs");
    __CPROVER_assert(out.not_before <= out.not_after, "parse: notBefore no later than notAfter");
    __CPROVER_assert(stub_anchor_parse ? out.sigalg == WEBPKI_SIG_NOT_READ
                                       : out.sigalg >= WEBPKI_SIG_RSA_SHA256 &&
                                             out.sigalg <= WEBPKI_SIG_ECDSA_SHA384,
                     "parse: sigalg is one of the four, or not read by the anchor parse");
    __CPROVER_assert(out.spki.alg >= WEBPKI_KEY_RSA && out.spki.alg <= WEBPKI_KEY_P384,
                     "parse: the key algorithm is one of the three");
    int is_ca = arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER;
    __CPROVER_assert(out.is_ca == is_ca, "parse: is_ca is set for the two issuer arms alone");
    uint8_t required = (is_ca ? (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_BASIC_CONSTRAINTS)
                        : arm == WEBPKI_ARM_CLIENT_LEAF
                            ? (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE)
                            : (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE | WEBPKI_EXT_SAN));
    __CPROVER_assert((out.seen & required) == required, "parse: the arm's extensions were seen");
    __CPROVER_assert(stub_anchor_parse ? out.values == WEBPKI_VALUES_NOT_READ && names_reads == 0
                                       : out.values == WEBPKI_VALUES_REFUSED ||
                                             (out.values == WEBPKI_VALUES_HOLD && names_reads == 2),
                     "parse: values HOLD after both Names, REFUSED, or not read by the anchor");
    free(cert);
    return 0;
}
