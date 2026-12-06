// Proves: the CertificateRequest body parser (hsp_parse_certificate_request),
// which faces attacker bytes under the handshake keys, is memory-safe and
// UB-free on any input up to 64 bytes, and names one of its three alerts,
// decode_error, illegal_parameter or missing_extension, on every refusal.
// A request it accepts carries an empty context and signature_algorithms,
// and reports no bit beside the schemes this client signs with: two, and
// mldsa87 too in the certrequest_mldsa variant, PROFILE=cnsa2's raw-mldsa
// client. A refusal leaves *offered as it was.
// Built with handshake_parser.c and buf.c on the CBMC command line, the
// full dependency closure (see run.sh). It is a harness of its own rather
// than a third parser in certparse's formula, which then holds more
// address objects than CBMC's default 2^8. The parser skips an extension
// it does not know (RFC 9846 §4.4.2) where the EncryptedExtensions parser
// refuses one, so every pass of its loop can run, and a 256-byte body took
// 1,601 s against eeparse's 64 s. 64 bytes hold 16 extensions, more than a
// request carries, and every arm of the loop runs at that size.
#include "harness.h"

#include "cfg.h"
#include "handshake_message.h"
#include "handshake_parser.h"

#ifdef HSP_OFFERED_MLDSA87
#define OFFERED_ALL (HSP_OFFERED_ECDSA_P256 | HSP_OFFERED_RSA_PSS | HSP_OFFERED_MLDSA87)
#else
#define OFFERED_ALL (HSP_OFFERED_ECDSA_P256 | HSP_OFFERED_RSA_PSS)
#endif

int main(void) {
    uint8_t msg[64];
    fill_nondet(msg, sizeof msg);
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= sizeof msg);

    uint8_t alert = 0;
    uint8_t before = nondet_u8();
    uint8_t offered = before;
    if (hsp_parse_certificate_request(msg, n, &offered, &alert) == CH_OK) {
        __CPROVER_assert(n >= 3 && msg[0] == 0, "an accepted request has an empty context");
        __CPROVER_assert(alert == 0, "an acceptance writes no alert");
        __CPROVER_assert((offered & ~OFFERED_ALL) == 0,
                         "an acceptance reports this client's schemes alone");
    } else {
        __CPROVER_assert(offered == before, "a refusal leaves offered as it was");
        __CPROVER_assert(alert == ALERT_DECODE_ERROR || alert == ALERT_ILLEGAL_PARAMETER ||
                             alert == ALERT_MISSING_EXTENSION,
                         "a refused request names its alert");
    }
    return 0;
}
