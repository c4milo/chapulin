// Proves: webpki_parse_anchor_certificate (webpki_cert.c), the parse of
// an anchor's own certificate (docs/decisions.md 260), reads no byte
// outside the certificate, is UB-free, and holds the result contract
// that proof/webpki_cert_harness.c states. That file holds the stubs,
// the harness and the statement of what is proved, and this file selects
// the anchor parse in it.
#define CH_PROOF_ANCHOR_PARSE 1
#include "webpki_cert_harness.c"
