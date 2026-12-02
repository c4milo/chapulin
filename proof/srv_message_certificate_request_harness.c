// Proves: srv_build_certificate_request (srv_message.c), the message of a
// server that asks its client for a certificate (docs/decisions.md 254),
// writes its one length inside the caller's buffer or nothing, with an
// empty context. proof/srv_message_harness.c holds the harness, and this
// file selects the part that drives the builder.
#define CH_PROOF_CERTIFICATE_REQUEST 1
#include "srv_message_harness.c"
