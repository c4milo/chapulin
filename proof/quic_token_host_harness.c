// The host-object variant of the quic_token proof: the same harness in an
// object built with -DCH_CPU_RUNTIME. There quic_token.c's host arm runs the
// tag's HMAC-SHA-256 on the path that the caller's cpu value names
// (docs/decisions.md 329). A proof name is one launch line, so the variant
// gets its own file, the webpki_ticket_host precedent.
#ifndef CH_CPU_RUNTIME
#error "quic_token_host proves the host arm; its launch line must pass -DCH_CPU_RUNTIME"
#endif
#include "quic_token_harness.c"
