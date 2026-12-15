// The host-object variant of the srv_cookie proof: the same harness in an
// object built with -DCH_CPU_RUNTIME. There srv_cookie.c's host arm runs the
// cookie's HMAC-SHA-256 on the path that the session's cpu value names
// (docs/decisions.md 334). A proof name is one launch line, so the variant
// gets its own file, the webpki_ticket_host precedent.
#ifndef CH_CPU_RUNTIME
#error "srv_cookie_host proves the host arm; its launch line must pass -DCH_CPU_RUNTIME"
#endif
#include "srv_cookie_harness.c"
