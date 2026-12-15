// Proves: webpki_verify_signed (webpki_sigalg.c) in a host object, as
// webpki_sigalg proves it in a device build, and that each hash and each
// verifier with a _cpu entry gets the caller's cpu value
// (docs/decisions.md 334). proof/webpki_sigalg_harness.c holds the
// harness. The launch line passes -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME.
#ifndef CH_CPU_RUNTIME
#error "webpki_sigalg_host needs -DCH_CPU_RUNTIME on its launch line"
#endif
#include "webpki_sigalg_harness.c"
