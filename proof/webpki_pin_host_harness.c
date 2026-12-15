// Proves: the SPKI pin calls of webpki_pin.c in a host object, as
// webpki_pin proves them in a device build, and that each SHA-256 of a
// pin compare gets the configuration's ch_cfg.cpu (docs/decisions.md
// 334). proof/webpki_pin_harness.c holds the harness. The launch line
// passes -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME.
#ifndef CH_CPU_RUNTIME
#error "webpki_pin_host needs -DCH_CPU_RUNTIME on its launch line"
#endif
#include "webpki_pin_harness.c"
