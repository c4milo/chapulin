// Proves: webpki_verify_client_chain (webpki.c) in a host object, as
// webpki_client_chain proves it in a device build, and that the SHA-256 of
// the leaf's SubjectPublicKeyInfo gets trust->cpu (docs/decisions.md 334).
// proof/webpki_client_chain_harness.c selects the client entry. The launch
// line passes -DCH_TRUST_WEBPKI -DCH_WEBPKI_CLIENT_CHAIN_TEST
// -DCH_CPU_RUNTIME.
#ifndef CH_CPU_RUNTIME
#error "webpki_client_chain_host needs -DCH_CPU_RUNTIME on its launch line"
#endif
#include "webpki_client_chain_harness.c"
