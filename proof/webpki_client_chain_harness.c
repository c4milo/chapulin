// Proves: webpki_verify_client_chain (webpki.c), the walk a server runs
// over the chain a client sent (docs/decisions.md 257), is memory-safe
// and UB-free over any CertificateEntry list, any anchors and any clock,
// and its result contract holds. proof/webpki_chain_harness.c holds the
// stubs, the harness and the statement of what is proved, and this file
// selects the client entry in it.
#define CH_PROOF_CLIENT_CHAIN 1
#include "webpki_chain_harness.c"
