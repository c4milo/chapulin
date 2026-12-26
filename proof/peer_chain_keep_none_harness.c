// Proves: peer_chain_keep_none (peer_chain.c), which a server calls for a
// client that sent no certificate (docs/decisions.md 257), writes a count
// of 0 and no other byte, and the buffer then reports no certificate.
// proof/peer_chain_harness.c holds the harness, and this file selects the
// part that drives the call.
#define CH_PROOF_KEEP_NONE 1
#include "peer_chain_harness.c"
