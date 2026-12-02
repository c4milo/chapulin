// Proves: the two ticket rules of a server that asks its client for a
// certificate (srv_resume.c, docs/decisions.md 254): a server that
// requires one opens and selects no ticket, and a session that certified
// its client issues none. proof/srv_resume_harness.c holds the stubs and
// the harness, and this file selects the two parts that drive the rules.
#define CH_PROOF_CLIENT_AUTH_TICKETS 1
#include "srv_resume_harness.c"
