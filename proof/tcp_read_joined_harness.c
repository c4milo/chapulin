// Proves, beside proof/tcp_read_parts_harness.c's claims, that the message
// a session joins from parts holds the bytes tx held and then the front of
// the record's plaintext, byte for byte: CH_PROOF_READ_CONTENT, which this
// file sets, adds those two checks to the stub of hspost_handle
// (proof/tcp_read_stubs.h). They read tx at an index the solver does not
// know, after a copy to an index it does not know, and the formula with
// them takes three times the fast tier's five minutes (proof/run.sh). So
// the fast tier proves the read without them, and this harness runs in
// the slow tier.
#define CH_PROOF_READ_CONTENT
#include "tcp_read_parts_harness.c"
