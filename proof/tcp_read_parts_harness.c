// Proves proof/tcp_read_harness.c's claims for a call that finds a message
// in parts in the session's tx: that harness's main gives held_fill every
// value above 0 under CH_PROOF_READ_HELD, which this file sets, and 0
// otherwise. So the two formulas together cover every state a connected
// session holds between calls. Only this one stores into tx at an index
// the solver does not know, which costs tx's length at every branch after
// the store, so it runs apart.
//
// Bounds. n is at most 14 bytes here: one record of a 5-byte header and a
// body of up to 9, whose plaintext is up to 8 bytes. Those hold every
// shape of one call on a message in parts: the 3 bytes a header of 1 byte
// lacks, a byte of its body, and a rest of 4 bytes whose header
// hspost_part reads. fill_held.1 copies at most those 8 bytes.
#define CH_PROOF_READ_HELD
#define CH_PROOF_INBUF 14
#include "tcp_read_harness.c"
