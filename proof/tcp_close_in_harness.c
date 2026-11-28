// Proves: tls_close_in (tcp_read.c), the body of ch_close_in, is memory
// safe and free of UB over any session that proof/tcp_read_harness.c
// makes, with or without a message in parts, at its own address or
// another, an out and an out_len that may each be NULL, and any cap. And
// that the call keeps what tcp_nonblocking.h states:
// - CH_OK, with a length of 0 and nothing changed, on a closed session or
//   on a connected one that read the peer's close_notify, and on no other;
// - CH_EIO on a connected session at its own address that read no
//   close_notify, and on no other. The session is dead and holds no
//   secret and no message in parts, with the bytes tx held wiped, and
//   decode_error is sealed into out, one alert record, or nothing after
//   the peer's fatal alert or at the last sequence number;
// - CH_EINVAL for a NULL out or out_len, a short cap, or a connected
//   session at another address, with no length written, and CH_EPROTO on
//   every other state, with a length of 0. Neither changes the session.
//
// CH_PROOF_CLOSE_IN, which this file sets, has that harness's main call
// tls_close_in where it calls tls_read_in_place. The stubs are that
// harness's (proof/tcp_read_stubs.h), and session.c's tlsi_fail_into,
// tlsi_seal_alert and tlsi_wipe are real. Under CH_PROOF_CLOSE_IN
// held_fill takes every value, 0 among them: the call copies nothing into
// tx, so one formula holds a session with a message in parts and one
// without.
#define CH_PROOF_CLOSE_IN
#include "tcp_read_harness.c"
