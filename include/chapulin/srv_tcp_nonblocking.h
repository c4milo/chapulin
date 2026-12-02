// chapulin's server API under TRANSPORT=tcp-nonblocking: the TLS 1.3 server
// handshake of srv_flight.[ch], driven by a caller that owns the socket.
// It sits beside srv.h the way tcp_nonblocking.h sits beside tls.h, and it
// adds the calls a tcp-nonblocking server needs that a blocking one does
// not.
//
// srv.h's ch_srv_accept runs the handshake by calling cfg.send and
// cfg.recv, which block. That is the right shape for the firmware
// chapulin targets, where a blocking socket is all there is, and the
// wrong shape for a host whose I/O is an event loop: a callback that
// blocks cannot sit under a completion queue without a thread to park.
// This header gives that host the shape srv_quic.h already gives a QUIC
// server.
//
// The post-handshake calls are tcp_nonblocking.h's and are not repeated here.
// ch_tcp_state and ch_tcp_close read no side, and ch_read_in_place,
// ch_write and ch_close are the same record-layer calls a client uses, because
// record.[ch] names no side either. So tcp_nonblocking.h's account of
// closing holds for a server as written: the client's close_notify makes
// ch_read_in_place return CH_ECLOSED and send nothing, ch_write still sends, and ch_close
// sends the server's close_notify. So does its account of alerts, and
// alert.h's two calls report them on either side.
//
// Output is a push, not a pull. A server has no ch_srv_tcp_out: one
// Certificate message is larger than ch_tls_priv.tx, so there is nothing to
// stage and pull from, and the flight goes out through
// ch_srv_cfg.on_record_out as it is produced. srv_cfg.h states that
// contract and docs/server.md the reasoning.
#ifndef CH_SRV_TCP_NONBLOCKING_H
#define CH_SRV_TCP_NONBLOCKING_H
#if defined(CH_ROLE_SERVER) && defined(CH_TRANSPORT_TCP_NONBLOCKING)

#include <stddef.h>
#include <stdint.h>

#include "cfg.h"
#include "tcp_nonblocking.h"

// The step numbers ch_tcp_priv.step holds in a server build. A server reads
// three messages and writes the rest, so the table is shorter than the
// client's: every send happens inside the step that read the message it
// answers, and no send has a step of its own. A server that asked its
// client for a certificate reads two more, the client's Certificate and
// CertificateVerify (srv_cfg.h's client_auth), and no other server writes
// either of those two steps.
//
// They mirror srv_quic.h's SQ_STEP_ constructor for constructor, because
// the handshake is the same handshake and only the transport under it
// differs. Consecutive from 0, with SRV_TCP_NONBLOCKING_STEP_COMPLETE largest.
#define SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_HELLO 0
#define SRV_TCP_NONBLOCKING_STEP_AWAIT_RETRY_HELLO 1
#define SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_CERTIFICATE 2
#define SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_CERTIFICATE_VERIFY 3
#define SRV_TCP_NONBLOCKING_STEP_AWAIT_CLIENT_FINISHED 4
#define SRV_TCP_NONBLOCKING_STEP_COMPLETE 5

// Prepares a server session. It reads the configuration and waits:
// unlike ch_tcp_init it stages no message, because a server speaks
// second.
//
// Returns CH_EINVAL for every configuration ch_srv_accept refuses
// (srv.h), and additionally when cfg.srv.on_record_out is NULL, because
// a server whose flight reaches nobody completes no handshake, and when
// cfg.recv is set, because no call reads through it (tcp_nonblocking.h). Nothing
// was sent and the session is dead.
//
// Requires: r and cfg are not NULL, and cfg outlives the session.
int CH_MUST_USE ch_srv_tcp_init(ch_tcp *r, const ch_cfg *cfg);

// Delivers n bytes the caller read from its socket and reports how many
// it consumed. It takes whole records only and runs the handshake as far
// as they carry it; a trailing partial record is left for the caller to
// re-present with more bytes after it. That is why chapulin holds no
// receive buffer of its own in this mode.
//
// p is not const: a protected record is unprotected in place, so the
// bytes up to *consumed are rewritten. The bytes after it are untouched,
// and the caller must present them again unchanged.
//
// The server's own records leave through cfg.srv.on_record_out during
// this call, which is why one delivery of a ClientHello produces the
// whole server flight.
//
// The call stops after the record that completes the handshake, with
// *consumed covering it and nothing past it: a client may send its first
// application record in the same segment as its Finished, and those
// bytes belong to ch_read_in_place once ch_tcp_state reports CH_ST_CONNECTED.
// The server gives cfg.buf back, wiped, in the call that completes the
// handshake (tcp_nonblocking.h).
// A record delivered here after that fails the session.
//
// Returns CH_OK when the bytes were taken, whether or not they completed
// a record or a message. Returns CH_EPROTO without reading a byte on a
// session that failed or closed. It never returns CH_EINVAL:
// ch_srv_tcp_init refused every configuration the flight could fail
// on (srv_identities_usable, srv_auth.h). Every other code leaves the
// session dead, and before the call returns it pushes the alert its
// failure chose through cfg.srv.on_record_out as one more record, which
// ch_alert_sent names (alert.h). That record is in the clear until the
// server installs its handshake write key, which it does right after it
// has sent its ServerHello, and sealed under its current write key after,
// CH_ALERT_RECORD_LEN bytes (tls.h). A record the sink refused, the
// NewSessionTicket after the client Finished among them, is this side's
// failure, CH_EIO with internal_error (srv_out.h). The push is best
// effort: a sink that refused a record may refuse this one too, and the
// alert sealed after a refused record opens for the peer only if the
// refused bytes reached it (docs/decisions.md 76). The caller
// sends what the sink took and then closes the connection. A client's
// fatal alert, in the clear or protected, is the exception: the call
// returns CH_EPROTO and pushes nothing, ch_alert_received names the
// alert, and ch_alert_sent reads 0 (RFC 9846 §6.2).
int CH_MUST_USE ch_srv_tcp_in(ch_tcp *r, uint8_t *p, size_t n, size_t *consumed);

#endif // CH_ROLE_SERVER && CH_TRANSPORT_TCP_NONBLOCKING
#endif
