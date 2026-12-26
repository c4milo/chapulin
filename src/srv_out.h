// How a server's handshake message leaves the server. srv_flight.c writes
// the messages; this pair decides what happens to the bytes, which is the
// one thing the two transports do differently.
//
// Over TLS records a message in the clear is staged at t->tx + REC_HDR and
// written as one plaintext record, a protected one is sealed into as many
// records as the peer's record_size_limit allows, and the Certificate is
// streamed because no frame holds a whole chain.
//
// Over QUIC there are no records at all (RFC 9001 section 4.1.3,
// rfc9001.txt:462-464). Every call hands its bytes to
// ch_srv_cfg.on_crypto_out at handshake_state.level, and a message split
// across calls is what a CRYPTO frame's byte stream already expects.
// docs/quic_server.md item 4 states why a server pushes where the client
// stages.
#ifndef CH_SRV_OUT_H
#define CH_SRV_OUT_H
#ifdef CH_ROLE_SERVER

#include <stddef.h>
#include <stdint.h>

#include "handshake_record.h"
#include "record.h"
#include "session.h"

// The largest plaintext one call carries. Over TLS it is this build's cap
// lowered to the client's record_size_limit; over QUIC no record bounds it
// and the cap alone applies.
size_t srv_out_limit(const ch_tls_priv *t);

// Where a message sent in the clear is staged inside ch_tls.tx. A TLS
// build leaves space for the record header it writes in front; a QUIC build
// writes no header, and session.h gives that build a tx with no space for
// one, so the origin is the buffer itself.
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define SRV_OUT_STAGE 0
#else
#define SRV_OUT_STAGE REC_HDR
#endif

// Each of the three calls below returns CH_OK, or CH_EIO when the
// caller's transport refused the bytes: cfg.send, cfg.srv.on_record_out or
// cfg.srv.on_crypto_out answered nonzero. A refusal is this side's
// failure and not the peer's, so the call writes internal_error into
// h->alert first (RFC 9846 §6.2, rfc9846.txt:3979-3981), the alert
// ch_write names for a failed send. A TCP record the transport refused
// may have left whole or in part, so nothing is sealed again under the
// sequence number it used (docs/decisions.md 76).

// Sends the n bytes staged at t->tx + REC_HDR in the clear. Over TLS that
// is one plaintext handshake record; over QUIC it is n CRYPTO bytes and
// the record header is never written.
int srv_out_plain(handshake_state *h, size_t n);

// Sends one whole record the caller built, header and all, the way every
// other record leaves this server: through cfg.srv.on_record_out in a
// TRANSPORT=tcp-nonblocking build (INV-28) and through cfg.send otherwise. The one
// caller is the compatibility change_cipher_spec (srv_send_compat_ccs).
int srv_out_record(handshake_state *h, const uint8_t *rec, size_t n);

// Sends n bytes of one handshake message under the current protection.
// Over TLS that is one or more sealed records; over QUIC it is the bytes
// themselves. pt lies outside t->tx, where rec_seal writes. A record the
// seal refuses is CH_ECAP with internal_error.
int srv_out_sealed(handshake_state *h, const uint8_t *pt, size_t n);

#ifdef CH_TRANSPORT_TCP_NONBLOCKING
// Pushes the alert record tcp_nonblocking_fail wrote through
// cfg.srv.on_record_out, the way every other record leaves this server.
// The failure it reports has already been recorded, so the push is best
// effort, as tlsi_fail's send is, and a refusal changes nothing.
void srv_out_alert(ch_tls_priv *t, const uint8_t *rec, size_t n);
#endif

// The most bytes one srv_frag holds, and so the most plaintext of one
// Certificate record. It stays 512 whatever CH_TX_PT is. srv_frag lives
// on srv_send_certificate's stack frame, and a TX_RECORD=16384 build
// would otherwise put 16 KiB there, four times the 4,096-byte frame
// budget of a TRUST=webpki object (INV-19). The Certificate goes out once
// per full handshake, so a larger buffer would save a few records per
// connection, while application data, the reason to raise CH_TX_PT, is
// sealed in ch_tls.tx (docs/decisions.md 71). It equals the default
// CH_TX_PT, so a default build sends the records it sent before.
#define SRV_FRAG_MAX 512

// A message written in pieces, hashed and sent a fragment at a time: the
// Certificate is the one message no frame holds, because the chain stays
// in the caller's flash. rc is sticky the way wbuf's err is, so the caller
// reads one code.
typedef struct {
    handshake_state *h;
    size_t len;
    int rc;
    uint8_t buf[SRV_FRAG_MAX];
} srv_frag;

// Hashes what the writer holds and sends it.
void srv_frag_flush(srv_frag *f);

// Adds n bytes, flushing whenever the writer holds the smaller of
// SRV_FRAG_MAX and srv_out_limit.
void srv_frag_bytes(srv_frag *f, const uint8_t *p, size_t n);

#endif // CH_ROLE_SERVER
#endif
