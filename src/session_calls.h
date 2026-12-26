// The calls session.c defines over a session: the alert, the failure, the
// wipe, and the rules both client drivers share. session.h alone includes
// this header, after the struct the calls take, so a source that includes
// session.h has both.
#ifndef CH_SESSION_CALLS_H
#define CH_SESSION_CALLS_H

#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
// The three calls session.c defines. A TRANSPORT=quic-nonblocking object compiles
// no session.c, so it declares none of them: quic.c holds quic_fail and
// ch_quic_close, which wipe the fields the QUIC block below lists.

// Sends an alert — encrypted iff keys are live, plaintext only before any
// keys exist, nothing at all once they are wiped.
//
// A TRANSPORT=tcp-nonblocking build declares neither this nor tlsi_fail:
// its sessions send nothing through cfg.send (INV-28), so a call that
// would send one fails to compile there. tlsi_fail_into is its funnel.
#ifndef CH_TRANSPORT_TCP_NONBLOCKING
int tlsi_send_alert(ch_tls_priv *t, uint8_t level, uint8_t description);

// Alert (best effort), wipe every key, mark the session failed, return the send's result. It
// writes alert_sent; after the peer's fatal alert, alert_received, it sends and writes none (§6.2).
int tlsi_fail(ch_tls_priv *t, uint8_t description);
#else
// tlsi_send_alert for a connected session: seals the alert under the write
// key into out, which holds CH_ALERT_RECORD_LEN bytes or more, and writes
// its length to *out_len. Returns CH_OK, or CH_ECAP with *out_len 0 when
// the write key had no sequence number left.
int tlsi_seal_alert(ch_tls_priv *t, uint8_t level, uint8_t description, uint8_t *out,
                    size_t *out_len);

// tlsi_fail for a connected session, with the fatal alert sealed into out,
// which holds CH_ALERT_RECORD_LEN bytes or more, and its length in
// *out_len, 0 when nothing was sealed. Returns CH_OK, or CH_ECAP when the
// write key had no sequence number left. ch_read_in_place, ch_seal_in_place
// and ch_fail_out fail through it (tcp_read.c, tcp_seal.c).
int tlsi_fail_into(ch_tls_priv *t, uint8_t description, uint8_t *out, size_t *out_len);
#endif

// Whether a client configuration keeps every rule that does not depend on
// which driver runs it. tls.c holds the predicates; ch_connect and
// ch_tcp_init both ask, and each checks the I/O callbacks itself.
int tlsi_config_ok(const ch_cfg *cfg);

// Loads the stored epoch and checks a resuming ticket against it, the step a CA build needs
// before its first handshake message. Returns CH_OK when no epoch is configured, and CH_EINVAL
// for every refusal, a ticket the stored epoch retired among them. Both client drivers call it.
int tlsi_epoch_init(ch_tls_priv *t, const ch_cfg *cfg, int psk_ok);

// Wipe all key material and buffered plaintext; keys go dead. A
// TRANSPORT=tcp-nonblocking session also gives cfg.buf back here, through
// tlsi_give_back_buf.
void tlsi_wipe(ch_tls_priv *t);

// Closes the peer's direction on its close_notify (RFC 9846 §6.1): wipes
// the read key, its secret and the resumption master secret, and sets
// read_closed. ch_read and ch_read_in_place both call it.
void tlsi_close_read_side(ch_tls_priv *t);

#ifdef CH_TRANSPORT_TCP_NONBLOCKING
// Gives cfg.buf back to the caller: wipes the buf_written_len bytes at its
// front, every byte the session wrote there, then sets this session's copy
// of the pointer to NULL, so no later call can reach the buffer
// (docs/decisions.md 247 and 249). It keeps cfg.buf_len, which the
// record size checks read. A session that gave the buffer back already
// holds NULL, and the call does nothing then. Each driver calls it when
// the session connects, and tlsi_wipe calls it on every failure and close.
void tlsi_give_back_buf(ch_tls_priv *t);
#endif

#ifdef CH_CPU_RUNTIME
// Writes the session's ch_cfg.cpu, the caller's description of its CPU, into both record
// directions, which read each record's paths from it (record.h). Each TCP init call runs it once
// it has accepted the configuration, so no record is sealed or opened before it.
void tlsi_record_cpu(ch_tls_priv *t);
#endif
#endif

#endif
