// The two handshake messages a server may send after the handshake
// finishes, on a live authenticated session: NewSessionTicket and
// KeyUpdate (RFC 9846 §4.7). They ride handshake records, so ch_read
// meets them while the application is only asking for bytes.
//
// This is the last attacker-facing parser in the library. Everything it
// reads arrives decrypted from a peer that authenticated, which makes it
// less exposed than the handshake flight and no less parsed.
//
// Under CH_TRANSPORT_QUIC_NONBLOCKING they ride CRYPTO frames at the 1-RTT level
// and the driver's HSQ_STEP_COMPLETE step meets them, one whole message
// per step. Only the NewSessionTicket survives there: RFC 9001 §6 makes
// a TLS KeyUpdate a connection error (rfc9001.txt:1566-1568) and §4.4
// makes a post-handshake CertificateRequest one too
// (rfc9001.txt:735-738).
#ifndef CH_HANDSHAKE_POST_H
#define CH_HANDSHAKE_POST_H

#include <stddef.h>
#include <stdint.h>

#include "session.h"

// Defined in an object that holds a client of a raw or ca build, the
// objects whose tickets carry trust_hash (ticket.h). A ROLE=server object
// exports no client entry, so it compiles no trust code, and its dead
// ch_quic_init calls none.
#if !defined(CH_TRUST_WEBPKI) && (!defined(CH_ROLE_SERVER) || defined(CH_ROLE_BOTH))
#define HSPOST_TICKET_TRUST 1
#endif

#ifdef HSPOST_TICKET_TRUST
// What a raw or ca ticket's trust_hash names (ticket.h): a pin slot's key,
// the server key in a raw build and a CA key in a ca build, or the
// external PSK. The kind is hashed with the bytes, so a key and a PSK
// with the same bytes name two trusts.
#define HSPOST_TRUST_PIN 1
#define HSPOST_TRUST_PSK 2

// Writes the SHA-256 of the label "chapulin ticket trust", kind and the
// len bytes at bytes into out, and wipes the hash state, which a PSK
// passes through. The hash runs where cpu, the session's ch_cfg.cpu, puts
// the session's SHA-256 (docs/decisions.md 334). A host object of both
// roles reads cpu, and a device object passes 0 and reads none. Defined
// in handshake_post.c.
void hspost_trust_hash(uint32_t cpu, uint8_t kind, const uint8_t *bytes, size_t len,
                       uint8_t out[SHA256_LEN]);

// Whether cfg still holds the trust ticket names: a pin slot's key or the
// external PSK whose hash is ticket->trust_hash, compared with ct_memeq.
// It reads cfg as the caller wrote it, before hspost_present_ticket
// overwrites the PSK fields. Defined in handshake_post.c.
int hspost_trust_holds(const ch_cfg *cfg, const ch_ticket *ticket);
#endif

// Writes the ticket cfg presents into the PSK fields of cfg, which is the
// session's own copy of the caller's configuration, so every later step
// reads the ticket's PSK and identity as the PSK it offers. Every client
// entry calls it on that copy before any other rule: ch_connect and
// ch_tcp_init, and ch_quic_init through quic_config_ok. A raw or ca
// build offers the ticket alone, so the copy drops the pins too, which
// the resumed handshake never reads. A TRUST=webpki build takes no
// external PSK, so a ticket beside one is refused.
//
// Returns 1 with no ticket, and 1 once it wrote the ticket. Returns 0 for
// a PSK that is no hash length this build holds, which also keeps every
// read of the PSK inside ch_ticket.psk, for a lifetime of 0, which RFC
// 9846 §4.7.1 says to discard at once (rfc9846.txt:3258-3259), and in a
// raw or ca build for a ticket whose trust cfg no longer holds
// (hspost_trust_holds). The
// identity's length is the PSK identity's, so every entry's own rule
// refuses one of 0 bytes or above CH_TICKET_ID_MAX, as it refuses an
// external PSK's.
static inline int hspost_present_ticket(ch_cfg *cfg) {
    const ch_saved_ticket *saved = cfg->ticket;
    if (saved == NULL) {
        return 1;
    }
#ifdef CH_TRUST_WEBPKI
    if (cfg->psk != NULL || cfg->psk_len != 0 || cfg->psk_id != NULL || cfg->psk_id_len != 0) {
        return 0;
    }
#endif
    size_t psk_len = saved->ticket.psk_len;
    if ((psk_len != SHA256_LEN && psk_len != HKDF_HASH_MAX) || saved->ticket.lifetime_s == 0) {
        return 0;
    }
#ifdef HSPOST_TICKET_TRUST
    // A ticket is refused once the pin of its last full handshake leaves
    // both slots, or once the external PSK changes (docs/decisions.md 142).
    if (!hspost_trust_holds(cfg, &saved->ticket)) {
        return 0;
    }
#endif
    cfg->psk = saved->ticket.psk;
    cfg->psk_len = psk_len;
    cfg->psk_id = saved->identity;
    cfg->psk_id_len = saved->ticket.identity_len;
#ifndef CH_TRUST_WEBPKI
    cfg->server_pubkey = NULL;
    cfg->server_pubkey_len = 0;
    cfg->server_pubkey2 = NULL;
    cfg->server_pubkey2_len = 0;
#endif
    return 1;
}

// Whether cfg may offer its ticket, which every client entry asks before
// it sends a byte: ch_connect and ch_tcp_init through tls.c's
// tlsi_config_ok, and ch_quic_init through quic_config_ok. RFC 9846
// §4.3.11.1 says a client MUST NOT use a ticket older than its
// ticket_lifetime (rfc9846.txt:2572-2574), and §4.7.1 that it MUST NOT use
// one more than 7 days after issuance whatever that lifetime says
// (rfc9846.txt:3259-3261).
//
// So with cfg->ticket set it answers 0 when cfg->ticket_age_ms is above the
// ticket's lifetime_s seconds or above CH_TICKET_LIFETIME_MAX seconds, and
// 1 when it is at or below both. hspost_present_ticket refused a lifetime
// of 0 before this runs. An age of 0 is a ticket that arrived this
// millisecond. Without a ticket nothing is offered, and the answer is 1.
//
// The lifetime is capped before it is scaled, so it is at most
// 604,800,000 milliseconds, which a uint32_t holds. The product is then a
// 32-bit multiply, where a 64-bit one is a widening multiply on a 32-bit
// core, which lint-wide-multiply counts.
static inline int hspost_ticket_age_ok(const ch_cfg *cfg) {
    if (cfg->ticket == NULL) {
        return 1;
    }
    uint32_t lifetime_s = CH_TICKET_LIFETIME_MAX;
    if (cfg->ticket->ticket.lifetime_s < lifetime_s) {
        lifetime_s = cfg->ticket->ticket.lifetime_s;
    }
    uint32_t lifetime_ms = lifetime_s * 1000U;
    return cfg->ticket_age_ms <= lifetime_ms;
}

#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
// Reads whole post-handshake messages, starting from pt_len plaintext
// bytes already in cfg.buf and pulling further records when one message
// is fragmented across them. *no_data_records is ch_read's count of records that
// gave no data in this call, the record in cfg.buf left out. Each
// further record adds one to it, and the one that would take it to
// CH_NO_DATA_RECORDS_MAX fails the session with unexpected_message instead, so a
// stream of records that each finish one message and start the next
// cannot hold one ch_read without end (include/chapulin/tls.h). Returns
// CH_OK once the run is consumed.
// Otherwise it fails the session through tlsi_fail with the alert the
// failure requires, and returns the error: unexpected_message, which is what
// a KeyUpdate with bytes after it in its record gets, because RFC 9846
// §5.1 lets no handshake message span the key change a KeyUpdate makes
// (rfc9846.txt:3464-3470), and what a server's session gets for a
// NewSessionTicket, which §4.7.1 gives the server alone to send
// (rfc9846.txt:3194-3196); decode_error for a KeyUpdate whose body is
// not one byte and a NewSessionTicket whose fields do not fill it
// (§6, rfc9846.txt:3785-3788); illegal_parameter for a KeyUpdate whose
// request_update is neither 0 nor 1 (§4.7.3, rfc9846.txt:3362-3365);
// unexpected_message and CH_KEY_UPDATE_LIMIT for a KeyUpdate after a run
// of CH_KEY_UPDATE_RUN_MAX (public_sizes.h); bad_record_mac for a record that
// does not open; and what hsr_refuse_alert chose for an alert record
// between two records of one message, whose error alert is the peer's
// fatal alert and is answered with nothing. It sends no record but that
// alert: a KeyUpdate that asks for an answer sets ch_tls.key_update_pending,
// and ch_write sends the answer. A TRANSPORT=tcp-nonblocking build
// declares neither this call nor anything under it: its sessions read in
// place, and hspost_handle below is what ch_read_in_place calls.
//
// A TRANSPORT=quic-nonblocking build declares neither this call nor the KeyUpdate
// handler under it. There is no record run to drain, and a TLS
// KeyUpdate message is a connection error of type 0x010a on that
// transport (RFC 9001 §6, rfc9001.txt:1566-1568), so the only
// post-handshake message it accepts is a NewSessionTicket and
// hspost_take_ticket is the one way in.
#ifndef CH_TRANSPORT_TCP_NONBLOCKING
int hspost_read(ch_tls_priv *t, size_t pt_len, int *no_data_records);
#else
// The bytes of a handshake message's header: its type, then its length in
// 3 bytes (RFC 9846 §4, rfc9846.txt:1011-1014).
#define HSPOST_HEADER_LEN 4

// Handles the whole post-handshake messages at the front of pt[0..n), a
// NewSessionTicket or a KeyUpdate each, and writes through used how many
// bytes they took. A trailing partial message is not an error: the caller
// keeps it and joins the next record's bytes to it. ends_record says
// whether pt[0..n) ends where the newest record's plaintext ends. A
// KeyUpdate must end its record (RFC 9846 §5.1, rfc9846.txt:3464-3470),
// so one that does not end pt[0..n), or one in bytes that do not end the
// record, is refused. A message that could never fit, of more than 2^14
// bytes or more than cfg.buf_len with its header, is refused.
//
// Returns CH_OK, or the code of a refusal hspost_read states, with the
// alert it requires in *alert where that is another alert than the
// unexpected_message the caller set. It fails no session and sends
// nothing: ch_read_in_place does both (tcp_read.c).
int hspost_handle(ch_tls_priv *t, const uint8_t *pt, size_t n, int ends_record, size_t *used,
                  uint8_t *alert);

// Reads the header of a message in parts, HSPOST_HEADER_LEN bytes, for a
// session that holds hold_cap bytes of one message (session.h, held_fill).
// Writes the message's length with its header to *total, and to *skip
// whether the session reads past it.
//
// A message of at most hold_cap bytes is held, and *skip is 0. A longer
// one is a NewSessionTicket that a client reads past, and *skip is 1: a
// ticket is an optimization, and handle_ticket drops the ones this client
// cannot present in the same way (docs/decisions.md 250). No other long
// message parses. A KeyUpdate's body is one byte, so a longer one requires
// decode_error (RFC 9846 §6, rfc9846.txt:3785-3788). A server takes no
// ticket, and no other type exists here, so each keeps the
// unexpected_message the caller set, the answers hspost_handle gives the
// whole message.
//
// Returns CH_OK, or CH_EPROTO for a message that could never fit
// (hspost_handle) and for a long message that is no ticket of a client's.
int hspost_part(const ch_tls_priv *t, const uint8_t *header, size_t hold_cap, size_t *total,
                int *skip, uint8_t *alert);
#endif

// The most KeyUpdates one session sends. RFC 9846 §4.7.3 forbids a sender
// to let the epoch, and with it the number of key updates, pass 2^48 - 1
// (rfc9846.txt:3400-3402). ch_tls.send_epochs counts the ones this side
// sent.
#define HSPOST_SEND_EPOCHS_MAX 0xffffffffffffULL

// Sends one KeyUpdate whose request_update is update_not_requested (0),
// as one record of CH_KEY_UPDATE_RECORD_LEN bytes (tls.h) under the
// current write key, then moves the write direction to the next traffic
// secret, adds one to t->send_epochs and clears t->key_update_pending. RFC
// 9846 §4.7.3 has a sender seal its KeyUpdate under the old key and send
// everything after it under the new one (rfc9846.txt:3349-3351,
// 3391-3392). Any KeyUpdate this side sends answers every request the
// peer sent before it, so one answer serves a run of them
// (rfc9846.txt:3370-3373). ch_write (tls_write.c) is the one caller. It
// sends one before a data record when an answer is pending, or when the record
// would be the last of the REC_AES_GCM_RECORDS_MAX an AES-GCM write key
// seals (record.h), and one KeyUpdate serves both.
//
// Requires t->send_epochs below HSPOST_SEND_EPOCHS_MAX. A request read at
// that cap gets no answer (handle_key_update), and ch_write fails the
// session at an AES-GCM ceiling there.
//
// Returns CH_OK, or CH_EIO when the record could not be sealed or sent.
// The write key is still the old one then, and the caller fails the
// session.
//
// A TRANSPORT=tcp-nonblocking build declares the call that seals instead:
// its sessions send nothing through cfg.send, and hspost_seal_key_update
// writes the same record into the caller's out, which holds cap bytes.
// ch_seal_in_place (tcp_seal.c) is its one caller, which sends it before
// the records it seals (docs/decisions.md 248). It returns CH_OK with the
// record's length in *out_len, or CH_ECAP when the write key can seal no
// more records or cap is below CH_KEY_UPDATE_RECORD_LEN. The write key is
// still the old one then, and *out_len is 0.
#ifndef CH_TRANSPORT_TCP_NONBLOCKING
int hspost_send_key_update(ch_tls_priv *t);
#else
int hspost_seal_key_update(ch_tls_priv *t, uint8_t *out, size_t cap, size_t *out_len);
#endif
#endif

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
// Handles one whole NewSessionTicket the caller has already read and
// whose type it has already checked (RFC 9846 §4.7.1). It parses the
// ticket, derives the resumption PSK and hands it to cfg.on_ticket,
// which is what a TCP build does; resumption over QUIC is the same
// external PSK it is over TCP.
//
// It reads the ticket's extension block rather than skipping it, which
// is the one difference from the TLS path. RFC 9001 §4.6.1 repurposes
// early_data's max_early_data_size as the sentinel 0xffffffff, which
// says the server accepts QUIC 0-RTT, and a server that does not accept
// 0-RTT omits the extension (rfc9001.txt:799-802). This client offers
// no 0-RTT, so both shapes are accepted and neither changes what it
// sends; any other value is refused, because §4.6.1 puts an
// unconditional client MUST on that (rfc9001.txt:808-809).
//
// Requires: t is a live connected session; body points at n readable
// bytes, which are the message past its 4-byte handshake header;
// alert and error_code are not NULL. It writes them only on the
// CH_EPROTO return below.
//
// Returns CH_OK when the ticket reached cfg.on_ticket, and also when it
// was dropped without one: cfg.on_ticket NULL, a nonce longer than
// SHA256_LEN, or an identity longer than CH_TICKET_ID_MAX. A ticket a
// later ClientHello could not resend is dropped silently rather than
// surfaced, the TLS rule kept unchanged.
//
// Returns CH_EPROTO, writes ALERT_ILLEGAL_PARAMETER to *alert and 0x0a,
// PROTOCOL_VIOLATION, to *error_code when the ticket carries an
// early_data extension naming any max_early_data_size but 0xffffffff.
// The code is what goes on the wire in CONNECTION_CLOSE; the alert
// never leaves this object, because QUIC carries no TLS alert record,
// and ch_quic_alert reports it for a log.
//
// Returns CH_EPROTO and writes ALERT_DECODE_ERROR to *alert, leaving
// *error_code alone, for a body that does not parse or does not fill
// exactly. ch_quic_error_code then reports 0x0100 plus that alert,
// which is how RFC 9001 §4.8 carries a TLS alert.
int hspost_take_ticket(ch_tls_priv *t, const uint8_t *body, size_t n, uint8_t *alert,
                       uint64_t *error_code);
#endif

#endif
