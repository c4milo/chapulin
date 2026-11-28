// The session: one static struct holding record protection for both
// directions, the transcript, and the TX staging area — plus the
// teardown and alert primitives every layer above record shares. Sits
// between record and handshake in the include graph.
//
// A TRANSPORT=quic-nonblocking build declares a smaller struct and none of the
// three primitives. It has no record layer (RFC 9001 §4.1.3,
// rfc9001.txt:462-464) and compiles no session.c, so every field and
// call the record layer owns sits under #ifndef CH_TRANSPORT_QUIC_NONBLOCKING with
// the reason beside it. quic_session.h lists what a QUIC build keeps
// between calls and what quic_fail wipes.
#ifndef CH_SESSION_H
#define CH_SESSION_H

#include "cfg.h"
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
// The record layer, and with it rec_dir, REC_HDR and AEAD_TAG. A
// TRANSPORT=quic-nonblocking build reads none of the three: RFC 9001 §4.1.3 takes
// the unprotected content of a handshake record as the content of a
// CRYPTO frame and uses no TLS record protection (rfc9001.txt:462-464),
// and quic_keys.[ch] holds one direction of one encryption level where
// rec_dir holds one direction of record protection. A QUIC object
// compiles no record.c, so the declarations would name a file that is
// not there.
#include "record.h"
#endif
#include "hkdf.h"
#include "sha256.h"
#include "suite.h"
#include "transcript.h"

// Receive loops tolerate this many consecutive records that add no bytes
// before failing the session. A build-time constant so proof harnesses can
// verify the same loop bodies at a smaller bound.
#ifndef CH_QUIET_CAP
#define CH_QUIET_CAP 32
#endif

// TX staging past the record header. One array serves two lifetimes
// that never overlap: ClientHello construction, then sealed-record
// staging. See docs/decisions.md 22 and 71.
//
// CH_TX_STAGE sets sizeof(ch_tls). The library object and every build
// that includes this header must agree on it.
// TX staging holds two different things, and the array takes whichever
// is larger: one sealed record (CH_TX_PT + 1 + AEAD_TAG), or the largest
// hello this build can emit, CH_TX_HELLO. At the default CH_TX_PT of 512
// the hello wins in every build. A TX_RECORD build raises CH_TX_PT (cfg.h),
// and where the sealed record then outgrows the hello it wins instead.
// CH_TX_HELLO is in public_sizes.h, because a caller sizes a hello's
// buffer from it.
// The array: the hello, or one sealed record where that is larger. The
// choice is a preprocessor #if rather than a conditional expression, so
// every build at the default CH_TX_PT keeps the literal it had. A
// TRANSPORT=quic-nonblocking build stages its hello alone: it seals no
// record (RFC 9001 §4.1.3, rfc9001.txt:462-464), and an assertion below
// holds its CH_TX_PT at 512.
//
// A TRANSPORT=tcp-nonblocking build stages its handshake alone too. A
// connected session seals each record of application data, each KeyUpdate
// and each alert in storage the caller passes (tcp_seal.c,
// docs/decisions.md 248), so no record that CH_TX_PT sizes passes through
// the array. Its handshake records carry at most CH_TX_HANDSHAKE_PT
// bytes of plaintext, below.
#ifndef CH_TX_STAGE
#if defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define CH_TX_STAGE CH_TX_HELLO
#elif CH_TX_HELLO >= CH_TX_PT + 1 + AEAD_TAG
#define CH_TX_STAGE CH_TX_HELLO
#else
#define CH_TX_STAGE (CH_TX_PT + 1 + AEAD_TAG)
#endif
#endif
// The library builds as C, so the guards always run. The ceiling is
// RFC 9846's 2^14 record-body cap; the hello ships as one record. A
// sealed record may pass it: its body is ciphertext, which §5.2 caps at
// 2^14 + 256 (rfc9846.txt:3595-3596), and cfg.h caps CH_TX_PT.
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
// The most plaintext of one handshake record a TRANSPORT=tcp-nonblocking
// build seals in ch_tls.tx: CH_TX_PT, or what the array holds of one
// record where that is less. Only a TX_RECORD build raises CH_TX_PT past
// it, so every build at the default CH_TX_PT cuts the records it cut
// before (srv_out.c).
#if CH_TX_PT + 1 + AEAD_TAG <= CH_TX_STAGE
#define CH_TX_HANDSHAKE_PT CH_TX_PT
#else
#define CH_TX_HANDSHAKE_PT (CH_TX_STAGE - 1 - AEAD_TAG)
#endif
#endif
#ifndef __cplusplus
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
// The floor of a record this build stages: the 512 bytes of plaintext
// every TCP build has carried, in one sealed handshake record.
_Static_assert(CH_TX_HANDSHAKE_PT >= 512 && CH_TX_STAGE >= CH_TX_HANDSHAKE_PT + 1 + AEAD_TAG,
               "TX staging must hold one sealed handshake record of 512 bytes or more");
#elif !defined(CH_TRANSPORT_QUIC_NONBLOCKING)
// A TRANSPORT=quic-nonblocking build stages no sealed record, so this floor has
// nothing to hold there, and AEAD_TAG comes from record.h, which that
// build does not read.
_Static_assert(CH_TX_STAGE >= CH_TX_PT + 1 + AEAD_TAG,
               "TX staging must hold at least one sealed record");
#else
// For the same reason a raised CH_TX_PT would change nothing in a QUIC
// build. A firmware tree that sets one is refused here, as the
// Makefile's TX_RECORD refuses the transport (docs/decisions.md 71).
_Static_assert(CH_TX_PT == 512, "a QUIC build seals no TLS record, so CH_TX_PT stays 512");
#endif
_Static_assert(CH_TX_STAGE >= CH_TX_HELLO, "TX staging must hold the largest hello");
_Static_assert(CH_TX_HELLO <= 0x4000, "a handshake record body caps at 2^14");
#endif

#ifdef CH_TRANSPORT_TCP_NONBLOCKING
// The most bytes of one post-handshake message in parts that a connected
// session keeps, its header included (ch_tls.held_fill,
// docs/decisions.md 250). The message waits in the staging array, which
// holds CH_TX_STAGE bytes or more and stages nothing once the session
// connects. The bound is the hello's, a constant of public_sizes.h, so
// tcp_nonblocking.h states it to a caller.
#define CH_HELD_MAX CH_TX_HELLO
#endif

// The session. A caller allocates it and reads it through session_report.h's calls and alert.h's,
// never through a field: every field is the library's (docs/usage.md).
typedef struct {
    ch_cfg cfg;
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    // Record protection, one rec_dir per direction. A TRANSPORT=quic-nonblocking
    // build declares neither: RFC 9001 §4.1.3 removes the record layer
    // (rfc9001.txt:462-464), and ch_quic holds one quic_keys per
    // direction per encryption level in their place. So a QUIC build
    // has no rec_dir at all, and quic_fail wipes none.
    rec_dir rd; // server -> client protection
    rec_dir wr; // client -> server protection
#endif
    // The current traffic secrets, for KeyUpdate, and the resumption
    // master secret. Each holds as many bytes as the suite's hash,
    // tls_hash_len below, in an array sized for the longest hash the
    // build holds.
    uint8_t rd_secret[HKDF_HASH_MAX];
    uint8_t wr_secret[HKDF_HASH_MAX];
    uint8_t res_master[HKDF_HASH_MAX];
#ifdef CH_EXPORTER
    // exporter_master (RFC 9846 §7.5). It is derived beside the
    // application traffic secrets and lives as long as the session,
    // because ch_export is a call a connected caller makes and the wipe
    // at CONNECTED clears the handshake state rather than this. Every
    // path that kills a session wipes it with the rest.
    uint8_t exp_master[HKDF_HASH_MAX];
#endif
    ch_transcript transcript;
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    // The peer's record_size_limit. A TRANSPORT=quic-nonblocking build declares it in neither
    // direction: RFC 9001 §4.1.3 removes the record layer the extension sizes
    // (rfc9001.txt:462-464), and cfg.buf_len bounds one encryption level's reassembled CRYPTO
    // bytes instead.
    uint16_t peer_limit; // max plaintext per record the peer accepts
#endif
    uint8_t state;
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    // Whether record protection is live, which decides whether an alert
    // goes out encrypted. After the peer's close_notify only the write
    // direction is live (read_closed, below), and an alert is sealed
    // under that one. A TRANSPORT=quic-nonblocking build does not declare it,
    // because it sends no alert record at all: QUIC carries the failure
    // in a CONNECTION_CLOSE frame the caller writes (RFC 9001 §4.8),
    // and ch_quic_error_code reports the code that goes in it.
    uint8_t keys; // record protection live; alerts encrypt iff set
#endif
    // Which pin authenticated the server: 1 = cfg.server_pubkey, 2 =
    // cfg.server_pubkey2, 0 before a pinned handshake completes. Public
    // information — operators read it to watch key rotation progress.
    uint8_t pin_slot;
    // Set when a PSK authenticated the handshake, so the server sent no
    // Certificate and no CertificateVerify: the session resumed. 0 for a
    // full handshake, and before a ServerHello is accepted. Both roles
    // write it and give it that one meaning. A client writes it in
    // hsf_accept_server_hello: set when the ServerHello selected the
    // identity its hello offered, and clear when the hello offered no PSK
    // or a TRUST=webpki server declined the one it offered, which that
    // build answers with a full handshake in the same connection
    // (docs/decisions.md 55). A raw or ca client fails closed on a
    // declined PSK, so there it is set exactly when cfg.psk is. A server
    // role writes it when a ticket this server issued authenticated the
    // handshake, which then leaves sigalg 0 (srv_resume.h). Public, like
    // pin_slot: the caller reads it to tell a resumed session from a full
    // one, and the client's drivers read it to decide whether a
    // Certificate comes next.
    uint8_t psk_selected;
    // The NamedGroup of the key exchange that ran. hello_exchange
    // (handshake.c) writes it from the ServerHello: the code point
    // parse_key_share accepted — CH_GROUP_X25519, CH_GROUP_X25519MLKEM768 or,
    // under PROFILE=cnsa2, CH_GROUP_MLKEM1024 (cfg.h), one per raw or ca build, and
    // whichever the ServerHello selected under CH_KEX_TWO_GROUPS, which
    // may also be CH_GROUP_SECP256R1 after a retry that named it — and 0
    // before any ServerHello or when it carried no key_share. A server
    // role writes the group its own ServerHello selected, once the hello
    // it answers is settled: CH_GROUP_MLKEM1024 whenever the client listed
    // it, CH_GROUP_X25519MLKEM768 when the client listed that and not
    // ML-KEM-1024, CH_GROUP_X25519 when it listed neither, and
    // CH_GROUP_SECP256R1 when it listed none of the three (srv_kex.h).
    // Public information, like pin_slot: a caller reads it to see which
    // exchange protected the session, and a client's cfg.require_pq fails
    // the handshake when it is not the hybrid.
    uint16_t group;
#if defined(CH_SUITE_AES_GCM) && !defined(CH_ROLE_SERVER)
    // The cipher suite the ServerHello selected, which a client written
    // under -DCH_SUITE_AES_GCM writes beside group: ChaCha20, AES-128-GCM
    // or AES-256-GCM from a CH_CLIENT_AES_SUITES client, written as soon
    // as a HelloRetryRequest or the ServerHello names it. Public, like
    // group.
    // A build with a server role declares the field below and a client
    // in it writes that one.
    uint16_t suite;
#endif
#ifdef CH_ROLE_SERVER
    // What a ROLE=server build selected and must keep past the message that decided it.
    // A client needs none of these but suite, which a SUITE=aesgcm client writes too: its
    // session id is empty, and the rest describe the server's own choices. Every value
    // here is public: each one went out in the clear in the ServerHello or came in in the
    // clear in the ClientHello.
    //
    // session_id is the client's legacy_session_id, which the server echoes in
    // legacy_session_id_echo (RFC 9846 §4.2.3, rfc9846.txt:1365-1368) and which must
    // survive a HelloRetryRequest round trip (rfc9846.txt:1451), so it is copied rather
    // than pointed at. suite is the selected cipher suite and hash_len is the transcript
    // hash length that suite fixes (rfc9846.txt:4055-4056). sigalg is the scheme the
    // CertificateVerify carries. hrr_sent records that the one HelloRetryRequest this
    // flight allows has gone out. compat_ccs records that the client sent a non-empty
    // session id, so one dummy change_cipher_spec record is owed
    // (rfc9846.txt:6401-6403). sni_len is how many bytes of server_name the handshake
    // copied into cfg.sni_buf, and 0 when the client sent none or the name did not fit.
    // The server also writes psk_selected, which every build declares above. server, which a
    // TCP build declares, is 1 in a session ch_srv_accept or ch_srv_tcp_init started and 0
    // in a ROLE=both object's client sessions; ch_read reads it (handshake_post.c).
    uint8_t session_id[32];
    uint8_t session_id_len;
    uint16_t suite;
    uint8_t hash_len;
    uint16_t sigalg;
    uint8_t hrr_sent;
    uint8_t compat_ccs;
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    uint8_t server;
#endif
    size_t sni_len;
#endif
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)
    // Which protocol the server selected through ALPN (RFC 7301 §3.2):
    // the index in ch_cfg.alpn_protocols of the name the
    // EncryptedExtensions carried, or CH_ALPN_NONE (cfg.h) when the
    // caller offered none or the server sent no ALPN extension.
    // hsp_parse_encrypted_exts writes it, and ch_handshake seeds it
    // with CH_ALPN_NONE, because index 0 is a protocol. Public
    // information, like group: the caller reads it to choose which
    // protocol to speak. A TRUST=webpki build declares it, and so does
    // a TRANSPORT=quic-nonblocking build in every trust mode, because RFC 9001 §8.1
    // requires ALPN there (rfc9001.txt:1891-1895) and ch_quic_init
    // seeds the field where ch_handshake seeds it over TCP. A
    // ROLE=server build declares it in every trust mode as well, and
    // writes it from the other side: the index is the protocol this
    // server selected out of cfg.alpn_protocols, and CH_ALPN_NONE when
    // the caller offered none, the client sent no ALPN extension, or
    // the two lists did not intersect. A TRANSPORT=tcp-blocking raw or ca client
    // object declares none of this and keeps the ch_tls layout it had.
    uint8_t alpn_selected;
#endif
#ifdef CH_TRUST_WEBPKI
    // webpki_ticket_config_hash of this session's hostname, anchors and
    // SPKI pins, written when the session starts. handshake_post.c binds
    // every ticket the session receives to it, so the binding does not
    // depend on the caller's bytes after ch_connect or ch_quic_init
    // returns. A session whose init call saw no on_ticket keeps it all
    // zero (webpki_takes_tickets).
    uint8_t ticket_config_hash[SHA256_LEN];
    // The certificate type the server's EncryptedExtensions selected
    // (RFC 7250), CH_CERT_TYPE_X509 when it sent none: what the
    // Certificate message carries, a chain or one raw public key. Public,
    // like alpn_selected; the caller may read it once connected.
    uint8_t server_cert_type;
#endif
#if defined(CH_TRUST_WEBPKI) || defined(CH_ROLE_SERVER)
    // The instant the init call read from cfg.now_seconds, 0 for no clock
    // (cfg_clock_read, cfg.h). The chain walk and the ticket rules read it,
    // so one connection is judged at one instant.
    uint64_t now_seconds;
#endif
    // Highest epoch accepted: loaded at ch_connect, raised once a verified
    // leaf authenticates the server. epoch_store_failed marks a failed
    // persist; the session stays up. Both stay zero outside CA builds.
    uint32_t epoch;
    uint8_t epoch_store_failed;
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    // 1 when the peer asked for a KeyUpdate below this side's epoch cap
    // and this side has not sent one since. RFC 9846 §4.7.3 owes one
    // answer before the next record of application data
    // (rfc9846.txt:3367-3373), so ch_write sends it then. One answer serves
    // every request read before it. key_update_run counts the KeyUpdates
    // ch_read read since the last record of application data with a byte
    // or more, up to CH_KEY_UPDATE_RUN_MAX. limit_sent is 1 once this side's
    // record_size_limit went out (io.h). The three sit in padding, and only a
    // TRUST=webpki ch_tls grew, by 8 bytes (docs/decisions.md 166). A
    // TRANSPORT=quic-nonblocking build declares none: RFC 9001 forbids both.
    uint8_t key_update_owed;
    uint8_t key_update_run;
    uint8_t limit_sent;
#endif
#ifdef CH_TRUST_WEBPKI
    // 1 when the cfg of the init call set on_ticket. The init call then
    // wrote ticket_config_hash. handshake_post.c gives a ticket to
    // on_ticket only when this field is 1. So a caller that sets
    // cfg.on_ticket in this struct after the init call gets no ticket.
    // The field sits in the padding before epoch_seen, so sizeof(ch_tls)
    // did not change when it was added.
    uint8_t takes_tickets;
#endif
    // What the peer presented and how the rule judged it (CH_EPOCH_* in
    // cfg.h). epoch_seen stays zero when the certificate carried no
    // allowed date; epoch_status is then CH_EPOCH_UNTRUSTED.
    uint32_t epoch_seen;
    uint8_t epoch_status;
    // The fatal alert this side's failure chose, 0 for none (alert.h).
    uint8_t alert_sent;
#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
    // Set when the peer's close_notify arrived on a connected session.
    // RFC 9846 §6 makes that alert close one direction of the
    // connection, the sender's (rfc9846.txt:3767-3768), and §6.1 says it
    // has no effect on the sender's read side (rfc9846.txt:3857-3859).
    // So this session reads nothing more and still writes: ch_read
    // returns 0 without reading, the read key is wiped, and state stays
    // CH_ST_CONNECTED until ch_close. Public, like pin_slot. It sits in
    // the padding before send_epochs, so sizeof(ch_tls) did not change
    // when it was added. A TRANSPORT=quic-nonblocking build does not declare it:
    // QUIC carries no close_notify, and RFC 9001 §4.8 treats every TLS
    // alert as fatal (rfc9001.txt:888-893).
    uint8_t read_closed;
    // The fatal alert the peer sent, 0 for none (alert.h); QUIC carries no alert record.
    uint8_t alert_received;
    // How many TLS KeyUpdate messages this client has sent. A
    // TRANSPORT=quic-nonblocking build does not declare it: RFC 9001 §6 forbids the
    // TLS KeyUpdate message on this transport (rfc9001.txt:1566-1568),
    // and the key update here is the packet-level one of §6.1, which
    // ch_quic_key_update runs and ch_quic.key_phase names.
    uint64_t send_epochs; // KeyUpdates we have sent; capped per §4.7.3
#endif
    // Unread plaintext of the current record, inside cfg.buf. A
    // TRANSPORT=tcp-nonblocking build reads it during the handshake alone.
    size_t pt_off;
    size_t pt_len;
#ifdef CH_TRANSPORT_TCP_NONBLOCKING
    // A post-handshake message that arrived in part (tcp_read.c,
    // docs/decisions.md 250). held_fill counts its bytes so far, which
    // wait at the front of tx: a connected session stages nothing there
    // (CH_TX_STAGE), so the bytes the session authenticated stay in it,
    // and no call reads them from the caller's input again. tx holds one
    // message of CH_HELD_MAX bytes at most. skip_left counts the bytes
    // still to come of a NewSessionTicket in parts that is longer, which
    // the session reads past. At most one of the two is above 0, and both
    // are 0 when no message is in parts. While held_fill is 4 or more, tx
    // holds the message's header, and the message takes more bytes than
    // held_fill and at most CH_HELD_MAX.
    size_t held_fill;
    size_t skip_left;
    // How many bytes at the front of cfg.buf this session wrote. hsr_feed,
    // the one call that writes cfg.buf in this transport, raises it to
    // pt_len after each write, and its compaction writes below pt_len. So
    // every byte the handshake wrote lies below it, and tlsi_give_back_buf
    // wipes those bytes alone (docs/decisions.md 249).
    size_t buf_written_len;
    // This session's own address, which ch_tcp_init and ch_srv_tcp_init
    // write. A connected session answers ch_read_in_place,
    // ch_seal_in_place, ch_close_out, ch_fail_out and ch_close_in only at
    // that address.
    // A copy of a session holds the write key and its sequence number, so
    // a seal from the copy and a seal from the session it was copied from
    // would use one nonce twice, and the copy refuses (docs/decisions.md
    // 251).
    const void *self;
#endif
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // The negotiated version: RFC 9368's QUIC version in use once version
    // negotiation completes (rfc9368.txt:136-137), a CH_QUIC_VERSION_ value
    // (quic_cfg.h). Each init call writes cfg.quic_original_version here,
    // and one more write may follow, by role: ch_quic_switch_version, a
    // client's one switch, or a server's cfg.srv.choose_version answer at
    // its first ClientHello (srv_cfg.h). The Handshake and 1-RTT keys are
    // derived under it, a packet at those levels must carry it, and
    // ch_quic_negotiated_version reports it. Public, like group: the caller
    // read it off the wire.
    uint32_t quic_negotiated_version;
    // The one handshake message the client owes, staged whole until
    // ch_quic_crypto_out hands it out. It carries no REC_HDR prefix:
    // RFC 9001 §4.1.3 takes the unprotected content of a handshake
    // record as the content of a CRYPTO frame, so nothing writes a
    // record header in front of it (rfc9001.txt:462-464). ch_quic's
    // tx_len counts the bytes staged here and its tx_level names the
    // encryption level they go out at.
    //
    // CH_TX_HELLO's QUIC values are above, CH_TX_STAGE is that value in
    // a QUIC build, and each one is the length
    // hs_build_client_hello emits for the largest hello its build can
    // write: 1141 raw and ca classic, 2325 under KEX=pq, and 2650 under
    // TRUST=webpki, whose hello carries two groups' shares, lists a third
    // group and offers the certificate path. quic.c asserts CH_HELLO_MAX against
    // CH_TX_HELLO, where both are visible.
    uint8_t tx[CH_TX_STAGE];
#else
    uint8_t tx[REC_HDR + CH_TX_STAGE];
#endif
} ch_tls_priv;

// The hash length of the session's cipher suite (rfc9846.txt:4055-4056),
// the length of every secret above. A build that holds one hash answers
// SHA256_LEN. A -DCH_SUITE_AES_GCM build answers suite_hash_len of
// t->suite, which is 0 until the handshake has named a suite, so a caller
// reads it after the ServerHello, or after a HelloRetryRequest for a
// client. suite is public, like group.
static inline size_t tls_hash_len(const ch_tls_priv *t) {
#ifdef CH_SUITE_AES_GCM
    return suite_hash_len(t->suite);
#else
    (void)t;
    return SHA256_LEN;
#endif
}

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

// Loads the stored epoch and checks a resuming ticket against it, the step a CA build owes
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
