// chapulin's public API under TRANSPORT=quic-nonblocking, beside tls.h: the same TLS 1.3 client,
// run over QUIC's CRYPTO frames and used to protect QUIC packets. RFC 9001 §4.1.3 and §4.1.4 define
// the interface a TLS stack gives QUIC, and §5 defines the packet protection that interface feeds.
// This header covers both and stops there.
//
// It is not a QUIC client. chapulin owns every key and every packet's protection; the caller owns
// everything that is not cryptography, from packet numbers to loss recovery to streams.
// docs/quic.md, "What the mode does not do", lists the split in full. The object opens no socket
// and calls no I/O callback. Zero heap holds as it does over TCP: one ch_quic, one caller-supplied
// buffer, no allocation. Configuration and result codes live in cfg.h and quic_cfg.h, ch_quic in
// session_storage.h, which says what q-> names here, and the random source in rand.h. No call
// polls for keys: RFC 9001 §4.1.4 says the availability of new keys is always a result of providing
// inputs to TLS (rfc9001.txt:530-531), so cfg.on_level_ready fires from inside ch_quic_crypto_in
// and the caller collects what a delivery produced.
//
// The QUIC version is the caller's value, like the level: every packet call takes the version of
// the packet beside its level, and chapulin reads no header byte to learn either. It derives each
// version's keys and refuses a packet in a version its level does not admit (docs/decisions.md 79).
//
// Result codes, in one sentence each. CH_OK means the call did what it says. CH_EINVAL means the
// call was refused on entry and sent nothing: ch_quic_init leaves the session failed until the next
// init, and every other call changes nothing and may run again later. CH_ECAP from
// ch_quic_crypto_out and the two seal calls means the caller's own buffer was short, nothing was
// consumed, and the same call may run again with a larger one; from ch_quic_crypto_in it is a peer
// message that could never fit cfg.buf_len, and the session is dead. quic_cfg.h states
// CH_QUIC_DISCARD and CH_QUIC_AEAD_LIMIT, which ch_quic_open alone returns. Every other error means
// the session is dead: ch_quic_alert names the TLS alert, ch_quic_error_code the transport error
// code the caller puts in CONNECTION_CLOSE, and ch_quic_seal_close seals that frame once at each
// level whose write keys the session had. A server's two calls keep these meanings (srv_quic.h).
#ifndef CH_QUIC_H
#define CH_QUIC_H
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING

#include <stddef.h>
#include <stdint.h>

#include "alert.h"
#include "cfg.h"
#include "result.h"
#include "session_report.h"
#include "session_storage.h"

#if !defined(CH_ROLE_SERVER) || defined(CH_ROLE_BOTH)
// Validates the configuration, prepares the state machine and builds the ClientHello into
// the session's staging area. It sends nothing: the caller takes those bytes with
// ch_quic_crypto_out at CH_LEVEL_INITIAL. It, the two CRYPTO calls and ch_quic_switch_version
// below, the client's driver, are declared only in an object with a client, which alone
// defines them (quic.c).
//
// It zeroes q, copies cfg into q->t.cfg, and applies the checks ch_connect applies over TCP, minus
// cfg.send and cfg.recv, which have no meaning here. Under TRUST=webpki those are webpki_cfg_ok's,
// so SPKI pins mean what they mean over TCP (docs/decisions.md 64). It keeps the ALPN configuration
// checks, and adds four rules of its own: cfg.transport_params is not NULL and its length is 1 to
// CH_TRANSPORT_PARAMS_MAX (§8.2, rfc9001.txt:1929-1936), cfg.on_level_ready is not NULL, the
// ALPN offer names at least one protocol, because §8.1 makes ALPN mandatory for QUIC
// (rfc9001.txt:1891-1895), and cfg.quic_original_version is a version this build derives keys
// for (quic_version.h), which 0 never is. It writes that version to
// q->t.quic_negotiated_version, the value every packet call holds a later version to.
//
// It keeps the buffer floor too, cfg.buf_len >= CH_MIN_RXBUF, which under this build is
// CH_QUIC_MIN_RXBUF and nothing else (cfg.h): a QUIC client sends no record_size_limit
// (RFC 9001 §4.1.3), so cfg.buf_len is the only bound a peer meets. Requires: q and cfg
// are not NULL, and cfg outlives the session, as over TCP, because q->t.cfg copies
// pointers and not the bytes named.
//
// Returns CH_OK, with one whole ClientHello staged, q->tx_len set, q->tx_level and q->rx_level
// CH_LEVEL_INITIAL, q->step HSQ_STEP_AWAIT_SERVER_HELLO and q->t.state CH_ST_START. Returns
// CH_EINVAL for any refusal above, a PSK identity outside 1 to CH_TICKET_ID_MAX bytes among
// them, as for ch_connect (tls.h). A refusal leaves q zeroed but for q->t.state, which is
// CH_ST_FAILED, so no later call runs, and for what ch_epoch, ch_epoch_seen and ch_epoch_status
// report, as a CA build's epoch check wrote them; nothing went out and no secret was drawn that
// a caller must wipe. A CA build's ticket that the stored epoch retired is one of those
// refusals, and ch_epoch_status then answers CH_EPOCH_REVOKED, as after ch_connect (docs/ca.md).
int CH_MUST_USE ch_quic_init(ch_quic *q, const ch_cfg *cfg);
#endif

// Stores the Destination Connection ID that RFC 9001 §5.2 derives the Initial secrets
// from, beside the salt its version prints (rfc9001.txt:1051-1066), and marks both directions
// of the Initial level ready. RFC 9001 Appendix A.1 is the vector for what the packet calls
// then derive in version 1, and RFC 9369 Appendix A.1 in version 2 (rfc9369.txt:412-464). The
// connection ID serves every version: each packet call derives the Initial key of the version
// it is given from these bytes.
//
// The caller calls it once before it sends its first Initial packet, and again after a
// Retry, because §5.2 changes the secrets then (rfc9001.txt:1092-1094): dcid is then the
// Source Connection ID the server sent, which RFC 9000 §17.2.5.2 makes the new Destination
// Connection ID. Replacing the connection ID is not a key update, and it does not reset
// q->initial_sealed, so one §6.6 count covers both key sets.
//
// Requires: q is initialized and its session is live; dcid points at dcid_len readable
// bytes, read only when dcid_len is above 0. A zero-length dcid is legal: §5.2 allows a
// zero-length Source Connection ID in a Retry (rfc9001.txt:1098-1100).
//
// Returns CH_OK, writes q->initial_dcid and q->initial_dcid_len, and sets both
// CH_LEVEL_INITIAL bits in q->levels_ready. It derives and stores no key: ch_quic_seal and
// ch_quic_open derive the one direction's key they need from these bytes at each packet,
// which is INV-26. A call after ch_quic_discard at that level sets the bits again, which is
// how a Retry reinstalls keys the caller had dropped.
//
// Returns CH_EINVAL and writes neither field when dcid_len is above CH_QUIC_DCID_MAX, RFC
// 9000 §17.2's cap on a version 1 connection ID, or when the session is dead. The check
// runs first, so a refusal leaves both fields and the session as they were.
int CH_MUST_USE ch_quic_initial_keys(ch_quic *q, const uint8_t *dcid, size_t dcid_len);

#if !defined(CH_ROLE_SERVER) || defined(CH_ROLE_BOTH)
// Delivers the n bytes that CRYPTO frames carried at one encryption level and runs the
// state machine over them. This is the one call that advances the handshake and the one
// suspension point: it copies what fits into cfg.buf, runs one step per whole handshake
// message, and returns when the bytes run out.
//
// Requires: q is initialized; level is a CH_LEVEL_ value; p points at n readable bytes
// outside cfg.buf. Requires the caller contract quic_cfg.h states: each level's bytes arrive
// once and in order, and bytes chapulin has consumed are never delivered again, because
// chapulin stores no CRYPTO stream offset and cannot tell a retransmission from new data.
// The callbacks this call fires must not call back into q.
//
// Returns CH_OK when it consumed all n bytes: either the driver needs more bytes at this
// level, or it finished the ones it got. The caller then checks ch_quic_crypto_out for a
// message it needs and ch_quic_state for completion. Returns CH_EINVAL, and consumes and
// changes nothing, when level is above CH_LEVEL_APPLICATION, when q->tx_len is not 0
// because the caller has not taken the staged message yet, or when level is above
// q->rx_level while no byte sits unconsumed. That last one is no peer error: §4.1.3 leaves
// bytes at a level whose keys are not installed for QUIC to hold (rfc9001.txt:488-490),
// and the caller may deliver them again once the keys arrive.
//
// Returns CH_EPROTO and leaves the session dead in four cases, and ch_quic_error_code
// reports 0x0a, PROTOCOL_VIOLATION, for the first three: a delivery at a level below
// q->rx_level, which extends data past what was already received at a level this client
// has left (rfc9001.txt:482-486); a delivery at a level above q->rx_level while bytes sit
// unconsumed at the lower one, §4.1.3's other rule (rfc9001.txt:491-493); a step that
// moved q->rx_level or staged a message and left a byte in cfg.buf, that same rule
// checked after the step; and a session already failed or closed, which returns without
// reading a byte. Every other error comes from the step — CH_EPROTO, CH_EAUTH or CH_ECAP —
// and leaves the session dead with its alert in ch_quic_alert. The CH_ECAP here is the
// peer's, not the caller's: hsr_peek_message answers it with ALERT_INTERNAL_ERROR for a
// message header naming a body that could never fit cfg.buf_len, which is a failure rather
// than a call to retry.
int CH_MUST_USE ch_quic_crypto_in(ch_quic *q, uint8_t level, const uint8_t *p, size_t n);

// Hands out the one handshake message the client has to send at that level, whole or not at all.
// The caller frames it into CRYPTO frames and keeps the bytes for retransmission, which
// RFC 9001 §4.9 leaves to QUIC. Refusing a partial drain keeps an offset out of the saved
// state: no field says how much of a message has gone out. Requires: q is initialized and
// live; level is a CH_LEVEL_ value; out points at cap writable bytes; out_len is not NULL.
//
// Returns CH_OK and writes 0 to *out_len when nothing is pending at that level, which is
// every level while q->tx_len is 0. Returns CH_OK and writes the whole message and its
// length when level is q->tx_level, and then clears q->tx_len, so the next call at that
// level answers 0. When the bytes handed out are the client Finished, q->t.state becomes
// CH_ST_CONNECTED in that same call, the moment §4.1.1 names: this stack has sent its
// Finished and verified the peer's.
//
// Returns CH_ECAP, consumes nothing and leaves *out_len alone when cap is shorter than the
// staged message. That short buffer is the caller's, not the peer's, so the session stays
// live and the caller calls again with a larger one. Returns CH_EINVAL and changes nothing
// when level is above CH_LEVEL_APPLICATION or the session is dead.
int CH_MUST_USE ch_quic_crypto_out(ch_quic *q, uint8_t level, uint8_t *out, size_t cap,
                                   size_t *out_len);

// Makes version the session's negotiated version, the one switch RFC 9369 §4.1 gives a client:
// it learns the negotiated version from the first long header whose Version field differs from
// the original version (rfc9369.txt:240-242). The caller switches before it opens that packet
// and passes version to every packet call after it. No key moves: the packet calls derive each
// Initial key from q->initial_dcid under the version they are given, and no Handshake key
// exists yet. The switch must come first because the server sends every CRYPTO frame in the
// negotiated version, and a CRYPTO frame in the original version makes the original version
// the negotiated one (rfc9369.txt:236-244), so the first CRYPTO byte fixes the answer.
//
// Requires: q is initialized. Returns CH_OK and writes version to q->t.quic_negotiated_version
// when all of these hold: q is a client session and live; it waits for the ServerHello and no
// CRYPTO byte from the server has been delivered at any level; no switch has happened, so the
// negotiated version is still cfg.quic_original_version; this build derives version's keys
// (quic_version.h); and version is not the negotiated version. Returns CH_EINVAL and changes
// nothing otherwise. This build derives version 1 and version 2, so a session started in
// either may switch to the other once.
int CH_MUST_USE ch_quic_switch_version(ch_quic *q, uint32_t version);
#endif

// Reports q->t.quic_negotiated_version: the version every Handshake and 1-RTT packet carries
// and their keys are derived under. It is cfg.quic_original_version from init on, until a
// client's ch_quic_switch_version or a server's cfg.srv.choose_version answer (srv_cfg.h), and
// 0 after a refused init. Requires: q is initialized. It cannot fail and changes nothing.
uint32_t ch_quic_negotiated_version(const ch_quic *q);

// Protects one packet and writes it whole into out: the nonce from the packet protection
// IV and the packet number, the unprotected header as the associated data (RFC 9001 §5.3,
// rfc9001.txt:1135-1143), then the header protection mask over byte 0 and the pn_len
// packet number bytes (§5.4, rfc9001.txt:1188-1211). Packet protection runs before header
// protection, the order §5.3 states (rfc9001.txt:1129-1132). It modifies neither hdr nor
// pt: it copies the hdr_len header bytes into out, seals pt after them, writes the 16-byte
// tag, and masks the copy in out. hdr carries the packet number field the caller encoded,
// so hdr_len counts those bytes, pn_len says how many of the last ones they are, and pn is
// that same number. At CH_LEVEL_APPLICATION the copy's Key Phase bit is ch_quic_key_phase's,
// whatever hdr holds there, so a key update needs nothing of the caller's header.
//
// version is the QUIC version the packet goes out in: the Version field the caller wrote into
// a long header, and the negotiated version at CH_LEVEL_APPLICATION, whose short header names
// none. CH_LEVEL_INITIAL admits the original version and the negotiated one: a server answers
// Initial packets in the original version before it has chosen (rfc9369.txt:246-248), and a
// client sends later ones in the negotiated version (rfc9369.txt:250-251). The Initial key is
// derived under the version given. The other two levels admit the negotiated version alone,
// because both endpoints send Handshake and 1-RTT packets in it (rfc9369.txt:256-257).
//
// Requires: q is initialized and live; CH_QUIC_LEVEL_BIT(level, CH_KEY_WRITE) is set in
// q->levels_ready; hdr points at hdr_len readable bytes, pt at pt_len readable bytes, out
// at cap writable bytes overlapping neither; out_len is not NULL.
//
// Returns CH_OK, writes hdr_len + pt_len + 16 bytes into out and that same count into
// *out_len. Returns CH_ECAP and writes nothing, leaving *out_len alone, when cap is below
// that sum.
//
// Returns CH_EINVAL, writes nothing and counts nothing when the session is dead, when level is
// above CH_LEVEL_APPLICATION, when level does not admit version, when that send bit is clear
// in q->levels_ready (keys never installed, or discarded), when pn is 2^62 or more or below
// its space's next number (0, then the last pn sealed at that level plus one, kept over a
// Retry, a version change and a key update; RFC 9000 §12.3, docs/decisions.md 316), when
// pn_len is 0 or above 4, when hdr_len is below pn_len, or when pn_len + pt_len is below 4.
// That last refusal is §5.4.2's rule that the encoded packet number and the protected payload run
// at least 4 bytes past the sample (rfc9001.txt:1283-1286), which keeps the 16-byte sample inside
// out; writing the padding is the caller's, because the caller frames the packet. The boundary test
// is that pn_len + pt_len == 4 seals and 3 refuses.
//
// RFC 9001 §9.5 makes pn and pn_len secret bytes here (rfc9001.txt:2114-2116). The length
// refusals above are the only reads of pn_len that decide a branch, they run before any
// byte is sealed, and they reveal only a length the caller passed; quic_packet.h states
// what the steps that produce bytes need.
//
// At CH_LEVEL_INITIAL, and at the other two levels under an AES-GCM suite, the call counts
// what it seals under one key set and refuses the 2^23rd packet, §6.6's confidentiality
// limit for AES-GCM (rfc9001.txt:1800-1813), one packet stricter than the RFC.
//
// That refusal returns CH_EINVAL, because CH_QUIC_DISCARD and CH_QUIC_AEAD_LIMIT are
// ch_quic_open's alone. The count only rises, so every later seal under those keys
// returns CH_EINVAL and no packet goes out under them. A 1-RTT key update writes a new
// set whose count starts at zero, and §6.6 makes the caller initiate one before the
// limit (rfc9001.txt:1803-1805).
int CH_MUST_USE ch_quic_seal(ch_quic *q, uint8_t level, uint32_t version, uint64_t pn,
                             size_t pn_len, const uint8_t *hdr, size_t hdr_len, const uint8_t *pt,
                             size_t pt_len, uint8_t *out, size_t cap, size_t *out_len);

// The largest packet ch_quic_seal_close seals, header and tag included: RFC 9000 §14's
// smallest maximum datagram size, which every QUIC path carries (rfc9000.txt:4598-4599).
#define CH_QUIC_CLOSE_MAX 1200

// Seals the one CONNECTION_CLOSE packet a failed session sends at one level (RFC 9001
// §4.8), then wipes that level's write keys (docs/decisions.md 57). It takes ch_quic_seal's
// arguments, requirements and argument refusals. pt is one CONNECTION_CLOSE frame (0x1c),
// then nothing or PADDING frames (zero bytes) alone, which a client adds to reach 1200 bytes
// (RFC 9000 §14.1, rfc9000.txt:4642-4645): chapulin builds and checks no frame, since that
// means parsing QUIC frames, which the caller owns. Requires: q->t.state is CH_ST_FAILED and
// CH_QUIC_LEVEL_BIT(level, CH_KEY_WRITE) is set, which a failure leaves at each level
// whose write keys were installed and not discarded.
//
// Returns CH_OK, writes the packet and *out_len as ch_quic_seal does, wipes that level's
// write keys and clears its write bit, so a second call at that level returns CH_EINVAL.
// Returns CH_ECAP when cap is short, and CH_EINVAL when the session has not failed, when
// that bit is clear, when hdr_len + pt_len + 16 is above CH_QUIC_CLOSE_MAX, or for a
// refusal ch_quic_seal lists; both change nothing, so the keys stay for a later call.
int CH_MUST_USE ch_quic_seal_close(ch_quic *q, uint8_t level, uint32_t version, uint64_t pn,
                                   size_t pn_len, const uint8_t *hdr, size_t hdr_len,
                                   const uint8_t *pt, size_t pt_len, uint8_t *out, size_t cap,
                                   size_t *out_len);

// Removes header protection, recovers the packet number and removes packet protection from
// one packet, in place in pkt. The three run in one call because RFC 9001 §9.5 requires
// them applied together without timing and other side channels (rfc9001.txt:2110-2112),
// which is also why the recovered packet number is an output: the caller has no other
// source for it, and recovering it outside would put that step outside the function §9.5
// names.
//
// At CH_LEVEL_APPLICATION it selects the receive key set by §6.5's rule rather than by the
// Key Phase bit alone, because the previous and the next phase carry the same bit value
// (rfc9001.txt:1735-1737): the bit picks the phase, and when it differs from the current
// phase's bit the recovered packet number decides (rfc9001.txt:1739-1743) — below
// current_phase_lowest_pn the previous keys open the packet, at or above it the next keys
// do. That keeps §5.5's MUST against opening a higher-numbered packet under the previous
// keys (rfc9001.txt:1365-1369).
//
// version is the Version field of the packet's long header, which the caller read, and the
// negotiated version at CH_LEVEL_APPLICATION. Each level admits the versions ch_quic_seal's
// does. At CH_LEVEL_INITIAL that is the original version beside the negotiated one, because a
// server keeps its original version's Initial receive keys until a Handshake packet in the
// negotiated version opens (rfc9369.txt:252-254). At the other two levels a packet in any
// version but the negotiated one is one §4.1 makes an endpoint drop (rfc9369.txt:256-259).
//
// Requires: q is initialized and live; CH_QUIC_LEVEL_BIT(level, CH_KEY_READ) is set in
// q->levels_ready; pkt points at pkt_len readable and writable bytes holding one whole
// packet the caller owns and has already separated from the rest of the datagram; pn_off
// is the offset of the packet number field, which the caller read from the header it
// framed, and is at most pkt_len; largest_pn is the largest packet number the caller has
// successfully processed in that packet number space, or 0 before the first (RFC 9000
// Appendix A.3, rfc9000.txt:8350-8351); current_phase_lowest_pn is the lowest it has
// processed under the current key phase and is read at CH_LEVEL_APPLICATION alone;
// key_set, pn and pt_len are not NULL.
//
// Returns CH_OK. The unprotected header then sits at the front of pkt, the plaintext
// follows at pn_off + pn_len, *pt_len is that plaintext's length in bytes, *pn is the
// recovered packet number, and *key_set is the set that opened the packet:
// CH_QUIC_KEY_PREVIOUS, CH_QUIC_KEY_CURRENT or CH_QUIC_KEY_NEXT, and CH_QUIC_KEY_CURRENT at
// every level but CH_LEVEL_APPLICATION. The caller reads byte 0 of pkt for the reserved
// bits, the Key Phase bit and the packet number length, feeds *pn to the next call's
// largest_pn, and, on CH_QUIC_KEY_NEXT, calls ch_quic_key_update before it seals the
// acknowledgment, which §6.2 makes mandatory (rfc9001.txt:1654-1656).
//
// Returns CH_QUIC_DISCARD, writes none of the three outputs and leaves the session live in
// two cases, which differ in what they count. A packet shorter than pn_off + 4 + 16 cannot
// hold a complete sample, so §5.4.2 discards it before it is read
// (rfc9001.txt:1280-1281); it never reaches the AEAD, so no field of q changes at all,
// q->open_failures included, because §6.6 counts received packets that fail authentication
// (rfc9001.txt:1823-1827). A packet whose tag does not match is that authentication
// failure, which §5.5 says does not necessarily indicate a protocol error or an attack
// (rfc9001.txt:1373-1376): it raises q->open_failures and changes nothing else.
//
// Neither case installs a key set or derives one, so a packet that appears to trigger a
// key update and then fails to authenticate changes nothing at all, which is §5.5's second
// MUST (rfc9001.txt:1369-1371); §6.3 gives the reason, that such packets are easy to forge
// (rfc9001.txt:1706-1707). A packet that reached the AEAD and is discarded holds no
// plaintext byte afterwards. The call works in place, so pkt holds the header with its
// protection removed, and where the payload was, zeros under AES-GCM, which every Initial
// packet and the AES-GCM suites use and whose open decrypts while it hashes and wipes what
// it wrote (docs/decisions.md 85), or the ciphertext under ChaCha20-Poly1305, whose open
// writes nothing on a mismatch. The tag and
// every byte past pkt_len stay as they arrived, so the caller can still compare a
// datagram's last 16 bytes with its Stateless Reset tokens (rfc9000.txt:3486-3497).
//
// Returns CH_QUIC_AEAD_LIMIT from the call that carries q->open_failures past §6.6's
// integrity limit of 2^36 invalid packets (rfc9001.txt:1823-1831). The session is then
// dead and no later call processes a packet; the caller sends CONNECTION_CLOSE with
// AEAD_LIMIT_REACHED.
//
// Returns CH_EINVAL and changes nothing, q->open_failures included, when the session is dead,
// when level is above CH_LEVEL_APPLICATION, when level does not admit version, when that
// receive bit is clear in q->levels_ready because the level's keys were never installed or
// were discarded, or when level is CH_LEVEL_APPLICATION while q->t.state is below
// CH_ST_CONNECTED. A packet in a version its level does not admit is one the caller drops,
// and it never reaches the AEAD, so §6.6 counts it nowhere. The last refusal is
// §5.7, which forbids a client from processing a 1-RTT packet before the TLS handshake is
// complete even when it already holds the keys (rfc9001.txt:1484-1486): the caller buffers
// the packet and delivers it again once ch_quic_state reports CH_ST_CONNECTED.
int CH_MUST_USE ch_quic_open(ch_quic *q, uint8_t level, uint32_t version, uint8_t *pkt,
                             size_t pkt_len, size_t pn_off, uint64_t largest_pn,
                             uint64_t current_phase_lowest_pn, uint8_t *key_set, uint64_t *pn,
                             size_t *pt_len);

// Recomputes RFC 9001 §5.8's Retry Integrity Tag over the Retry pseudo-packet the caller
// built and compares it with ct_memeq against the tag the packet carried, under the key
// and the nonce §5.8 prints (rfc9001.txt:1499-1502). Appendix A.4 is the vector. version is
// the Retry packet's Version field. A server sends a Retry in the original version and a
// client ignores a Retry in any other (rfc9369.txt:221-222), so a version other than
// cfg.quic_original_version answers 0 before any tag is computed.
//
// It is a predicate: it reads one session field, cfg.quic_original_version, and writes none,
// so it answers a verdict and not a ch_err code. Its return type is uint8_t for that reason,
// and not the int every other entry here returns: a caller cannot compare a uint8_t against
// a ch_err without the compiler saying so, and a caller that tested it against CH_OK would
// otherwise accept exactly the forged Retry packets RFC 9000 §17.2.5.2 makes it discard. A 0
// fails nothing by itself. §17.2.5.2 makes discarding the Retry the caller's step
// (rfc9000.txt:5407-5411), as are that section's other three rules, which read fields
// chapulin does not parse.
//
// Requires: q is initialized; pseudo points at n readable bytes and is the pseudo-packet
// §5.8 defines, which the caller builds; tag points at CH_QUIC_RETRY_TAG_LEN readable bytes,
// the 16-byte AES-128-GCM tag (quic_cfg.h). The caller
// checks the pseudo-packet's shape, because a wrong one produces a 0 and no diagnosis.
//
// Returns 1 for a matching tag in the original version and 0 otherwise, in a time that
// depends on n and version alone.
uint8_t CH_MUST_USE ch_quic_retry_ok(const ch_quic *q, uint32_t version, const uint8_t *pseudo,
                                     size_t n, const uint8_t tag[CH_QUIC_RETRY_TAG_LEN]);

// Runs RFC 9001 §6's packet-level key update on the 1-RTT keys. It advances the send
// secret with the negotiated version's "quic ku" label (§6.1, rfc9001.txt:1605-1613;
// quic_version.h), rewrites the send packet protection key and IV from it under that
// version's labels, and toggles q->key_phase, the bit ch_quic_seal writes into
// byte 0 of every 1-RTT header from then on (rfc9001.txt:1615-1616). On the
// receive side it moves the current set to CH_QUIC_KEY_PREVIOUS and holds it, promotes
// CH_QUIC_KEY_NEXT to CH_QUIC_KEY_CURRENT, and derives a new next set.
//
// That is two quic_keys_update calls and no other derivation, under the invariant
// quic_session.h states: one over q->t.wr_secret and q->app_tx for the send side, and,
// after the two moves, one over q->t.rd_secret and q->app_rx[CH_QUIC_KEY_NEXT], which leaves
// t.rd_secret naming the new next set again.
// The HSQ_STEP_AWAIT_FINISHED step runs that same receive call once (quic_step.h),
// which makes the invariant true from the first 1-RTT packet on. The moves copy key sets
// and derive nothing.
//
// It derives the next set here rather than while opening a packet, because §6.3 makes
// deriving a set during an open a timing signal an attacker reads (rfc9001.txt:1692-1696).
// It leaves both 1-RTT header protection keys alone (§5.4, rfc9001.txt:1172-1174; §6.1,
// rfc9001.txt:1607), and it drops no set, because §6.1 makes an endpoint retain its old
// keys until a packet under the new keys opens (rfc9001.txt:1637-1638);
// ch_quic_drop_previous_keys wipes that one.
//
// Requires: q is initialized and q->t.state is CH_ST_CONNECTED. The caller initiates
// under §6.1's two MUST NOTs, not before the handshake is confirmed and not before a
// packet under the current keys was acknowledged (rfc9001.txt:1618-1621), and responds
// under §6.2 when ch_quic_open reports CH_QUIC_KEY_NEXT, where this call is mandatory
// before the acknowledgment is sealed. chapulin holds neither the acknowledgments nor the
// HANDSHAKE_DONE frame, so it checks neither.
//
// Returns CH_OK, with the send set, the three receive sets and q->key_phase updated.
// Returns CH_EINVAL and changes nothing, leaving every key set and q->key_phase as they
// were, when the session is dead, when q->t.state is below CH_ST_CONNECTED, or after
// ch_quic_discard of CH_LEVEL_APPLICATION, because there is then no 1-RTT set to advance.
int CH_MUST_USE ch_quic_key_update(ch_quic *q);

// Reports q->key_phase, the Key Phase bit the current 1-RTT send set carries, which
// ch_quic_seal writes into byte 0 of every short header it seals. chapulin holds the
// send key and the bit that names it, so the two cannot disagree (RFC 9001 §6.1,
// rfc9001.txt:1615-1616). Requires: q is initialized. Returns 0 or 1, and 0 before the
// 1-RTT keys exist. It cannot fail and changes nothing.
uint8_t ch_quic_key_phase(const ch_quic *q);

// Wipes the previous 1-RTT receive key set, after which a packet from the old key phase is
// a discard rather than an open, as is one that selects the previous set before the first key
// update, whatever its tag. The caller calls it when its own PTO-based timer ends the
// retention period RFC 9001 §6.5 leaves to the endpoint: the keys are here and the timer
// is there. Requires: q is initialized. It is idempotent, and a call before any key update
// wipes a set that is already zero. Returns nothing: a wipe has no failure to report.
void ch_quic_drop_previous_keys(ch_quic *q);

// Wipes that encryption level's key sets in both directions, and its header protection
// keys with them. RFC 9001 §4.9.1 makes a client discard Initial keys when it first sends
// a Handshake packet (rfc9001.txt:942-946) and §4.9.2 makes it discard Handshake keys
// when the handshake is confirmed (rfc9001.txt:953-954). Both events are the caller's to
// see, because chapulin sends no packet and reads no frame.
//
// It clears both of that level's bits in q->levels_ready, which also answer for keys never
// installed. Every packet call at that level then returns CH_EINVAL and changes nothing, and
// the session stays live: the caller drops such a packet, and it is no peer error. No later
// handshake step sets the bits again unless it derives the keys itself. So a server that
// discards CH_LEVEL_APPLICATION before the client's Finished never reports 1-RTT read.
// CRYPTO bytes at a level this client has left fail the session: ch_quic_crypto_in returns
// CH_EPROTO and reports 0x0a (§4.1.3, rfc9001.txt:482-486).
//
// Requires: q is initialized. Discarding a level twice is harmless, as is one whose keys were
// never installed. Returns CH_OK once that level's keys are zero and both its bits are clear,
// and CH_EINVAL, wiping nothing and clearing no bit, when level is above CH_LEVEL_APPLICATION.
int CH_MUST_USE ch_quic_discard(ch_quic *q, uint8_t level);

// Reports q->t.state: CH_ST_START, CH_ST_CONNECTED, CH_ST_CLOSED or CH_ST_FAILED
// (session.h). CH_ST_CONNECTED is the handshake complete in the sense of RFC 9001 §4.1.1
// — this stack has sent its Finished and verified the peer's — and it is never reported
// while the Finished is still staged, because ch_quic_crypto_out raises it in the call
// that hands those bytes out. It reports complete, never confirmed: §4.1.2 makes the
// client's confirmation the receipt of a HANDSHAKE_DONE frame (rfc9001.txt:417-418), which
// chapulin never sees. Requires: q is initialized. It cannot fail and changes nothing.
uint8_t ch_quic_state(const ch_quic *q);

// ch_quic_tls returns &q->t, the ch_tls that alert.h's and session_report.h's calls take.
// ch_quic_levels_ready reports q->levels_ready, which the packet calls read. Requires: q is
// not NULL. Neither call can fail or change anything.
ch_tls *ch_quic_tls(ch_quic *q);
uint8_t ch_quic_levels_ready(const ch_quic *q);

// Reports the TLS alert description behind the failure that killed the session (RFC 9846
// §6): unexpected_message, decode_error, no_application_protocol and the rest, as
// handshake_message.h spells them. ch_quic_error_code is what the caller puts on the wire;
// this call names the alert behind it, for a log or a test. Requires: q is initialized.
// Returns 0 while no failure has happened, which is close_notify and never a failure's
// description here. It cannot fail and changes nothing. ch_alert_sent(ch_quic_tls(q))
// answers the same.
uint8_t ch_quic_alert(const ch_quic *q);

// Reports the QUIC transport error code the caller sends in CONNECTION_CLOSE (RFC 9001
// §4.8), as a uint64_t because that field is a variable-length integer (RFC 9000 §19.19,
// rfc9000.txt:6670-6671), though every value this mode produces fits in 16 bits.
//
// One rule answers, in this order, and nothing else does: 0, QUIC's NO_ERROR, when
// q->t.state is not CH_ST_FAILED; q->error_code verbatim when it is not 0; and
// 0x0100 + q->alert otherwise. So a live session and a session the caller closed both
// report 0, and no call fabricates a code for a session that never failed. A caller that
// wants to say why a failed session died reads this before ch_quic_close, which sets
// CH_ST_CLOSED over CH_ST_FAILED.
//
// q->error_code holds 0x0a, PROTOCOL_VIOLATION, for the four refusals RFC 9001 makes a
// connection error of that type, and nothing else writes it: the two §4.1.3 level rules
// ch_quic_crypto_in states, a post-handshake CertificateRequest (§4.4,
// rfc9001.txt:735-738), and a NewSessionTicket whose early_data names any
// max_early_data_size but 0xffffffff (§4.6.1, rfc9001.txt:808-809). Every other failure
// takes the 0x0100 + q->alert branch, which is how §4.8 carries a TLS alert, a KeyUpdate
// included: it reports 0x010a (§6, rfc9001.txt:1566-1568).
//
// Requires: q is initialized. It cannot fail and changes nothing.
uint64_t ch_quic_error_code(const ch_quic *q);

// Ends the session: it wipes every secret a ch_quic_discard has not wiped yet — the
// handshake state, the traffic secrets, every packet protection key set and every header
// protection key — clears every bit of q->levels_ready, and sets q->t.state to
// CH_ST_CLOSED, after which every call above returns CH_EINVAL or CH_EPROTO and no call
// protects a packet. It sends nothing and builds nothing: QUIC carries no TLS alert record
// and the CONNECTION_CLOSE frame is the caller's (RFC 9001 §4.8), so a caller that wants
// to say why reads ch_quic_error_code and calls ch_quic_seal_close first.
//
// Requires: q is initialized. It is idempotent. On a failed session it wipes the write
// keys the failure kept, whether or not ch_quic_seal_close used them. Returns nothing.
void ch_quic_close(ch_quic *q);

#endif // CH_TRANSPORT_QUIC_NONBLOCKING
#endif
