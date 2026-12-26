// The client's flight handlers, one function per handshake message, over
// the handshake_state and the ch_tls it points at. Every transport
// compiles this file: the tcp-blocking driver in handshake.c calls these
// in one straight line, and the tcp-nonblocking driver in
// tcp_nonblocking_step.c and the QUIC driver in quic_step.c call the
// same functions one per step, so no protocol rule exists twice
// (docs/quic.md, "The design: one whole message per step").
//
// None of these functions calls the record layer, the I/O shim or a
// tlsi_ function. Each reads its message through hsr_next_msg and writes
// its outgoing bytes into a caller buffer, so the transport alone
// decides how a message arrives and how it goes out.
//
// How a message arrives differs by transport, and every function that
// reads one inherits the difference. Under TRANSPORT=tcp-blocking hsr_next_msg
// reads records from the caller's recv callback until the message is
// whole, so these functions block and can report CH_EIO and CH_EAUTH.
// Under CH_TRANSPORT_QUIC_NONBLOCKING hsr_next_msg never waits, so the driver must
// have confirmed a whole message with hsr_peek_message before it calls
// one of these; a call made without that check returns CH_EINVAL and
// changes nothing. RFC 9001 §4.1.3 splits the buffering that way: TLS
// buffers the handshake bytes that arrived in order and QUIC buffers
// the rest (rfc9001.txt:501-504).
//
// Failure is uniform. A function that returns anything but CH_OK writes
// the alert description into h->alert first, and the driver sends that
// alert and kills the session. A function that returns CH_OK leaves
// h->alert holding whatever the last writer put there, so every
// function seeds it before it parses. No function here wipes the
// session; the driver does that on the way out.
#ifndef CH_HANDSHAKE_FLIGHT_H
#define CH_HANDSHAKE_FLIGHT_H

#include <stddef.h>
#include <stdint.h>

#include "handshake_auth.h"
#include "handshake_parser.h"
#include "handshake_record.h"
#include "sha256.h"

// The longest last flight of a client, the bytes hsf_complete writes: the
// empty Certificate hsa_write_empty_certificate writes when the server
// asked for one, then the client Finished, whose 4-byte header comes with
// one verify_data as long as the suite's hash (RFC 9846 §4.5.3,
// rfc9846.txt:3141-3143), HKDF_HASH_MAX at the longest. A buffer this
// long always holds what hsf_complete writes, so it needs no capacity
// argument.
#define HSF_LAST_FLIGHT_MAX (HSA_EMPTY_CERTIFICATE_LEN + 4 + HKDF_HASH_MAX)

// Draws the ephemeral secrets and starts the transcript. Writes
// h->priv, h->pub and h->random, writes h->dz under CH_KEX_HYBRID,
// computes h->early and h->binder_key from cfg.psk at the PSK's hash,
// hs_psk_hash_len, when the caller configured one, and otherwise leaves
// both zero: the early secret of no PSK takes the suite's hash, which no
// message has named yet, so hsf_accept_server_hello computes it.
// Calls transcript_init on t->transcript.
//
// Requires a handshake_state the caller has zeroed and whose t points
// at the session. Runs before any message goes out or comes in, once
// per session: a second call would draw a second key share and the
// retry ClientHello would no longer match the first.
//
// Returns nothing and cannot fail on peer input. It draws through
// rand_draw from the source t->cfg names, and holds that source to
// rand.h's contract with CH_ASSERT: an all-zero draw is a source that
// returned without writing, which is programmer error, not peer input. A
// real draw is all-zero with probability 2^-256.
void hsf_begin(handshake_state *h);

// Builds one ClientHello into out, header included, and adds it to the
// transcript. In PSK mode it computes the binder over the
// transcript-so-far plus the truncated hello, at the PSK's hash, and
// writes it into the message's last hs_psk_hash_len bytes (RFC 9846
// §4.3.11.2, rfc9846.txt:2586). It echoes h->cookie when h->cookie_len
// is not 0 (RFC 9846 §4.2.4, rfc9846.txt:1444). Under CH_KEX_TWO_GROUPS
// it carries a key share for the hybrid and one for x25519, both over
// h->pub, or the hybrid one alone under cfg.require_pq, and a cookie
// retry hello carries the same shares. Once h->retry_group is set, after
// a HelloRetryRequest that named secp256r1, it carries the one secp256r1
// share over h->p256_pub instead (RFC 9846 §4.2.2,
// rfc9846.txt:1194-1196), with a cookie beside it when the retry sent
// one.
// A retry hello that offers a PSK carries the same extensions as the
// first, the certificate path included under CH_TRUST_WEBPKI, and a
// binder computed again over the transcript the HelloRetryRequest
// replaced (RFC 9846 §4.3.11.2).
//
// Requires hsf_begin to have run, and cap bytes at out. The caller
// passes the staging array its transport wants: a TCP driver passes
// t->tx + REC_HDR and leaves space for the record header it writes
// itself, and a QUIC driver passes t->tx whole, because RFC 9001 §4.1.3
// puts no record header in front of a CRYPTO frame's bytes
// (rfc9001.txt:462-464).
//
// Returns the message length in bytes. Returns 0 when cap is shorter
// than the hello, and then writes ALERT_INTERNAL_ERROR into h->alert
// and leaves the transcript untouched, so a short staging array is a
// build mistake the session dies on rather than a half-hashed message.
// The bytes at out are undefined after a 0 return.
size_t hsf_build_client_hello(handshake_state *h, uint8_t *out, size_t cap);

// Reads one ServerHello, or the HelloRetryRequest that shares its type
// (RFC 9846 §4.2.3, rfc9846.txt:1329; §4.2.4, rfc9846.txt:1444), parses
// it into info, and advances the transcript. On a HelloRetryRequest it
// replaces the transcript with the synthetic message_hash construction
// RFC 9846 §4.1 prescribes (rfc9846.txt:1076-1082) and copies the
// cookie into h->cookie and h->cookie_len, so the retry hello can echo
// it. Under CH_KEX_TWO_GROUPS a retry that names secp256r1 goes to
// hsg_take_retry, which draws the P-256 key pair the retry hello
// carries (handshake_groups.h). Under CH_SUITE_AES_GCM it writes
// h->suite from the message, after checking that the hello listed the
// suite (hs_suite_offered) and that a ServerHello repeats a retry's
// suite. On a ServerHello
// it hashes the raw message.
//
// Requires a whole message to be readable; see the transport note at
// the top. info need not be zeroed: this function zeroes it.
//
// Returns CH_OK, and then info->hrr says which message arrived. The
// caller decides what a HelloRetryRequest means, because the drivers
// refuse a second one differently: the tcp-blocking driver refuses it by
// call position, and the tcp-nonblocking and QUIC drivers refuse it by
// the stored step.
//
// Returns CH_EPROTO with ALERT_UNEXPECTED_MESSAGE for any other
// handshake type; CH_EPROTO with ALERT_ILLEGAL_PARAMETER when
// hsp_parse_server_hello refuses the message, which it does for a
// HelloRetryRequest that names a group the hello already shared or never
// listed (RFC 9846 §4.3.8, rfc9846.txt:2205-2212): any group in a raw or
// ca build, whose one group has its share, and any group but secp256r1
// under CH_KEX_TWO_GROUPS. The same alert answers a secp256r1 retry under
// cfg.require_pq, which kept that group off the hello, and a
// HelloRetryRequest that carries neither a cookie nor a group, which
// changes nothing this client offered and which RFC 9846 §4.2.4 makes an
// illegal_parameter abort (rfc9846.txt:1467-1469), and under
// CH_SUITE_AES_GCM a message that names a suite the hello did not list,
// which a caller's ch_cfg.cipher_suites can narrow (§4.2.3,
// rfc9846.txt:1373-1376), and a ServerHello whose suite is not the
// retry's (§4.2.4, rfc9846.txt:1489-1491). It also returns
// what hsr_next_msg returns: CH_EIO, CH_EPROTO, CH_EAUTH or CH_ECAP
// under TRANSPORT=tcp-blocking, and CH_EPROTO or CH_EINVAL under
// CH_TRANSPORT_QUIC_NONBLOCKING. On every failure the transcript may already hold
// the message, which costs nothing because the session dies.
int hsf_read_server_hello(handshake_state *h, server_hello_info *info);

// Judges an accepted ServerHello: the one this client can continue
// from. Writes t->group from the group the parser read off the wire,
// and under CH_SUITE_AES_GCM t->suite from the suite, whether or not the
// rest passes, because the session reports both either way. On CH_OK it
// writes t->psk_selected: 1 when cfg.psk is set and the server selected
// the identity this client offered, and 0 otherwise. The drivers read
// that field to decide whether a Certificate comes next.
//
// Requires an info that hsf_read_server_hello filled and whose hrr is
// 0. Reads info and does not write it.
//
// Returns CH_OK when the message carried a key share this build
// accepts, and, in PSK mode, when the server selected the identity this
// client offered. Under CH_TRUST_WEBPKI it also returns CH_OK when cfg.psk
// is set and the ServerHello carried no pre_shared_key: the server
// declined the ticket, and the handshake goes on as a full one, with the
// certificate path the hello offered beside the ticket (docs/decisions.md
// 55). It then wipes h->early and h->binder_key, which the PSK wrote, and
// writes h->early again from a hash-length zero string, the early secret
// RFC 9846 §7.1 gives a handshake in which no PSK is selected
// (rfc9846.txt:4182-4185). When cfg.psk is unset it writes that early
// secret too, which hsf_begin could not, because only the ServerHello
// names the suite whose hash it takes. When the server selected the PSK,
// it returns CH_EPROTO with ALERT_ILLEGAL_PARAMETER unless the suite's
// hash is the PSK's, which RFC 9846 §4.3.11 requires of a client
// (rfc9846.txt:2551-2556).
//
// Returns CH_EAUTH with ALERT_HANDSHAKE_FAILURE when the ServerHello
// carried no acceptable key share, which leaves the client with no keys
// it can continue under. Outside CH_TRUST_WEBPKI it returns the same
// when cfg.psk is set and the server did not select the identity: a raw
// or ca hello offers the ticket alone, so such a server would want
// certificates this build did not ask for (RFC 9846 §4.2.3,
// rfc9846.txt:1329). Under CH_TRUST_WEBPKI it returns CH_EPROTO with
// ALERT_ILLEGAL_PARAMETER for a pre_shared_key whose selected_identity is
// not 0, which RFC 9846 §4.3.11 makes an abort (rfc9846.txt:2551-2557).
//
// Under CH_KEX_TWO_GROUPS it returns CH_EPROTO with ALERT_ILLEGAL_PARAMETER
// for a group the hello it answers carried no share for, which
// hsg_selected_group_ok decides: secp256r1 without a retry that named it,
// and anything but secp256r1 after one (RFC 9846 §4.3.8,
// rfc9846.txt:2224-2238).
//
// Under CH_KEX_HYBRID it also returns CH_EPROTO with
// ALERT_ILLEGAL_PARAMETER when cfg.require_pq is set and the group the
// parser wrote is not CH_GROUP_X25519MLKEM768. Under CH_KEX_TWO_GROUPS
// that is the refusal of a ServerHello selecting x25519, which the flag
// kept off the hello and the parser still accepts. The compare reads the
// field the parser wrote rather than the constant the build offered.
int hsf_accept_server_hello(handshake_state *h, const server_hello_info *info);

// Completes the key exchange and derives the handshake secrets. Runs
// x25519 over h->priv and info->server_pub, or, for the hybrid,
// decapsulates info->server_ct with the key pair h->dz re-expands and
// puts the ML-KEM shared secret ahead of the x25519 one, which is RFC
// 10024's order despite the group's name. Under CH_KEX_TWO_GROUPS a
// ServerHello that selected x25519 or secp256r1 runs that group's exchange
// through hsg_classic_secret: x25519 alone, over the x25519 half of that
// key pair, after it wipes h->dz, because the ML-KEM key pair goes
// unused; or P-256 ECDH over h->p256_priv and the server's point, which
// it validates and whose X coordinate is the 32-byte secret, after which
// it wipes h->p256_priv. Then it takes the transcript
// hash and calls ks_handshake, writing h->handshake_secret, h->c_hs and
// h->s_hs (RFC 9846 §7.1, rfc9846.txt:4034).
//
// Requires an info that hsf_accept_server_hello accepted, and, for the
// hybrid, that info->server_ct still points at the live ServerHello
// bytes in cfg.buf: nothing may read a further message between the
// parse and this call.
//
// Wipes h->priv, h->pub, h->random, h->early, h->binder_key and, under
// CH_KEX_HYBRID, h->dz on both exits, along with the shared secret
// itself; under CH_KEX_TWO_GROUPS a secp256r1 exchange wipes
// h->p256_priv too. h->early is whichever early secret hsf_accept_server_hello
// left: the PSK's when the server selected it, and the no-PSK one
// otherwise.
// After this call the retry hello can no longer be built, which is
// correct: the exchange is over. The wipes are in this function because
// the tcp-nonblocking and QUIC drivers return to their caller between
// messages, so the frame wipe the tcp-blocking driver ends the handshake
// with is a round trip away
// (docs/quic.md, "Entry points and their contracts").
//
// Returns CH_OK, or CH_EPROTO with ALERT_ILLEGAL_PARAMETER when x25519
// yields the all-zero shared secret, which RFC 9846 §7.4.2 makes a MUST
// (rfc9846.txt:4293-4295), or when the server's P-256 point fails the
// check §4.3.8.2 requires (rfc9846.txt:2277-2286). Decapsulation itself cannot fail: a
// tampered ciphertext yields the implicit-reject secret and the
// handshake dies at the server Finished instead.
int hsf_derive_handshake_secrets(handshake_state *h, const server_hello_info *info);

// Reads the EncryptedExtensions and applies what it carries (RFC 9846
// §4.4.1, rfc9846.txt:2650). Seeds h->alert with ALERT_ILLEGAL_PARAMETER
// before it parses, because hsp_parse_encrypted_exts overrides that only
// where it knows a better alert, and the override must reach the wire.
// Lowers t->peer_limit to the peer's record_size_limit under
// TRANSPORT=tcp-blocking, records the server's ALPN choice in t->alpn_selected
// where the build offers protocols, and adds the raw message to the
// transcript.
//
// Under CH_TRUST_WEBPKI it seeds t->server_cert_type with
// CH_CERT_TYPE_X509 and passes the parser what the ClientHello asked
// for: server_name when cfg.hostname_len is not 0, and the certificate
// types webpki_cert_types_offered returns. The parser writes the type
// the server selected into t->server_cert_type, which hsa_server_auth
// reads to tell a raw public key from a chain.
//
// Under CH_TRANSPORT_QUIC_NONBLOCKING it does two more things. It hands the
// server's quic_transport_parameters body to cfg.on_transport_params
// when the caller set that callback, unread, because the body belongs
// to the QUIC version in use and is opaque to TLS (RFC 9001 §8.2,
// rfc9001.txt:1926-1928). It takes that body from
// hsp_parse_encrypted_exts, whose QUIC arm reports it through two out
// parameters (handshake_parser.h), and it calls the callback before it
// returns, while the pointer into cfg.buf is still valid. And it
// refuses a handshake that negotiated no
// application protocol: t->alpn_selected still CH_ALPN_NONE here is
// CH_EPROTO with ALERT_NO_APPLICATION_PROTOCOL, which RFC 9001 §8.1
// requires of a QUIC client (rfc9001.txt:1897-1902) and which is the
// one place this build differs from docs/webpki.md's rule, where a
// server that sends no ALPN extension leaves the selection empty and
// the handshake completes.
//
// Requires a whole message to be readable; see the transport note at
// the top. Requires the handshake keys to be installed, because on TLS
// this message arrives protected.
//
// Returns CH_OK. Returns CH_EPROTO with ALERT_UNEXPECTED_MESSAGE for
// any other handshake type, and CH_EPROTO with the alert the parser
// chose for a message it refuses: ALERT_ILLEGAL_PARAMETER by default,
// ALERT_UNSUPPORTED_EXTENSION for an extension this client never
// offered (RFC 9846 §4.3, rfc9846.txt:1504), and, under
// CH_TRANSPORT_QUIC_NONBLOCKING, ALERT_MISSING_EXTENSION for a message that carries
// no quic_transport_parameters (RFC 9001 §8.2, rfc9001.txt:1929-1936).
// It also returns what hsr_next_msg returns, as hsf_read_server_hello
// does.
int hsf_read_encrypted_extensions(handshake_state *h);

// Reads the server Finished and verifies it. Takes the transcript hash
// before it reads the message, computes the expected verify_data from
// h->s_hs, and compares with ct_memeq (RFC 9846 §4.5.3,
// rfc9846.txt:3145-3150). On a match it adds the raw message to the
// transcript and sets h->server_finished_ok, the flag hsa_epoch_commit
// and hsf_complete require.
//
// Requires a whole message to be readable; see the transport note at
// the top. Requires h->s_hs, so it runs after
// hsf_derive_handshake_secrets.
//
// Returns CH_OK when the MAC compared equal.
//
// Returns CH_EAUTH with ALERT_DECRYPT_ERROR when it did not, which RFC
// 9846 §4.5.3 requires (rfc9846.txt:3115-3117). Returns CH_EAUTH with
// ALERT_HANDSHAKE_FAILURE for a Certificate or CertificateRequest where
// none belongs: from a server that selected the PSK, which sends neither
// (RFC 9846 §2.2 and §4.4.2), or a request after the server's
// CertificateVerify.
// Returns CH_EPROTO with ALERT_UNEXPECTED_MESSAGE for any other type,
// and for a Finished whose length is not 4 + hsr_suite_hash_len(h). It also
// returns what hsr_next_msg returns, as hsf_read_server_hello does.
int hsf_read_finished(handshake_state *h);

// Ends the handshake's key schedule and builds the client's last flight.
// Takes the transcript hash and runs ks_master to write h->master,
// t->wr_secret and t->rd_secret. Where h->certificate_requested is set it
// then writes the empty Certificate to out through
// hsa_write_empty_certificate, which adds it to the transcript, and takes
// the hash again (RFC 9846 §4.5.1). It writes the Finished message after
// that from h->c_hs, adds it to the transcript, then takes the transcript
// hash again and runs ks_res_master into t->res_master (RFC 9846 §7.1,
// rfc9846.txt:4034).
//
// The order differs from the tree at 022711d in one step:
// ks_res_master runs here, before the Finished goes out, where the TLS
// driver ran it after the send. Nothing observable depends on it. A
// failed send wipes the session either way, and tlsi_wipe clears
// res_master, so the field a failed send leaves behind is zero as
// before. The change exists because the QUIC driver hands the Finished
// to its caller and learns nothing about the send.
//
// Requires h->server_finished_ok, which is programmer error to skip
// rather than peer input: running the client Finished before the server
// proved it holds the keys would answer an unauthenticated peer.
// CH_ASSERT holds it. Requires HSF_LAST_FLIGHT_MAX bytes at out.
//
// Returns the length it wrote, 4 + hsr_suite_hash_len(h) with
// HSA_EMPTY_CERTIFICATE_LEN more after a request, and cannot fail. The
// caller owns what happens next: a TCP driver seals the bytes into one
// record and sends or stages it, and the QUIC driver stages them at the
// Handshake encryption level for ch_quic_crypto_out. Both then install
// the application traffic keys from t->wr_secret and t->rd_secret.
size_t hsf_complete(handshake_state *h, uint8_t out[HSF_LAST_FLIGHT_MAX]);

// The client Finished: its 4-byte header and a verify_data as long as the
// suite's hash, HKDF_HASH_MAX at the longest (RFC 9846 §4.5.3).
#define HSF_FINISHED_MAX (4 + HKDF_HASH_MAX)

// The two steps of hsf_complete that every last flight shares, which
// handshake_flight_last.c holds. hsf_derive_application derives the
// application traffic secrets, and the exporter secret under CH_EXPORTER,
// from the transcript through the server Finished. It requires
// h->server_finished_ok, which CH_ASSERT holds. hsf_write_finished writes
// the client Finished over the transcript as it stands, adds it to the
// transcript, derives the resumption secret, and returns its length,
// 4 + hsr_suite_hash_len(h).
void hsf_derive_application(handshake_state *h);
size_t hsf_write_finished(handshake_state *h, uint8_t out[HSF_FINISHED_MAX]);

#ifdef CH_CLIENT_PRESENTS
// How a driver takes the Certificate and CertificateVerify of a client that
// presents a chain, which no fixed buffer holds (docs/decisions.md 257).
// put takes n more bytes of the flight, in order, under the handshake write
// key. It returns CH_OK, or an error code with the driver's alert written
// into the handshake state.
typedef struct {
    int (*put)(void *ctx, const uint8_t *p, size_t n);
    void *ctx;
} hsf_writer;

// The scheme the client signs with for the request it took, as
// hca_select picks it, or 0: no request, or no slot the request offers a
// scheme for. A driver calls hsf_present for a scheme and hsf_complete for
// 0.
uint16_t hsf_presented_scheme(const handshake_state *h);

// The last flight of a client that presents a chain: the application
// secrets as hsf_complete derives them, then the Certificate of the slot of
// sigalg and the CertificateVerify over the transcript through it (RFC 9846
// §4.5.1 and §4.5.2), each added to the transcript as the writer takes it.
// Last it writes the client Finished to finished and its length to
// *finished_len, as hsf_write_finished does, for the driver to send after
// what the writer took. Requires sigalg to be hsf_presented_scheme(h) and
// not 0. Returns CH_OK, the writer's error, or
// hca_write_certificate_verify's, with h->alert written and *finished_len
// 0.
int hsf_present(handshake_state *h, uint16_t sigalg, const hsf_writer *w,
                uint8_t finished[HSF_FINISHED_MAX], size_t *finished_len);

#ifndef CH_TRANSPORT_QUIC_NONBLOCKING
// Where a TCP driver's records of a presenting flight go: sealed_len bytes
// at h->t->tx, one record sealed under the handshake write key. last is 1
// for the record that holds the end of the client Finished, and 0 for each
// record before it. It returns CH_OK, or an error code with h->alert
// written.
typedef int (*hsf_send_sealed)(void *ctx, size_t sealed_len, int last);

// hsf_present for a TCP driver: the whole flight, the Finished included,
// cut into records of the lesser of HSF_RECORD_PT and the peer's
// record_size_limit (RFC 8449 §4), each sealed into h->t->tx and handed to
// send with ctx. Returns CH_OK, hsf_present's error, or send's.
int hsf_present_records(handshake_state *h, uint16_t sigalg, hsf_send_sealed send, void *ctx);
#endif
#endif

#endif
