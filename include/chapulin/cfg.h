// The caller-facing configuration and result codes, at the bottom of the
// include graph so transport (io) and message building (handshake_message) can see
// them without needing the session or the public API.
//
// A ROLE=server build adds what srv_cfg.h declares; every other field here configures the
// client, so server_pubkey is the key this client pins for a server, never a server's own.
#ifndef CH_CFG_H
#define CH_CFG_H

#include <stddef.h>
#include <stdint.h>

#include "public_sizes.h"
#include "result.h"
#include "srv_cfg.h"
#include "ticket.h"

// The entropy pattern is a declared build choice with no default: the image's ch_rand_bytes
// (-DCH_RAND_EXTERN), the generator in drbg.[ch] seeded at boot with ch_drbg_seed
// (-DCH_RAND_DRBG), or a source per session in ch_cfg.rand_bytes (-DCH_RAND_SESSION,
// docs/decisions.md 77). rand.h states the three. The declaration exists because no build
// can judge an integrator's generator: a weak one completes the handshake, produces a key
// share that looks uniform on the wire, and returns CH_OK, so the only defence left is making
// the choice a written line in the image's build files rather than one nobody made.
// docs/entropy.md says how to seed. Beyond the two checks below, drbg.h reads CH_RAND_DRBG,
// and rand.h, rand_draw.h and the two ch_cfg fields below read CH_RAND_SESSION.
#if defined(CH_RAND_EXTERN) + defined(CH_RAND_DRBG) + defined(CH_RAND_SESSION) > 1
#error "CH_RAND_EXTERN, CH_RAND_DRBG and CH_RAND_SESSION are exclusive: declare exactly one"
#endif
#if !defined(CH_RAND_EXTERN) && !defined(CH_RAND_DRBG) && !defined(CH_RAND_SESSION)
#error "no entropy pattern declared: use -DCH_RAND_EXTERN, -DCH_RAND_DRBG or -DCH_RAND_SESSION"
#endif

// A build has one trust mode (Makefile TRUST): raw pins by default,
// -DCH_TRUST_CA, or -DCH_TRUST_WEBPKI. Both defines together would
// compile the CA epoch rules and the web PKI config rules into one
// ch_connect, which no mode describes.
#if defined(CH_TRUST_CA) && defined(CH_TRUST_WEBPKI)
#error "CH_TRUST_CA and CH_TRUST_WEBPKI are exclusive: a build has one trust mode"
#endif

// What the fields about the CPU take: ch_cfg.cpu's bits, and the two answers every operation
// built on the widening multiply runs under.
#include "cpu_cfg.h"

// The NamedGroup code points: x25519 and secp256r1 (RFC 9846 §4.3.7), and the
// X25519MLKEM768 hybrid (RFC 10024); profile_cfg.h adds ML-KEM-1024. ch_group reports the one
// the ServerHello selected, on both sides (session_report.h).
//
// A raw or ca client offers one group, and the Makefile KEX variable chooses it: x25519,
// or the hybrid under -DCH_KEX_PQ. A TRUST=webpki client offers the hybrid and x25519 in
// every build, with a key share for each (CH_KEX_TWO_GROUPS, docs/decisions.md 53), and
// lists secp256r1 after them with no share, which it sends only in the hello a
// HelloRetryRequest naming secp256r1 asks for (docs/decisions.md 63). So -DCH_KEX_PQ
// would choose nothing there, and a webpki build refuses it. CH_KEX_HYBRID marks every
// client that offers the hybrid and so carries ML-KEM-768: the KEX=pq client and every
// webpki client. All three defines describe the client alone. A server role outside
// PROFILE=cnsa2 holds these three groups and ML-KEM-1024 in every build, and prefers
// ML-KEM-1024, the hybrid, x25519, then secp256r1 (srv_kex.h, docs/decisions.md 54, 63 and
// 179), so none of the three defines changes what a server selects.
#define CH_GROUP_X25519 0x001d
#define CH_GROUP_X25519MLKEM768 0x11ec
#define CH_GROUP_SECP256R1 0x0017
#ifdef CH_TRUST_WEBPKI
#define CH_KEX_TWO_GROUPS
#endif
#if defined(CH_KEX_PQ) && defined(CH_KEX_TWO_GROUPS)
#error "a TRUST=webpki client offers X25519MLKEM768 and x25519 in every build: drop CH_KEX_PQ"
#endif
#if defined(CH_KEX_PQ) || defined(CH_KEX_TWO_GROUPS)
#define CH_KEX_HYBRID
#endif
#include "profile_cfg.h" // PROFILE=cnsa2's group and rules, and CH_KEX_MLKEM

// The most plaintext one outgoing record carries, which the peer's
// record_size_limit may lower; records are staged in the session struct so
// writes never disturb buffered incoming data. A host raises it with the
// Makefile's TX_RECORD (docs/decisions.md 71), up to RFC 9846 §5.1's 2^14
// (rfc9846.txt:3514-3516). session.h holds a QUIC build at 512.
#ifndef CH_TX_PT
#define CH_TX_PT 512
#endif
#ifndef __cplusplus
_Static_assert(CH_TX_PT >= 512 && CH_TX_PT <= 16384, "CH_TX_PT runs from 512 to 2^14");
#endif

// Smallest receive buffer ch_connect accepts. The profile's control flights fit in 512
// bytes. A raw-pin server's Certificate message has no fixed size, so raw-pin deployments
// size the buffer for their server's chain (the e2e suite uses 2048). A build that needs
// more room raises the floor, so a too-small buffer fails at setup with CH_EINVAL, not
// mid-handshake with CH_ECAP. See docs/decisions.md 23. The per-algorithm defaults, named
// so the mirrors derive from one definition: the differential driver and the mutation kit
// size their material from these, and spec/lean/Spec/X509.lean pins the same two numbers as the
// spec's modeled caps.
#define CH_X509_DEFAULT_MAX_RSA 1536
#define CH_X509_DEFAULT_MAX_ECDSA 768
#ifndef CH_X509_MAX
#ifdef CH_PIN_ECDSA
#define CH_X509_MAX CH_X509_DEFAULT_MAX_ECDSA
#else
#define CH_X509_MAX CH_X509_DEFAULT_MAX_RSA
#endif
#endif

#ifndef CH_MIN_RXBUF
// Two independent demands, and the buffer must satisfy both. The trust mode sets the
// largest admitted Certificate message, and the buffer must hold that message beside the
// record that completes it. The message is a 4-byte handshake header, a 1-byte
// certificate_request_context length and a 3-byte list length, 8 bytes, then one entry per
// certificate: a 3-byte length, the certificate at the cap, and a 2-byte empty extensions
// vector, the cap + 5. handshake_record.c reassembles a message in place: the plaintext of
// every earlier record sits at the front of the buffer, and the last record lands after it
// whole, so the buffer also holds that record's 5-byte header, its 1-byte inner content
// type and its 16-byte AEAD tag, 22 bytes, whatever the fragmentation. A floor without
// those 22 bytes fails the largest admitted message with CH_ECAP one record before it
// completes. The key exchange sets the largest ServerHello record: 5-byte record header,
// 4-byte message header, 40-byte fixed body, then the supported_versions (6), key_share
// (2 + 2 + 2 + 2 + 1120 = 1128), and pre_shared_key (6) replies. At the default caps the CA
// demand is the larger, but CH_X509_MAX is overridable down to 512, which puts its flight
// under the hybrid ServerHello — so take the maximum rather than assume an ordering a build
// can change. test/rxbuf_floor_tests.h reassembles the largest message at the floor and
// fails it at the floor minus one.
#ifdef CH_TRUST_CA
#define CH_TRUST_MIN_RXBUF (2 * (CH_X509_MAX + 5) + 8 + 22)
#elif defined(CH_TRUST_WEBPKI)
// The same formula over the flight a public server sends: four entries of up to 3072
// bytes each, 12338 bytes (docs/webpki.md, "Bounds"). webpki.h holds the entry count and
// the per-certificate cap, and it includes this header, so the value is written out here
// and tls.c asserts that it matches them.
#define CH_TRUST_MIN_RXBUF (4 * (3072 + 5) + 8 + 22)
#else
#define CH_TRUST_MIN_RXBUF CH_RAW_TRUST_MIN_RXBUF // 512, or one certificate under CH_PIN_MLDSA
#endif
#ifdef CH_KEX_HYBRID
#define CH_KEX_MIN_RXBUF (5 + 4 + 40 + 6 + 1128 + 6)
#elif defined(CH_PROFILE_CNSA2)
#define CH_KEX_MIN_RXBUF CH_PROFILE_KEX_MIN_RXBUF
#else
#define CH_KEX_MIN_RXBUF 512
#endif
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
// A TRANSPORT=quic-nonblocking build takes the maximum over three QUIC terms and over nothing else.
// It has no record layer (RFC 9001 §4.1.3, rfc9001.txt:462-464), so cfg.buf_len is the only bound a
// peer meets and it bounds one whole handshake message at one encryption level.
// CH_QUIC_TRUST_MIN_RXBUF is the trust term without the 22 bytes that pay for the record
// completing a message; under a raw mode that is 512 - 22, or 490, the smallest term any
// QUIC build takes. CH_QUIC_KEX_MIN_RXBUF is the key-exchange term without its 5
// record-header bytes; under KEX=pq the 1184 bytes left are the hybrid ServerHello message
// itself, and dropping the term would floor a TRANSPORT=quic-nonblocking KEX=pq raw-mode build at
// 490 against that message. CH_QUIC_PARAMS_MIN_RXBUF is the whole EncryptedExtensions message
// carrying the server's transport parameters, header included (§8.2, rfc9001.txt:1926-1928).
//
// open: that third number, and 0 is not one. Measure one real server's whole
// EncryptedExtensions, take the largest seen, and write it here, the one place it enters;
// ch_quic_init then checks cfg.buf_len against the maximum below. Only an outside QUIC
// server can answer it and this tree holds none, so until then size cfg.buf_len to the
// message your own server sends: one that does not fit returns CH_ECAP from
// ch_quic_crypto_in and leaves the session dead. docs/quic.md states the rest.
#define CH_QUIC_TRUST_MIN_RXBUF (CH_TRUST_MIN_RXBUF - 22)
#define CH_QUIC_KEX_MIN_RXBUF (CH_KEX_MIN_RXBUF - 5)
#ifndef CH_QUIC_PARAMS_MIN_RXBUF
#define CH_QUIC_PARAMS_MIN_RXBUF 0
#endif
#define CH_QUIC_MIN_RXBUF                                                                          \
    (CH_QUIC_TRUST_MIN_RXBUF > CH_QUIC_KEX_MIN_RXBUF                                               \
         ? (CH_QUIC_TRUST_MIN_RXBUF > CH_QUIC_PARAMS_MIN_RXBUF ? CH_QUIC_TRUST_MIN_RXBUF           \
                                                               : CH_QUIC_PARAMS_MIN_RXBUF)         \
         : (CH_QUIC_KEX_MIN_RXBUF > CH_QUIC_PARAMS_MIN_RXBUF ? CH_QUIC_KEX_MIN_RXBUF               \
                                                             : CH_QUIC_PARAMS_MIN_RXBUF))
#define CH_MIN_RXBUF CH_QUIC_MIN_RXBUF
#elif defined(CH_TRUST_CA) || defined(CH_TRUST_WEBPKI) || defined(CH_KEX_MLKEM)
#define CH_MIN_RXBUF (CH_TRUST_MIN_RXBUF > CH_KEX_MIN_RXBUF ? CH_TRUST_MIN_RXBUF : CH_KEX_MIN_RXBUF)
#else
// Neither feature raises the floor, so the base profile's 512 stands on its own.
#define CH_MIN_RXBUF 512
#endif
#endif
// The library builds as C, so the guards always run. The QUIC floor only rises too, and
// its smallest term is 490. The driver's termination argument rests on that number: a full
// buffer always holds the 4-byte handshake header hsr_peek_message reads, so a full buffer
// never answers HSR_INCOMPLETE (docs/quic.md, "Suspending the driver").
#ifndef __cplusplus
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
_Static_assert(CH_MIN_RXBUF >= 490, "the QUIC floor only rises; its smallest term is 490");
#else
_Static_assert(CH_MIN_RXBUF >= 512, "the floor only rises; the base profile needs 512");
#endif
#endif

// Monotonic revocation epoch (docs/ca.md). The CA writes each server certificate's
// notBefore as one of a restricted set of dates — year 2000..2049, day 01..28, time
// 000000Z — and advances it one step per revocation. The value compared is the number
// YY*336 + (MM-1)*28 + (DD-1), so CH_EPOCH_MAX is 49*336 + 11*28 + 27. A certificate more
// than CH_EPOCH_BOUND steps above the stored epoch is rejected, so a poisoned far-future
// date cannot lock the fleet out for good, and a tool that stamped today's date exceeds
// the bound instead of raising the stored epoch.
#define CH_EPOCH_MAX 16799
#ifndef CH_EPOCH_BOUND
#define CH_EPOCH_BOUND 64
#endif
// No epoch exceeds CH_EPOCH_MAX, so a bound that large disables the check; a bound of zero
// rejects every increase, so the fleet stays at its provisioned epoch. Both are build
// mistakes, caught here, not in the field. The upper guard also keeps the stored epoch plus
// the bound inside uint32. The library builds as C, so the guard runs.
#ifndef __cplusplus
_Static_assert(CH_EPOCH_BOUND >= 1 && CH_EPOCH_BOUND < CH_EPOCH_MAX,
               "the jump bound stays in range");
#endif

// How the epoch rule judged the certificate this session saw, reported in
// ch_epoch_status beside the value ch_epoch_seen reports. The handshake fails on the
// last two. They stay distinct because the operator response differs: a server behind the
// fleet still needs reissuing, while an out-of-range date is a mis-issued certificate or an
// attempt to strand the device.
#define CH_EPOCH_NONE 0      // no epoch configured, or no certificate judged
#define CH_EPOCH_MATCHED 1   // the peer's epoch equals the stored epoch
#define CH_EPOCH_AHEAD 2     // above the stored epoch, inside the bound: it moves up
#define CH_EPOCH_REVOKED 3   // below the stored epoch: a bump retired this certificate
#define CH_EPOCH_UNTRUSTED 4 // not an allowed date, or too far ahead

#ifdef CH_TRUST_WEBPKI
// ch_trust_anchor, the anchor and pin caps, the certificate types and the webpki field rules.
#include "webpki_cfg.h"
#endif

// The ALPN declarations below serve three builds: a TRUST=webpki build offers a protocol
// list over TCP (docs/decisions.md 37), a TRANSPORT=quic-nonblocking build offers one in every
// trust mode because RFC 9001 §8.1 requires ALPN of every QUIC client (rfc9001.txt:1891-1895) and
// closes with no_application_protocol when none is negotiated (rfc9001.txt:1896-1902) where a TCP
// client keeps CH_ALPN_NONE, and a ROLE=server build selects from the list.
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)

// One application protocol name the caller offers through ALPN (RFC 7301 §3.1), shaped
// like ch_trust_anchor: the caller owns the bytes and they must outlive the session. "h2"
// is 2 bytes and "http/1.1" is 8.
typedef struct {
    const uint8_t *name;
    size_t name_len;
} ch_alpn_protocol;

// The two caps on that list. Both are ClientHello budget: the extension costs 4 type and
// length bytes, 2 ProtocolNameList length bytes, and one length byte per name, so
// CH_ALPN_MAX names of CH_ALPN_NAME_MAX bytes cost 4 + 2 + 8 * (1 + 32) = 270 bytes, which
// is what the largest ClientHello and CH_TX_STAGE grow by in this mode
// (test/webpki_session_cases.h measures the built hello). RFC 7301 allows a ProtocolName
// of 1 to 255 bytes, and four of those would cost the hello a kilobyte, so 32 caps one
// name: every protocol ID this tree offers or tests is under 11 bytes. Eight names is four
// times the two-name offer an HTTP caller sends. ch_connect returns CH_EINVAL for a longer
// name or a longer list.
#define CH_ALPN_MAX 8
#define CH_ALPN_NAME_MAX 32

// ch_alpn_selected's answer when no protocol was selected: the caller offered none, or the
// server sent no ALPN extension (RFC 7301 §3.2 lets a server that does not support ALPN
// leave it out). Every other value is an index into ch_cfg.alpn_protocols.
#define CH_ALPN_NONE 255
#endif

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
// The two result codes ch_quic_open adds, the encryption levels, the key directions, the
// connection ID cap, the QUIC version numbers and the CRYPTO bytes contract of a
// TRANSPORT=quic-nonblocking build.
#include "quic_cfg.h"
#endif
// Largest encoded transport-parameters body this tree writes into extension 0x39 (RFC 9001
// §8.2, rfc9001.txt:1922-1924), in either direction, and declared outside the QUIC guard
// because srv_build_encrypted_extensions (srv_message.h) writes that extension too.
//
// open: the number. No body has been measured, in either direction (docs/quic.md, "Bounds
// that need measuring"). 256 is a policy cap, not a measurement: it holds the RFC 9000
// §18.2 parameters a client sets, each an identifier byte, a length byte and a value of at
// most 8 bytes, with one connection ID of at most 20 among them. The commit that captures
// real bodies decides the number, beside the re-measured ClientHello bound and CH_TX_STAGE; a
// build that needs more raises it here.
#ifndef CH_TRANSPORT_PARAMS_MAX
#define CH_TRANSPORT_PARAMS_MAX 256
#endif

// The configuration every init call copies into its session. Start from a zeroed ch_cfg, as
// `ch_cfg cfg = {0};` writes it: init reads every field, and a field left 0 or NULL is unset.
// Each pointer must stay valid for the life of the session, because the copy keeps the
// pointer and not the bytes it points at.
//
// The shortest external PSK every client entry takes, 16 bytes or 128 bits. A low-entropy PSK
// falls to a dictionary attack on the binder of one recorded handshake (rfc9846.txt:711-720).
// No rule can measure entropy, so this floor refuses the password-length case alone.
#define CH_PSK_LEN_MIN 16

typedef struct {
    // Authentication is one of two modes:
    //  - PSK: psk/psk_id set, an external PSK. Every client entry refuses
    //    with CH_EINVAL a psk_len below CH_PSK_LEN_MIN and a psk_id_len
    //    that is not 1 to CH_TICKET_ID_MAX bytes, the most a ClientHello
    //    holds. Draw the PSK from a strong random source.
    //  - Pinned key: psk NULL, server_pubkey = the server's raw public
    //    key, provisioned like a PSK would be. The key is an RSA modulus
    //    (256..384 bytes big-endian, RSA-2048 to RSA-3072 — the cap
    //    rsa.h sets for the modulus in the device modes; exponent
    //    fixed at 65537, RSA-PSS) by default, 64 P-256 bytes (X||Y, ECDSA)
    //    with -DCH_PIN_ECDSA, or a 2592-byte ML-DSA-87 key with
    //    -DCH_PIN_MLDSA — one algorithm per build, never two. An RSA
    //    modulus must be odd (any product of odd primes is); an even pin
    //    is provisioning corruption and fails ch_connect with CH_EINVAL.
    //    The server proves possession by signing the handshake. A raw-pin
    //    build never parses the certificate, only hashes it into the
    //    transcript — no chains, no names, no expiry; one key, fail
    //    closed — and works against stock cert-based endpoints (Go,
    //    OpenSSL). A CH_TRUST_CA build reads the same slots as CA keys
    //    instead: the server's chain must verify up to the pinned CA key
    //    (see docs/ca.md). Tickets still arrive either way, so reconnects
    //    resume via PSK.
    // A CH_TRUST_WEBPKI build reads neither server_pubkey slot: it checks
    // a public chain or SPKI pins, configured by the fields at the end of
    // this struct, and takes a PSK only as a ticket bound to them.
    const uint8_t *psk;
    size_t psk_len;
    const uint8_t *psk_id;
    size_t psk_id_len;
    // A ticket to resume, the copy ch_ticket_save kept (ticket.h), or NULL. Keep the rest of
    // the configuration as it is: the hello offers the ticket in place of an external PSK, and
    // in a raw or ca build in place of the pins too, which a declined ticket fails closed. A
    // TRUST=webpki build offers the ticket beside the certificate path. Every client entry
    // refuses with CH_EINVAL, before a byte is sent, a ticket with an identity of 0 or more
    // than CH_TICKET_ID_MAX bytes, with a PSK that is no hash length this build holds, or with
    // a lifetime of 0, and under TRUST=webpki a ticket beside an external PSK. It refuses the
    // ticket on the rules ch_ticket's fields state as well: its age, its epoch, its binding,
    // its trust_hash and its QUIC version (ticket.h). In a raw or ca build that means the
    // pin, CA key or external PSK that issued the ticket stays set beside it. The bytes must
    // outlive the session, as every pointer here must.
    const ch_saved_ticket *ticket;
    // The ticket's age in milliseconds: the time since on_ticket handed it over, on the
    // caller's clock. Every client entry refuses with CH_EINVAL, before a byte is sent, an
    // age above the ticket's lifetime or above CH_TICKET_LIFETIME_MAX seconds (RFC 9846
    // §4.3.11.1 and §4.7.1). chapulin reads no clock, so the age is the caller's to measure.
    uint64_t ticket_age_ms;
    const uint8_t *server_pubkey;
    size_t server_pubkey_len;

    // Optional second pin, the staged "next" key during key rotation:
    // the server key in raw-pin builds, the CA key under CH_TRUST_CA.
    // The handshake accepts a proof against either slot and records
    // which for ch_pin_slot. Same length and oddness rules as
    // server_pubkey, never set without it. See docs/rotation.md.
    const uint8_t *server_pubkey2;
    size_t server_pubkey2_len;

    // Receive buffer; its size (minus record overhead) is advertised as
    // our record_size_limit, so the peer can never overflow it.
    uint8_t *buf;
    size_t buf_len;

    // send moves 1 to n bytes and returns how many it moved, as write() does, and chapulin
    // calls it again for the rest. n is one record, at most 2^14 + 256 + 5 bytes. 0, a
    // negative value and a count above n are failures. recv returns 1 to n bytes, or -1.
    // Both block, bounded by the caller's socket timeouts.
    int (*send)(void *io, const uint8_t *p, size_t n);
    int (*recv)(void *io, uint8_t *p, size_t n);
    void *io;

    // Optional; called once per NewSessionTicket. Under TRUST=webpki, set it in the cfg you
    // pass to ch_connect, ch_tcp_init or ch_quic_init. Only then does the init call hash
    // the configuration that each ticket is bound to. A session whose init call saw no
    // on_ticket gives no ticket to anyone (docs/webpki.md, "Resumption").
    void (*on_ticket)(void *io, const ch_ticket *ticket);
#ifdef CH_RAND_SESSION
    // This session's source of random bytes (rand.h); every init call refuses a NULL one.
    void (*rand_bytes)(void *rand_io, uint8_t *p, size_t n);
    void *rand_io;
#endif

    // Revocation. Implement these if you need to retire a stolen server key. Without them,
    // whoever steals a server's private key authenticates as that server until you replace
    // the CA key on every device, because this client checks no expiry and no revocation
    // list. With them, the CA counts revocations in each certificate and a device refuses
    // any certificate older than the highest count it has accepted, so reissuing a server
    // on a new key retires the old one. docs/ca.md has the procedure.
    //
    // Give both or neither. They store one uint32 in whatever persistent memory the device
    // has. Both return 0 on success. A failed load fails ch_connect, so provision the
    // fleet's current count before first use. A failed store keeps the session running and
    // sets what ch_epoch_store_failed reads; the caller retries. A presented ticket carries
    // the count it arrived under, which the epoch rule judges too. Only a CH_TRUST_CA build
    // enforces this; other builds reject a config that sets it rather than ignoring it.
    int (*epoch_load)(void *epoch_io, uint32_t *value);
    int (*epoch_store)(void *epoch_io, uint32_t value);
    void *epoch_io;

    // Refuse a key exchange that is not post-quantum: the handshake fails closed unless
    // ch_group answers CH_GROUP_X25519MLKEM768, and a TRUST=webpki hello lists the hybrid alone
    // (docs/decisions.md 39). A classic raw or ca build offers x25519 alone and refuses the flag.
    int require_pq;
#ifdef CH_CPU_RUNTIME
    uint32_t cpu; // what the caller states about this CPU, a host object alone (cpu_cfg.h)
#endif

#if defined(CH_TRUST_WEBPKI) || defined(CH_ROLE_SERVER)
    // The caller's clock, in the builds that read one: a TRUST=webpki client and a server
    // role. Each init call calls now_seconds once, with clock_io, and judges the whole
    // connection at the instant it answers, in seconds since 1970-01-01T00:00:00Z: Unix
    // time. chapulin reads no clock of its own. A webpki client checks each certificate's
    // dates at that instant, and a server dates the tickets it issues and judges the tickets
    // it is offered by it, so every server that shares a ticket key needs the same clock. A
    // NULL now_seconds is no clock: a webpki client with anchors refuses it with CH_EINVAL,
    // and a server issues no ticket and accepts none, as it does for a clock that answers 0.
    uint64_t (*now_seconds)(void *clock_io);
    void *clock_io;
#endif

#ifdef CH_TRUST_WEBPKI
    // Web PKI trust, and a SUITE=aesgcm client's suite order: webpki_cfg.h states the rules.
    const ch_trust_anchor *anchors;
    size_t anchor_count;
    const uint8_t *hostname;
    size_t hostname_len;
    const uint8_t *spki_pins;
    size_t spki_pin_count;
#ifdef CH_SUITE_AES_GCM
    const uint16_t *cipher_suites;
    size_t cipher_suite_count;
#endif
#endif

// The same two fields serve all three builds; ch_connect, ch_quic_init or ch_srv_accept
// checks them, and ch_quic_init and ch_srv_quic_init refuse an offer of none
// (rfc9001.txt:1891-1895).
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING) || defined(CH_ROLE_SERVER)
    // Application protocols to offer through ALPN (RFC 7301), in the order the caller
    // prefers them: alpn_count entries, 0 to CH_ALPN_MAX. Offering none — alpn_protocols
    // NULL and alpn_count 0 — is legal and sends no extension. Every offered entry needs a
    // non-NULL name of 1 to CH_ALPN_NAME_MAX bytes, and no two entries may carry the same
    // name; ch_connect returns CH_EINVAL otherwise. The server picks one, and
    // ch_alpn_selected answers its index in this array, or CH_ALPN_NONE when no protocol was
    // selected. This is the second place the mode offers more than one of something, after
    // the signature schemes (docs/decisions.md 37).
    const ch_alpn_protocol *alpn_protocols;
    size_t alpn_count;
#endif

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // The original version: RFC 9368's QUIC version of the very first packet the client sends
    // (rfc9368.txt:130-131), CH_QUIC_VERSION_1 or CH_QUIC_VERSION_2 (quic_cfg.h). Both roles
    // set it: a client to the version it sends first, and a server to the Version field of the
    // client's first Initial packet, which the caller reads before ch_srv_quic_init. Required:
    // both init calls return CH_EINVAL, and send nothing, for 0 and for any version but the two
    // this build derives keys for, CH_QUIC_VERSION_1 and CH_QUIC_VERSION_2 (quic_version.h,
    // docs/decisions.md 79).
    // The session's negotiated version starts at this value (ch_quic_negotiated_version), and
    // a Retry is checked against this one alone.
    uint32_t quic_original_version;

    // The caller's own encoded QUIC transport parameters, the body of the
    // quic_transport_parameters extension. The ClientHello copies these bytes unread into
    // extension 0x39 (RFC 9001 §8.2, rfc9001.txt:1922-1924); chapulin reads none of them,
    // because their content belongs to the QUIC version in use. The caller owns the bytes,
    // and ch_quic_init is the only call that reads them. Required: §8.2 makes an endpoint
    // that sends no extension a protocol violation (rfc9001.txt:1929-1936), so
    // ch_quic_init returns CH_EINVAL, and sends nothing, for a NULL pointer, a zero length
    // or a length above CH_TRANSPORT_PARAMS_MAX.
    const uint8_t *transport_params;
    size_t transport_params_len;

    // Reports that one direction at one encryption level can now protect or unprotect
    // packets: level is a CH_LEVEL_ value, direction is CH_KEY_READ or CH_KEY_WRITE. It
    // carries no key material, so no secret leaves the session through it. One level
    // produces two calls, one per direction, because RFC 9001 §4.1.4 has TLS indicate that
    // reading or writing keys are available (rfc9001.txt:526-528). Required: ch_quic_init
    // returns CH_EINVAL when it is NULL, because a caller that never learns a level is
    // usable can protect no packet.
    //
    // Re-entrancy: it fires from inside ch_quic_crypto_in, never from a poll, because
    // §4.1.4 makes the availability of new keys a result of providing input to TLS
    // (rfc9001.txt:530-531), and it must not call back into the ch_quic it fired from. That
    // rule is a caller contract with no run-time check: a re-entrant call reads state a
    // step is in the middle of writing.
    void (*on_level_ready)(void *io, uint8_t level, uint8_t direction);

    // Hands the server's quic_transport_parameters body to the caller, n bytes of it, as
    // the EncryptedExtensions carried it. The body is opaque to TLS (§8.2), so chapulin
    // passes it on unread. Valid only during the callback: body points into cfg.buf, which
    // the next call overwrites, so copy what you keep. Optional: when it is NULL the body
    // is dropped, and a missing extension still fails the handshake, because §8.2 makes an
    // EncryptedExtensions without it an error of type 0x016d (rfc9001.txt:1929-1936) and
    // the parser enforces that whether or not this callback is set. Re-entrancy:
    // on_level_ready's rule, for the same reason.
    void (*on_transport_params)(void *io, const uint8_t *body, size_t n);
#endif
#ifdef CH_ROLE_SERVER
    ch_srv_cfg srv; // this endpoint's identities, cookie key and SNI buffer (srv_cfg.h)
#endif
} ch_cfg;

#if defined(CH_TRUST_WEBPKI) || defined(CH_ROLE_SERVER)
// The instant cfg's clock answers, and 0 when cfg sets no clock. Each init call calls it
// once and keeps the answer in ch_tls_priv.now_seconds, which every later step reads.
static inline uint64_t cfg_clock_read(const ch_cfg *cfg) {
    return cfg->now_seconds != NULL ? cfg->now_seconds(cfg->clock_io) : 0;
}
#endif

#endif
