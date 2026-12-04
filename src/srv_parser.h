// The ClientHello parser, and the wire constants a ROLE=server build
// reads. It is the mirror of handshake_parser.[ch] on the other side of
// the connection: a pure function over one caller buffer, with no I/O
// and no session state, so proof, fuzz and strictness builds reach it
// without the state machine. srv_flight.c decides what the result
// means. Only a ROLE=server build compiles it. docs/server.md states
// the role. srv_parser_ext.h holds what the parser's two files,
// srv_parser.c and srv_parser_ext.c, share with each other and nothing
// else.
//
// It inverts the client's habit at exactly one point, and that point is
// the sharpest behavioral difference in the role. RFC 9846 §4.2.2 reads
// "Servers MUST ignore unrecognized extensions" (rfc9846.txt:1299), and
// §9.3 restates it as a protocol invariant (rfc9846.txt:4636-4637), so
// the extension loop's default arm skips an unknown extension by its
// own length and keeps negotiating. The client refuses on the same
// input: server_hello_ext_bit returns 0 for a type it does not know
// (handshake_parser.c:29) and its caller answers CH_EPROTO
// (handshake_parser.c:90-91). srv_ext_known below is the named
// predicate that draws the line, so a reader sees which side of it a
// type falls on without reading the loop.
//
// Every byte this file reads arrives before any key exists and before
// the peer has proved anything, so nothing here is secret: the parser
// takes no constant-time obligation, and every branch in it reads a
// value the client sent in the clear.
//
// All reading goes through the rbuf reader (buf.h). No raw buffer
// arithmetic exists here, and every multi-byte value moves byte by
// byte, so no step assumes host endianness.
#ifndef CH_SRV_PARSER_H
#define CH_SRV_PARSER_H
#ifdef CH_ROLE_SERVER

#include <stddef.h>
#include <stdint.h>

#include "buf.h"
#include "cfg.h"
#include "handshake_message.h"
#include "sha256.h"
#include "x25519.h"

// The ClientHello fields whose sizes RFC 9846 fixes.
//
// SRV_RANDOM is ClientHello.random, 32 bytes (rfc9846.txt:1358-1363
// gives the ServerHello's, and §4.2.2 gives the client's the same
// width). SRV_SESSION_ID_MAX is legacy_session_id, 0 to 32 bytes; the
// server echoes it whole in legacy_session_id_echo
// (rfc9846.txt:1365-1368) and it must survive a HelloRetryRequest
// (rfc9846.txt:1451), so the session holds a copy rather than a pointer
// into a buffer the next record overwrites.
#define SRV_RANDOM 32
#define SRV_SESSION_ID_MAX 32

// The most extensions srv_parse_client_hello accepts in one ClientHello.
// It refuses a block of more with illegal_parameter, and it counts them
// before srv_ext_duplicate and the frozen digest's walk run, because
// each of those costs the square of the count: 16,383 empty extensions,
// the most a 64 KiB block holds, took 4.1 s to parse on an M1 Pro
// without this bound (docs/decisions.md 59). RFC 9846 sets no bound on the
// count, so this refusal is this design's own. A browser's or a QUIC
// stack's hello carries 10 to 20 extensions, and IANA has assigned 64
// extension types; docs/decisions.md 59 gives the evidence and the cost
// the bound leaves.
//
// A build-time constant so that a proof harness can set a smaller one
// and hold a hello past it at a length its formula can solve, as
// session.h's CH_QUIET_CAP is.
#ifndef SRV_CLIENT_HELLO_EXT_MAX
#define SRV_CLIENT_HELLO_EXT_MAX 128
#endif

// The cipher suites this build can select, SRV_SUITE_CHACHA20_POLY1305
// and, under -DCH_SUITE_AES_GCM, the two AES-GCM bits, are declared in
// suite.h beside the code points, with srv_suite_bit.

// The key exchange groups this build can select, one bit each, read
// from the client's supported_groups and from its key_share. Every
// server build holds all four: SRV_GROUP_MLKEM1024 stands for
// CH_GROUP_MLKEM1024 (profile_cfg.h), SRV_GROUP_X25519 for
// CH_GROUP_X25519, SRV_GROUP_X25519MLKEM768 for CH_GROUP_X25519MLKEM768
// and SRV_GROUP_SECP256R1 for CH_GROUP_SECP256R1 (cfg.h). The Makefile
// KEX variable chooses a client's group and selects nothing here;
// srv_kex.h states which group the server prefers (docs/decisions.md 54
// and 63). secp256r1 is the key exchange RFC 9846 §9.1 makes a MUST
// (rfc9846.txt:4548-4550), and it runs over p256_ecdh.[ch], whose
// arithmetic is constant time, never over p256.c, which verifies public
// inputs and branches on them.
//
// A PROFILE=cnsa2 server holds one group, ML-KEM-1024, and none of the
// other three (docs/decisions.md 162). Every other server holds
// ML-KEM-1024 beside them (docs/decisions.md 179).
#define SRV_GROUP_MLKEM1024 0x08
#ifndef CH_PROFILE_CNSA2
#define SRV_GROUP_X25519 0x01
#define SRV_GROUP_X25519MLKEM768 0x02
#define SRV_GROUP_SECP256R1 0x04
#endif

// The SRV_GROUP_ bit of a NamedGroup code point, or 0 for a group this
// build does not hold. It is a predicate over a public value and
// changes nothing.
static inline uint8_t srv_group_bit(uint16_t group) {
#ifdef CH_PROFILE_CNSA2
    return group == CH_GROUP_MLKEM1024 ? SRV_GROUP_MLKEM1024 : 0;
#else
    if (group == CH_GROUP_MLKEM1024) {
        return SRV_GROUP_MLKEM1024;
    }
    if (group == CH_GROUP_X25519MLKEM768) {
        return SRV_GROUP_X25519MLKEM768;
    }
    if (group == CH_GROUP_SECP256R1) {
        return SRV_GROUP_SECP256R1;
    }
    return group == CH_GROUP_X25519 ? SRV_GROUP_X25519 : 0;
#endif
}

// The signature schemes this build can sign a CertificateVerify with,
// one bit each, read from the client's signature_algorithms. Both are
// RFC 9846 §9.1 CertificateVerify obligations (rfc9846.txt:4545-4547),
// and each one names the ch_identity slot that signs it: ecdsa_p256
// signs SRV_SIGALG_ECDSA_P256 and rsa_pss signs SRV_SIGALG_RSA_PSS. A
// slot the caller left unprovisioned makes the server decline that
// scheme, which srv_identity_for (srv_auth.h) reports.
//
// rsa_pkcs1_sha256 is absent on purpose and is not an omission. RFC
// 9846 §4.3.3 says the RSASSA-PKCS1-v1_5 code points "refer solely to
// signatures which appear in certificates ... and are not defined for
// use in signed TLS handshake messages" (rfc9846.txt:1882-1884), so no
// bit exists for a scheme that can never sign this message.
//
// An object that signs ML-DSA-87 (CH_SIGN_MLDSA) reads mldsa87 too, which
// its slot mldsa87 signs (srv_cfg.h): every host server
// (docs/decisions.md 180) and the PROFILE=cnsa2 server, which holds
// neither of the two schemes above (docs/decisions.md 162).
#ifndef CH_PROFILE_CNSA2
#define SRV_SIGALG_ECDSA_P256 0x01
#define SRV_SIGALG_RSA_PSS 0x02
#endif
#ifdef CH_SIGN_MLDSA
#define SRV_SIGALG_MLDSA87 0x04
#endif

// The recognized extensions, one bit each, in seen. The parser sets a
// bit when it has read that extension's body, and reads the mask after
// the loop to answer the two questions a single pass cannot: which
// required extension never arrived (rfc9846.txt:4595-4605), and whether
// the key exchange halves agree (rfc9846.txt:4599-4605). An extension
// outside this list is skipped by its length and sets no bit, which is
// §4.2.2's ignore rule (rfc9846.txt:1299).
#define SRV_EXT_SERVER_NAME 0x0001
#define SRV_EXT_SUPPORTED_GROUPS 0x0002
#define SRV_EXT_SIGNATURE_ALGORITHMS 0x0004
#define SRV_EXT_ALPN 0x0008
#define SRV_EXT_RECORD_SIZE_LIMIT 0x0010
#define SRV_EXT_PRE_SHARED_KEY 0x0020
#define SRV_EXT_SUPPORTED_VERSIONS 0x0040
#define SRV_EXT_COOKIE 0x0080
#define SRV_EXT_PSK_MODES 0x0100
#define SRV_EXT_KEY_SHARE 0x0200
#define SRV_EXT_EARLY_DATA 0x0400
#define SRV_EXT_PADDING 0x0800
#define SRV_EXT_QUIC_TRANSPORT_PARAMS 0x1000

// One of those bits is recognized in order to be refused, and it is the
// one place this parser answers for a transport rather than for a
// message. quic_transport_parameters carries the endpoint's encoded QUIC
// transport parameters (RFC 9001 §8.2, rfc9001.txt:1921-1923), and §8.2
// requires a fatal unsupported_extension from an implementation that
// understands the extension when the transport is not QUIC
// (rfc9001.txt:1945-1949). A TRANSPORT=tcp-blocking build is such a transport and
// refuses it; a TRANSPORT=quic-nonblocking server keeps the body and hands it to its
// caller, which srv_parser_ext.c's two arms carry. The
// extension needs its own bit to reach that answer, because §4.2.2's
// ignore rule would otherwise skip it and negotiate
// (rfc9846.txt:1299). handshake_parser.h states the client's matching
// answer, which its unadmitted arm reaches.
//
// A QUIC server replaces that refusal with two rules. Its reader stores
// the body and its length in two members this struct does not carry
// yet, and srv_flight.c hands them to cfg.on_transport_params (cfg.h),
// the mirror of what the client does with the server's body.
// check_required then answers a hello with this bit clear with
// missing_extension, which §8.2 makes an error of type 0x016d
// (rfc9001.txt:1930-1936). Neither rule is written here today, because
// no build could compile it and no test could reach it.

// The two extension code points handshake_message.h does not declare,
// because no client this tree builds sends either one. early_data is
// RFC 9846 §4.3.10 and padding is RFC 7685; the server recognizes both
// so that §4.2.2's freeze rule can exclude them, and it acts on
// neither.
#define EXT_PADDING 21
#define EXT_EARLY_DATA 42

// The psk_key_exchange_modes values (RFC 9846 §4.3.9). The server must
// select a mode the client listed (rfc9846.txt:1150-1152), and
// psk_dhe_ke is the only one this build selects, because it runs a key
// exchange in every handshake (srv_resume.h).
#define SRV_PSK_KE 0x01
#define SRV_PSK_DHE_KE 0x02

// Everything srv_parse_client_hello learns from one ClientHello. The
// caller zeroes it; the parser fills it and reads none of it back.
//
// Seven members point into the caller's message rather than copying: the
// three key shares, cookie, server_name and the two pre_shared_key lists. Each
// pointer dies at the next call that writes cfg.buf, the same lifetime
// handshake_parser.h gives server_hello_info.cookie, so whoever keeps
// one of those values copies it first. session_id is copied because it must outlive a
// HelloRetryRequest round trip (rfc9846.txt:1451).
typedef struct {
    uint8_t random[SRV_RANDOM];
    uint8_t session_id[SRV_SESSION_ID_MAX];
    uint8_t session_id_len;

    // The offer, reduced to what this build knows, as the bit lists
    // above define. A client that offers nothing this build holds
    // leaves the member at 0, and srv_select answers handshake_failure
    // (rfc9846.txt:1181-1184).
    uint8_t suites;
    uint8_t groups;  // from supported_groups
    uint8_t shares;  // from key_share: which group a KeyShareEntry carried
    uint8_t sigalgs; // from signature_algorithms

    // The KeyShareEntry.key_exchange bytes for each group this build
    // holds, NULL when the client sent no share for that group. The
    // parser refuses a share of any length but its group's, so
    // x25519_share points at X25519_LEN bytes, hybrid_share at
    // CH_HYBRID_CLIENT_SHARE bytes (handshake_message.h): the ML-KEM-768
    // encapsulation key, then the x25519 public value (RFC 10024), and
    // p256_share at P256_POINT_LEN bytes, which the parser has not judged:
    // srv_kex_share checks the point before it answers (RFC 9846
    // §4.3.8.2). A pointer is set exactly when its bit in shares is. A
    // hello that carried no share for the group srv_select chose is the
    // input a HelloRetryRequest answers.
    //
    // mlkem_share points at the MLKEM_EK_LEN_1024 bytes of an ML-KEM-1024
    // encapsulation key (draft-ietf-tls-mlkem). A PROFILE=cnsa2 server
    // holds that group alone, so it keeps that pointer alone.
    const uint8_t *mlkem_share;
#ifndef CH_PROFILE_CNSA2
    const uint8_t *x25519_share;
    const uint8_t *hybrid_share;
    const uint8_t *p256_share;
#endif

    // The cookie extension the client echoed, which is present only in
    // a second ClientHello (rfc9846.txt:1444). srv_check_retry_hello
    // opens it with srv_cookie_open.
    const uint8_t *cookie;
    size_t cookie_len;

    // The one HostName of a server_name extension (RFC 6066 §3), with
    // no NUL. srv_read_client_hello copies it into cfg.srv.sni_buf when it
    // fits. The server reads no meaning from it: it holds no
    // certificate index and selects no identity by name.
    const uint8_t *server_name;
    size_t server_name_len;

    // The application protocol the server selected out of the client's
    // ALPN list: the index in cfg.alpn_protocols of the first offered
    // name the client also listed, or CH_ALPN_NONE (cfg.h) when the
    // caller offered none, when the client sent no ALPN extension, or
    // when the two lists do not intersect. The server's own preference
    // order decides, so the parser walks cfg.alpn_protocols outward and
    // the client's list inward.
    uint8_t alpn_selected;

    // The client's ProtocolName entries, each one length byte and its
    // name: alpn_list_len bytes at alpn_list in the hello's own bytes, in
    // the client's order, or NULL and 0 when the client sent no ALPN
    // extension. The parser held them to RFC 7301 §3.1's syntax.
    // srv_alpn.c gives them to the caller's choose_alpn.
    const uint8_t *alpn_list;
    size_t alpn_list_len;

    // The peer's record_size_limit (RFC 8449), or 0 when the extension
    // was absent. It is the largest plaintext the server may put in one
    // record, and 0 means the 2^14 default applies.
    //
    // The parser subtracts the inner content-type byte the wire value
    // counts (RFC 8449 §4), so a client advertising 0x4000 leaves 16383
    // here. handshake_parser_ee.c:25 is the client's matching step. A
    // value below 64 is refused with illegal_parameter before it lands
    // here, which §4 requires; the parser checks no upper bound, because
    // §4 forbids a server to enforce the protocol's maximum.
    uint16_t record_size_limit;

    // Which psk_key_exchange_modes values the client listed, as the
    // SRV_PSK_ bits above, and 0 when the extension was absent.
    uint8_t psk_modes;

    // Where the pre_shared_key extension's binder list starts, counted
    // in bytes from the start of body, and 0 when the client offered no
    // PSK. RFC 9846 §4.3.11.2 computes the binder over the ClientHello
    // truncated at exactly that point (rfc9846.txt:2586 states the
    // client's half of the same rule), so the byte count is the one
    // value a binder check cannot recover afterwards.
    size_t truncated_len;

    // The pre_shared_key extension's two lists (RFC 9846 §4.3.11): the
    // identities list and the binders list, each the bytes after its
    // two-byte length, and NULL and 0 when the client offered no PSK. The
    // parser holds both to their syntax and reads no identity;
    // srv_select_auth (srv_resume.h) walks them again to open a ticket
    // and to find its binder. Both point into the caller's message, so
    // they die with it, as share does.
    const uint8_t *psk_identities;
    size_t psk_identities_len;
    const uint8_t *psk_binders;
    size_t psk_binders_len;

    // The transcript hash a binder covers: the transcript so far, then
    // this message's first 4 + truncated_len bytes, which is the
    // handshake header and the body up to the binders list
    // (rfc9846.txt:2591-2598). srv_read_client_hello writes it when
    // truncated_len is not 0, before it adds the whole message to the
    // transcript; the parser never sees the transcript and leaves it zero.
    // After a HelloRetryRequest the transcript so far is §4.1's synthetic
    // message_hash and the retry, so the second hello's binders cover
    // both, as the client computes them.
    uint8_t binder_hash[SHA256_LEN];
#ifdef CH_HASH_SHA384
    // The same at SHA-384, for a TLS_AES_256_GCM_SHA384 ticket: a binder
    // takes its PSK's hash (rfc9846.txt:2612-2615), and the ticket is
    // chosen after this message is hashed, so both are written.
    uint8_t binder_hash_sha384[SHA384_LEN];
#endif

    // The recognized extensions this message carried, as the SRV_EXT_
    // bits above.
    uint16_t seen;

    // SHA-256 over the ClientHello fields RFC 9846 §4.2.2 forbids the
    // client to change across a HelloRetryRequest
    // (rfc9846.txt:1191-1213). The cookie the server mints carries this
    // digest, and the second ClientHello's digest is compared against it
    // with ct_memeq, which is how a stateless server checks the freeze
    // rule without storing the first message. The digest covers the head,
    // legacy_version through legacy_compression_methods, and then every
    // extension whole, its type, length and body, except the five things
    // §4.2.2 permits a second ClientHello to change: the key_share the
    // HelloRetryRequest asked for, an early_data extension the second
    // hello removes, the cookie the second hello adds, the pre_shared_key
    // extension, and the padding extension's length.
    // The extensions go in ascending type order, so a second hello that
    // reorders them, which §4.3 permits (rfc9846.txt:1669-1670), keeps
    // the digest (docs/decisions.md 59).
    uint8_t frozen[SHA256_LEN];

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
    // The client's quic_transport_parameters body, as extension 0x39
    // carried it (RFC 9001 section 8.2, rfc9001.txt:1922-1924). It points
    // into cfg.buf, so it is valid until the next message overwrites that
    // buffer, and the driver hands it to the caller inside the same call.
    // chapulin reads none of it: its content belongs to the QUIC version
    // in use (rfc9001.txt:1926-1928).
    const uint8_t *transport_params;
    size_t transport_params_len;
#endif
} client_hello;

// Whether this build's extension loop recognizes a ClientHello
// extension type, which is the one line that separates §4.2.2's ignore
// rule from every check above it (rfc9846.txt:1299). A recognized type
// is parsed, takes a SRV_EXT_ bit, and makes trailing bytes inside its
// own body a decode_error (rfc9846.txt:1561-1565). An unrecognized type
// is skipped by its length, sets no bit, and reaches no check at all,
// so a ClientHello carrying GREASE code points still negotiates.
//
// It is a predicate and changes nothing. Returns 1 for a type this
// build recognizes, which is every type it parses plus
// quic_transport_parameters, the one it recognizes in order to refuse.
// Returns 0 for every other value, including a type this document
// defines and this build declines, such as post_handshake_auth and
// status_request (docs/server.md, "What the server declines,
// conformantly").
int srv_ext_known(uint16_t type);

// Whether an extension block carries more than SRV_CLIENT_HELLO_EXT_MAX
// extensions. It walks the block once and stops at the first extension
// past the bound, so it reads at most SRV_CLIENT_HELLO_EXT_MAX + 1
// extension headers however long the block is. It counts every type,
// the ones srv_ext_known declines included.
//
// Requires n readable bytes at exts, the extension block's body: the
// bytes after the two-byte extensions length and nothing else.
//
// Returns 1 when the block begins with SRV_CLIENT_HELLO_EXT_MAX + 1
// whole extensions, whatever follows them. Returns 0 otherwise,
// including for a block whose framing breaks before that many, because
// the caller's own walk reports that with decode_error.
int srv_ext_over_max(const uint8_t *exts, size_t n);

// Whether an extension block carries two extensions of one type, which
// RFC 9846 §4.3 forbids (rfc9846.txt:1673-1674). It walks the block
// once per extension, comparing each type against the types before it,
// so it answers for every type including the ones srv_ext_known
// declines: a duplicate among unrecognized types is still a duplicate,
// and a seen mask over recognized types alone could not see it. The
// frozen digest needs that answer: its ascending walk would add only the
// first of two extensions of one type. The walk allocates nothing, and
// its cost is the square of the extension count, which is why
// srv_parse_client_hello calls it only on a block srv_ext_over_max
// answered 0 for.
//
// Requires n readable bytes at exts, the extension block's body: the
// bytes after the two-byte extensions length and nothing else.
//
// Returns 1 when some type appears twice, and 0 otherwise, including
// for a block whose framing is malformed, because the caller's own
// walk reports that with decode_error and this predicate reaches no
// verdict about framing.
int srv_ext_duplicate(const uint8_t *exts, size_t n);

// Parses one ClientHello body (handshake header stripped) into ch, and
// writes the alert a refusal owes into *alert.
//
// The checks it makes, each with the obligation behind it, in the order
// the message presents them. legacy_version is read and not judged:
// §4.2.2 has a server that sees supported_versions ignore it
// (rfc9846.txt:1306-1313), and a hello without supported_versions is
// refused for that absence below, so no value there changes a verdict.
// legacy_session_id is 0 to 32 bytes, or decode_error. cipher_suites
// is a non-empty even-length list, and every code point outside this
// build's suites is ignored (rfc9846.txt:4636-4637).
// legacy_compression_methods must be exactly one zero byte, or
// illegal_parameter (rfc9846.txt:1284-1288). The extension block must
// be present and must carry supported_versions listing 0x0304, or
// protocol_version (rfc9846.txt:1306-1313, rfc9846.txt:1742-1744). A
// block of more than SRV_CLIENT_HELLO_EXT_MAX extensions is
// illegal_parameter, a bound RFC 9846 does not set, and it is checked
// before every rule on the extensions themselves. A second extension of
// one type is illegal_parameter (rfc9846.txt:1673-1674). Bytes left
// over inside a recognized extension's body are decode_error
// (rfc9846.txt:1561-1565).
// A quic_transport_parameters extension is unsupported_extension,
// because this transport is not QUIC (RFC 9001 §8.2,
// rfc9001.txt:1945-1949); the bit block above states the rule in full.
// pre_shared_key, when present, must be the last extension, or
// illegal_parameter (rfc9846.txt:2564-2567), and must come with
// psk_key_exchange_modes (rfc9846.txt:2306-2307). With no
// pre_shared_key, both signature_algorithms and supported_groups must
// be present, or missing_extension (rfc9846.txt:4595-4605), and
// supported_groups without key_share or the reverse is
// missing_extension too (rfc9846.txt:4599-4605). A key_share entry for
// a group this build holds whose length is not that group's
// (X25519_LEN or CH_HYBRID_CLIENT_SHARE) is
// illegal_parameter, and so is one for a group supported_groups did
// not list, which §4.3.8 forbids the client to send. Every list of
// code points, names, shares, identities or binders must fill the
// length that frames it, and every length must sit inside the vector
// bounds RFC 9846 prints for it, or decode_error; the one bound not
// judged is the extension block's own lower bound of 8 bytes, because a
// shorter block is TLS 1.2 syntax and the missing supported_versions
// answers it with protocol_version. Nothing else is refused: a suite,
// group, scheme, version, mode or extension this build does not know
// is read and ignored, and so is a KeyShareEntry for a group this build
// does not hold, whatever supported_groups says about that group. An
// unknown extension still counts toward SRV_CLIENT_HELLO_EXT_MAX.
//
// One reading the missing-extension checks must not invite: an empty
// KeyShare.client_shares list is a present extension, not an absent
// one. RFC 9846 §9.2 permits it (rfc9846.txt:4599-4601), and a parser
// that answered missing_extension would refuse a strictly conformant
// client. The extension sets SRV_EXT_KEY_SHARE either way, and an empty
// list leaves ch->shares at 0, which is the input srv_select answers
// with a HelloRetryRequest.
//
// An early_data extension is recognized, takes its bit, and changes
// nothing else: this server answers 1-RTT, which is the first of the
// three behaviors RFC 9846 §4.3.10 permits (rfc9846.txt:2385-2401), and
// its EncryptedExtensions carries no early_data, which is the rejection
// signal (rfc9846.txt:2426-2428).
//
// cpu is the session's ch_cfg.cpu, which a host object hands to
// sha256.h's entries for the frozen digest: the digest runs on the
// SHA-256 instructions where cpu holds CH_CPU_CONSTANT_TIME_SHA256. A
// device object reads no value.
//
// Requires n readable bytes at body and a ch the caller has zeroed.
// offered and offered_count are cfg.alpn_protocols and cfg.alpn_count,
// the protocol names the caller offers; passing NULL and 0 offers none
// and leaves ch->alpn_selected at CH_ALPN_NONE. *alert is seeded by the
// caller and this parser overwrites it on every refusal, so the seed
// reaches the wire only through a path that returns CH_OK.
//
// Returns CH_OK with ch filled, or CH_EPROTO with *alert holding the
// description above. It writes no partial verdict: a refused message
// leaves ch holding whatever the walk reached, and the session dies, so
// no caller reads it.
int srv_parse_client_hello(uint32_t cpu, const uint8_t *body, size_t n, client_hello *ch,
                           const ch_alpn_protocol *offered, size_t offered_count, uint8_t *alert);

#endif // CH_ROLE_SERVER
#endif
