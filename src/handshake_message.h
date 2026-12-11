// Handshake message construction and the wire constants both build and
// parse sides share. The only message the client ever builds besides
// Finished is the ClientHello, so that is what lives here.
#ifndef CH_HANDSHAKE_MESSAGE_H
#define CH_HANDSHAKE_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#include "cfg.h"
#include "suite.h"
#ifdef CH_TRUST_WEBPKI
#include "webpki.h"
#endif

// Handshake message types.
#define HS_CLIENT_HELLO 1
#define HS_SERVER_HELLO 2
#define HS_NEW_SESSION_TICKET 4
#define HS_ENCRYPTED_EXTENSIONS 8
#define HS_CERTIFICATE 11
#define HS_CERTIFICATE_REQUEST 13
#define HS_CERTIFICATE_VERIFY 15
#define HS_FINISHED 20
#define HS_KEY_UPDATE 24
#define HS_MESSAGE_HASH 254 // synthetic, transcript-only (HRR)

// Extension codes.
#define EXT_SERVER_NAME 0 // RFC 6066 §3; sent by TRUST=webpki builds only
// The longest HostName of a server_name, in bytes. RFC 6066 §3 makes a
// HostName a DNS hostname with no trailing dot (rfc6066.txt:359-361),
// and RFC 1035 §3.1 holds a name to 255 bytes of labels and their
// length bytes (rfc1035.txt:543-545). The first length byte and the
// root's zero byte are not in the dotted form, so 253 bytes are left. A
// client offers no longer name, and a server refuses one (srv_parser.h).
#define CH_HOSTNAME_MAX 253
#define EXT_SUPPORTED_GROUPS 10
#define EXT_SIGNATURE_ALGORITHMS 13
#define EXT_ALPN 16 // RFC 7301 §3.1; sent by TRUST=webpki builds only
// RFC 7250 §4.1; sent by TRUST=webpki builds with SPKI pins only
#define EXT_SERVER_CERTIFICATE_TYPE 20
#define EXT_RECORD_SIZE_LIMIT 28
#define EXT_PRE_SHARED_KEY 41
#define EXT_SUPPORTED_VERSIONS 43
#define EXT_COOKIE 44
#define EXT_PSK_MODES 45
#define EXT_KEY_SHARE 51
// quic_transport_parameters (RFC 9001 §8.2, rfc9001.txt:1921-1923).
// Declared in every build, as the two alert descriptions below are, so
// a TRANSPORT=tcp-blocking build can answer unsupported_extension for an
// extension it understands on a transport that is not QUIC
// (rfc9001.txt:1945-1949).
#define EXT_QUIC_TRANSPORT_PARAMS 0x39

#define TLS13 0x0304

// The hybrid share sizes on each side, in RFC 10024's order: the ML-KEM bytes come first
// on both sides, despite the group name. Every client that offers the hybrid
// (CH_KEX_HYBRID, cfg.h) writes and reads them, and so does every server role, which
// holds the hybrid in every build (srv_kex.h).
#if defined(CH_KEX_HYBRID) || defined(CH_ROLE_SERVER)
#include "mlkem.h"
#define CH_HYBRID_CLIENT_SHARE (MLKEM_EK_LEN_768 + 32)
#define CH_HYBRID_SERVER_SHARE (MLKEM_CT_LEN_768 + 32)
#endif
// A secp256r1 share is P256_POINT_LEN bytes on both sides, the
// uncompressed point of RFC 9846 §4.3.8.2. A TRUST=webpki client writes
// and reads one after a retry names the group, and every server role
// holds the group (srv_kex.h).
#if defined(CH_KEX_TWO_GROUPS) || defined(CH_ROLE_SERVER)
#include "p256_point.h"
#endif

// The one group a raw or ca client offers (Makefile KEX), and its share size on each side.
// A TRUST=webpki client offers both groups and names each one directly, so a webpki build
// defines none of the three, and a client source that reads one fails to compile there.
// No server source reads them: a server role holds both groups whatever KEX says and
// names each one directly (srv_kex.h).
#ifdef CH_PROFILE_CNSA2
// ML-KEM-1024 alone: the encapsulation key out, the ciphertext back (draft-ietf-tls-mlkem).
#include "mlkem.h"
#define CH_KEX_GROUP CH_GROUP_MLKEM1024
#define CH_KEX_CLIENT_SHARE MLKEM_EK_LEN
#define CH_KEX_SERVER_SHARE MLKEM_CT_LEN
#define CH_KEX_IKM_LEN MLKEM_SS_LEN
#elif defined(CH_KEX_PQ)
#define CH_KEX_GROUP CH_GROUP_X25519MLKEM768
#define CH_KEX_CLIENT_SHARE CH_HYBRID_CLIENT_SHARE
#define CH_KEX_SERVER_SHARE CH_HYBRID_SERVER_SHARE
#elif !defined(CH_KEX_TWO_GROUPS)
#define CH_KEX_GROUP CH_GROUP_X25519
#define CH_KEX_CLIENT_SHARE 32
#define CH_KEX_SERVER_SHARE 32
#endif
// The input keying material handshake_flight.c's kem_secret writes: ML-KEM-1024's secret alone
// under PROFILE=cnsa2, and in a hybrid client ML-KEM-768's secret, then x25519's (RFC 10024).
#ifndef CH_KEX_IKM_LEN
#define CH_KEX_IKM_LEN (MLKEM_SS_LEN + X25519_LEN)
#endif
// A TRUST=webpki client offers both groups in every build (docs/decisions.md entry 53).
// supported_groups lists X25519MLKEM768 and then x25519, and key_share carries an entry
// for each in the same order: the hybrid share, then an x25519 share that repeats the
// x25519 half of the hybrid one. RFC 9954 §3.2 lets a client reuse one algorithm's
// key_exchange value across the KeyShareEntry records of one ClientHello, so the x25519
// entry costs 36 bytes and no second key generation. supported_groups then lists
// secp256r1 with no share, and a HelloRetryRequest naming it gets a retry hello whose
// key_share holds one secp256r1 share (docs/decisions.md entry 63). ch_cfg.require_pq
// drops x25519 and secp256r1 from both lists, so that caller's hello is the one-group
// hello a raw or ca KEX=pq build sends. cfg.h defines CH_KEX_TWO_GROUPS, because the
// session and parser headers that declare its fields sit below this one.

// SignatureScheme code points (RFC 9846 §4.3.3). A raw or ca build
// offers one of the first two, or ML-DSA-87 under PROFILE=cnsa2 (CH_PIN_SIGALG below). A
// TRUST=webpki build offers all five, because it cannot know which
// family signed the chain the server will send. The two PKCS#1 v1.5
// schemes are offered for certificate signatures only: RFC 9846 §4.3.3
// forbids them in CertificateVerify, and hsp_parse_certificate_verify
// refuses them there.
#define SIGALG_ECDSA_P256_SHA256 0x0403
#define SIGALG_RSA_PSS_RSAE_SHA256 0x0804
#define SIGALG_ECDSA_P384_SHA384 0x0503
#define SIGALG_RSA_PKCS1_SHA256 0x0401
#define SIGALG_RSA_PKCS1_SHA384 0x0501
// mldsa87 (draft-ietf-tls-mldsa): pure ML-DSA-87 over the whole signed
// content, with an empty context. TRUST=raw-mldsa and TRUST=ca-mldsa offer it
// alone (docs/decisions.md 157).
#define SIGALG_MLDSA87 0x0906
#ifdef CH_TRUST_WEBPKI
// ch_peer_scheme reports a CertificateVerify's scheme as a CH_SCHEME_ value
// (webpki_cfg.h), so each public value is the one the handshake compares.
_Static_assert(CH_SCHEME_ECDSA_SECP256R1_SHA256 == SIGALG_ECDSA_P256_SHA256, "scheme value");
_Static_assert(CH_SCHEME_ECDSA_SECP384R1_SHA384 == SIGALG_ECDSA_P384_SHA384, "scheme value");
_Static_assert(CH_SCHEME_RSA_PSS_RSAE_SHA256 == SIGALG_RSA_PSS_RSAE_SHA256, "scheme value");
#endif

// The largest ClientHello this build can emit, as three variable terms
// over a 137-byte remainder. The remainder is everything whose size a
// build cannot change: the handshake and body headers, the fixed
// extensions, and the framing of the three variable ones — their type
// and length words, and the pre_shared_key and cookie envelopes. The
// terms are the largest ticket identity a resumption may carry, the
// largest cookie an HRR may hand back, and the key_exchange bytes of the
// first key share. Measured against hs_build_client_hello: 617 classic,
// 1801 for pq. The
// hello is built whole into one TX staging array, so CH_TX_STAGE must
// hold this; handshake.c asserts it where both constants are visible.
//
// A TRUST=webpki build adds two more terms. The server_name extension at
// the longest hostname: type and length words (4), the ServerNameList
// length (2), the name_type byte (1), the HostName length (2) and
// CH_HOSTNAME_MAX bytes, 262 in all. And the ALPN extension at the
// longest offer: type and length words (4), the ProtocolNameList length
// (2), then CH_ALPN_MAX names of one length byte and CH_ALPN_NAME_MAX
// bytes each, 270 in all. And it offers the certificate path in every
// hello, a resuming one too, so that a server that declines the ticket
// can authenticate with a certificate (docs/decisions.md 55): five
// signature schemes, whose extension is type and length words (4), the
// list length (2) and five 2-byte schemes, 16 in all, and the
// server_certificate_type extension a config with SPKI pins adds, type
// and length words (4), the list length (1) and at most two types, 7 in
// all. Those 23 bytes are CH_HELLO_CERT_PATH_MAX. A raw or ca build
// puts its one scheme in the arm a config with no psk takes, 8 bytes
// that stay shorter than the pre_shared_key extension the other arm
// carries, so its term is 0. The largest webpki hello is the
// pre_shared_key arm with both extensions above, the certificate path,
// SPKI pins beside anchors and the groups below: 2396, measured by
// test/webpki_session_test.c.
// A TRANSPORT=quic-nonblocking build adds two more terms. It drops the 6-byte
// record_size_limit extension, because RFC 9001 §4.1.3 removes the
// record layer that extension sizes (rfc9001.txt:462-464), and it sends
// quic_transport_parameters in its place: type and length words (4) and
// a body of at most CH_TRANSPORT_PARAMS_MAX bytes. It also sends the
// ALPN extension in every trust mode, because §8.1 makes ALPN mandatory
// there (rfc9001.txt:1891-1895), so the ALPN term is no longer the
// webpki build's alone.
//
// A CH_KEX_TWO_GROUPS build takes the hybrid share as its first key share
// and adds two more terms: the second and third NamedGroups in
// supported_groups, x25519 and secp256r1, 4 bytes, and the second
// KeyShareEntry, the x25519 one, whose group, length and 32-byte value
// are 36 bytes. Its retry hello to secp256r1 needs no term: that hello
// carries one KeyShareEntry of 2 + 2 + 65 = 69 bytes in place of the two
// the first hello carries, 1,256 bytes, so it is 1,187 bytes shorter than
// the cookie retry that resends both shares. A CH_CLIENT_AES_SUITES build
// adds the two AES-GCM cipher suites, 4 bytes more, and its binder can
// be a SHA-384 one, 16 bytes longer than the SHA-256 binder the fixed
// sum counts (CH_HELLO_SHA384_BINDER_MAX).
//
// Each term is 0 in a build that sends nothing for it, so one sum
// serves every combination.
#if defined(CH_TRUST_WEBPKI) || defined(CH_TRANSPORT_QUIC_NONBLOCKING)
#define CH_HELLO_ALPN_MAX (4 + 2 + CH_ALPN_MAX * (1 + CH_ALPN_NAME_MAX))
#else
#define CH_HELLO_ALPN_MAX 0
#endif
#ifdef CH_TRUST_WEBPKI
#define CH_HELLO_SERVER_NAME_MAX (4 + 2 + 1 + 2 + CH_HOSTNAME_MAX)
#define CH_HELLO_CERT_PATH_MAX ((4 + 2 + 5 * 2) + (4 + 1 + 2))
#else
#define CH_HELLO_SERVER_NAME_MAX 0
#define CH_HELLO_CERT_PATH_MAX 0
#endif
#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define CH_HELLO_TRANSPORT_MAX (4 + CH_TRANSPORT_PARAMS_MAX - 6)
#else
#define CH_HELLO_TRANSPORT_MAX 0
#endif
#ifdef CH_KEX_TWO_GROUPS
#define CH_HELLO_FIRST_SHARE_MAX CH_HYBRID_CLIENT_SHARE
#define CH_HELLO_MORE_GROUPS_MAX (2 + 2)
#define CH_HELLO_SECOND_SHARE_MAX (2 + 2 + 32)
#else
#define CH_HELLO_FIRST_SHARE_MAX CH_KEX_CLIENT_SHARE
#define CH_HELLO_MORE_GROUPS_MAX 0
#define CH_HELLO_SECOND_SHARE_MAX 0
#endif
#ifdef CH_CLIENT_AES_SUITES
#define CH_HELLO_AES_SUITES_MAX 4
#define CH_HELLO_SHA384_BINDER_MAX (SHA384_LEN - SHA256_LEN)
#elif defined(CH_PROFILE_CNSA2)
// One suite, as the fixed sum counts, and a SHA-384 binder on every PSK.
#define CH_HELLO_AES_SUITES_MAX 0
#define CH_HELLO_SHA384_BINDER_MAX (SHA384_LEN - SHA256_LEN)
#else
#define CH_HELLO_AES_SUITES_MAX 0
#define CH_HELLO_SHA384_BINDER_MAX 0
#endif
#define CH_HELLO_MAX                                                                               \
    (137 + CH_HELLO_SERVER_NAME_MAX + CH_HELLO_ALPN_MAX + CH_HELLO_TRANSPORT_MAX +                 \
     CH_HELLO_CERT_PATH_MAX + CH_HELLO_MORE_GROUPS_MAX + CH_HELLO_SECOND_SHARE_MAX +               \
     CH_HELLO_AES_SUITES_MAX + CH_HELLO_SHA384_BINDER_MAX + CH_TICKET_ID_MAX + HSP_COOKIE_MAX +    \
     CH_HELLO_FIRST_SHARE_MAX)

// Pinned mode verifies exactly one signature algorithm per build: RSA-PSS
// by default (what stock cert-based endpoints hold), ECDSA P-256 with
// -DCH_PIN_ECDSA, and ML-DSA-87 with -DCH_PIN_MLDSA. The unselected verify
// modules stay out of the packaged library object (see TRUST in the Makefile).
#ifdef CH_PIN_ECDSA
#define CH_PIN_SIGALG SIGALG_ECDSA_P256_SHA256
#elif defined(CH_PIN_MLDSA)
#define CH_PIN_SIGALG SIGALG_MLDSA87
#else
#define CH_PIN_SIGALG SIGALG_RSA_PSS_RSAE_SHA256
#endif

// Alert descriptions (RFC 9846 §6).
#define ALERT_CLOSE_NOTIFY 0
#define ALERT_USER_CANCELED 90
#define ALERT_UNEXPECTED_MESSAGE 10
#define ALERT_BAD_RECORD_MAC 20
#define ALERT_RECORD_OVERFLOW 22
#define ALERT_HANDSHAKE_FAILURE 40
#define ALERT_BAD_CERTIFICATE 42
#define ALERT_UNSUPPORTED_CERTIFICATE 43
#define ALERT_CERTIFICATE_REVOKED 44
#define ALERT_CERTIFICATE_EXPIRED 45
#define ALERT_CERTIFICATE_UNKNOWN 46
#define ALERT_ILLEGAL_PARAMETER 47
#define ALERT_UNKNOWN_CA 48
#define ALERT_DECODE_ERROR 50
#define ALERT_DECRYPT_ERROR 51
// protocol_version, RFC 9846 §6 (rfc9846.txt:3972-3973). A ROLE=server
// build writes it for a ClientHello whose supported_versions does not
// list 0x0304 and for one that carries no supported_versions at all
// (srv_parser.c). A client never sends it: the one version it offers is
// the one it checks the ServerHello for, so a mismatch there is
// illegal_parameter.
#define ALERT_PROTOCOL_VERSION 70
#define ALERT_INTERNAL_ERROR 80
// missing_extension, RFC 9846 §6 (rfc9846.txt:3816). A TRANSPORT=quic-nonblocking
// build writes it for an EncryptedExtensions that carries no
// quic_transport_parameters, which RFC 9001 §8.2 makes an error of type
// 0x016d (rfc9001.txt:1930-1936). §4.8's 0x0100 conversion reaches that
// code from this description and no other.
#define ALERT_MISSING_EXTENSION 109
#define ALERT_UNSUPPORTED_EXTENSION 110
// unrecognized_name, RFC 9846 §6 (rfc9846.txt:3995-3997). A server role
// writes it for a ClientHello whose HostName is longer than
// CH_HOSTNAME_MAX, a name no DNS server has: RFC 6066 §3 lets a server
// end the handshake with it there (rfc6066.txt:317-320).
#define ALERT_UNRECOGNIZED_NAME 112
// RFC 9846 §6.2: a server that requires a client certificate got none.
#define ALERT_CERTIFICATE_REQUIRED 116
// no_application_protocol, RFC 9846 §6 (rfc9846.txt:3823). A
// TRANSPORT=quic-nonblocking build writes it whenever ALPN negotiation fails, which
// RFC 9001 §8.1 makes error 0x0178 for a client (rfc9001.txt:1896-1902)
// and which §4.8's conversion reaches from this description and no
// other. A TRANSPORT=tcp-blocking build keeps illegal_parameter there.
//
// Both descriptions are declared in every build, as the descriptions
// above are, so proof/eeparse_harness.c reads one alert list on both
// transports.
#define ALERT_NO_APPLICATION_PROTOCOL 120

// The binders list is the hello's tail: u16 list length, u8 binder
// length, and one binder as long as the PSK's hash, 35 bytes for a
// SHA-256 PSK and 51 for a SHA-384 one.
#define CH_BINDERS_TAIL(hash_len) (3 + (hash_len))

// The hash the PSK cfg presents runs under, which names its binder's
// length and the early secret's hash. A ticket's PSK is as long as the
// hash of the suite whose session issued it (rfc9846.txt:3298-3301), so a
// CH_CLIENT_AES_SUITES build, which can hold a ticket from a
// TLS_AES_256_GCM_SHA384 session, reads the hash off that length. Every
// other build presents SHA-256 PSKs alone. The length is public: the
// caller chose it and the binder's length shows it on the wire.
static inline size_t hs_psk_hash_len(const ch_cfg *cfg) {
#ifdef CH_PROFILE_CNSA2
    // The profile's one suite hashes with SHA-384, so its external PSK and
    // its tickets both run there (docs/decisions.md 151).
    (void)cfg;
    return SHA384_LEN;
#elif defined(CH_CLIENT_AES_SUITES)
    if (cfg->ticket != NULL && cfg->psk_len == SHA384_LEN) {
        return SHA384_LEN;
    }
#else
    (void)cfg;
#endif
    return SHA256_LEN;
}

#ifdef CH_CLIENT_AES_SUITES
// The cipher suites cfg's ClientHello offers, in its order, with their
// number in *count: cfg->cipher_suites when the caller named a list, and
// suite_session_default (suite.h) when it named none, which is
// suite_default_order unless a host object's caller did not set
// CH_CPU_CONSTANT_TIME_AES. ch_connect, ch_tcp_init and ch_quic_init
// hold a list to 1 to SUITE_HELD_COUNT suites this build holds, none
// repeated and, in that host session, none AES-GCM (webpki_cfg.h). The
// hello writes these and the handshake takes no other suite back (RFC
// 9846 §4.2.3, rfc9846.txt:1373-1376). Public: the hello lists them in
// the clear.
static inline const uint16_t *hs_offered_suites(const ch_cfg *cfg, size_t *count) {
    if (cfg->cipher_suites != NULL) {
        *count = cfg->cipher_suite_count;
        return cfg->cipher_suites;
    }
    return suite_session_default(cfg, count);
}
#endif

#ifdef CH_SUITE_AES_GCM
// Whether the ClientHello cfg builds listed suite: one hs_offered_suites
// names in a CH_CLIENT_AES_SUITES build, TLS_AES_256_GCM_SHA384 under
// PROFILE=cnsa2, and ChaCha20 in every other.
// RFC 9846 makes a ServerHello or a HelloRetryRequest that names another
// suite an illegal_parameter abort (rfc9846.txt:1373-1376, 1484-1485). A
// predicate over public values.
static inline int hs_suite_offered(const ch_cfg *cfg, uint16_t suite) {
#ifdef CH_CLIENT_AES_SUITES
    size_t count = 0;
    const uint16_t *offered = hs_offered_suites(cfg, &count);
    for (size_t i = 0; i < count; i++) {
        if (offered[i] == suite) {
            return 1;
        }
    }
    return 0;
#elif defined(CH_PROFILE_CNSA2)
    (void)cfg;
    return suite == SUITE_AES_256_GCM_SHA384;
#else
    (void)cfg;
    return suite == SUITE_CHACHA20_POLY1305_SHA256;
#endif
}
#endif

// Builds a complete ClientHello handshake message (header included). In
// PSK mode (cfg->psk set) the pre_shared_key extension comes last with a
// zeroed binder as long as the PSK's hash, hs_psk_hash_len: the binder
// occupies the final hash_len bytes and the binder transcript covers the
// first (length - CH_BINDERS_TAIL(hash_len)) bytes. A raw or
// ca build offers signature_algorithms in pinned-key mode alone, so its
// PSK hello offers no certificate path and a pinned-key hello has no
// binder. record_size_limit is the limit we advertise; cookie echoes an
// HRR cookie (NULL first flight). Returns the total length, or 0 if cap
// is short.
// A TRUST=webpki build puts server_name first in the extension list,
// carrying cfg->hostname, whose length the caller holds to
// CH_HOSTNAME_MAX (ch_connect checks it with webpki_hostname_ok). It
// writes the ALPN extension next when cfg->alpn_count is not 0, listing
// cfg->alpn_protocols in the caller's order (RFC 7301 §3.1). It writes
// signature_algorithms, listing the five schemes above, and then the
// server_certificate_type offer webpki_cert_types_offered makes, in
// every hello, so a PSK hello carries both ahead of pre_shared_key.
// The hybrid share carries the ML-KEM encapsulation key ahead of the
// x25519 public value, so a CH_KEX_HYBRID builder takes both. A
// PROFILE=cnsa2 builder takes both too and writes the ML-KEM-1024 key
// alone, and pub is then unused. A
// CH_KEX_TWO_GROUPS build lists CH_GROUP_X25519MLKEM768, CH_GROUP_X25519
// and CH_GROUP_SECP256R1 in supported_groups and sends a key share for the
// first two in that order, the x25519 one over the same pub the hybrid
// share carries. With p256_pub set it sends one share instead, the
// secp256r1 one over the P256_POINT_LEN bytes at p256_pub: the retry
// hello a HelloRetryRequest naming secp256r1 asks for, which reads
// neither ek nor pub. p256_pub is NULL in every other hello. With
// cfg->require_pq set it lists and shares the hybrid alone. A
// CH_CLIENT_AES_SUITES build lists the cipher suites hs_offered_suites
// names, in that order, and every other build lists ChaCha20 alone.
size_t hs_build_client_hello(uint8_t *out, size_t cap, const ch_cfg *cfg,
#ifdef CH_KEX_MLKEM
                             const uint8_t ek[MLKEM_EK_LEN],
#endif
#ifdef CH_KEX_TWO_GROUPS
                             const uint8_t *p256_pub,
#endif
                             const uint8_t pub[32], const uint8_t random32[32],
                             uint16_t record_size_limit, const uint8_t *cookie, size_t cookie_len);

#endif
