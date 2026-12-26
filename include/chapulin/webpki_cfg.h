// The caller-facing declarations of a TRUST=webpki build, and the rules
// of the ch_cfg fields only that build has. cfg.h includes this header
// under CH_TRUST_WEBPKI alone, so a raw or ca build declares none of it
// and keeps the ch_cfg and ch_tls layout it had before the mode. A raw
// or ca build that sets one of these fields fails to compile, which is
// stricter than a CH_EINVAL from ch_connect.
//
// The fields, at the end of ch_cfg (docs/webpki.md):
//  - anchors: anchor_count entries, 1 or more, each with a non-empty name
//    and spki, and flags that hold no bit but CH_ANCHOR_RFC5280. The
//    server's chain must verify up to one of them. No cap bounds the
//    count: the caller's array holds it, and the walk tries every anchor
//    whose Name is the issuer's (docs/decisions.md 131).
//  - hostname: hostname_len bytes of an ASCII hostname that
//    webpki_hostname_ok (webpki.h) accepts: 1 to 253 bytes of
//    [A-Za-z0-9.-], no NUL, no empty label and no IP literal. A caller
//    with an internationalized name converts each U-label to its A-label
//    first. A dNSName in the leaf's subjectAltName must match it, and the
//    client sends it as the ClientHello's server_name.
//  - now_seconds and clock_io, in cfg.h: the caller's clock, a function
//    that answers seconds since 1970-01-01T00:00:00Z. The init call calls
//    it once, and every certificate the walk reads must be valid at that
//    answer, compared exactly with no skew tolerance. NULL is no clock.
//  - ticket: a presented ticket's ch_ticket.binding must match this
//    configuration (webpki_ticket.h), and the configuration sets no
//    external PSK beside it.
//  - spki_pins: spki_pin_count SPKI pins, 0 to CH_SPKI_PIN_MAX, of
//    SHA256_LEN bytes each, back to back: each the SHA-256 of a DER
//    SubjectPublicKeyInfo (RFC 7858 §4.2). With pins set, the client
//    offers RFC 7250 raw public keys and X.509 after them, and a server
//    key is accepted only when a pin names it (webpki_pin.h). Pins
//    without anchors are a whole configuration: the server then proves
//    it holds a pinned key, sent raw or as the key of a leaf certificate.
//    The client then checks no date, so it needs no clock, and it takes a
//    hostname only as the server_name to send. Such a pin names a leaf
//    key, so it breaks when the operator rotates that key; RFC 7858 §4.2
//    asks for a backup pin.
//    A Certificate message may hold any number of entries, with anchors
//    or with pins alone (docs/decisions.md 367). An entry holds up to 3072
//    bytes with anchors. With pins alone it holds up to 16375, the most
//    that fits in the 16 KiB body a handshake message may take
//    (docs/decisions.md 65). CH_MIN_RXBUF holds four entries of 3072
//    bytes, and a larger message ends the connection with CH_ECAP. A
//    caller whose server sends one sizes buf_len to hold all of it.
//  - peer_chain: peer_chain_cap bytes of the caller's, where the session
//    copies the certificates of the path it verified, for
//    ch_peer_certificate (session_report.h, docs/decisions.md 259). NULL
//    with a cap of 0 copies nothing. A buffer is at least buf_len bytes, so
//    the certificates of any Certificate message the session takes fit
//    it. The caller owns the buffer and keeps it while it reads a
//    certificate there.
//  - cipher_suites: cipher_suite_count code points, under SUITE=aesgcm
//    alone: the suites the ClientHello offers, in the caller's order of
//    preference. NULL with a count of 0 offers suite.h's
//    suite_default_order. A list holds 1 to SUITE_HELD_COUNT suites, each
//    one of the three that build holds and none repeating another, and it
//    may leave a suite out. A count without a list, or a list without a
//    count, is a field missing. The client takes back only a suite it
//    offered (docs/decisions.md 80).
//
// ch_connect returns CH_EINVAL before it sends a byte when any of those
// rules fails, when a configuration with anchors has no clock or its
// clock answers 0, and for any other PSK, a pin slot (server_pubkey) or
// an epoch callback.
// ch_tcp_init and ch_quic_init apply the same rules, so each field
// means the same thing on every transport (docs/decisions.md 64).
#ifndef CH_WEBPKI_CFG_H
#define CH_WEBPKI_CFG_H

#include <stddef.h>
#include <stdint.h>

// A trust anchor: a root's subject Name and its public key, each the
// whole DER TLV the root certificate carries — the Name SEQUENCE and the
// SubjectPublicKeyInfo SEQUENCE, header included. The caller embeds the
// roots it trusts; the array is the whole trust boundary, and any anchor
// may certify any name (docs/webpki.md, "Trust anchors").
//
// certificate is the root's whole DER certificate, or NULL with a
// length of 0. An anchor without one is its Name and its key alone, and
// the walk reads nothing else of the root, not even its dates. An
// anchor with one ends a path only when that certificate passes the
// checks the walk makes of an issuer: its dates, its profile, its
// pathLenConstraint and its chain's purpose. Its subject and its
// SubjectPublicKeyInfo must equal name and spki byte for byte, or the
// anchor refuses the path with unknown_ca. The walk never verifies the
// root's signature on itself, so it does not judge the serial number,
// either signature algorithm field or the signature. It reads the dates
// as GeneralizedTime of any year or as UTCTime.
//
// Every anchor whose name matches the issuer and whose key verifies the
// issuer's signature is tried, in array order. The first one that admits
// the path ends it. When none admits it, the walk ends with the first
// refusal and its alert (docs/decisions.md 263). ch_anchors_from_pem
// fills certificate.
//
// flags is 0 or CH_ANCHOR_RFC5280. Any other bit fails init with
// CH_EINVAL. 0 holds each chain the anchor ends to the web profile of
// docs/webpki.md. CH_ANCHOR_RFC5280 holds it to RFC 5280's rules for a
// chain of a private CA (docs/decisions.md 296):
//  - An issuer, and the anchor's own certificate, carries a
//    basicConstraints that asserts cA, critical or not. Its keyUsage is
//    optional, and one that is present asserts keyCertSign.
//  - The leaf is version 3. Its keyUsage, extendedKeyUsage and
//    subjectAltName are each optional. A keyUsage that is present asserts
//    digitalSignature, an extendedKeyUsage lists id-kp-serverAuth, and a
//    basicConstraints does not assert cA.
//  - A leaf with a subjectAltName matches the hostname by its dNSName
//    entries alone. A leaf with none matches it by the one commonName of
//    its subject (webpki_match_common_name, webpki_name.h).
// The walk reads the chain before it knows which anchor ends it. With no
// anchor flagged it holds every certificate to the web profile as it
// reads it. With one flagged it reads under the rules above, and an
// anchor without the flag then refuses a path that the web profile
// refuses, with unsupported_certificate. A server's client_anchors take
// no flag (srv_cfg.h).
typedef struct {
    const uint8_t *name;
    size_t name_len;
    const uint8_t *spki;
    size_t spki_len;
    const uint8_t *certificate;
    size_t certificate_len;
    uint32_t flags;
} ch_trust_anchor;

// The one bit of ch_trust_anchor.flags.
#define CH_ANCHOR_RFC5280 0x1U

// SPKI pins one configuration may carry. RFC 7858 §4.2 asks for a
// primary pin and a backup pin, and a rotation holds the old primary for
// a while beside both, so four leaves space for one more.
#define CH_SPKI_PIN_MAX 4

// The length of one SPKI pin is CH_SPKI_PIN_LEN, which srv_cfg_types.h defines for a server's
// pins of its clients' keys too. webpki_pin.c holds it to SHA256_LEN.

// The CertificateType values of RFC 9846 §4.5.1 (RFC 7250 §3). The client
// offers them in the server_certificate_type extension, and
// ch_server_cert_type reports the one the server's
// EncryptedExtensions selected, or CH_CERT_TYPE_X509 when it sent none.
#define CH_CERT_TYPE_X509 0
#define CH_CERT_TYPE_RAW_PUBLIC_KEY 2

// The SignatureScheme values of RFC 9846 §4.3.3 that a TRUST=webpki session verifies in a
// CertificateVerify, one for each key family it admits. ch_peer_scheme reports the one the
// peer signed with (docs/decisions.md 282).
#define CH_SCHEME_ECDSA_SECP256R1_SHA256 0x0403
#define CH_SCHEME_ECDSA_SECP384R1_SHA384 0x0503
#define CH_SCHEME_RSA_PSS_RSAE_SHA256 0x0804

#endif
