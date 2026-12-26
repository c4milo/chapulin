// The types and the constants of ch_srv_cfg's members (srv_cfg.h): the
// identity an endpoint proves itself with, the length of a pin of a key,
// what a server does about its client's certificate, and the lengths of
// a server's two keys. srv_cfg.h includes this header.
//
// It is a file of its own for one measured reason: srv_cfg.h stood at the
// 500-line cap that CLAUDE.md sets and make lint-size holds.
#ifndef CH_SRV_CFG_TYPES_H
#define CH_SRV_CFG_TYPES_H

// The slots of a client's own certificate that the object holds (cfg.h's
// client_ecdsa_p256, client_rsa_pss and client_mldsa87, docs/decisions.md
// 257). A TRUST=webpki object holds the first two. A raw or ca client
// holds the slot of its TRUST value's algorithm: ECDSA P-256 under
// raw-ecdsa and ca-ecdsa, RSA-PSS under raw-rsa and ca-rsa, and ML-DSA-87
// under raw-mldsa and ca-mldsa, in and outside PROFILE=cnsa2 (decision 295). A
// client of the profile under another TRUST value holds no slot, because
// CNSA 2.0 admits no ECDSA or RSA key. A ROLE=server object holds no client,
// so it holds no slot. CH_CLIENT_PRESENTS marks an object that holds a slot.
//
// Every client init call holds the fields to these rules:
//  - client_ecdsa_p256, client_rsa_pss and client_mldsa87: this client's
//    own certificate, for a server that sends a CertificateRequest (RFC
//    9846 §4.4.2). Each is a ch_identity below, a chain and its key as a
//    server holds its own, under srv_cfg.h's rules for the slot of the same
//    scheme: 1 to 255 certificates, each non-empty, the leaf first, and the
//    key lengths of the scheme. In a device object an RSA key is
//    rsa_key.h's ch_rsa_priv, which holds no CRT integers. An ML-DSA-87
//    key is the 4,896-byte secret key and the 2,592-byte public key that
//    ch_mldsa_key_from_pem writes (pem_files.h). A slot whose chain_count
//    is 0 and whose pointers are NULL is not provisioned. The client
//    presents the slot whose scheme the request lists, ECDSA P-256 first,
//    and an empty Certificate where the request lists no scheme of a slot
//    it holds (RFC 9846 §4.5.1).
//  - on_record_out, in a tcp-nonblocking object, and on_crypto_out, in a
//    QUIC object: where a client that presents a chain writes its last
//    flight, which may not fit the session's buffer. A tcp-nonblocking
//    client hands one sealed record a call, as a server does through
//    ch_srv_cfg.on_record_out, and a QUIC client its CRYPTO bytes at the
//    Handshake level, as ch_srv_cfg.on_crypto_out takes a server's. The
//    caller sends them in the order they come, before the bytes the next
//    ch_tcp_out or ch_quic_crypto_out hands out. Each returns 0 for bytes
//    it took and anything else to fail the handshake with CH_EIO and
//    internal_error. Required beside a provisioned slot, and NULL beside
//    none.
#ifdef CH_TRUST_WEBPKI
#define CH_CLIENT_SLOT_ECDSA_P256 1
#define CH_CLIENT_SLOT_RSA_PSS 1
#elif !defined(CH_ROLE_SERVER) || defined(CH_ROLE_BOTH)
#ifdef CH_PIN_MLDSA
#define CH_CLIENT_SLOT_MLDSA87 1
#elif defined(CH_PROFILE_CNSA2)
// The profile's client under an RSA or ECDSA TRUST value authenticates by
// its external PSK alone, so it holds no slot.
#elif defined(CH_PIN_ECDSA)
#define CH_CLIENT_SLOT_ECDSA_P256 1
#else
#define CH_CLIENT_SLOT_RSA_PSS 1
#endif
#endif
#if defined(CH_CLIENT_SLOT_ECDSA_P256) || defined(CH_CLIENT_SLOT_RSA_PSS) ||                       \
    defined(CH_CLIENT_SLOT_MLDSA87)
#define CH_CLIENT_PRESENTS 1
#endif

#if defined(CH_ROLE_SERVER) || defined(CH_TRUST_WEBPKI) || defined(CH_CLIENT_PRESENTS)

#include <stddef.h>
#include <stdint.h>

// The RSA private key an rsa_pss slot points at, and CH_RSA_MODULUS_MAX,
// which bounds its modulus (ch_identity below).
#include "rsa_key.h"

// The length of one SPKI pin, the SHA-256 of a DER SubjectPublicKeyInfo
// (RFC 7858 §4.2). A TRUST=webpki client pins its server's keys with such
// values (ch_cfg.spki_pins, webpki_cfg.h), a server pins its clients' keys
// with them (ch_srv_cfg.client_pins, srv_cfg.h), and ch_client_auth reports
// one (session_report.h). So one tool makes each kind of pin.
#define CH_SPKI_PIN_LEN 32

// A server proves itself with the identities below, and a client proves
// itself with the same type when a server asks it for a certificate
// (ch_cfg.client_ecdsa_p256 and client_rsa_pss, cfg.h, docs/decisions.md
// 257). So the two types are declared for both.

// One certificate, as the DER bytes the caller holds in flash. A session writes
// them out unread: no session of a ROLE=server object reads a certificate. A
// malformed one is the client's to report (docs/server.md, "What the mode does
// not check, and why that is safe"). ch_chain_from_pem reads each certificate's
// outer fields, and ch_p256_key_from_pem reads the end-entity certificate's
// key. Each does so once, while the firmware provisions, and no session calls
// either (pem_files.h).
typedef struct {
    const uint8_t *der;
    size_t len;
} ch_cert;

// One signing identity: a certificate chain and the key pair that proves it. A
// server provisions one per signature scheme it offers, and RFC 9846 §9.1 names
// two for CertificateVerify — ecdsa_secp256r1_sha256 and rsa_pss_rsae_sha256
// (rfc9846.txt:4545-4547) — so a deployment that provisions one makes this
// server decline the other, and a client that offers only the declined scheme
// gets handshake_failure.
//
// The chain lists the end-entity certificate first (RFC 9846 §4.5.1,
// rfc9846.txt:2850-2851) and is never empty (rfc9846.txt:2876). A slot
// whose chain_count is 0 is not provisioned, the server never selects
// the scheme it signs, and ch_srv_check refuses a configuration with no
// identity at all.
//
// priv points at the private key and pub at the matching public key.
// Each signing module states the type it reads, and priv is void
// because the two types differ; priv_len is sizeof that type, which is
// what srv_auth.c tests before it hands the pointer on.
//
// ecdsa_p256: priv points at 32 big-endian bytes, the private scalar
// p256_sign reads, and pub at the 64-byte uncompressed point X||Y that
// p256_ecdsa_verify reads (p256.h). So priv_len is 32 and pub_len is 64.
//
// rsa_pss: priv points at one ch_rsa_priv (rsa_key.h), which holds the
// modulus, the private exponent and their length, and in a host object
// the five integers of the Chinese remainder theorem after them, so
// priv_len is sizeof(ch_rsa_priv). pub points at the modulus alone,
// big-endian, and pub_len is its length, the n_len rsa_pss_verify
// admits: 256 to CH_RSA_MODULUS_MAX and a multiple of 8. An RSA-PSS
// signature is exactly pub_len bytes, which is the length
// srv_sign_certificate_verify tests the caller's buffer against.
//
// These calls read the bytes behind the two pointers and no other line
// does: p256_sign_hedged and rsa_pss_sign read priv, and so do their key
// tests, p256_sign_key_ok and rsa_pss_sign_key_ok, when a server checks
// its configuration. In a host object p256_sign_hedged_cpu signs in
// p256_sign_hedged's place, and rsa_sign64_pss and rsa_sign64_key_ok
// read priv in place of the RSA calls for a session that states its
// multiply (rsa_sign64.h). ch_srv_check's boot-time self-test reads pub
// through the matching verifier. srv_auth.c reads the two lengths and
// passes the pointers on. A slot whose lengths, key or chain the flight
// could not use makes every server init call return CH_EINVAL (srv.h).
typedef struct {
    const ch_cert *chain;
    uint8_t chain_count;
    const void *priv;
    size_t priv_len;
    const uint8_t *pub;
    size_t pub_len;
} ch_identity;

#endif

#ifdef CH_ROLE_SERVER

// What a server does about its client's certificate (ch_srv_cfg.client_auth,
// docs/decisions.md 257). CH_CLIENT_AUTH_NONE sends no CertificateRequest.
// The other two send one in each handshake that no ticket resumes.
// CH_CLIENT_AUTH_OPTIONAL then takes a client that answers with no
// certificate, and CH_CLIENT_AUTH_REQUIRED ends that handshake with
// certificate_required (RFC 9846 §6.2). Either refuses a client whose
// chain or CertificateVerify does not verify.
#define CH_CLIENT_AUTH_NONE 0
#define CH_CLIENT_AUTH_OPTIONAL 1
#define CH_CLIENT_AUTH_REQUIRED 2

#ifndef CH_PROFILE_CNSA2
// The algorithm of the key of the clients' CA (ch_srv_cfg.client_ca_key):
// ECDSA P-256 or RSA-PSS, or ML-DSA-87 in a host server (docs/decisions.md
// 297). It is the algorithm of each certificate of a client's chain and of
// the client's own key (docs/ca.md). CH_CLIENT_CA_NONE, which is 0, goes
// beside no CA key. A PROFILE=cnsa2 server's CA key is ML-DSA-87 alone.
#define CH_CLIENT_CA_NONE 0
#define CH_CLIENT_CA_ECDSA_P256 1
#define CH_CLIENT_CA_RSA_PSS 2
#ifdef CH_SIGN_MLDSA
#define CH_CLIENT_CA_MLDSA87 3
#endif
#endif

#ifdef CH_TRUST_WEBPKI
// Which certificates of a client's path a server checks against its CRLs
// (ch_srv_cfg.client_crl_scope, docs/decisions.md 262): the leaf alone, or
// each certificate below the anchor. CH_CRL_SCOPE_NONE, which is 0, keeps
// a server that checks none.
#define CH_CRL_SCOPE_NONE 0
#define CH_CRL_SCOPE_LEAF 1
#define CH_CRL_SCOPE_CHAIN 2

// One certificate revocation list, the DER CertificateList of RFC 5280
// §5.1 as the program read it: len bytes at der. ch_crls_from_pem decodes
// the X509 CRL blocks of a PEM file into an array of them (pem_files.h).
typedef struct {
    const uint8_t *der;
    size_t len;
} ch_crl;
#endif

// The lengths of the two keys ch_srv_cfg points at, cookie_key and
// ticket_key. They are defined here, in the header the caller includes,
// because the caller sizes its key storage by them. srv_cookie.h and
// srv_ticket.h check each against the primitive that takes the key.
#define CH_SRV_COOKIE_KEY_LEN 32
#define CH_SRV_TICKET_KEY_LEN 32

#endif // CH_ROLE_SERVER

#if defined(CH_ROLE_SERVER) || defined(CH_X509_CLIENT_TEST)
#include <stddef.h>
#include <stdint.h>

// The longest key of a client's leaf: an ML-DSA-87 public key in a server
// that signs ML-DSA-87, or else an RSA modulus of 3,072 bits. x509_client.h
// holds the longest key its readers write to this value.
#if defined(CH_SIGN_MLDSA) || (defined(CH_X509_CLIENT_TEST) && defined(CH_PROFILE_CNSA2))
#define CH_CLIENT_KEY_MAX 2592
#else
#define CH_CLIENT_KEY_MAX 384
#endif

// The buffer where a server keeps the key of its client's leaf, from the
// client's Certificate to its CertificateVerify (ch_srv_cfg.client_leaf,
// docs/decisions.md 324). The device arm writes it, and it holds a public
// key alone. The fields belong to x509_client.h, which names this type
// x509_client_leaf_info. A caller sizes its storage by the type and
// writes no field.
typedef struct {
    uint8_t key[CH_CLIENT_KEY_MAX];
    size_t key_len;
    uint8_t ca_slot;
    uint32_t epoch;
    uint8_t epoch_ok;
    uint8_t algorithm;
} ch_client_leaf;
#endif
#endif
