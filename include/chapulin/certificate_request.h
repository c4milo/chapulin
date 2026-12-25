// What a program needs to ask an authority for a P-256 certificate
// (docs/decisions.md 363): a new key pair, the PEM file of its private key,
// and a certificate request, PKCS #10's CertificationRequest (RFC 2986). An
// ACME client sends the request to finish an order (RFC 8555 section 7.4).
// A host TRUST=webpki object built with CERTIFICATE_REQUEST=on, which
// defines CH_CERTIFICATE_REQUEST, exports the calls below.
//
// ch_p256_key_from_pem (pem_files.h) reads the file ch_p256_key_to_pem
// writes, and holds the key to the certificate the authority sends back.
//
// No call keeps state, allocates, draws randomness or keeps a pointer once
// it returns. The caller draws each random byte. No session calls one.
//
// One image may link one object of each transport, so each call carries
// the object's transport in its symbol name, as ch_srv_check does
// (docs/decisions.md 61).
#ifndef CH_CERTIFICATE_REQUEST_H
#define CH_CERTIFICATE_REQUEST_H

#include <stddef.h>
#include <stdint.h>

#include "cpu_cfg.h"
#include "result.h"

#if defined(CH_CERTIFICATE_REQUEST) && !defined(CH_CPU_RUNTIME)
#error                                                                                             \
    "CH_CERTIFICATE_REQUEST needs a host object: no device object has a measured budget for these calls"
#endif
#if defined(CH_CERTIFICATE_REQUEST) && !defined(CH_TRUST_WEBPKI)
#error "CH_CERTIFICATE_REQUEST needs TRUST=webpki, whose object packages the P-256 signer"
#endif

// The random bytes a key pair takes: four candidates of 32 bytes. A
// candidate is out of range with a chance below 2^-32, so all four are
// with one below 2^-128.
#define CH_P256_KEY_RANDOM_LEN 128

// The PEM file of a P-256 private key, in bytes, with no terminating zero.
// Every key's file has this length.
#define CH_P256_KEY_PEM_LEN 241

// The random bytes a request's signature takes.
#define CH_CERTIFICATE_REQUEST_NOISE_LEN 32

// The most names one request holds, and the longest name (RFC 1035
// section 2.3.4 as text). Let's Encrypt takes 100 names in one request.
#define CH_CERTIFICATE_REQUEST_NAMES_MAX 100
#define CH_DNS_NAME_LEN_MAX 253

// The room that holds the request of name_count names, names_len bytes
// together.
#define CH_CERTIFICATE_REQUEST_ROOM(names_len, name_count)                                         \
    ((size_t)256 + (names_len) + (size_t)4 * (name_count))

// One DNS name as text: "example.com", or "*.example.com" for a wildcard.
typedef struct {
    const uint8_t *name;
    size_t len;
} ch_dns_name;

#ifdef CH_CERTIFICATE_REQUEST

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_p256_key_generate ch_p256_key_generate_quic_nonblocking
#define ch_p256_key_to_pem ch_p256_key_to_pem_quic_nonblocking
#define ch_certificate_request_write ch_certificate_request_write_quic_nonblocking
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define ch_p256_key_generate ch_p256_key_generate_tcp_nonblocking
#define ch_p256_key_to_pem ch_p256_key_to_pem_tcp_nonblocking
#define ch_certificate_request_write ch_certificate_request_write_tcp_nonblocking
#else
#define ch_p256_key_generate ch_p256_key_generate_tcp_blocking
#define ch_p256_key_to_pem ch_p256_key_to_pem_tcp_blocking
#define ch_certificate_request_write ch_certificate_request_write_tcp_blocking
#endif

// In every call cpu describes the CPU, as ch_cfg.cpu does (cpu_cfg.h), and
// picks the path of the arithmetic. A call refuses the values an init call
// refuses. No output of a call overlaps an input of it: a call writes its
// output before it has read each input for the last time.

// Makes a P-256 key pair from random, CH_P256_KEY_RANDOM_LEN bytes that
// the caller drew from a strong source for this key alone and wipes after
// the call. Writes the private scalar, 32 big-endian bytes, to priv, and
// the public point X||Y, 64 bytes, to pub: what ch_identity's ecdsa_p256
// slot takes (srv_cfg.h).
//
// Returns CH_OK. Returns CH_EINVAL, with priv and pub zeroed, for a cpu
// value the object refuses, or when no candidate is in range, which a
// source that wrote nothing gives.
int CH_MUST_USE ch_p256_key_generate(uint32_t cpu, const uint8_t random[CH_P256_KEY_RANDOM_LEN],
                                     uint8_t priv[32], uint8_t pub[64]);

// Writes the private key's file to pem: one PRIVATE KEY block (RFC 7468
// section 10) of the PKCS #8 PrivateKeyInfo that holds the scalar and its
// public point (RFC 5915), in lines of 64 characters that each end with a
// line feed. The bytes are the ones `openssl genpkey` writes for the key.
// The file is as secret as the key.
//
// Returns CH_OK. Returns CH_EINVAL, with pem zeroed, for a cpu value the
// object refuses or a priv that is not from 1 to n-1.
int CH_MUST_USE ch_p256_key_to_pem(uint32_t cpu, const uint8_t priv[32],
                                   uint8_t pem[CH_P256_KEY_PEM_LEN]);

// Writes to der the DER of a request for a certificate of priv's public
// key and the name_count names at names, signed with
// ecdsa-with-SHA256 (RFC 5758 section 3.2). The subject is empty, and the
// names are dNSNames of a subjectAltName extension (RFC 5280 section
// 4.2.1.6) in an extensionRequest attribute (RFC 2985 section 5.4.2), where
// an authority reads them. noise is CH_CERTIFICATE_REQUEST_NOISE_LEN bytes
// that the caller drew for this call alone and keeps secret; it hedges the
// signature's nonce (docs/decisions.md 153).
//
// A name holds two labels or more, separated by dots, with no dot at the
// end. A label is 1 to 63 letters, digits and hyphens, with no hyphen at
// either end (RFC 1123 section 2.1), and the last label is not digits
// alone, so no name is an IPv4 address. "*." may come before such a name.
// The call writes a name as it came, and does not look for one that is
// there twice.
//
// Returns CH_OK with *der_len the length. A der_cap of
// CH_CERTIFICATE_REQUEST_ROOM always fits. Returns CH_ECAP when der_cap is
// too small. Returns CH_EINVAL for a cpu value the object refuses, a priv
// that is not from 1 to n-1, a noise of zeros alone, no name, more than
// CH_CERTIFICATE_REQUEST_NAMES_MAX, or a name the rule above refuses, and
// when the signer's check of its own arithmetic finds a fault. On each
// refusal *der_len is 0, and der holds unspecified public bytes.
int CH_MUST_USE ch_certificate_request_write(uint32_t cpu, const uint8_t priv[32],
                                             const uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN],
                                             const ch_dns_name *names, size_t name_count,
                                             uint8_t *der, size_t der_cap, size_t *der_len);

#endif

#endif
