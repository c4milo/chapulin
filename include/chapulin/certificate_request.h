// What a program needs to ask an authority for a P-256 certificate
// (docs/decisions.md 363): a new key pair, the PEM file of its private key,
// and a certificate request, PKCS #10's CertificationRequest (RFC 2986). An
// ACME client sends the request to finish an order (RFC 8555 section 7.4).
// And what a program needs to be a private authority itself
// (docs/decisions.md 364 and 369): the authority's own certificates, and
// the certificate that answers a request.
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

// The buffer that holds the request of name_count names, names_len bytes
// together.
#define CH_CERTIFICATE_REQUEST_LEN_MAX(names_len, name_count)                                      \
    ((size_t)256 + (names_len) + (size_t)4 * (name_count))

// The bytes of a certificate's serial number, which the caller draws.
#define CH_CERTIFICATE_SERIAL_LEN 16

// The longest authority certificate, in bytes: what a TRUST=webpki session
// takes from a peer's chain.
#define CH_CERTIFICATE_AUTHORITY_LEN_MAX 3072

// The longest certificate for a name of name_len bytes, in bytes, under
// an authority certificate of authority_len bytes.
#define CH_CERTIFICATE_LEN_MAX(authority_len, name_len) ((size_t)384 + (authority_len) + (name_len))

// The longest name of a CA, in bytes (RFC 5280 appendix A.1,
// ub-common-name).
#define CH_CA_NAME_LEN_MAX 64

// The longest certificate that ch_ca_certificate_sign writes under an
// authority certificate of authority_len bytes, in bytes. For a root
// authority_len is 0.
#define CH_CA_CERTIFICATE_LEN_MAX(authority_len) ((size_t)512 + (authority_len))

// What a certificate authenticates, which its extendedKeyUsage names (RFC
// 5280 section 4.2.1.12): a TLS server, or a TLS client that presents the
// certificate to a server.
#define CH_CERTIFICATE_PURPOSE_SERVER 0
#define CH_CERTIFICATE_PURPOSE_CLIENT 1

// One DNS name as text: "example.com", or "*.example.com" for a wildcard.
typedef struct {
    const uint8_t *name;
    size_t len;
} ch_dns_name;

// What ch_certificate_sign takes. Every byte is public but authority_priv
// and noise.
typedef struct {
    // The DER of the request, whose public key the certificate certifies.
    const uint8_t *request;
    size_t request_len;
    // The DER of the authority's own certificate, and its private key.
    const uint8_t *authority;
    size_t authority_len;
    const uint8_t *authority_priv; // 32 bytes
    // CH_CERTIFICATE_REQUEST_NOISE_LEN bytes that the caller drew for this
    // call alone and keeps secret.
    const uint8_t *noise;
    // CH_CERTIFICATE_SERIAL_LEN bytes that the caller drew for this call
    // alone.
    const uint8_t *serial;
    // The one name of the certificate.
    ch_dns_name name;
    // The first and the last second of its validity, since
    // 1970-01-01T00:00:00Z.
    uint64_t not_before;
    uint64_t not_after;
    // CH_CERTIFICATE_PURPOSE_SERVER, which is 0, or
    // CH_CERTIFICATE_PURPOSE_CLIENT.
    uint8_t purpose;
} ch_certificate_order;

// What ch_ca_certificate_sign takes. Every byte is public but authority_priv
// and noise. A root has no request and no authority, and an intermediate
// has both.
typedef struct {
    // The DER of the request, whose public key the intermediate certifies.
    // NULL for a root, which certifies the public key of authority_priv.
    const uint8_t *request;
    size_t request_len;
    // The DER of the root's certificate. NULL for a root.
    const uint8_t *authority;
    size_t authority_len;
    // The private key of the root, 32 bytes.
    const uint8_t *authority_priv;
    // CH_CERTIFICATE_REQUEST_NOISE_LEN bytes that the caller drew for this
    // call alone and keeps secret.
    const uint8_t *noise;
    // CH_CERTIFICATE_SERIAL_LEN bytes that the caller drew for this call
    // alone.
    const uint8_t *serial;
    // The name of this CA, 1 to CH_CA_NAME_LEN_MAX printable characters of
    // ASCII.
    const uint8_t *common_name;
    size_t common_name_len;
    // The first and the last second of its validity, since
    // 1970-01-01T00:00:00Z.
    uint64_t not_before;
    uint64_t not_after;
} ch_ca_certificate_order;

#ifdef CH_CERTIFICATE_REQUEST

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_p256_key_generate ch_p256_key_generate_quic_nonblocking
#define ch_p256_key_to_pem ch_p256_key_to_pem_quic_nonblocking
#define ch_certificate_request_write ch_certificate_request_write_quic_nonblocking
#define ch_certificate_sign ch_certificate_sign_quic_nonblocking
#define ch_ca_certificate_sign ch_ca_certificate_sign_quic_nonblocking
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define ch_p256_key_generate ch_p256_key_generate_tcp_nonblocking
#define ch_p256_key_to_pem ch_p256_key_to_pem_tcp_nonblocking
#define ch_certificate_request_write ch_certificate_request_write_tcp_nonblocking
#define ch_certificate_sign ch_certificate_sign_tcp_nonblocking
#define ch_ca_certificate_sign ch_ca_certificate_sign_tcp_nonblocking
#else
#define ch_p256_key_generate ch_p256_key_generate_tcp_blocking
#define ch_p256_key_to_pem ch_p256_key_to_pem_tcp_blocking
#define ch_certificate_request_write ch_certificate_request_write_tcp_blocking
#define ch_certificate_sign ch_certificate_sign_tcp_blocking
#define ch_ca_certificate_sign ch_ca_certificate_sign_tcp_blocking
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
// CH_CERTIFICATE_REQUEST_LEN_MAX always fits. Returns CH_ECAP when der_cap is
// too small. Returns CH_EINVAL for a cpu value the object refuses, a priv
// that is not from 1 to n-1, a noise of zeros alone, no name, more than
// CH_CERTIFICATE_REQUEST_NAMES_MAX, or a name the rule above refuses, and
// when the signer's check of its own arithmetic finds a fault. On each
// refusal *der_len is 0, and der holds unspecified public bytes.
int CH_MUST_USE ch_certificate_request_write(uint32_t cpu, const uint8_t priv[32],
                                             const uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN],
                                             const ch_dns_name *names, size_t name_count,
                                             uint8_t *der, size_t der_cap, size_t *der_len);

// Writes to der the DER of the certificate that answers order->request,
// signed by the authority with ecdsa-with-SHA256: version 3, the public
// key of the request, and order->name as the one dNSName. The subject is
// empty, so subjectAltName is critical (RFC 5280 section 4.2.1.6).
// keyUsage is digitalSignature, extendedKeyUsage is the one purpose of
// order->purpose, and with no basicConstraints it is no CA's
// certificate. The issuer and the authorityKeyIdentifier come from the
// authority's certificate.
//
// The call takes the public key alone from the request, after it checked
// the request's signature under that key, which shows that the requester
// holds the private key (RFC 2986 section 3). It reads no name and no
// extension there. So the caller decides which requester gets which name,
// and writes that name to order->name.
//
// The serial number is order->serial with its first two bits set to 01: a
// positive INTEGER of 16 bytes for any bytes the caller drew (RFC 5280
// section 4.1.2.2).
//
// Returns CH_OK with *der_len the length. A der_cap of CH_CERTIFICATE_LEN_MAX
// always fits. Returns CH_ECAP when der_cap is too small. Returns CH_EINVAL
// for:
// - a cpu value the object refuses, a NULL order, or a NULL pointer in it;
// - a request that is not one PKCS #10 request in DER for a P-256 key
//   signed under ecdsa-with-SHA256, or whose signature is not the key's;
// - an authority certificate over CH_CERTIFICATE_AUTHORITY_LEN_MAX bytes,
//   or one that a session refuses as the certificate of an anchor for
//   certificates of order->purpose. So it is a CA's, an extendedKeyUsage
//   in it holds that purpose, and it has no nameConstraints and no critical
//   extension that chapulin does not read. It also has a subject and a
//   subjectKeyIdentifier of one byte or more (RFC 5280 sections 4.1.2.6 and
//   4.2.1.2);
// - an authority_priv that is not that certificate's P-256 key;
// - a name that ch_certificate_request_write refuses;
// - a purpose that is neither of the two;
// - a not_after that is not after not_before, is after the end of the
//   authority's certificate, or is after the year 9999;
// - a noise or a serial of zeros alone;
// - a fault that the signer's check of its own arithmetic found.
// On each refusal *der_len is 0, and der holds unspecified public bytes.
//
// The call reads no clock, so it signs under an authority certificate that
// has ended when the dates of the order ended before it too.
int CH_MUST_USE ch_certificate_sign(uint32_t cpu, const ch_certificate_order *order, uint8_t *der,
                                    size_t der_cap, size_t *der_len);

// Writes to der the DER of a CA's certificate, signed with authority_priv
// under ecdsa-with-SHA256: version 3, order->common_name as the one
// attribute of the subject, basicConstraints with cA TRUE, keyUsage
// keyCertSign and a subjectKeyIdentifier, the first 20 bytes of the public
// key's SHA-256 (RFC 7093 section 2, method 1). basicConstraints and keyUsage
// are critical.
// - A root certifies the key of authority_priv and is its own issuer. Its
//   pathLenConstraint is 1, so a path has one intermediate at most. It has
//   no authorityKeyIdentifier (RFC 5280 section 4.2.1.1).
// - An intermediate certifies the key of the request. Its pathLenConstraint
//   is 0, so it signs certificates for servers and clients and no other
//   CA's. The issuer and the authorityKeyIdentifier come from the root's
//   certificate.
// ch_certificate_sign takes either one as its authority. A server or a
// client then sends its own certificate and the intermediate's, in that
// order, and the peer trusts the root.
//
// The request and the serial number are read as ch_certificate_sign reads
// them. So the call reads no name of the request, and the caller decides
// which requester becomes a CA.
//
// Returns CH_OK with *der_len the length. A der_cap of
// CH_CA_CERTIFICATE_LEN_MAX always fits. Returns CH_ECAP when der_cap is too
// small. Returns CH_EINVAL for:
// - a cpu value the object refuses, a NULL order, or a NULL pointer in it,
//   but for a request and an authority that are both NULL;
// - a request or an authority certificate that ch_certificate_sign refuses,
//   for a certificate of either purpose;
// - an authority certificate whose pathLenConstraint is 0, or whose subject
//   is the subject of this certificate, byte for byte;
// - a request for the public key of authority_priv;
// - an authority_priv that is no P-256 key, or is not the key of the
//   authority certificate;
// - a common_name that breaks the rule above;
// - a not_after that is not after not_before, is after the end of the
//   authority's certificate, or is after the year 9999;
// - a noise or a serial of zeros alone;
// - a fault that the signer's check of its own arithmetic found.
// On each refusal *der_len is 0, and der holds unspecified public bytes.
//
// The call reads no clock and does not compare not_before with the
// authority's, so it signs under an authority certificate that ended or has
// not started. It also takes an authority that is itself an intermediate,
// when its pathLenConstraint is absent or above 0. A path then needs that
// certificate too. No call writes a revocation list, so whoever holds a
// leaked intermediate key can sign with it until the not_after.
int CH_MUST_USE ch_ca_certificate_sign(uint32_t cpu, const ch_ca_certificate_order *order,
                                       uint8_t *der, size_t der_cap, size_t *der_len);

#endif

#endif
