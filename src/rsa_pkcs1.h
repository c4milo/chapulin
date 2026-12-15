// RSASSA-PKCS1-v1_5 signature verification (RFC 8017 §8.2.2) for the
// sha256WithRSAEncryption and sha384WithRSAEncryption signatures a public
// CA writes on a certificate. Verify only, with the fixed public exponent
// 65537, the exponentiation rsa.h's rsa_vp1 supplies, and the modulus
// sizes rsa_pss_verify admits. Only a TRUST=webpki object packages this
// file: a device build pins a key and checks CertificateVerify, which is
// RSA-PSS (rsa.h), and never reads a certificate signature.
//
// Every input — the modulus, the digest, the signature — is public, so
// the arithmetic is deliberately variable time and carries none of the
// constant-time burden the secret-handling modules do (compare rsa.h).
#ifndef CH_RSA_PKCS1_H
#define CH_RSA_PKCS1_H

#include <stddef.h>
#include <stdint.h>

// Verifies a PKCS#1 v1.5 signature. n is the raw big-endian modulus,
// n_len bytes, 256 to CH_RSA_MODULUS_MAX (rsa_key.h: RSA-2048 to RSA-3072, or
// to RSA-4096 under CH_TRUST_WEBPKI), a multiple of 8, and odd; sig must
// be exactly n_len bytes; digest is the SHA-256 (32 bytes)
// or SHA-384 (48 bytes) of the signed content, and digest_len selects
// which DigestInfo the encoded message carries. Returns 1 for a valid
// signature, 0 for anything else: a modulus outside the size range, an
// even modulus, a digest length other than 32 or 48, a signature length
// other than n_len, a signature at or above the modulus, or an encoded
// message that differs from the expected one in any byte.
int rsa_pkcs1_verify(const uint8_t *n, size_t n_len, const uint8_t *digest, size_t digest_len,
                     const uint8_t *sig, size_t sig_len);

#if defined(CH_CPU_RUNTIME) && !defined(__cplusplus)
// rsa_pkcs1_verify for one session of a host object: it takes the
// session's ch_cfg.cpu first, under rsa_pkcs1_verify's contract, and
// gives its result for every input. It runs the public operation through
// rsa.h's rsa_vp1_cpu, which takes AVX-512 IFMA on x86-64 where cpu holds
// CH_CPU_AVX512_IFMA, and AVX2 where it holds CH_CPU_AVX2 and not that
// bit, and so requires what that entry requires.
int rsa_pkcs1_verify_cpu(uint32_t cpu, const uint8_t *n, size_t n_len, const uint8_t *digest,
                         size_t digest_len, const uint8_t *sig, size_t sig_len);
#endif

#if (defined(CH_DNSSEC) || defined(CH_JWS)) && defined(CH_CPU_RUNTIME)
// Verifies a PKCS#1 v1.5 signature of a DNSSEC key, whose exponent is the
// key's own (RFC 3110 section 2): algorithm 8, RSA/SHA-256, with a
// 32-byte digest, and algorithm 10, RSA/SHA-512, with a 64-byte one (RFC
// 5702 section 3). ch_jws_verify calls it for RS256, with a 32-byte
// digest and its own bounds on the key (jws.h). n is the big-endian modulus, n_len bytes with a
// nonzero first byte and odd, from CH_DNSSEC_RSA_MODULUS_MIN bytes
// (dnssec.h), or from
// the length that leaves PS its 8 bytes when that is longer, to
// CH_RSA_MODULUS_MAX; n_len need not be a multiple of 8. e is odd and at
// least 3. sig is exactly n_len bytes and below n. Returns 1 for a valid
// signature and 0 for anything else. Only a host object built with
// CH_DNSSEC or CH_JWS holds it
// (https://github.com/c4milo/chapulin/issues/189, docs/decisions.md 221).
//
// cpu is the caller's ch_cfg.cpu: ch_jws_verify passes its own, and
// dnssec.c, whose call takes none, passes 0
// (https://github.com/c4milo/chapulin/issues/237). For e = 65537 and a
// modulus of a length rsa_pkcs1_verify_cpu takes, 256 bytes or more in
// steps of 8, the public operation is rsa.h's rsa_vp1_cpu, so cpu picks
// the AVX-512 IFMA or the AVX2 kernel as for a session, and the call
// requires what that entry requires. Every other input runs
// rsa_mont64_public_exp, whatever cpu holds. The verdict is the same
// under every value.
int rsa_pkcs1_verify_exponent(uint32_t cpu, const uint8_t *n, size_t n_len, uint64_t e,
                              const uint8_t *digest, size_t digest_len, const uint8_t *sig,
                              size_t sig_len);
#endif

#if defined(CH_JWS) && defined(CH_CPU_RUNTIME) && defined(CH_ROLE_SERVER)
#include "rsa_sign.h"

// Signs digest, a 32-byte SHA-256, with RSASSA-PKCS1-v1_5 (RFC 8017
// section 8.2.1) under k, and writes k->n_len bytes to sig. ch_jws_sign
// calls it for JWS's RS256 (jws.h), for tests and tools that make tokens:
// no TLS path signs with this padding (INV-6). The private operation is
// the one a server's RSA-PSS signature runs, under the same constant-time
// claim (rsa_sign.h, rsa_sign64.h): the CRT signer for a cpu that states
// its multiply, and the ladder for one that does not. blind is the
// RSA_BLIND_LEN bytes that blind the exponents, fresh for each call.
//
// The encoded message is public: a digest of the token and fixed bytes.
// So this file builds it with the encoder the verifier compares against.
// Before the call returns 1 it verifies sig under the key's modulus and
// the exponent 65537, so a signature that a fault changed does not leave.
//
// Returns 1 with sig written. Returns 0 when the signer's key test
// refuses k, or when the signature failed a check, and then sig holds
// zeros.
int rsa_pkcs1_sign(uint32_t cpu, const ch_rsa_priv *k, const uint8_t digest[32],
                   const uint8_t blind[RSA_BLIND_LEN], uint8_t *sig);
#endif

// rsa_pkcs1_verify as a source compiled into both objects calls it for a
// session, in rsa.h's RSA_PSS_VERIFY_CPU form: rsa_pkcs1_verify_cpu in a
// host object, and rsa_pkcs1_verify, which never evaluates cpu, in a
// device object.
#ifdef CH_CPU_RUNTIME
#define RSA_PKCS1_VERIFY_CPU(cpu, ...) rsa_pkcs1_verify_cpu((cpu), __VA_ARGS__)
#else
#define RSA_PKCS1_VERIFY_CPU(cpu, ...) rsa_pkcs1_verify(__VA_ARGS__)
#endif

#endif
