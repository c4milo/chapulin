// RSA-PSS signature generation (RFC 8017 8.1.1), the signing half of the
// rsa_pss_rsae_sha256 scheme a server proves its identity with in
// CertificateVerify (RFC 9846 §4.5.2). The exponent here is secret, so
// every step is constant time in it. rsa.[ch] verifies with the public
// exponent 65537 and says why its own arithmetic is deliberately variable
// time (rsa.h:4-8); this file shares none of that arithmetic, as
// docs/server.md records under "rsa_sign.[ch]: RSA-PSS with a secret
// exponent".
//
// One scheme and no choices, the same three constants the verifier fixes:
// SHA-256 over the signed content, MGF1-SHA256, and a 32-byte salt.
#ifndef CH_RSA_SIGN_H
#define CH_RSA_SIGN_H

#include <stddef.h>
#include <stdint.h>

#include "rsa_key.h"

// ch_rsa_priv, the private key this file signs with, is in rsa_key.h.

// Whether k is a key rsa_pss_sign signs with: n_len inside rsa_key.h's bound
// and a multiple of 8, and a modulus that is odd and has its top
// bit set. Montgomery arithmetic needs an odd modulus, and the encoder
// needs the top bit, which makes emLen exactly n_len and emBits exactly
// 8 * n_len - 1, the shape every RSA key generator produces. The
// verifier admits a shorter modulus because a peer's key comes from
// elsewhere; a server's own key is refused rather than signed with.
//
// It reads n_len and two bytes of the modulus, which is public, and no
// byte of d. rsa_pss_sign runs it first, and a server runs it when it
// checks its configuration (srv_auth.h), so a malformed key is refused
// before a session starts rather than inside the handshake. It is
// inline so that rsa_pss_sign compiles one copy of the test: rsa_sign.c
// is among the files lint-wide-multiply counts branches in. Returns 1 or
// 0.
static inline int rsa_pss_sign_key_ok(const ch_rsa_priv *k) {
    if (k->n_len < 256 || k->n_len > CH_RSA_MODULUS_MAX || k->n_len % 8 != 0) {
        return 0;
    }
    if ((k->n[k->n_len - 1] & 1) == 0 || (k->n[0] & 0x80) == 0) {
        return 0;
    }
    return 1;
}

// What the constant-time claim covers, and what it does not. This is the
// claim for the ladder in rsa_sign.c, which a device object runs and a
// host object runs for a session that does not state its multiply. A
// host object's session that states it signs with rsa_sign64.c, by the
// CRT, and rsa_sign64.h holds the claim for that signer.
//
// Covered. The exponentiation is a Montgomery ladder whose trip count is
// exactly 8 * n_len + 96 iterations, so neither the value of d nor its bit
// length changes how long a signature takes, and neither does the
// blinding. Every iteration runs the same two Montgomery multiplications
// over the same addresses. The one place a bit of the exponent decides
// anything selects with mask arithmetic and never an if, the form x25519.c's cswap already uses. No
// memory index in this file comes from a secret, so there is no table for a cache attacker to
// watch. Every product goes through ct.h's ct_widemul, so a core whose wide multiply is variable
// time (the Cortex-M3's umull) does not see one. That covers a remote attacker who times signatures
// and a local attacker who watches the data cache.
//
// Covered, against power and electromagnetic analysis: the exponent is
// blinded (docs/decisions.md 186). An attacker who measures power or
// emissions across many signatures knows each one's input, since em =
// sig^65537 mod n. Over one fixed exponent they could correlate the
// traces with its bits. So each signature runs the ladder over d + r
// (65537 d - 1), for r the first RSA_LADDER_BLIND_LEN bytes of the
// blind its caller drew. 65537 d
// - 1 is a multiple of lambda(n), so the power is m^d mod n for every m
// (spec/lean/Spec/RsaBlind.lean). The ladder walks 96 more bits, about 4
// percent more time at RSA-2048. The key needs no p or q for this.
//
// Not covered, first: this file does not blind the base. Base blinding
// multiplies the input by r^e and the result by r^-1, and computing r^-1
// mod a composite modulus in constant time needs a modular inversion
// this tree does not have. The ladder's fixed pattern of one square and
// one multiply per bit denies simple power analysis the shape of the
// exponent, and the blinding above changes the exponent each time.
//
// Not covered, second: fault injection. The ladder does not verify the
// signature before returning it, so a fault during the exponentiation
// produces a wrong signature. The peer rejects it and the handshake
// fails, which costs the server a connection; it does not hand out the
// key, because the ladder has no CRT recombination for a fault to
// split. rsa_sign64.c has one, and verifies every signature for that
// reason.
//
// Not covered, third: the modulus and the encoded message are public,
// and the code treats them as public. Their bit lengths steer loop
// counts here exactly as they do in rsa.c.

// The salt length rsa_pss_rsae_sha256 fixes, in bytes: the length of
// SHA-256's output (RFC 9846 §4.3.3, rfc9846.txt:1898-1899), sLen in RFC
// 8017 9.1.1.
#define RSA_PSS_SALT_LEN 32

// The bytes of blind a signer takes: two 64-bit numbers. The caller draws
// them for each signature, as it draws the salt. The ladder reads the
// first RSA_LADDER_BLIND_LEN bytes as its r. rsa_sign64.c reads the first
// 8 as r_p and the last 8 as r_q, one for each prime (rsa_sign64.h,
// docs/decisions.md 187).
#define RSA_BLIND_LEN 16

// The bytes of r that blind the ladder's exponent, a 64-bit number: the
// first bytes of blind.
#define RSA_LADDER_BLIND_LEN 8

// Signs msg_hash, the 32-byte SHA-256 of the content RFC 9846 §4.5.2
// defines, under the salt the caller drew, and writes n_len bytes to sig.
// cap is the buffer sig has; sig_len takes the length written. Returns 1
// on success and 0 when rsa_pss_sign_key_ok refuses the key or when cap
// is short. The 1-or-0 return is rsa_pss_verify's, because a caller that
// holds both calls should read one convention; the caller turns a 0 into
// the alert it sends.
//
// The salt is RSA_PSS_SALT_LEN bytes the caller drew for this signature
// alone. The signature is a function of the key, msg_hash and the salt,
// so this file draws nothing: the caller draws from its session's source
// (srv_auth.c, INV-4), as mlkem.h and p256_ecdh.h take their random bytes
// as arguments. The salt appears in the signature, so it is not secret.
// An all-zero salt is the one a source that returned without writing
// leaves, and CH_ASSERT fires on it: every signature over one message
// would then be the same bytes, and nothing downstream would notice.
//
// blind is RSA_BLIND_LEN bytes the caller drew for this signature alone,
// from the same source as the salt, after it. It is a secret: the caller
// wipes it. The signature is the same bytes whatever blind holds, so no
// test can see it; the function tests no value of it either, since a test
// would branch on a secret. The salt's test covers a source that wrote
// nothing.
//
// cpu is the caller's cpu value: a session's ch_cfg.cpu, as cpu.h's
// CH_CFG_CPU gives it. In a host object the hashes of the encoding, H and
// MGF1's, run where cpu puts a session's SHA-256 (docs/decisions.md 334).
// The ladder reads no other bit of it. A device object reads no value.
int rsa_pss_sign(uint32_t cpu, const ch_rsa_priv *k, const uint8_t msg_hash[32],
                 const uint8_t salt[RSA_PSS_SALT_LEN], const uint8_t blind[RSA_BLIND_LEN],
                 uint8_t *sig, size_t cap, size_t *sig_len);

// Internal split boundary: sig = em^d mod n (RSASP1, RFC 8017 5.2.1),
// with em and sig both n_len big-endian bytes. rsa_pss_sign checks the
// key and builds em; the caller here guarantees em < n, which the PSS
// encoding gives by construction. Exposed so the Wycheproof suite can
// drive the exponentiation against third-party vectors, which carry a
// private key but no PSS signature. Not part of the public API.
// blind is the exponent's blinding, as rsa_pss_sign takes it.
void rsa_sp1(const ch_rsa_priv *k, const uint8_t *em, const uint8_t blind[RSA_BLIND_LEN],
             uint8_t *sig);

#ifdef CH_RSA_SIGN_TEST
// Test binaries alone. The Makefile passes CH_RSA_SIGN_TEST to no library
// object, so no packaged object holds this symbol.
//
// The words of the blinded exponent rsa_sp1 walks for d, n_len bytes, and
// blind: n_len / 4 + RSA_SIGN_BLIND_WORDS little-endian words. A signature
// is the same bytes whatever the blind holds, so a test reads the
// exponent here to see that the blinding ran.
#define RSA_SIGN_BLIND_WORDS 3
void rsa_sign_blinded_exponent(uint32_t *exponent, const uint8_t *d, size_t n_len,
                               const uint8_t blind[RSA_BLIND_LEN]);
#endif

#endif
