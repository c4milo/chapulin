// X-Wing, a hybrid post-quantum key encapsulation mechanism, as three
// calls (docs/decisions.md 370). It is draft-connolly-cfrg-xwing-kem-10,
// the KEM that draft-ietf-hpke-pq names MLKEM768-X25519: ML-KEM-768 and X25519,
// whose two shared secrets one SHA3-256 combines. A host TRUST=webpki
// object built with XWING=on, which defines CH_XWING, exports the calls
// below.
//
// A program takes this KEM to encrypt data for the holder of a key, so
// that a quantum computer of a later day cannot decrypt what somebody
// stores today. The shared secret stays unknown unless both ML-KEM-768
// and X25519 are broken.
//
// A shared secret is a key for a key derivation function or for one
// message of an AEAD. The KEM authenticates nobody: whoever has the
// encapsulation key can make a ciphertext.
//
// No call keeps state, allocates, draws randomness or keeps a pointer
// once it returns. The caller gives every random byte. No session calls
// any of the three.
//
// One image may link one object of each transport, so each call carries
// the object's transport in its symbol name, as ch_srv_check does
// (docs/decisions.md 61).
#ifndef CH_XWING_H
#define CH_XWING_H

#include <stdint.h>

#include "cpu_cfg.h"
#include "result.h"

#if defined(CH_XWING) && !defined(CH_CPU_RUNTIME)
#error "CH_XWING needs a host object: no device object has a measured budget for these calls"
#endif
#if defined(CH_XWING) && !defined(CH_TRUST_WEBPKI)
#error "CH_XWING needs TRUST=webpki, the object every other axis of calls builds on"
#endif

// The lengths of section 5.1, in bytes, and of the random bytes that
// ch_xwing_encapsulate takes (section 5.4.1).
#define CH_XWING_DECAPSULATION_KEY_LEN 32
#define CH_XWING_ENCAPSULATION_KEY_LEN 1216
#define CH_XWING_CIPHERTEXT_LEN 1120
#define CH_XWING_SHARED_SECRET_LEN 32
#define CH_XWING_RANDOM_LEN 64

#ifdef CH_XWING

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_xwing_encapsulation_key ch_xwing_encapsulation_key_quic_nonblocking
#define ch_xwing_encapsulate ch_xwing_encapsulate_quic_nonblocking
#define ch_xwing_decapsulate ch_xwing_decapsulate_quic_nonblocking
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define ch_xwing_encapsulation_key ch_xwing_encapsulation_key_tcp_nonblocking
#define ch_xwing_encapsulate ch_xwing_encapsulate_tcp_nonblocking
#define ch_xwing_decapsulate ch_xwing_decapsulate_tcp_nonblocking
#else
#define ch_xwing_encapsulation_key ch_xwing_encapsulation_key_tcp_blocking
#define ch_xwing_encapsulate ch_xwing_encapsulate_tcp_blocking
#define ch_xwing_decapsulate ch_xwing_decapsulate_tcp_blocking
#endif

// Writes the encapsulation key, which is public, of the decapsulation key,
// which is secret (section 5.2.1). A new key pair is 32 bytes from a
// strong random source as the decapsulation key, and this call.
//
// cpu describes the CPU, as ch_cfg.cpu does (cpu_cfg.h), and picks the
// paths of the hashes, of ML-KEM and of X25519. The bytes are the same
// under every value the call takes. No two ranges may overlap, here and in
// the calls below.
//
// Returns CH_OK. Returns CH_EINVAL, with nothing written, for a cpu value
// the object refuses.
int CH_MUST_USE
ch_xwing_encapsulation_key(uint32_t cpu, uint8_t encapsulation_key[CH_XWING_ENCAPSULATION_KEY_LEN],
                           const uint8_t decapsulation_key[CH_XWING_DECAPSULATION_KEY_LEN]);

// Makes a shared secret, and the ciphertext that gives it to the holder of
// the decapsulation key (section 5.4.1). random is CH_XWING_RANDOM_LEN new
// bytes from a strong random source. They are as secret as the shared
// secret: wipe them after the call, and never use them twice.
//
// Returns CH_OK. Returns CH_EINVAL, with zeros in ciphertext and
// shared_secret, for an encapsulation key that no key pair has: one that
// fails the check of FIPS 203 section 7.2, or whose X25519 part gives the
// all-zero secret of RFC 7748 section 6.1. Returns CH_EINVAL, with nothing
// written, for a cpu value the object refuses.
int CH_MUST_USE
ch_xwing_encapsulate(uint32_t cpu, uint8_t ciphertext[CH_XWING_CIPHERTEXT_LEN],
                     uint8_t shared_secret[CH_XWING_SHARED_SECRET_LEN],
                     const uint8_t encapsulation_key[CH_XWING_ENCAPSULATION_KEY_LEN],
                     const uint8_t random[CH_XWING_RANDOM_LEN]);

// Writes the shared secret of ciphertext (section 5.5).
//
// A ciphertext for another key, or one that somebody changed, gives CH_OK
// and another secret, as ML-KEM's implicit rejection does (FIPS 203
// section 6.3). The AEAD the secret keys then refuses the message.
//
// Returns CH_OK. Returns CH_EINVAL, with zeros in shared_secret, for a
// ciphertext whose X25519 part gives the all-zero secret, which no
// encapsulation makes. Returns CH_EINVAL, with nothing written, for a cpu
// value the object refuses.
int CH_MUST_USE
ch_xwing_decapsulate(uint32_t cpu, uint8_t shared_secret[CH_XWING_SHARED_SECRET_LEN],
                     const uint8_t ciphertext[CH_XWING_CIPHERTEXT_LEN],
                     const uint8_t decapsulation_key[CH_XWING_DECAPSULATION_KEY_LEN]);

#endif

#endif
