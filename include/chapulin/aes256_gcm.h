// AES-256-GCM under a 32-byte nonce, for data a program stores, as two
// calls (docs/decisions.md 371). It is GCM of NIST SP 800-38D with an IV
// of 256 bits, which section 7.1 hashes with GHASH into the first counter
// block. A host TRUST=webpki SUITE=aesgcm object built with AES256_GCM=on,
// which defines CH_AES256_GCM, exports the calls below.
//
// A program takes these calls to read and write a file format that names
// this AEAD, such as the one of SOPS. A program that chooses its own format
// takes ch_xchacha20_poly1305_seal (xchacha20.h), which needs no AES
// instructions.
//
// The nonce may be drawn at random. GHASH maps it to a block of 16 bytes,
// and two messages under one key must not get the same block or counters
// that overlap. SP 800-38D section 8.3 permits 2^32 messages under one key.
//
// No call keeps state, allocates, draws randomness or keeps a pointer
// once it returns. No session calls either.
//
// One image may link one object of each transport, so each call carries
// the object's transport in its symbol name, as ch_srv_check does
// (docs/decisions.md 61).
#ifndef CH_AES256_GCM_H
#define CH_AES256_GCM_H

#include <stddef.h>
#include <stdint.h>

#include "cpu_cfg.h"
#include "result.h"

#if defined(CH_AES256_GCM) && !defined(CH_CPU_RUNTIME)
#error "CH_AES256_GCM needs a host object: no device object has a measured budget for these calls"
#endif
#if defined(CH_AES256_GCM) && !defined(CH_TRUST_WEBPKI)
#error "CH_AES256_GCM needs TRUST=webpki, the object every other axis of calls builds on"
#endif
#if defined(CH_AES256_GCM) && !defined(CH_SUITE_AES_GCM)
#error "CH_AES256_GCM needs SUITE=aesgcm, whose object runs a secret key on the AES instructions"
#endif

// The lengths of a key, a nonce and a tag, in bytes.
#define CH_AES256_GCM_KEY_LEN 32
#define CH_AES256_GCM_NONCE_LEN 32
#define CH_AES256_GCM_TAG_LEN 16

// The most bytes one call seals or opens: 2^39 - 256 bits, after which the
// 32-bit block counter would repeat (SP 800-38D section 5.2.1.1). The calls
// apply the same limit to the aad.
#define CH_AES256_GCM_LEN_MAX (((uint64_t)1 << 36) - 32)

#ifdef CH_AES256_GCM

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_aes256_gcm_seal ch_aes256_gcm_seal_quic_nonblocking
#define ch_aes256_gcm_open ch_aes256_gcm_open_quic_nonblocking
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define ch_aes256_gcm_seal ch_aes256_gcm_seal_tcp_nonblocking
#define ch_aes256_gcm_open ch_aes256_gcm_open_tcp_nonblocking
#else
#define ch_aes256_gcm_seal ch_aes256_gcm_seal_tcp_blocking
#define ch_aes256_gcm_open ch_aes256_gcm_open_tcp_blocking
#endif

// Encrypts the n bytes at plaintext under key and nonce, and writes n
// bytes to ciphertext and the tag to tag. The tag covers the ciphertext
// and the aad_len bytes at aad, which stay in clear.
//
// cpu describes the CPU, as ch_cfg.cpu does (cpu_cfg.h). It must hold
// CH_CPU_CONSTANT_TIME_AES: the key is secret, and the one other AES of
// this library reads a table at a secret index.
//
// A nonce must never serve two messages under one key. Draw all 32 bytes
// from a strong random source for each call, and store them beside the
// ciphertext: they are no secret.
//
// ciphertext may be plaintext itself. No other two ranges may overlap.
// plaintext and ciphertext may be NULL when n is 0, and aad when aad_len
// is 0.
//
// Returns CH_OK. Returns CH_EINVAL, with nothing written, for a cpu value
// the object refuses, for one without CH_CPU_CONSTANT_TIME_AES, or for n
// or aad_len above CH_AES256_GCM_LEN_MAX.
int CH_MUST_USE ch_aes256_gcm_seal(uint32_t cpu, const uint8_t key[CH_AES256_GCM_KEY_LEN],
                                   const uint8_t nonce[CH_AES256_GCM_NONCE_LEN], const uint8_t *aad,
                                   size_t aad_len, const uint8_t *plaintext, size_t n,
                                   uint8_t *ciphertext, uint8_t tag[CH_AES256_GCM_TAG_LEN]);

// Checks tag over the n bytes at ciphertext and the aad_len bytes at aad,
// and writes the n bytes of plaintext. key, nonce and aad are the ones the
// seal took. The pointer rules are the seal's.
//
// Returns CH_OK. Returns CH_EAUTH when the tag is not the one the key
// gives: another key, or a byte of the nonce, the aad, the ciphertext or
// the tag that changed. Then plaintext holds n zero bytes. Returns
// CH_EINVAL, with nothing written, for what the seal refuses.
int CH_MUST_USE ch_aes256_gcm_open(uint32_t cpu, const uint8_t key[CH_AES256_GCM_KEY_LEN],
                                   const uint8_t nonce[CH_AES256_GCM_NONCE_LEN], const uint8_t *aad,
                                   size_t aad_len, const uint8_t *ciphertext, size_t n,
                                   const uint8_t tag[CH_AES256_GCM_TAG_LEN], uint8_t *plaintext);

#endif

#endif
