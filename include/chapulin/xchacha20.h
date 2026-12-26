// XChaCha20-Poly1305 for data a program stores, as two calls, and
// ChaCha20-Poly1305 for a key that seals one message, as two more
// (docs/decisions.md 362). XChaCha20-Poly1305 is the AEAD of draft-irtf-cfrg-xchacha-03 section
// 2, which is RFC 8439's ChaCha20-Poly1305 under a subkey that HChaCha20
// derives from the key and the first 16 bytes of a 24-byte nonce. A host
// TRUST=webpki object built with XCHACHA20=on, which defines CH_XCHACHA20,
// exports the calls below.
//
// The long nonce is why a program takes this AEAD for storage. A 24-byte
// nonce drawn at random for each message repeats with a chance below
// 2^-32 after 2^80 messages under one key, so a caller keeps no counter.
//
// RFC 8439's 12-byte nonce gives no such margin. The two calls that take
// one are for a format that names ChaCha20-Poly1305, such as COSE (RFC
// 9053 section 4.3), and that derives a new key for each message. A program
// that seals many messages under one key takes XChaCha20-Poly1305.
//
// No call keeps state, allocates, draws randomness or keeps a pointer
// once it returns. The caller gives the nonce. No session calls any of
// the four.
//
// One image may link one object of each transport, so each call carries
// the object's transport in its symbol name, as ch_srv_check does
// (docs/decisions.md 61).
#ifndef CH_XCHACHA20_H
#define CH_XCHACHA20_H

#include <stddef.h>
#include <stdint.h>

#include "cpu_cfg.h"
#include "result.h"

#if defined(CH_XCHACHA20) && !defined(CH_CPU_RUNTIME)
#error "CH_XCHACHA20 needs a host object: no device object has a measured budget for these calls"
#endif
#if defined(CH_XCHACHA20) && !defined(CH_TRUST_WEBPKI)
#error "CH_XCHACHA20 needs TRUST=webpki, the object every other axis of calls builds on"
#endif

// The lengths of a key, a nonce and a tag, in bytes.
#define CH_XCHACHA20_KEY_LEN 32
#define CH_XCHACHA20_NONCE_LEN 24
#define CH_XCHACHA20_TAG_LEN 16

// The same lengths for ChaCha20-Poly1305 (RFC 8439 section 2.8).
#define CH_CHACHA20_KEY_LEN 32
#define CH_CHACHA20_NONCE_LEN 12
#define CH_CHACHA20_TAG_LEN 16

// The most bytes one call seals or opens: 2^32 - 1 blocks of 64 bytes,
// after which ChaCha20's block counter would repeat (RFC 8439 section
// 2.8).
#define CH_XCHACHA20_LEN_MAX ((uint64_t)0xffffffff * 64)

#ifdef CH_XCHACHA20

#ifdef CH_TRANSPORT_QUIC_NONBLOCKING
#define ch_xchacha20_poly1305_seal ch_xchacha20_poly1305_seal_quic_nonblocking
#define ch_xchacha20_poly1305_open ch_xchacha20_poly1305_open_quic_nonblocking
#define ch_chacha20_poly1305_seal ch_chacha20_poly1305_seal_quic_nonblocking
#define ch_chacha20_poly1305_open ch_chacha20_poly1305_open_quic_nonblocking
#elif defined(CH_TRANSPORT_TCP_NONBLOCKING)
#define ch_xchacha20_poly1305_seal ch_xchacha20_poly1305_seal_tcp_nonblocking
#define ch_xchacha20_poly1305_open ch_xchacha20_poly1305_open_tcp_nonblocking
#define ch_chacha20_poly1305_seal ch_chacha20_poly1305_seal_tcp_nonblocking
#define ch_chacha20_poly1305_open ch_chacha20_poly1305_open_tcp_nonblocking
#else
#define ch_xchacha20_poly1305_seal ch_xchacha20_poly1305_seal_tcp_blocking
#define ch_xchacha20_poly1305_open ch_xchacha20_poly1305_open_tcp_blocking
#define ch_chacha20_poly1305_seal ch_chacha20_poly1305_seal_tcp_blocking
#define ch_chacha20_poly1305_open ch_chacha20_poly1305_open_tcp_blocking
#endif

// Encrypts the n bytes at plaintext under key and nonce, and writes n
// bytes to ciphertext and the tag to tag. The tag covers the ciphertext
// and the aad_len bytes at aad, which stay in clear: a caller puts there
// what must not change, such as the name the data is stored under.
//
// cpu describes the CPU, as ch_cfg.cpu does (cpu_cfg.h), and picks the
// path of the cipher and of the tag. The bytes are the same under every
// value the call takes.
//
// A nonce must never serve two messages under one key. Draw all 24 bytes
// from a strong random source for each call, and store them beside the
// ciphertext: they are no secret.
//
// ciphertext may be plaintext itself. No other two ranges may overlap.
// plaintext and ciphertext may be NULL when n is 0, and aad when aad_len
// is 0.
//
// Returns CH_OK. Returns CH_EINVAL, with nothing written, for a cpu value
// the object refuses or for n above CH_XCHACHA20_LEN_MAX.
int CH_MUST_USE ch_xchacha20_poly1305_seal(uint32_t cpu, const uint8_t key[CH_XCHACHA20_KEY_LEN],
                                           const uint8_t nonce[CH_XCHACHA20_NONCE_LEN],
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t *plaintext, size_t n, uint8_t *ciphertext,
                                           uint8_t tag[CH_XCHACHA20_TAG_LEN]);

// Checks tag over the n bytes at ciphertext and the aad_len bytes at aad,
// and writes the n bytes of plaintext. key, nonce and aad are the ones the
// seal took. The pointer rules are the seal's.
//
// Returns CH_OK. Returns CH_EAUTH when the tag is not the one the key
// gives: another key, or a byte of the nonce, the aad, the ciphertext or
// the tag that changed. Then plaintext holds n zero bytes. Returns
// CH_EINVAL, with nothing written, for what the seal refuses.
int CH_MUST_USE ch_xchacha20_poly1305_open(uint32_t cpu, const uint8_t key[CH_XCHACHA20_KEY_LEN],
                                           const uint8_t nonce[CH_XCHACHA20_NONCE_LEN],
                                           const uint8_t *aad, size_t aad_len,
                                           const uint8_t *ciphertext, size_t n,
                                           const uint8_t tag[CH_XCHACHA20_TAG_LEN],
                                           uint8_t *plaintext);

// ChaCha20-Poly1305 (RFC 8439 section 2.8). The arguments, the pointer
// rules and the answers are the seal's above, but for the nonce.
//
// A key must seal one message, or messages whose nonces a counter gives.
// Do not draw nonces at random for many messages under one key: 12 bytes
// repeat with a chance of 2^-33 after 2^32 messages, and one repeat gives
// away the key of the tags.
int CH_MUST_USE ch_chacha20_poly1305_seal(uint32_t cpu, const uint8_t key[CH_CHACHA20_KEY_LEN],
                                          const uint8_t nonce[CH_CHACHA20_NONCE_LEN],
                                          const uint8_t *aad, size_t aad_len,
                                          const uint8_t *plaintext, size_t n, uint8_t *ciphertext,
                                          uint8_t tag[CH_CHACHA20_TAG_LEN]);

// The open of what ch_chacha20_poly1305_seal gave, with the answers of
// ch_xchacha20_poly1305_open. The plaintext of a CH_EAUTH is zeros too.
int CH_MUST_USE ch_chacha20_poly1305_open(uint32_t cpu, const uint8_t key[CH_CHACHA20_KEY_LEN],
                                          const uint8_t nonce[CH_CHACHA20_NONCE_LEN],
                                          const uint8_t *aad, size_t aad_len,
                                          const uint8_t *ciphertext, size_t n,
                                          const uint8_t tag[CH_CHACHA20_TAG_LEN],
                                          uint8_t *plaintext);

#endif

#endif
