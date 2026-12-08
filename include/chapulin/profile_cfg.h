// The build rules of PROFILE=cnsa2 (docs/decisions.md 151): CNSA 2.0's algorithms alone in a
// raw or ca client, and the pin rules its ML-DSA-87 trust modes change (docs/decisions.md 157).
// cfg.h includes this header after its group code points and the KEX defines. It sits beside cfg.h
// for the reason cpu_cfg.h does: cfg.h stood near the 500-line cap CLAUDE.md sets and make
// lint-size holds.
#ifndef CH_PROFILE_CFG_H
#define CH_PROFILE_CFG_H

// ML-KEM-1024 alone (draft-ietf-tls-mlkem), the one group a PROFILE=cnsa2 client offers.
#define CH_GROUP_MLKEM1024 0x0202

// A PROFILE=cnsa2 client offers ML-KEM-1024 alone and TLS_AES_256_GCM_SHA384 alone, so it runs
// no x25519. It authenticates by an external PSK, or by an ML-DSA-87 key under CH_PIN_MLDSA. A
// PROFILE=cnsa2 server selects the same suite and group alone, and signs with ML-DSA-87 alone
// under CH_SIGN_MLDSA (docs/decisions.md 162). The Makefile and build.zig pass the define with
// CH_MLKEM_1024 and CH_SUITE_AES_GCM, and refuse it beside TRUST=webpki and ROLE=both.
#ifdef CH_PROFILE_CNSA2
#if defined(CH_KEX_PQ) || defined(CH_TRUST_WEBPKI) || defined(CH_ROLE_BOTH)
#error                                                                                             \
    "PROFILE=cnsa2 is a raw or ca client's or a server's profile: drop CH_KEX_PQ, CH_TRUST_WEBPKI and CH_ROLE_BOTH"
#endif
// The profile's server is a host object alone: its sessions run AES-256-GCM on the AES
// instructions, under the caller's CH_CPU_CONSTANT_TIME_AES. It signs with ML-DSA-87, so the
// object holds the signer.
#if defined(CH_ROLE_SERVER) && !defined(CH_CPU_RUNTIME)
#error "a PROFILE=cnsa2 server is a host object: pass -DCH_CPU_RUNTIME"
#endif
#if defined(CH_ROLE_SERVER) && !defined(CH_SIGN_MLDSA)
#error "a PROFILE=cnsa2 server signs with ML-DSA-87: pass -DCH_SIGN_MLDSA"
#endif
#if !defined(CH_MLKEM_1024) || !defined(CH_SUITE_AES_GCM)
#error "PROFILE=cnsa2 builds ML-KEM-1024 and AES-256-GCM: pass -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM"
#endif
// The plaintext ServerHello record cfg.h's CH_KEX_MIN_RXBUF sizes, with the profile's share:
// the 1568-byte ML-KEM-1024 ciphertext behind its 8 bytes of framing. A server reads the
// ClientHello in its place: the largest one the profile's client writes, session.h's
// CH_TX_HELLO for that client, 2174 bytes over TCP and 2698 over QUIC, behind a 5-byte record
// header, which cfg.h's QUIC formula takes off again (docs/decisions.md 162).
#ifndef CH_ROLE_SERVER
#define CH_PROFILE_KEX_MIN_RXBUF (5 + 4 + 40 + 6 + 1576 + 6)
#elif defined(CH_TRANSPORT_QUIC_NONBLOCKING)
#define CH_PROFILE_KEX_MIN_RXBUF (5 + 2698)
#else
#define CH_PROFILE_KEX_MIN_RXBUF (5 + 2174)
#endif
#endif

// TRUST=raw-mldsa and TRUST=ca-mldsa pin an ML-DSA-87 key (docs/decisions.md 157). Under
// PROFILE=cnsa2 the client runs ML-KEM-1024. Outside the profile it runs the X25519MLKEM768
// hybrid alone: a client that checks its server with a post-quantum signature also agrees its
// keys with a post-quantum group (docs/decisions.md 295). The Makefile and build.zig refuse
// KEX=x25519 beside them. One pinned algorithm per build.
#ifdef CH_PIN_MLDSA
#if !defined(CH_PROFILE_CNSA2) && !defined(CH_KEX_PQ)
#error "an ML-DSA-87 pin outside PROFILE=cnsa2 runs the X25519MLKEM768 hybrid: pass -DCH_KEX_PQ"
#endif
#ifdef CH_PIN_ECDSA
#error "one pinned algorithm per build: drop CH_PIN_ECDSA or CH_PIN_MLDSA"
#endif
// The largest certificate the build admits. cfg.h reads CH_X509_MAX after this header.
#ifndef CH_X509_MAX
#define CH_X509_MAX CH_X509_DEFAULT_MAX_MLDSA
#endif
#endif

// The largest ML-DSA-87 certificate a build admits: a leaf holds a 2592-byte key and a
// 4627-byte signature. OpenSSL 3.5 issues one of 7512 bytes under docs/ca.md's profile, and
// the cap leaves about 300 bytes for longer names, as the RSA and P-256 caps do. A raw-mldsa
// or ca-mldsa client caps its server's certificates at it. A server that signs ML-DSA-87 caps
// its client's (x509_client.h, docs/decisions.md 257 and 297). spec/lean/Spec/X509.lean's
// certMax .mldsa is this number.
#if defined(CH_PROFILE_CNSA2) || defined(CH_PIN_MLDSA) || defined(CH_SIGN_MLDSA)
#define CH_X509_DEFAULT_MAX_MLDSA 7808
#endif

// The pin length the build's one algorithm fixes: 64 raw P-256 bytes under CH_PIN_ECDSA, and
// the 2592-byte ML-DSA-87 key under CH_PIN_MLDSA. An RSA build takes a range of moduli, so it
// leaves the name undefined, and tls.c and quic_config.c then require an odd modulus.
#ifdef CH_PIN_MLDSA
#define CH_PIN_FIXED_LEN 2592
#elif defined(CH_PIN_ECDSA)
#define CH_PIN_FIXED_LEN 64
#endif

// The receive floor of a raw build, cfg.h's CH_TRUST_MIN_RXBUF outside the ca and webpki modes.
// A raw build parses no certificate, so 512 bytes hold its control flights. An ML-DSA-87
// server's Certificate message is far larger, so a raw-mldsa build holds one certificate at
// CH_X509_MAX, by the formula cfg.h states for a CA build's two (docs/decisions.md 157).
#ifdef CH_PIN_MLDSA
#define CH_RAW_TRUST_MIN_RXBUF ((CH_X509_MAX + 5) + 8 + 22)
#else
#define CH_RAW_TRUST_MIN_RXBUF 512
#endif

// Whether a client takes a pin, or a CA key in a CA build. PROFILE=cnsa2 takes one under
// CH_PIN_MLDSA alone, because CNSA 2.0 admits no RSA or ECDSA key, and every other build takes
// one. tls.c and quic_config.c refuse a pinned configuration where it is 0. Every build takes
// an external PSK in its place.
#if defined(CH_PROFILE_CNSA2) && !defined(CH_PIN_MLDSA)
#define CH_TAKES_PINS 0
#else
#define CH_TAKES_PINS 1
#endif

// CH_KEX_MLKEM marks every client that runs ML-KEM: the hybrid clients, at ML-KEM-768, and the
// profile, at ML-KEM-1024.
#if defined(CH_KEX_HYBRID) || defined(CH_PROFILE_CNSA2)
#define CH_KEX_MLKEM
#endif

#endif
