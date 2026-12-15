// The rows of bin/hash_runtime_test that sign: p256_sign_cpu and
// p256_sign_hedged_cpu, and under CH_JWS ed25519_sign, the signer of
// ch_jws_sign's EdDSA (docs/decisions.md 329). test/hash_runtime_test.c
// includes this file after the names its rows read: input, transcript_hash,
// output and CHECK.
#ifndef CH_TEST_HASH_RUNTIME_SIGNERS_H
#define CH_TEST_HASH_RUNTIME_SIGNERS_H

#include "p256_sign.h"

// p256_sign_cpu, whose nonce generator runs sixteen HMAC-SHA-256 calls
// over seven pairs of midstates, each SHA-256 through sha256.h's entries. The row adds the multiply
// bit, so the signature runs on the wide files under every value: the 32-bit files take thirty
// times as long, and the hash calls are the same on either.
static void row_p256_sign(uint32_t cpu) {
    static const uint8_t priv[P256_PRIV_LEN] = {0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16,
                                                0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
                                                0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12,
                                                0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21};
    size_t sig_len = 0;
    CHECK(p256_sign_cpu(cpu | CH_CPU_CONSTANT_TIME_MULTIPLY, priv, transcript_hash, output,
                        P256_SIG_MAX, &sig_len) == 1);
}

// p256_sign_hedged_cpu, the entry a server signs through (docs/decisions.md
// 153): the same sixteen HMAC-SHA-256 calls over the hedged tail, then the
// two checks, which hash nothing. The key is RFC 6979 A.2.5's.
static void row_p256_sign_hedged(uint32_t cpu) {
    static const uint8_t priv[P256_PRIV_LEN] = {0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16,
                                                0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
                                                0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12,
                                                0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21};
    uint8_t noise[P256_NOISE_LEN];
    memset(noise, 0x5a, sizeof noise);
    size_t sig_len = 0;
    CHECK(p256_sign_hedged_cpu(cpu | CH_CPU_CONSTANT_TIME_MULTIPLY, priv, transcript_hash, noise,
                               output, P256_SIG_MAX, &sig_len) == 1);
}

#ifdef CH_JWS
#include "ed25519_sign.h"

// ed25519_sign, which hashes three times on SHA-512 through sha512.h's
// entries: the seed, then the prefix and the message, then R, the key and
// the message (RFC 8032 section 5.1.6). Each hash is three updates or fewer
// and one final. The seed is RFC 8032 section 7.1's first.
static void row_ed25519_sign(uint32_t cpu) {
    static const uint8_t seed[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
                                     0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
                                     0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
                                     0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
    CHECK(ed25519_sign(cpu, seed, input, INPUT, output) == 1);
}
#endif

#endif
