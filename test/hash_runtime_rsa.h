// The RSA-PSS calls of bin/hash_runtime_test, which a TRUST=webpki object
// alone holds here: rsa_pss_verify_cpu, a row, widemul.h's
// widemul_rsa_pss_sign_cpu under each of its two answers, and
// rsa_pss_verify, which takes no value. Each hashes on SHA-256: MGF1's
// blocks, and H or H' (docs/decisions.md 334). test/hash_runtime_test.c
// includes this file after the names it reads: output, OUTPUT, row,
// check_row, reset_calls, no_calls and CHECK.
//
// The key, the salt and the signature are the RSA-2048 vector of
// test/rsa_sign_vectors.h. setup_rsa_rows hashes that vector's message once
// on sha256.c, before any row counts. Outside TRUST=webpki the two
// functions that main calls do nothing.
#ifndef CH_TEST_HASH_RUNTIME_RSA_H
#define CH_TEST_HASH_RUNTIME_RSA_H
#ifdef CH_TRUST_WEBPKI

#include "rsa.h"
#include "rsa_sign_key.h"
#include "widemul.h"

static ch_rsa_priv rsa_row_key;
static uint8_t rsa_row_digest[SHA256_LEN];

static void setup_rsa_rows(void) {
    static const test_rsa_sign_key from = TEST_RSA_SIGN_KEY(2048);
    test_rsa_sign_key_load(&rsa_row_key, &from);
    sha256_of(rsa_sign_2048_msg, sizeof rsa_sign_2048_msg, rsa_row_digest);
}

// rsa_pss_verify_cpu over the vector's signature. The decode runs MGF1 over
// a mask of 223 bytes, seven blocks of two updates and one final. Then it
// runs H', three updates and one final. The row requires a valid signature,
// so a refusal before H' fails it. On x86-64 the row clears the two bits
// that pick a kernel for the public operation, so it runs no instruction
// that a CPU can lack.
static void row_rsa_pss_verify(uint32_t cpu_value) {
    uint32_t cpu = cpu_value;
#ifndef __aarch64__
    cpu &= ~(uint32_t)(CH_CPU_AVX512_IFMA | CH_CPU_AVX2);
#endif
    int valid = rsa_pss_verify_cpu(cpu, rsa_sign_2048_n, sizeof rsa_sign_2048_n, rsa_row_digest,
                                   rsa_sign_2048_sig, sizeof rsa_sign_2048_sig);
    CHECK(valid == 1);
    output[0] = (uint8_t)valid;
}

// One signature under the answer widemul and the value cpu. The encoding
// runs H, three updates and one final, and then MGF1's seven blocks. The
// signature must be the vector's.
static void rsa_row_sign(uint32_t cpu, uint8_t widemul) {
    static const uint8_t blind[RSA_BLIND_LEN] = {0x3c, 0x01, [8] = 0x99, [15] = 0x80};
    size_t sig_len = 0;
    CHECK(widemul_rsa_pss_sign_cpu(cpu, widemul, &rsa_row_key, rsa_row_digest, rsa_sign_2048_salt,
                                   blind, output, OUTPUT, &sig_len) == 1);
    CHECK(sig_len == sizeof rsa_sign_2048_sig &&
          memcmp(output, rsa_sign_2048_sig, sizeof rsa_sign_2048_sig) == 0);
}

static void row_rsa_pss_sign_native(uint32_t cpu) {
    rsa_row_sign(cpu, WIDEMUL_CONSTANT_TIME);
}

static void row_rsa_pss_sign_ladder(uint32_t cpu) {
    rsa_row_sign(cpu, WIDEMUL_NOT_STATED);
}

// The RSA-PSS calls that run apart from the rows. The two signers run under
// the SHA-256 bit alone, each against the same call under CH_CPU_PROBED
// alone. A signature runs a private-key operation, and the ladder's takes a
// large part of a second, so no signer runs under each of the 257 values.
// The value names no kernel of the 64-bit signer. Then rsa_pss_verify, which
// takes no value, must make each hash call on sha256.c.
static void check_rsa_calls_apart(void) {
    static const row signers[] = {
        {"widemul_rsa_pss_sign_cpu on the 64-bit signer", row_rsa_pss_sign_native},
        {"widemul_rsa_pss_sign_cpu on the ladder",        row_rsa_pss_sign_ladder},
    };
    for (size_t i = 0; i < sizeof signers / sizeof signers[0]; i++) {
        check_row(&signers[i], CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_SHA256);
    }
    reset_calls();
    CHECK(rsa_pss_verify(rsa_sign_2048_n, sizeof rsa_sign_2048_n, rsa_row_digest, rsa_sign_2048_sig,
                         sizeof rsa_sign_2048_sig) == 1);
    CHECK(no_calls(&sha256_hw_calls) && !no_calls(&sha256_portable_calls));
}

#else

static void setup_rsa_rows(void) {
}

static void check_rsa_calls_apart(void) {
}

#endif
#endif
