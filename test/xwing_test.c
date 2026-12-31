// xwing.h's calls (docs/decisions.md 370) against the vectors of
// draft-connolly-cfrg-xwing-kem (test/xwing_vectors.h), under
// CH_CPU_PROBED and under the bits this CPU has of what the hashes, ML-KEM
// and X25519 run on. A changed byte of a ciphertext gives another
// secret: every 97th of ML-KEM's part and each of X25519's. Each refusal
// xwing.h states leaves what it states. The dead stack holds neither the 96
// bytes a key expands to, nor ML-KEM's secret vector, nor either shared
// secret. The binary builds as a host object with CH_XWING.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "ch_assert.h"
#include "hash_host_cpu.h"
#include "mlkem.h"
#include "sha3.h"
#include "widemul.h"
#include "x25519.h"
#include "xwing.h"
#include "xwing_vectors.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#define VECTORS (sizeof xwing_vectors / sizeof xwing_vectors[0])
#define MLKEM_PUBLIC_LEN (CH_XWING_ENCAPSULATION_KEY_LEN - 32)
#define MLKEM_CIPHERTEXT_LEN (CH_XWING_CIPHERTEXT_LEN - 32)
#define FILL 0xa5

static int failures;
static uint8_t encapsulation_key[CH_XWING_ENCAPSULATION_KEY_LEN];
static uint8_t ciphertext[CH_XWING_CIPHERTEXT_LEN];
static uint8_t secret[CH_XWING_SHARED_SECRET_LEN];

static void expect(int got, int want, const char *what, size_t at) {
    if (got != want) {
        printf("FAIL X-Wing: %s at %zu: got %d, want %d\n", what, at, got, want);
        failures++;
    }
}

// Whether each of the n bytes at p is value.
static int all_are(const uint8_t *p, size_t n, uint8_t value) {
    uint8_t any = 0;
    for (size_t i = 0; i < n; i++) {
        any |= (uint8_t)(p[i] ^ value);
    }
    return any == 0;
}

static void vector_holds(uint32_t cpu, size_t i) {
    expect(ch_xwing_encapsulation_key(cpu, encapsulation_key, xwing_vectors[i].decapsulation_key),
           CH_OK, "the key derives", i);
    expect(memcmp(encapsulation_key, xwing_vectors[i].encapsulation_key, sizeof encapsulation_key),
           0, "the encapsulation key", i);
    expect(
        ch_xwing_encapsulate(cpu, ciphertext, secret, encapsulation_key, xwing_vectors[i].random),
        CH_OK, "the encapsulation", i);
    expect(memcmp(ciphertext, xwing_vectors[i].ciphertext, sizeof ciphertext), 0, "the ciphertext",
           i);
    expect(memcmp(secret, xwing_vectors[i].shared_secret, sizeof secret), 0,
           "the encapsulated secret", i);
    memset(secret, FILL, sizeof secret);
    expect(ch_xwing_decapsulate(cpu, secret, ciphertext, xwing_vectors[i].decapsulation_key), CH_OK,
           "the decapsulation", i);
    expect(memcmp(secret, xwing_vectors[i].shared_secret, sizeof secret), 0,
           "the decapsulated secret", i);
}

// A changed byte of either ciphertext gives CH_OK and another secret.
static void changed_byte_changes_secret(uint32_t cpu, size_t at, uint8_t mask) {
    memcpy(ciphertext, xwing_vectors[0].ciphertext, sizeof ciphertext);
    ciphertext[at] ^= mask;
    expect(ch_xwing_decapsulate(cpu, secret, ciphertext, xwing_vectors[0].decapsulation_key), CH_OK,
           "a changed ciphertext is no error", at);
    expect(memcmp(secret, xwing_vectors[0].shared_secret, sizeof secret) != 0, 1,
           "a changed ciphertext changes the secret", at);
}

static void key_is_refused(uint32_t cpu, const char *what) {
    memset(ciphertext, FILL, sizeof ciphertext);
    memset(secret, FILL, sizeof secret);
    expect(
        ch_xwing_encapsulate(cpu, ciphertext, secret, encapsulation_key, xwing_vectors[0].random),
        CH_EINVAL, what, 0);
    expect(all_are(ciphertext, sizeof ciphertext, 0), 1, "a refused key leaves a zero ciphertext",
           0);
    expect(all_are(secret, sizeof secret, 0), 1, "a refused key leaves a zero secret", 0);
}

static void refusals_hold(uint32_t cpu) {
    // Two coefficients of 4,095, above ML-KEM's q of 3,329.
    memcpy(encapsulation_key, xwing_vectors[0].encapsulation_key, sizeof encapsulation_key);
    memset(encapsulation_key, 0xff, 3);
    key_is_refused(cpu, "an ML-KEM coefficient of q or more");
    // The point 0, which has a low order.
    memcpy(encapsulation_key, xwing_vectors[0].encapsulation_key, sizeof encapsulation_key);
    memset(encapsulation_key + MLKEM_PUBLIC_LEN, 0, 32);
    key_is_refused(cpu, "an X25519 key of low order");
    memcpy(ciphertext, xwing_vectors[0].ciphertext, sizeof ciphertext);
    memset(ciphertext + MLKEM_CIPHERTEXT_LEN, 0, 32);
    memset(secret, FILL, sizeof secret);
    expect(ch_xwing_decapsulate(cpu, secret, ciphertext, xwing_vectors[0].decapsulation_key),
           CH_EINVAL, "an X25519 ciphertext of low order", 0);
    expect(all_are(secret, sizeof secret, 0), 1, "a refused ciphertext leaves a zero secret", 0);
}

// A value the object refuses writes nothing.
static void cpu_is_refused(uint32_t cpu) {
    memset(encapsulation_key, FILL, sizeof encapsulation_key);
    memset(ciphertext, FILL, sizeof ciphertext);
    memset(secret, FILL, sizeof secret);
    expect(ch_xwing_encapsulation_key(cpu, encapsulation_key, xwing_vectors[0].decapsulation_key),
           CH_EINVAL, "the key derives under a refused value", cpu);
    expect(ch_xwing_encapsulate(cpu, ciphertext, secret, xwing_vectors[0].encapsulation_key,
                                xwing_vectors[0].random),
           CH_EINVAL, "the encapsulation under a refused value", cpu);
    expect(ch_xwing_decapsulate(cpu, secret, xwing_vectors[0].ciphertext,
                                xwing_vectors[0].decapsulation_key),
           CH_EINVAL, "the decapsulation under a refused value", cpu);
    expect(all_are(encapsulation_key, sizeof encapsulation_key, FILL), 1, "no key is written", cpu);
    expect(all_are(ciphertext, sizeof ciphertext, FILL), 1, "no ciphertext is written", cpu);
    expect(all_are(secret, sizeof secret, FILL), 1, "no secret is written", cpu);
}

// The search of the dead stack. bin/residue_diff_host compares two runs
// with two decapsulation keys, and there the public matrix of ML-KEM
// differs too, so it cannot tell a secret of these calls from the matrix.
// This search looks for the secrets themselves: 8 bytes in a row of the
// expanded seed, of ML-KEM's secret vector, or of either shared secret that
// the combiner hashes.
#define STACK_BYTES 32768
#define WINDOW 8
// ML-KEM-768's secret vector, ByteEncode12 of three polynomials, which
// starts the decapsulation key (FIPS 203 Algorithm 16).
#define VECTOR_LEN ((size_t)384 * MLKEM_RANK_768)
#define EXPANDED_LEN 96

// test/stack_residue.c, compiled as a source of its own.
void stack_residue_take(volatile uint8_t *below, size_t n, uint8_t *copy);
const char *stack_residue_unsearched(void);

static uint8_t stack_copy[STACK_BYTES];
static uint8_t expanded[EXPANDED_LEN];
static uint8_t mlkem_key[MLKEM_DK_LEN_768];
static uint8_t mlkem_secret[MLKEM_SS_LEN];
static uint8_t x25519_secret[X25519_LEN];

static __attribute__((noinline)) void stack_snapshot(void) {
    volatile uint8_t below[STACK_BYTES];
    stack_residue_take(below, STACK_BYTES, stack_copy);
}

// Computes the secrets of the first vector, which the calls compute again.
static void secrets_compute(uint32_t cpu) {
    shake s;
    uint8_t widemul = widemul_of_cpu(cpu);
    shake256_init(&s);
    shake_absorb_cpu(cpu, &s, xwing_vectors[0].decapsulation_key, CH_XWING_DECAPSULATION_KEY_LEN);
    shake_squeeze_cpu(cpu, &s, expanded, sizeof expanded);
    mlkem_keygen_dk_rank(cpu, MLKEM_RANK_768, mlkem_key, expanded, expanded + 32);
    mlkem_decaps_rank(cpu, widemul, MLKEM_RANK_768, mlkem_secret, xwing_vectors[0].ciphertext,
                      mlkem_key);
    expect(widemul_x25519_cpu(cpu, widemul, x25519_secret, expanded + 64,
                              xwing_vectors[0].ciphertext + MLKEM_CIPHERTEXT_LEN),
           1, "the vector's X25519 share has a full order", 0);
}

static void stack_holds_none(const uint8_t *bytes, size_t n, const char *what) {
    for (size_t at = 0; at + WINDOW <= STACK_BYTES; at++) {
        for (size_t i = 0; i + WINDOW <= n; i++) {
            if (stack_copy[at] == bytes[i] && memcmp(stack_copy + at, bytes + i, WINDOW) == 0) {
                printf("FAIL X-Wing: 8 bytes of %s stay on the stack\n", what);
                failures++;
                return;
            }
        }
    }
}

static void stack_is_wiped(void) {
    stack_holds_none(expanded, sizeof expanded, "the expanded seed");
    stack_holds_none(mlkem_key, VECTOR_LEN, "ML-KEM's secret vector");
    stack_holds_none(mlkem_secret, sizeof mlkem_secret, "ML-KEM's shared secret");
    stack_holds_none(x25519_secret, sizeof x25519_secret, "X25519's shared secret");
}

static void calls_leave_no_secret(uint32_t cpu) {
    const char *unsearched = stack_residue_unsearched();
    if (unsearched != NULL) {
        printf("xwing: the dead stack is not searched: %s\n", unsearched);
        return;
    }
    secrets_compute(cpu);
    stack_snapshot();
    expect(ch_xwing_encapsulation_key(cpu, encapsulation_key, xwing_vectors[0].decapsulation_key),
           CH_OK, "the key derives before a search", 0);
    stack_snapshot();
    stack_is_wiped();
    expect(
        ch_xwing_encapsulate(cpu, ciphertext, secret, encapsulation_key, xwing_vectors[0].random),
        CH_OK, "the encapsulation before a search", 0);
    stack_snapshot();
    stack_is_wiped();
    expect(ch_xwing_decapsulate(cpu, secret, ciphertext, xwing_vectors[0].decapsulation_key), CH_OK,
           "the decapsulation before a search", 0);
    stack_snapshot();
    stack_is_wiped();
}

static void rows_hold(uint32_t cpu) {
    for (size_t i = 0; i < VECTORS; i++) {
        vector_holds(cpu, i);
    }
    for (size_t at = 0; at < MLKEM_CIPHERTEXT_LEN; at += 97) {
        changed_byte_changes_secret(cpu, at, 1);
    }
    for (size_t at = MLKEM_CIPHERTEXT_LEN; at < CH_XWING_CIPHERTEXT_LEN; at++) {
        changed_byte_changes_secret(cpu, at, 1);
    }
    // RFC 7748 section 5 masks this bit, and it still reaches the combiner.
    changed_byte_changes_secret(cpu, sizeof ciphertext - 1, 0x80);
    refusals_hold(cpu);
    calls_leave_no_secret(cpu);
}

int main(void) {
    uint32_t host = hash_host_cpu() | CH_CPU_CONSTANT_TIME_MULTIPLY;
    rows_hold(CH_CPU_PROBED);
    rows_hold(host);
    cpu_is_refused(0);
    cpu_is_refused(CH_CPU_CONSTANT_TIME_MULTIPLY);
    cpu_is_refused(CH_CPU_PROBED | 0x80000000U);
    if (failures != 0) {
        return 1;
    }
    printf("xwing: the draft's %zu vectors, changed ciphertexts, refused keys and the dead "
           "stack under CH_CPU_PROBED and under 0x%x, and every refused cpu value\n",
           VECTORS, (unsigned)host);
    return 0;
}
