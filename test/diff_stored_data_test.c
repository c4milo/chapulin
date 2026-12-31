// The calls for stored data against the Lean spec process that
// test/diff_test.c drives: xwing.h's three against
// spec/lean/Spec/XWing.lean, and aes256_gcm.h's two against
// spec/lean/Spec/Gcm.lean at an IV of 256 bits (docs/decisions.md 370 and
// 371). Each X-Wing round runs under CH_CPU_PROBED and under the bits this
// CPU has.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "aes256_gcm.h"
#include "ch_assert.h"
#include "hash_host_cpu.h"
#include "xwing.h"

#include "diff_driver.h"

#define XWING_ROUNDS 6
// Three blocks and one byte, as test/diff_gcm.h caps its rows.
#define GCM_MAX 49
#define GCM_CPU (CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES)

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static char command[2 * (CH_XWING_ENCAPSULATION_KEY_LEN + CH_XWING_CIPHERTEXT_LEN) + 64];
static char want[2 * (CH_XWING_ENCAPSULATION_KEY_LEN + CH_XWING_CIPHERTEXT_LEN) + 64];

// Appends a space and the hex of n bytes to text.
static void append(char *text, const uint8_t *p, size_t n) {
    size_t at = strlen(text);
    if (at != 0) {
        text[at++] = ' ';
    }
    (void)hex_encode(text + at, p, n);
}

static void ask(const char *op, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    (void)snprintf(command, sizeof command, "%s", op);
    append(command, a, a_len);
    if (b != NULL) {
        append(command, b, b_len);
    }
    want[0] = 0;
}

static void encapsulate_row(uint32_t cpu, const uint8_t *key, uint8_t *ciphertext, int rc_want) {
    uint8_t random[CH_XWING_RANDOM_LEN];
    uint8_t secret[CH_XWING_SHARED_SECRET_LEN];
    rng_fill(random, sizeof random);
    if (ch_xwing_encapsulate(cpu, ciphertext, secret, key, random) != rc_want) {
        die("ch_xwing_encapsulate gives another answer than the row wants");
    }
    ask("xwing_encaps", key, CH_XWING_ENCAPSULATION_KEY_LEN, random, sizeof random);
    if (rc_want == CH_OK) {
        append(want, ciphertext, CH_XWING_CIPHERTEXT_LEN);
        append(want, secret, sizeof secret);
    }
    expect(command, rc_want == CH_OK ? want : "FAIL");
}

static void decapsulate_row(uint32_t cpu, const uint8_t *seed, const uint8_t *ciphertext,
                            int rc_want) {
    uint8_t secret[CH_XWING_SHARED_SECRET_LEN];
    if (ch_xwing_decapsulate(cpu, secret, ciphertext, seed) != rc_want) {
        die("ch_xwing_decapsulate gives another answer than the row wants");
    }
    ask("xwing_decaps", seed, CH_XWING_DECAPSULATION_KEY_LEN, ciphertext, CH_XWING_CIPHERTEXT_LEN);
    append(want, secret, sizeof secret);
    expect(command, rc_want == CH_OK ? want : "FAIL");
}

static void xwing_round(uint32_t cpu) {
    uint8_t seed[CH_XWING_DECAPSULATION_KEY_LEN];
    uint8_t key[CH_XWING_ENCAPSULATION_KEY_LEN];
    uint8_t ciphertext[CH_XWING_CIPHERTEXT_LEN];
    uint8_t refused[CH_XWING_CIPHERTEXT_LEN];
    rng_fill(seed, sizeof seed);
    if (ch_xwing_encapsulation_key(cpu, key, seed) != CH_OK) {
        die("ch_xwing_encapsulation_key refused a value");
    }
    ask("xwing_encapsulation_key", seed, sizeof seed, NULL, 0);
    append(want, key, sizeof key);
    expect(command, want);
    encapsulate_row(cpu, key, ciphertext, CH_OK);
    decapsulate_row(cpu, seed, ciphertext, CH_OK);
    // A changed byte gives another secret, and the spec gives the same one.
    ciphertext[rng_below(sizeof ciphertext)] ^= 1;
    decapsulate_row(cpu, seed, ciphertext, CH_OK);
    memset(ciphertext + sizeof ciphertext - 32, 0, 32);
    decapsulate_row(cpu, seed, ciphertext, CH_EINVAL);
    memset(key, 0xff, 3);
    encapsulate_row(cpu, key, refused, CH_EINVAL);
}

static void gcm_row(size_t aad_len, size_t n) {
    uint8_t key[CH_AES256_GCM_KEY_LEN];
    uint8_t nonce[CH_AES256_GCM_NONCE_LEN];
    uint8_t aad[GCM_MAX];
    uint8_t message[GCM_MAX];
    uint8_t sealed[GCM_MAX];
    uint8_t opened[GCM_MAX];
    uint8_t tag[CH_AES256_GCM_TAG_LEN];
    rng_fill(key, sizeof key);
    rng_fill(nonce, sizeof nonce);
    rng_fill(aad, aad_len);
    rng_fill(message, n);
    if (ch_aes256_gcm_seal(GCM_CPU, key, nonce, aad, aad_len, message, n, sealed, tag) != CH_OK) {
        die("ch_aes256_gcm_seal refused a row");
    }
    ask("aes256gcm_seal", key, sizeof key, nonce, sizeof nonce);
    append(command, aad, aad_len);
    append(command, message, n);
    append(want, sealed, n);
    append(want, tag, sizeof tag);
    expect(command, want);
    if (rng_below(2) == 1) {
        tag[rng_below(sizeof tag)] ^= 1;
    }
    int rc = ch_aes256_gcm_open(GCM_CPU, key, nonce, aad, aad_len, sealed, n, tag, opened);
    ask("aes256gcm_open", key, sizeof key, nonce, sizeof nonce);
    append(command, aad, aad_len);
    append(command, sealed, n);
    append(command, tag, sizeof tag);
    append(want, opened, n);
    expect(command, rc == CH_OK ? want : "fail");
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff stored data: seed 0x%016llx\n", (unsigned long long)rng_seed_from_env());
    spawn_spec(path);
    expect("selftest", "ok");
    for (int round = 0; round < XWING_ROUNDS; round++) {
        xwing_round(CH_CPU_PROBED);
        xwing_round(hash_host_cpu() | CH_CPU_CONSTANT_TIME_MULTIPLY);
    }
    for (size_t aad_len = 0; aad_len <= GCM_MAX; aad_len += 7) {
        for (size_t n = 0; n <= GCM_MAX; n += 5) {
            gcm_row(aad_len, n);
        }
    }
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    (void)printf("diff stored data: %ld comparisons, C == spec\n", comparisons);
    return 0;
}
