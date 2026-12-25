// xchacha20.h's calls against Wycheproof's XChaCha20-Poly1305 suite
// (test/gen_wycheproof_xchacha20.py, docs/decisions.md 362), under
// CH_CPU_PROBED and under the bits this CPU has of what the AEAD runs on
// (test/xchacha20_host_cpu.h). A valid case must open to its message and
// seal to its ciphertext and tag. An invalid case must not open. The
// header is bin/wycheproof_xchacha20_vectors.h, which make wycheproof
// writes.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "ch_assert.h"
#include "wycheproof_xchacha20_vectors.h"
#include "xchacha20.h"
#include "xchacha20_host_cpu.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#define CASES (sizeof wp_xchacha20 / sizeof wp_xchacha20[0])

// The longest message of the suite is shorter than this.
#define MESSAGE_ROOM 1024

static int opens(uint32_t cpu, size_t i) {
    uint8_t plaintext[MESSAGE_ROOM];
    int rc =
        ch_xchacha20_poly1305_open(cpu, wp_xchacha20[i].key, wp_xchacha20[i].nonce,
                                   wp_xchacha20[i].aad, wp_xchacha20[i].aad_len, wp_xchacha20[i].ct,
                                   wp_xchacha20[i].len, wp_xchacha20[i].tag, plaintext);
    return rc == CH_OK && memcmp(plaintext, wp_xchacha20[i].msg, wp_xchacha20[i].len) == 0;
}

static int seals(uint32_t cpu, size_t i) {
    uint8_t ciphertext[MESSAGE_ROOM];
    uint8_t tag[CH_XCHACHA20_TAG_LEN];
    int rc = ch_xchacha20_poly1305_seal(cpu, wp_xchacha20[i].key, wp_xchacha20[i].nonce,
                                        wp_xchacha20[i].aad, wp_xchacha20[i].aad_len,
                                        wp_xchacha20[i].msg, wp_xchacha20[i].len, ciphertext, tag);
    return rc == CH_OK && memcmp(ciphertext, wp_xchacha20[i].ct, wp_xchacha20[i].len) == 0 &&
           memcmp(tag, wp_xchacha20[i].tag, sizeof tag) == 0;
}

static size_t failures_under(uint32_t cpu) {
    size_t failures = 0;
    for (size_t i = 0; i < CASES; i++) {
        if (wp_xchacha20[i].len > MESSAGE_ROOM) {
            printf("FAIL Wycheproof XChaCha20-Poly1305 tcId %d: a message past MESSAGE_ROOM\n",
                   wp_xchacha20[i].tc_id);
            failures++;
            continue;
        }
        if (opens(cpu, i) != wp_xchacha20[i].valid || seals(cpu, i) != wp_xchacha20[i].valid) {
            printf("FAIL Wycheproof XChaCha20-Poly1305 tcId %d under 0x%x: %s\n",
                   wp_xchacha20[i].tc_id, (unsigned)cpu,
                   wp_xchacha20[i].valid ? "a valid case failed" : "an invalid case was taken");
            failures++;
        }
    }
    return failures;
}

int main(void) {
    uint32_t host = xchacha20_host_cpu();
    size_t failures = failures_under(CH_CPU_PROBED) + failures_under(host);
    if (failures != 0) {
        return 1;
    }
    printf("Wycheproof XChaCha20-Poly1305: %zu cases under CH_CPU_PROBED and under 0x%x; every one "
           "matches\n",
           CASES, (unsigned)host);
    return 0;
}
