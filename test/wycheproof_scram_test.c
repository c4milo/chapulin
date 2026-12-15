// ch_pbkdf2_hmac_sha256 against Wycheproof: every case of
// pbkdf2_hmacsha256_test.json, under the portable cpu value and under the
// host's hash bits (docs/decisions.md 330). ch_ct_compare makes each
// compare, as a caller's does. The Wycheproof hash test holds HMAC-SHA-256
// to hmac_sha256_test.json through hash.h's ch_hmac. The header is
// bin/wycheproof_scram_vectors.h, which make wycheproof writes.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>

#include "ch_assert.h"
#include "hash_host_cpu.h"
#include "scram.h"
#include "wycheproof_scram_vectors.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

// The longest key a PBKDF2 case derives here.
#define KEY_ROOM 128

// Runs each case under cpu. Returns the count of the cases that fail.
static size_t run(uint32_t cpu) {
    size_t failures = 0;
    for (size_t i = 0; i < COUNT(wp_pbkdf2); i++) {
        uint8_t key[KEY_ROOM];
        if (wp_pbkdf2[i].key_len > sizeof key) {
            printf("FAIL Wycheproof PBKDF2 tcId %d: a key of %zu bytes\n", wp_pbkdf2[i].tc_id,
                   wp_pbkdf2[i].key_len);
            exit(1);
        }
        int rc =
            ch_pbkdf2_hmac_sha256(cpu, wp_pbkdf2[i].password, wp_pbkdf2[i].password_len,
                                  wp_pbkdf2[i].salt, wp_pbkdf2[i].salt_len,
                                  wp_pbkdf2[i].iteration_count, key, wp_pbkdf2[i].key_len);
        if (rc != CH_OK || ch_ct_compare(key, wp_pbkdf2[i].key, wp_pbkdf2[i].key_len) != CH_OK) {
            printf("FAIL Wycheproof PBKDF2-HMAC-SHA-256 tcId %d under cpu 0x%x\n",
                   wp_pbkdf2[i].tc_id, (unsigned)cpu);
            failures++;
        }
    }
    return failures;
}

int main(void) {
    uint32_t values[HASH_HOST_CPU_VALUES];
    size_t value_count = hash_host_cpu_values(values);
    size_t failures = 0;
    for (size_t i = 0; i < value_count; i++) {
        failures += run(values[i]);
    }
    if (failures != 0) {
        return 1;
    }
    printf("Wycheproof SCRAM parts: %zu PBKDF2-HMAC-SHA-256 keys under %zu cpu values; every one "
           "matches\n",
           COUNT(wp_pbkdf2), value_count);
    return 0;
}
