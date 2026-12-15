// The Retry token calls under each cpu value (docs/decisions.md 330). Both
// calls refuse a value the object refuses, and then write nothing. Each
// value the object takes mints the same bytes, because both paths of the
// tag's HMAC-SHA-256 compute one tag. A token minted under one value checks
// under each other one.
//
// test/srv_quic_test.c includes this file in a device object, which takes 0
// alone. test/quic_loop_cpu.h includes it in the host object, over
// test/test_cpu.h's values. That object takes the last two values. The first
// is CH_CPU_PROBED alone, which runs the portable HMAC. The second is every
// bit of the architecture, less each bit whose instructions this CPU lacks.
// Each file includes this one after CHECK.
#ifndef CH_TEST_QUIC_TOKEN_CPU_TESTS_H
#define CH_TEST_QUIC_TOKEN_CPU_TESTS_H

#include <string.h>

#include "quic_token.h"

#ifdef CH_CPU_RUNTIME
#include "test_cpu.h"

#define TOKEN_CPU_VALUES TEST_CPU_VALUES
static uint32_t token_cpu_value(size_t i) {
    return test_cpu_value(i);
}
static int token_cpu_taken(size_t i) {
    return test_cpu_taken(i);
}
#else
// A device object defines no bit (cpu.h). It refuses the bit a host object
// names CH_CPU_PROBED, and the top bit, and it takes 0.
static const uint32_t token_cpu_values[] = {1, 0x80000000U, 0};
#define TOKEN_CPU_VALUES (sizeof token_cpu_values / sizeof token_cpu_values[0])
static uint32_t token_cpu_value(size_t i) {
    return token_cpu_values[i];
}
static int token_cpu_taken(size_t i) {
    return token_cpu_values[i] == 0;
}
#endif

// Whether each of the n bytes at p holds 0xa5, which a case writes before a
// call that must write nothing.
static int token_cpu_untouched(const void *p, size_t n) {
    const uint8_t *bytes = p;
    for (size_t i = 0; i < n; i++) {
        if (bytes[i] != 0xa5) {
            return 0;
        }
    }
    return 1;
}

static void test_token_cpu_values(void) {
    static const uint8_t key[CH_QUIC_TOKEN_KEY_LEN] = {0x5a, 0x01, 0x02, 0x03};
    static const uint8_t address[6] = {198, 51, 100, 7, 0x11, 0x51};
    ch_quic_retry_cids cids;
    memset(&cids, 0, sizeof cids);
    memset(cids.original_dcid, 0x44, 8);
    cids.original_dcid_len = 8;
    memset(cids.retry_scid, 0x88, 4);
    cids.retry_scid_len = 4;

    // The last value is one the object takes, so its token is the reference.
    uint8_t reference[CH_QUIC_TOKEN_MAX];
    size_t reference_len = 0;
    CHECK(token_cpu_taken(TOKEN_CPU_VALUES - 1));
    CHECK(ch_srv_quic_token_mint(token_cpu_value(TOKEN_CPU_VALUES - 1), key, CH_QUIC_VERSION_1,
                                 address, sizeof address, &cids, 1000, reference, sizeof reference,
                                 &reference_len) == CH_OK);

    for (size_t i = 0; i < TOKEN_CPU_VALUES; i++) {
        uint32_t cpu = token_cpu_value(i);
        uint8_t token[CH_QUIC_TOKEN_MAX];
        size_t n = 77;
        ch_quic_retry_cids got;
        memset(token, 0xa5, sizeof token);
        memset(&got, 0xa5, sizeof got);
        int minted = ch_srv_quic_token_mint(cpu, key, CH_QUIC_VERSION_1, address, sizeof address,
                                            &cids, 1000, token, sizeof token, &n);
        int checked = ch_srv_quic_token_check(cpu, key, CH_QUIC_VERSION_1, reference, reference_len,
                                              address, sizeof address, 1001, 10, &got);
        if (!token_cpu_taken(i)) {
            CHECK(minted == CH_EINVAL && n == 77 && token_cpu_untouched(token, sizeof token));
            CHECK(checked == CH_EINVAL && token_cpu_untouched(&got, sizeof got));
            continue;
        }
        CHECK(minted == CH_OK && n == reference_len && memcmp(token, reference, n) == 0);
        CHECK(checked == CH_OK && got.original_dcid_len == 8 && got.retry_scid_len == 4 &&
              memcmp(got.original_dcid, cids.original_dcid, 8) == 0 &&
              memcmp(got.retry_scid, cids.retry_scid, 4) == 0);
    }
}

#endif
