// The ROLE=server flight handlers: srv_flight.c driven over srv_message.c,
// srv_cookie.c and srv_auth.c. docs/server.md names this binary
// bin/srv_flight_test.
//
// Its own main, separate from bin/srv_test, for one reason:
// test/srv_flight_tests.h defines srv_parse_client_hello itself, so the
// flight cases drive every answer the parser's contract admits rather than
// only the ones a real hello produces. That definition and srv_parser.c
// cannot link into one object, and the flight handlers are what this binary
// is about.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buf.h"
#include "ch_assert.h"
#include "rand.h"
#include "srv_auth.h"
#include "srv_cookie.h"
#include "srv_flight.h"
#include "srv_message.h"
#include "srv_parser.h"

// hkdf.c reaches this on a contract breach, and srv_cookie.c calls hkdf.c, so
noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// srv_flight.c draws the key exchange scalar and the ServerHello random
// through this hook. A counter, not entropy: the flight cases compare
// structure and codes rather than bytes, and a fixed stream replays a
// failure exactly. Never a source for ch_rand_bytes outside tests.
void ch_rand_bytes(uint8_t *p, size_t n) {
    static uint8_t counter = 1;
    for (size_t i = 0; i < n; i++) {
        p[i] = counter++;
    }
}

static int failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                          \
    } while (0)

// The x25519 cases drive the group whose 32-byte share they spell out,
// test/srv_flight_kex_tests.h drives X25519MLKEM768, and
// test/srv_flight_mlkem1024_tests.h drives ML-KEM-1024. Every server build
// holds all three, so no build define changes which bytes these compare.

// The ch_cfg.cpu a host build's flight_reset writes into every case: the
// probe's bit and the AES instructions, unless a case of
// test/srv_flight_suite_tests.h says otherwise (docs/decisions.md 81 and
// 89). Every other build has no such field, and flight_reset writes
// nothing.
#ifdef CH_CPU_RUNTIME
static uint32_t flight_cpu = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_AES;
#define FLIGHT_CPU(cfg) ((cfg).cpu = flight_cpu)
#else
#define FLIGHT_CPU(cfg) ((void)0)
#endif

#include "session_report_tests.h"
#include "srv_alpn_tests.h"
#include "srv_flight_cookie_tests.h"
#include "srv_flight_groups_tests.h"
#include "srv_flight_kex_tests.h"
#include "srv_flight_keys_tests.h"
#include "srv_flight_mlkem1024_tests.h"
#include "srv_flight_p256_tests.h"
#include "srv_flight_p521_tests.h"
#include "srv_flight_suite_tests.h"
#include "srv_flight_tests.h"
#include "srv_resume_issue_tests.h"
#include "srv_resume_tests.h"

int main(void) {
    test_session_report();
    test_flight_begin();
    test_flight_select();
#ifdef CH_SUITE_AES_GCM
    test_flight_select_suite();
    test_flight_key_suite();
    test_flight_retry_suite();
    test_flight_cookie_suite_length();
#endif
#if defined(CH_CPU_RUNTIME) && defined(CH_SUITE_AES_GCM)
    test_flight_without_aes();
#endif
    test_flight_alpn();
    test_alpn_choose();
    test_flight_read_hello();
    test_flight_server_name();
    test_flight_retry();
    test_flight_retry_foreign_cookie();
    test_flight_retry_short_cookie();
    test_flight_retry_adds_psk();
    test_flight_server_hello();
    test_flight_keys();
    test_flight_select_group();
    test_flight_group_set_begin();
    test_flight_group_set_select();
    test_flight_group_set_retry();
    test_flight_hybrid_secret();
    test_flight_hybrid_refusals();
    test_flight_hybrid_retry();
    test_flight_select_mlkem1024();
    test_flight_mlkem1024_secret();
    test_flight_mlkem1024_refusals();
    test_flight_mlkem1024_retry();
    test_flight_select_p256();
    test_flight_p256_secret();
    test_flight_p256_refusals();
    test_flight_p256_retry();
#ifdef CH_SRV_P521
    run_flight_p521_tests();
#endif
    test_flight_auth();
    test_flight_record_size_limit_reply();
    test_flight_finish();
    test_flight_finished_length();
    test_resume_select();
    test_resume_binder();
    test_resume_order();
    test_resume_previous_key();
    test_retry_zeroed_selection();
    test_resume_after_retry();
    test_resume_binder_hash();
    test_resume_issue();
    if (failures == 0) {
        (void)printf("srv_flight: the flight handlers write and refuse as srv_flight.h states\n");
    }
    return failures != 0;
}
