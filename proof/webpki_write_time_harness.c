// Proves: webpki_time_len and webpki_write_time are memory safe and free of
// UB over every packed value and any buffer, that the second writes as many
// bytes as the first says, that they are a UTCTime through 2049 and a
// GeneralizedTime from 2050 on (RFC 5280 section 4.1.2.5), and that each
// character is a digit and the last one 'Z'. bin/certificate_sign_test reads
// dates back with webpki_read_time: the value of the digits is not proved.
#include "harness.h"

#include "webpki_time.c"

uint64_t nondet_u64(void);

int main(void) {
    uint8_t out[GENERALIZED_TIME_LEN + 2];
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof out);
    uint64_t packed = nondet_u64();
    wbuf w;
    wb_init(&w, out, cap);
    size_t len = webpki_time_len(packed);
    webpki_write_time(&w, packed);
    __CPROVER_assert(w.err == (len > cap), "it fails only where the buffer is short");
    if (!w.err) {
        int utc = packed < UINT64_C(20500101000000);
        __CPROVER_assert(w.len == len && len == (utc ? 15 : 17), "the length it said");
        __CPROVER_assert(out[0] == (utc ? 0x17 : 0x18) && out[1] == len - 2, "the Time's header");
        for (size_t i = 2; i < len - 1; i++) {
            __CPROVER_assert(out[i] >= '0' && out[i] <= '9', "a digit");
        }
        __CPROVER_assert(out[len - 1] == 'Z', "zulu");
    }
    return 0;
}
