// The parse's answer on a certificate's values (webpki_cert.values,
// docs/decisions.md 265) against webpki_values_ok, for test/webpki_cert_test.c.
// Each byte of each corpus certificate is changed in turn, one bit pattern
// at a time. Where the parse still accepts the result, its answer must be
// webpki_values_ok's. A change inside a Name's string or an extension's
// value keeps the DER that the parse frames, so these are the bytes that
// reach the two checks. Included by that file alone, after its CHECK
// macro and its flight reader.
#ifndef CH_TEST_WEBPKI_CERT_VALUES_H
#define CH_TEST_WEBPKI_CERT_VALUES_H

#include <stdint.h>
#include <string.h>

#include "webpki.h"

// The bit patterns each byte takes in turn: the low bit, which moves a
// character inside its set or out of it, and the high bit, which moves a
// byte out of ASCII.
static const uint8_t values_flips[] = {0x01, 0x80};

// The changed certificate: as long as any certificate the parse takes.
static uint8_t values_changed[CH_WEBPKI_CERT_MAX];

// Every one-byte change of cert, parsed under arm. Returns the count of
// changes the parse accepted, and adds the count whose values it refused
// to *refused.
static size_t check_value_flips(const uint8_t *cert, size_t cert_len, int arm, size_t *refused) {
    size_t accepted = 0;
    if (cert_len > sizeof values_changed) {
        return 0; // over CH_WEBPKI_CERT_MAX, which the parse refuses whatever its bytes
    }
    memcpy(values_changed, cert, cert_len);
    for (size_t at = 0; at < cert_len; at++) {
        for (size_t k = 0; k < sizeof values_flips; k++) {
            values_changed[at] = (uint8_t)(cert[at] ^ values_flips[k]);
            webpki_cert c;
            uint8_t alert = ALERT_BAD_CERTIFICATE;
            if (webpki_parse_certificate(values_changed, cert_len, arm, &c, &alert) == CH_OK) {
                int hold = webpki_values_ok(values_changed, cert_len);
                CHECK(c.values == (hold ? WEBPKI_VALUES_HOLD : WEBPKI_VALUES_REFUSED));
                accepted++;
                *refused += (size_t)!hold;
            }
        }
        values_changed[at] = cert[at];
    }
    return accepted;
}

// check_value_flips over each entry of each corpus chain, under the arm
// the walk reads it with. Both answers occur many times, so a check that
// gave one answer alone would fail here.
static void test_value_flips(void) {
    size_t accepted = 0;
    size_t refused = 0;
    for (size_t i = 0; i < sizeof webpki_corpus_chains / sizeof webpki_corpus_chains[0]; i++) {
        flight f;
        if (!read_flight(webpki_corpus_chains[i].message, webpki_corpus_chains[i].message_len,
                         &f)) {
            continue; // the rows read_flight refuses are test_corpus's
        }
        for (size_t entry = 0; entry < f.count; entry++) {
            accepted += check_value_flips(f.cert[entry], f.cert_len[entry], entry > 0, &refused);
        }
    }
    (void)printf("webpki_cert: %zu one-byte changes parsed, %zu with refused values\n", accepted,
                 refused);
    CHECK(refused > 0 && refused < accepted);
}

#endif
