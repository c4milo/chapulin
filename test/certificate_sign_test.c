// ch_certificate_sign (docs/decisions.md 364) against certificates that
// OpenSSL wrote (certificate_sign_vectors.h), under CH_CPU_PROBED and under
// the multiply bit. The walk of a client's TRUST=webpki session (webpki.c)
// takes each server's certificate under its authority as the one anchor. The
// walk that a server runs over its client's chain takes each client's
// certificate. The binary builds as a host object with
// CH_CERTIFICATE_REQUEST.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "certificate_request.h"
#include "certificate_request_vectors.h"
#include "certificate_sign_vectors.h"
#include "ch_assert.h"
#include "test_cpu.h"
#include "webpki.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            printf("FAIL certificate_sign: %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

static const uint32_t cpus[] = {CH_CPU_PROBED, CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY};
static const uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN] = {1, 2, 3};
// The vectors' serial with its first two bits clear, which the call sets to 01.
static const uint8_t serial[CH_CERTIFICATE_SERIAL_LEN] = {
    0x01, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43};
static const char host[] = "db-1.compute.internal";

// 2026-12-26T09:00:00Z, seven days later, 2050-01-01T00:00:00Z, and the
// authority's last second, 2060-01-01T00:00:00Z.
#define START UINT64_C(1798275600)
#define END (START + UINT64_C(7) * 86400)
#define YEAR_2050 UINT64_C(2524608000)
#define AUTHORITY_END UINT64_C(2840140800)

#define BUFFER_CAP CH_CERTIFICATE_LEN_MAX(sizeof authority, sizeof host - 1)

static ch_dns_name text_name(const char *text) {
    return (ch_dns_name){.name = (const uint8_t *)text, .len = strlen(text)};
}

static ch_certificate_order good_order(void) {
    return (ch_certificate_order){
        .request = openssl_request,
        .request_len = sizeof openssl_request,
        .authority = authority,
        .authority_len = sizeof authority,
        .authority_priv = authority_priv,
        .noise = noise,
        .serial = serial,
        .name = text_name(host),
        .not_before = START,
        .not_after = END,
    };
}

static int sign_rc(uint32_t cpu, const ch_certificate_order *order) {
    static uint8_t
        der[CH_CERTIFICATE_LEN_MAX(CH_CERTIFICATE_AUTHORITY_LEN_MAX, CH_DNS_NAME_LEN_MAX)];
    size_t der_len = 1;
    int rc = ch_certificate_sign(cpu, order, der, sizeof der, &der_len);
    CHECK((rc == CH_OK) == (der_len != 0));
    CHECK(rc == CH_OK || rc == CH_EINVAL);
    return rc;
}

// The authority as a trust anchor.
static ch_trust_anchor authority_anchor(void) {
    webpki_cert root;
    uint8_t alert = 0;
    CHECK(webpki_parse_anchor_certificate(authority, sizeof authority, WEBPKI_ARM_ISSUER, &root,
                                          &alert) == CH_OK);
    return (ch_trust_anchor){.name = root.subject,
                             .name_len = root.subject_len,
                             .spki = root.spki_tlv,
                             .spki_len = root.spki_tlv_len};
}

// Writes the certificate_list that holds der alone, and returns its length.
static size_t one_entry(uint8_t *list, size_t list_cap, const uint8_t *der, size_t der_len) {
    wbuf w;
    wb_init(&w, list, list_cap);
    wb_u24(&w, (uint32_t)der_len);
    wb_bytes(&w, der, der_len);
    wb_u16(&w, 0);
    CHECK(!w.err);
    return w.len;
}

// The verdict of a session that reads der as the whole chain, at now, for
// the host name, with the authority as its one anchor.
static int walk(uint32_t cpu, const uint8_t *der, size_t der_len, const char *name, uint64_t now) {
    static uint8_t list[4096];
    const ch_trust_anchor anchor = authority_anchor();
    uint8_t alert = 0;
    ch_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.cpu = cpu;
    cfg.anchors = &anchor;
    cfg.anchor_count = 1;
    cfg.hostname = (const uint8_t *)name;
    cfg.hostname_len = strlen(name);
    webpki_leaf_info leaf;
    return webpki_verify_chain(list, one_entry(list, sizeof list, der, der_len), &cfg, now, &leaf,
                               &alert);
}

// The verdict of a server that asked its client for a certificate and reads
// der as the client's whole chain, at now, with the authority as its one
// anchor.
static int walk_client(uint32_t cpu, const uint8_t *der, size_t der_len, uint64_t now) {
    static uint8_t list[4096];
    const ch_trust_anchor anchor = authority_anchor();
    const webpki_client_trust trust = {.anchors = &anchor, .anchor_count = 1, .cpu = cpu};
    webpki_leaf_info leaf;
    uint8_t spki_hash[CH_SPKI_PIN_LEN];
    uint8_t alert = 0;
    return webpki_verify_client_chain(list, one_entry(list, sizeof list, der, der_len), &trust, now,
                                      &leaf, spki_hash, &alert);
}

// The signed part is OpenSSL's, byte for byte, for both forms of a date.
static void test_bytes(uint32_t cpu) {
    static const struct {
        const uint8_t *info;
        size_t info_len;
        uint64_t not_before;
        uint64_t not_after;
    } rows[] = {
        {openssl_info_utc,         sizeof openssl_info_utc,         START,         END      },
        {openssl_info_generalized, sizeof openssl_info_generalized, YEAR_2050 - 1, YEAR_2050},
    };
    for (size_t i = 0; i < COUNT(rows); i++) {
        ch_certificate_order order = good_order();
        order.not_before = rows[i].not_before;
        order.not_after = rows[i].not_after;
        uint8_t der[BUFFER_CAP];
        size_t der_len = 0;
        CHECK(ch_certificate_sign(cpu, &order, der, sizeof der, &der_len) == CH_OK);
        // The outer header is four bytes, for a length of 256 or more.
        CHECK(der_len > 4 + rows[i].info_len &&
              memcmp(der + 4, rows[i].info, rows[i].info_len) == 0);
        CHECK(walk(cpu, der, der_len, host, order.not_before) == CH_OK);
        CHECK(walk(cpu, der, der_len, host, order.not_after) == CH_OK);
        CHECK(walk(cpu, der, der_len, host, order.not_before - 1) == CH_EAUTH);
        CHECK(walk(cpu, der, der_len, host, order.not_after + 1) == CH_EAUTH);
        CHECK(walk(cpu, der, der_len, "db-2.compute.internal", order.not_before) == CH_EAUTH);
    }
}

// A certificate for a client is OpenSSL's too. A server takes it from its
// client, and a client refuses it from its server. A certificate for a
// server gets the two opposite verdicts.
static void test_purpose(uint32_t cpu) {
    uint8_t want[sizeof openssl_info_utc];
    memcpy(want, openssl_info_utc, sizeof want);
    want[OPENSSL_PURPOSE_AT] = 0x02;
    ch_certificate_order order = good_order();
    uint8_t der[BUFFER_CAP];
    size_t der_len = 0;
    CHECK(ch_certificate_sign(cpu, &order, der, sizeof der, &der_len) == CH_OK);
    CHECK(walk(cpu, der, der_len, host, START) == CH_OK);
    CHECK(walk_client(cpu, der, der_len, START) == CH_EPROTO);
    order.purpose = CH_CERTIFICATE_PURPOSE_CLIENT;
    CHECK(ch_certificate_sign(cpu, &order, der, sizeof der, &der_len) == CH_OK);
    CHECK(der_len > 4 + sizeof want && memcmp(der + 4, want, sizeof want) == 0);
    CHECK(walk_client(cpu, der, der_len, START) == CH_OK);
    CHECK(walk_client(cpu, der, der_len, END + 1) == CH_EAUTH);
    CHECK(walk(cpu, der, der_len, host, START) == CH_EPROTO);
    for (unsigned purpose = CH_CERTIFICATE_PURPOSE_CLIENT + 1; purpose <= UINT8_MAX; purpose++) {
        order.purpose = (uint8_t)purpose;
        CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    }
}

// An authority whose extendedKeyUsage names one purpose signs for that
// purpose alone. A walk whose anchor carries the authority's certificate
// refuses every other certificate under it.
static void test_authority_purpose(uint32_t cpu) {
    uint8_t limited[sizeof authority_client_only];
    memcpy(limited, authority_client_only, sizeof limited);
    ch_certificate_order order = good_order();
    order.authority = limited;
    order.authority_len = sizeof limited;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    order.purpose = CH_CERTIFICATE_PURPOSE_CLIENT;
    CHECK(sign_rc(cpu, &order) == CH_OK);
    limited[AUTHORITY_CLIENT_ONLY_PURPOSE_AT] = 0x01;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    order.purpose = CH_CERTIFICATE_PURPOSE_SERVER;
    CHECK(sign_rc(cpu, &order) == CH_OK);
}

// Each name's length moves the length fields around it, and those are the
// same under each CPU value, so one value runs every length. The request
// comes from ch_certificate_request_write here, for another name.
static void test_names(uint32_t cpu) {
    uint8_t request[CH_CERTIFICATE_REQUEST_LEN_MAX(11, 1)];
    const ch_dns_name asked = text_name("example.com");
    ch_certificate_order order = good_order();
    CHECK(ch_certificate_request_write(cpu, openssl_priv, noise, &asked, 1, request, sizeof request,
                                       &order.request_len) == CH_OK);
    order.request = request;
    char text[CH_DNS_NAME_LEN_MAX + 1] = {0};
    size_t step = cpu == CH_CPU_PROBED ? 50 : 1;
    for (size_t len = 3; len <= CH_DNS_NAME_LEN_MAX; len += step) {
        for (size_t i = 0; i < len; i++) {
            text[i] = i % 2 == 1 && i + 1 < len ? '.' : 'a';
        }
        order.name = text_name(text);
        uint8_t der[CH_CERTIFICATE_LEN_MAX(sizeof authority, CH_DNS_NAME_LEN_MAX)];
        size_t der_len = 0;
        CHECK(ch_certificate_sign(cpu, &order, der, CH_CERTIFICATE_LEN_MAX(sizeof authority, len),
                                  &der_len) == CH_OK);
        CHECK(walk(cpu, der, der_len, text, START) == CH_OK);
    }
    order.name = text_name("*.compute.internal");
    CHECK(sign_rc(cpu, &order) == CH_OK);
    static const char *const bad[] = {"", "internal", "10.0.0.1", "a..b", "a_b.c", "*.internal"};
    for (size_t i = 0; i < COUNT(bad); i++) {
        order.name = text_name(bad[i]);
        CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    }
}

// One byte of space less than a certificate can need is refused, and nothing
// is written past the buffer.
static void test_capacity(uint32_t cpu) {
    const ch_certificate_order order = good_order();
    // The outer header, the info and its algorithm, and a BIT STRING of the
    // longest signature, 72 bytes.
    const size_t least = 4 + sizeof openssl_info_utc + 12 + 3 + 72;
    const size_t caps[] = {0,         1,     4,         sizeof openssl_info_utc,
                           least - 1, least, least + 1, BUFFER_CAP};
    for (size_t i = 0; i < COUNT(caps); i++) {
        uint8_t der[BUFFER_CAP];
        size_t der_len = 1;
        memset(der, 0x5a, sizeof der);
        CHECK(ch_certificate_sign(cpu, &order, der, caps[i], &der_len) ==
              (caps[i] < least ? CH_ECAP : CH_OK));
        CHECK(der_len <= caps[i] && (der_len == 0) == (caps[i] < least));
        for (size_t at = caps[i]; at < sizeof der; at++) {
            CHECK(der[at] == 0x5a);
        }
    }
}

// The serial is positive and 16 bytes for any first byte.
static void test_serial(uint32_t cpu) {
    static const uint8_t first[] = {0x00, 0x3f, 0x40, 0x7f, 0x80, 0xff};
    for (size_t i = 0; i < COUNT(first); i++) {
        uint8_t drawn[CH_CERTIFICATE_SERIAL_LEN] = {first[i], 0x99};
        ch_certificate_order order = good_order();
        order.serial = drawn;
        uint8_t der[BUFFER_CAP];
        size_t der_len = 0;
        CHECK(ch_certificate_sign(cpu, &order, der, sizeof der, &der_len) == CH_OK);
        // Behind the two headers and the version.
        const uint8_t *field = der + 4 + 4 + 5;
        CHECK(field[0] == 0x02 && field[1] == sizeof drawn);
        CHECK((field[2] & 0xc0) == 0x40 && (field[2] & 0x3f) == (first[i] & 0x3f));
        CHECK(memcmp(field + 3, drawn + 1, sizeof drawn - 1) == 0);
    }
}

// Every byte of the request is under the signature, in the signature, or
// fixed. So a request with one bit changed is refused, and so is one that is
// cut or has a byte after it.
static void test_request_changed(uint32_t cpu) {
    uint8_t changed[sizeof openssl_request + 1] = {0};
    ch_certificate_order order = good_order();
    order.request = changed;
    for (size_t i = 0; i < sizeof openssl_request; i++) {
        memcpy(changed, openssl_request, sizeof openssl_request);
        changed[i] ^= (uint8_t)(1U << (i % 8));
        CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    }
    memcpy(changed, openssl_request, sizeof openssl_request);
    CHECK(sign_rc(cpu, &order) == CH_OK);
    for (size_t len = 0; len < sizeof openssl_request; len++) {
        order.request_len = len;
        CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    }
    order.request_len = sizeof changed;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
}

// The place of the want_len bytes at want in the authority's certificate.
static size_t place_of(const uint8_t *want, size_t want_len) {
    for (size_t i = 0; i + want_len <= sizeof authority; i++) {
        if (memcmp(authority + i, want, want_len) == 0) {
            return i;
        }
    }
    CHECK(0);
    return 0;
}

// No rule reads the signature of the authority's certificate on itself, so
// each case changes one byte of the certificate.
static void test_authority(uint32_t cpu) {
    static const uint8_t key_identifier[] = {0x06, 0x03, 0x55, 0x1d, 0x0e};
    static const uint8_t constraints[] = {0x06, 0x03, 0x55, 0x1d, 0x13};
    static const uint8_t usage[] = {0x03, 0x02, 0x02, 0x04};
    static const uint8_t name_tag[] = {0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c};
    static const uint8_t point[] = {0x03, 0x42, 0x00, 0x04};
    const struct {
        size_t at;
        uint8_t mask;
    } rows[] = {
        {place_of(key_identifier, sizeof key_identifier) + 4, 0x40}, // no subjectKeyIdentifier
        {place_of(constraints, sizeof constraints) + 4, 0x40}, // no basicConstraints
        {place_of(usage, sizeof usage) + 3, 0x0c}, // no keyCertSign
        {place_of(point, sizeof point) + 4, 0x01}, // another key
        {place_of(name_tag, sizeof name_tag) + 7, 0x80}, // no UTF-8 in a name
        {0, 0x01}, // no SEQUENCE
    };
    uint8_t changed[sizeof authority + 1] = {0};
    ch_certificate_order order = good_order();
    order.authority = changed;
    for (size_t i = 0; i < COUNT(rows); i++) {
        memcpy(changed, authority, sizeof authority);
        changed[rows[i].at] ^= rows[i].mask;
        CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    }
    memcpy(changed, authority, sizeof authority);
    CHECK(sign_rc(cpu, &order) == CH_OK);
    order.authority_len = sizeof changed;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    order.authority_len = sizeof authority - 1;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    order.authority = authority_no_subject;
    order.authority_len = sizeof authority_no_subject;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
    order = good_order();
    order.authority_priv = openssl_priv;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
}

static void test_dates(uint32_t cpu) {
    static const struct {
        uint64_t not_before;
        uint64_t not_after;
        int rc;
    } rows[] = {
        {START,          START + 1,              CH_OK    },
        {START,          START,                  CH_EINVAL},
        {START + 1,      START,                  CH_EINVAL},
        {0,              1,                      CH_OK    },
        {START,          AUTHORITY_END,          CH_OK    },
        {START,          AUTHORITY_END + 1,      CH_EINVAL},
        {START,          UINT64_C(253402300800), CH_EINVAL},
        {UINT64_MAX - 1, UINT64_MAX,             CH_EINVAL},
    };
    for (size_t i = 0; i < COUNT(rows); i++) {
        ch_certificate_order order = good_order();
        order.not_before = rows[i].not_before;
        order.not_after = rows[i].not_after;
        CHECK(sign_rc(cpu, &order) == rows[i].rc);
    }
}

// An authority with no end, 99991231235959Z, takes no year past 9999.
static void test_last_date(uint32_t cpu) {
    static const char end[] = "20600101000000Z";
    uint8_t changed[sizeof authority];
    memcpy(changed, authority, sizeof authority);
    memcpy(changed + place_of((const uint8_t *)end, sizeof end - 1), "99991231235959Z",
           sizeof end - 1);
    ch_certificate_order order = good_order();
    order.authority = changed;
    order.not_after = UINT64_C(253402300799);
    CHECK(sign_rc(cpu, &order) == CH_OK);
    order.not_after++;
    CHECK(sign_rc(cpu, &order) == CH_EINVAL);
}

static void test_refusals(void) {
    static const uint8_t zeros[32];
    ch_certificate_order order = good_order();
    for (size_t i = 0; i < TEST_CPU_VALUES; i++) {
        if (!test_cpu_taken(i)) {
            CHECK(sign_rc(test_cpu_values[i], &order) == CH_EINVAL);
        }
    }
    CHECK(sign_rc(cpus[0], NULL) == CH_EINVAL);
    const uint8_t **pointers[] = {&order.request,        &order.authority, &order.name.name,
                                  &order.authority_priv, &order.noise,     &order.serial};
    for (size_t i = 0; i < COUNT(pointers); i++) {
        const uint8_t *was = *pointers[i];
        *pointers[i] = NULL;
        CHECK(sign_rc(cpus[0], &order) == CH_EINVAL);
        *pointers[i] = was;
    }
    // The key, the noise and the serial.
    for (size_t i = 3; i < COUNT(pointers); i++) {
        const uint8_t *was = *pointers[i];
        *pointers[i] = zeros;
        CHECK(sign_rc(cpus[0], &order) == CH_EINVAL);
        *pointers[i] = was;
    }
    CHECK(sign_rc(cpus[0], &order) == CH_OK);
}

int main(void) {
    for (size_t i = 0; i < COUNT(cpus); i++) {
        test_bytes(cpus[i]);
        test_purpose(cpus[i]);
        test_authority_purpose(cpus[i]);
        test_names(cpus[i]);
        test_capacity(cpus[i]);
        test_serial(cpus[i]);
        test_request_changed(cpus[i]);
        test_authority(cpus[i]);
        test_dates(cpus[i]);
        test_last_date(cpus[i]);
    }
    test_refusals();
    if (failures == 0) {
        printf("certificate_sign_test: every case passed\n");
    }
    return failures != 0;
}
