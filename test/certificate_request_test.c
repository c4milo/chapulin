// certificate_request.h's calls (docs/decisions.md 363) against a key and a
// request that OpenSSL wrote (certificate_request_vectors.h), under
// CH_CPU_PROBED and under the multiply bit, whose wide files the calls then
// run on. ch_p256_key_from_pem reads back each file the calls write, and
// p256.c verifies each request's signature. The binary builds as a host
// object with CH_CERTIFICATE_REQUEST.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "certificate_request.h"
#include "certificate_request_vectors.h"
#include "ch_assert.h"
#include "p256.h"
#include "pem_files.h"
#include "sha256.h"
#include "test_cpu.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            printf("FAIL certificate_request: %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

static const uint32_t cpus[] = {CH_CPU_PROBED, CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY};
// The order n of the group, the least value no scalar has.
static const uint8_t order[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                                  0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                                  0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
static const uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN] = {1, 2, 3};

static int all_zero(const uint8_t *p, size_t n) {
    uint8_t any = 0;
    for (size_t i = 0; i < n; i++) {
        any |= p[i];
    }
    return any == 0;
}

static ch_dns_name text_name(const char *text) {
    return (ch_dns_name){.name = (const uint8_t *)text, .len = strlen(text)};
}

// Whether the file reads back as this key.
static int reads_back(uint32_t cpu, const uint8_t *pem, const uint8_t *priv, const uint8_t *pub) {
    uint8_t read_priv[32];
    uint8_t read_pub[64];
    return ch_p256_key_from_pem(cpu, pem, CH_P256_KEY_PEM_LEN, NULL, 0, read_priv, read_pub) ==
               CH_OK &&
           memcmp(read_priv, priv, 32) == 0 && memcmp(read_pub, pub, 64) == 0;
}

static void test_key_file(uint32_t cpu) {
    uint8_t pem[CH_P256_KEY_PEM_LEN];
    CHECK(sizeof openssl_pem - 1 == sizeof pem);
    CHECK(ch_p256_key_to_pem(cpu, openssl_priv, pem) == CH_OK);
    CHECK(memcmp(pem, openssl_pem, sizeof pem) == 0);
    CHECK(reads_back(cpu, pem, openssl_priv, openssl_pub));
    // Scalars whose bytes reach every character of the alphabet.
    for (unsigned step = 1; step < 64; step++) {
        uint8_t random[CH_P256_KEY_RANDOM_LEN];
        for (size_t i = 0; i < sizeof random; i++) {
            random[i] = (uint8_t)(i * step + 3 * step);
        }
        uint8_t priv[32];
        uint8_t pub[64];
        CHECK(ch_p256_key_generate(cpu, random, priv, pub) == CH_OK);
        CHECK(memcmp(priv, random, sizeof priv) == 0);
        CHECK(ch_p256_key_to_pem(cpu, priv, pem) == CH_OK);
        CHECK(reads_back(cpu, pem, priv, pub));
    }
}

// The key pair is the first candidate in range, and none gives none.
static void test_candidates(uint32_t cpu) {
    uint8_t random[CH_P256_KEY_RANDOM_LEN] = {0};
    uint8_t priv[32];
    uint8_t pub[64];
    for (size_t at = 0; at < 4; at++) {
        memset(random, at % 2 == 0 ? 0x00 : 0xff, sizeof random);
        memcpy(random + 32 * at, openssl_priv, 32);
        CHECK(ch_p256_key_generate(cpu, random, priv, pub) == CH_OK);
        CHECK(memcmp(priv, openssl_priv, 32) == 0 && memcmp(pub, openssl_pub, 64) == 0);
    }
    for (size_t i = 0; i < 4; i++) {
        memcpy(random + 32 * i, order, 32);
    }
    memset(priv, 0x5a, sizeof priv);
    memset(pub, 0x5a, sizeof pub);
    CHECK(ch_p256_key_generate(cpu, random, priv, pub) == CH_EINVAL);
    CHECK(all_zero(priv, sizeof priv) && all_zero(pub, sizeof pub));
}

// The length of the DER value at p, its header with it, and *content where
// its content starts.
static size_t der_value(const uint8_t *p, size_t *content) {
    size_t n = p[1];
    *content = 2;
    if (n >= 0x80) {
        size_t bytes = n & 0x7f;
        n = 0;
        for (size_t i = 0; i < bytes; i++) {
            n = n << 8 | p[2 + i];
        }
        *content += bytes;
    }
    return *content + n;
}

// Reads a request apart: the signature must be the key's over the info, and
// the outer length the whole. Returns the info's length, and *info where it
// starts.
static size_t check_request(uint32_t cpu, const uint8_t *der, size_t der_len, const uint8_t *pub,
                            size_t *info) {
    static const uint8_t algorithm[] = {0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
                                        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
    size_t content = 0;
    CHECK(der[0] == 0x30 && der_value(der, info) == der_len);
    size_t info_len = der_value(der + *info, &content);
    const uint8_t *p = der + *info + info_len;
    CHECK(der[*info] == 0x30 && memcmp(p, algorithm, sizeof algorithm) == 0);
    p += sizeof algorithm;
    size_t rest = der_value(p, &content);
    CHECK(p[0] == 0x03 && p[content] == 0 && p + rest == der + der_len);
    uint8_t digest[SHA256_LEN];
    sha256 s;
    sha256_init(&s);
    sha256_update(&s, der + *info, info_len);
    sha256_final(&s, digest);
    CHECK(p256_ecdsa_verify_cpu(cpu, pub, digest, p + content + 1, rest - content - 1));
    return info_len;
}

static void test_request(uint32_t cpu) {
    const ch_dns_name names[] = {text_name("example.com"), text_name("*.example.com")};
    uint8_t der[CH_CERTIFICATE_REQUEST_LEN_MAX(24, 2)];
    size_t der_len = 0;
    size_t info = 0;
    int around_info[96] = {0};
    // Each noise gives another signature, whose length varies.
    for (uint8_t i = 1; i <= 60; i++) {
        uint8_t fresh[sizeof noise] = {i};
        CHECK(ch_certificate_request_write(cpu, openssl_priv, fresh, names, 2, der, sizeof der,
                                           &der_len) == CH_OK);
        size_t info_len = check_request(cpu, der, der_len, openssl_pub, &info);
        CHECK(info_len == sizeof openssl_info &&
              memcmp(der + info, openssl_info, sizeof openssl_info) == 0);
        around_info[der_len - info_len] = 1;
    }
    // Signatures of 70, 71 and 72 bytes, with 18 bytes of DER around them.
    CHECK(around_info[88] && around_info[89] && around_info[90]);
}

// One byte of space less than a request can need is refused, and nothing is
// written past the buffer.
static void test_capacity(uint32_t cpu) {
    const ch_dns_name names[] = {text_name("example.com")};
    uint8_t der[CH_CERTIFICATE_REQUEST_LEN_MAX(11, 1)];
    size_t least = 0;
    for (size_t cap = 0; cap <= sizeof der; cap++) {
        size_t der_len = 1;
        memset(der, 0x5a, sizeof der);
        int rc =
            ch_certificate_request_write(cpu, openssl_priv, noise, names, 1, der, cap, &der_len);
        CHECK(rc == CH_OK || (rc == CH_ECAP && der_len == 0 && least == 0));
        least = rc == CH_OK && least == 0 ? cap : least;
        CHECK(der_len <= cap);
        for (size_t i = cap; i < sizeof der; i++) {
            CHECK(der[i] == 0x5a);
        }
    }
    CHECK(least != 0);
}

// The longest name, and how many of them.
static void test_longest(uint32_t cpu) {
    static uint8_t text[CH_DNS_NAME_LEN_MAX + 1];
    static ch_dns_name names[CH_CERTIFICATE_REQUEST_NAMES_MAX + 1];
    static uint8_t der[CH_CERTIFICATE_REQUEST_LEN_MAX(sizeof names / sizeof names[0] * sizeof text,
                                                      COUNT(names))];
    size_t der_len = 0;
    size_t info = 0;
    memset(text, 'a', sizeof text);
    text[63] = text[127] = text[191] = '.';
    for (size_t i = 0; i < COUNT(names); i++) {
        names[i] = (ch_dns_name){.name = text, .len = CH_DNS_NAME_LEN_MAX};
    }
    size_t most = CH_CERTIFICATE_REQUEST_NAMES_MAX;
    for (size_t count = 1; count <= most; count += 11) {
        size_t der_cap = CH_CERTIFICATE_REQUEST_LEN_MAX(count * CH_DNS_NAME_LEN_MAX, count);
        CHECK(ch_certificate_request_write(cpu, openssl_priv, noise, names, count, der, der_cap,
                                           &der_len) == CH_OK);
        (void)check_request(cpu, der, der_len, openssl_pub, &info);
    }
    CHECK(ch_certificate_request_write(cpu, openssl_priv, noise, names, most + 1, der, sizeof der,
                                       &der_len) == CH_EINVAL);
    names[0].len = CH_DNS_NAME_LEN_MAX + 1;
    CHECK(ch_certificate_request_write(cpu, openssl_priv, noise, names, 1, der, sizeof der,
                                       &der_len) == CH_EINVAL);
}

// One name of each length, so every length field of the request passes from
// one byte to two and to three.
static void test_lengths(uint32_t cpu) {
    uint8_t text[CH_DNS_NAME_LEN_MAX];
    uint8_t der[CH_CERTIFICATE_REQUEST_LEN_MAX(sizeof text, 1)];
    for (size_t len = 3; len <= sizeof text; len++) {
        const ch_dns_name name = {.name = text, .len = len};
        size_t der_len = 0;
        size_t info = 0;
        // Labels of one letter, and of two at the end when len is even.
        for (size_t i = 0; i < len; i++) {
            text[i] = i % 2 == 1 && i + 1 < len ? '.' : 'a';
        }
        CHECK(ch_certificate_request_write(cpu, openssl_priv, noise, &name, 1, der,
                                           CH_CERTIFICATE_REQUEST_LEN_MAX(len, 1),
                                           &der_len) == CH_OK);
        (void)check_request(cpu, der, der_len, openssl_pub, &info);
    }
}

static int takes(const char *text, size_t len) {
    uint8_t der[CH_CERTIFICATE_REQUEST_LEN_MAX(CH_DNS_NAME_LEN_MAX, 1)];
    const ch_dns_name name = {.name = (const uint8_t *)text, .len = len};
    size_t der_len = 1;
    int rc = ch_certificate_request_write(cpus[1], openssl_priv, noise, &name, 1, der, sizeof der,
                                          &der_len);
    CHECK((rc == CH_OK) == (der_len != 0) && (rc == CH_OK || rc == CH_EINVAL));
    return rc == CH_OK;
}

static void test_names(void) {
    static const char *const good[] = {
        "a.b",
        "example.com",
        "*.example.com",
        "EXAMPLE.Com",
        "xn--bcher-kva.example",
        "1.example",
        "a-b.c-d.e--f.g",
        "*.a.b.c.d.e.f.g.h.i",
        "1.2.3.4a",
    };
    static const char *const bad[] = {
        "",
        "a",
        "com",
        "*",
        "*.",
        "*.com",
        ".",
        "..",
        "a.",
        ".a",
        "a..b",
        "example.com.",
        ".a.b",
        "-a.b",
        "a-.b",
        "a.-b",
        "a.b-",
        "a.*.b",
        "a*.b.c",
        "*a.b.c",
        "**.b.c",
        "*.*.b.c",
        "a_b.c",
        "a b.c",
        "a.b\n",
        "1.2.3.4",
        "a.1",
        "*.example.1",
        "a/b.c",
        "a:b.c",
        "caf\xc3\xa9.fr",
        "[::1]",
        "a.b/24",
        "a,b.c",
        "a@b.c",
        "a.b:80",
    };
    static const char embedded[] = "a.b\0c.d";
    for (size_t i = 0; i < COUNT(good); i++) {
        CHECK(takes(good[i], strlen(good[i])));
    }
    for (size_t i = 0; i < COUNT(bad); i++) {
        CHECK(!takes(bad[i], strlen(bad[i])));
    }
    CHECK(!takes(embedded, sizeof embedded - 1));
    CHECK(!takes(NULL, 3));
    char label[67];
    memset(label, 'a', sizeof label);
    label[64] = '.';
    CHECK(!takes(label, 66));
    label[63] = '.';
    label[64] = 'b';
    CHECK(takes(label, 65));
}

static int request_rc(uint32_t cpu, const uint8_t *priv, const uint8_t *fresh,
                      const ch_dns_name *names, size_t count) {
    uint8_t der[CH_CERTIFICATE_REQUEST_LEN_MAX(11, 1)];
    size_t der_len = 1;
    int rc =
        ch_certificate_request_write(cpu, priv, fresh, names, count, der, sizeof der, &der_len);
    CHECK(rc == CH_OK || der_len == 0);
    return rc;
}

// A CPU value an init call refuses, a key out of range, and what each call
// asks of its other inputs.
static void test_refusals(void) {
    static const uint8_t zeros[32];
    const ch_dns_name name = text_name("example.com");
    uint8_t random[CH_P256_KEY_RANDOM_LEN];
    memset(random, 0x21, sizeof random);
    uint8_t priv[32];
    uint8_t pub[64];
    uint8_t pem[CH_P256_KEY_PEM_LEN];
    for (size_t i = 0; i < TEST_CPU_VALUES; i++) {
        if (test_cpu_taken(i)) {
            continue;
        }
        memset(priv, 0x5a, sizeof priv);
        memset(pub, 0x5a, sizeof pub);
        memset(pem, 0x5a, sizeof pem);
        CHECK(ch_p256_key_generate(test_cpu_values[i], random, priv, pub) == CH_EINVAL);
        CHECK(all_zero(priv, sizeof priv) && all_zero(pub, sizeof pub));
        CHECK(ch_p256_key_to_pem(test_cpu_values[i], openssl_priv, pem) == CH_EINVAL);
        CHECK(all_zero(pem, sizeof pem));
        CHECK(request_rc(test_cpu_values[i], openssl_priv, noise, &name, 1) == CH_EINVAL);
    }
    const uint8_t *keys[] = {zeros, order};
    for (size_t i = 0; i < COUNT(keys); i++) {
        memset(pem, 0x5a, sizeof pem);
        CHECK(ch_p256_key_to_pem(cpus[0], keys[i], pem) == CH_EINVAL);
        CHECK(all_zero(pem, sizeof pem));
        CHECK(request_rc(cpus[0], keys[i], noise, &name, 1) == CH_EINVAL);
    }
    CHECK(request_rc(cpus[0], openssl_priv, zeros, &name, 1) == CH_EINVAL);
    CHECK(request_rc(cpus[0], openssl_priv, noise, NULL, 1) == CH_EINVAL);
    CHECK(request_rc(cpus[0], openssl_priv, noise, &name, 0) == CH_EINVAL);
    CHECK(request_rc(cpus[0], openssl_priv, noise, &name, 1) == CH_OK);
}

int main(void) {
    for (size_t i = 0; i < COUNT(cpus); i++) {
        test_key_file(cpus[i]);
        test_candidates(cpus[i]);
        test_request(cpus[i]);
        test_capacity(cpus[i]);
        test_longest(cpus[i]);
        test_lengths(cpus[i]);
    }
    test_names();
    test_refusals();
    if (failures == 0) {
        printf("certificate_request_test: every case passed\n");
    }
    return failures != 0;
}
