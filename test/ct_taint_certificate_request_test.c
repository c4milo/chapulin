// certificate_request.h's calls in the Valgrind taint lane
// (test/ct_taint_test.c says how the lane works, docs/decisions.md 363 and
// 364).
// The random bytes, the private key, its file and the noise are marked
// undefined. The public key, the request and the verdicts are marked
// defined again before the case reads them, because the authority gets the
// first two and the caller the third. Memcheck then reports a branch or an
// address that a secret decides, a character of the file among them. The
// binary builds as a host object with CH_CERTIFICATE_REQUEST, apart from
// bin/ct_taint_test, which builds without it.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "certificate_request.h"
#include "certificate_request_vectors.h"
#include "certificate_sign_vectors.h"
#include "ch_assert.h"
#include "ct_taint.h"
#include "test_cpu.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures;

static void check(int ok, const char *what) {
    if (!ok) {
        (void)printf("FAIL %s\n", what);
        failures++;
    }
}

static void case_generate(uint32_t cpu) {
    uint8_t random[CH_P256_KEY_RANDOM_LEN] = {0};
    uint8_t priv[32];
    uint8_t pub[64];
    memcpy(random, openssl_priv, sizeof openssl_priv);
    CT_SECRET(random, sizeof random);
    int rc = ch_p256_key_generate(cpu, random, priv, pub);
    CT_PUBLIC(&rc, sizeof rc);
    CT_PUBLIC(pub, sizeof pub);
    check(rc == CH_OK && memcmp(pub, openssl_pub, sizeof pub) == 0, "a key pair");
}

static void case_file(uint32_t cpu) {
    uint8_t priv[32];
    uint8_t pem[CH_P256_KEY_PEM_LEN];
    memcpy(priv, openssl_priv, sizeof priv);
    CT_SECRET(priv, sizeof priv);
    int rc = ch_p256_key_to_pem(cpu, priv, pem);
    CT_PUBLIC(&rc, sizeof rc);
    // The file stays the caller's secret. The case alone reads it.
    CT_PUBLIC(pem, sizeof pem);
    check(rc == CH_OK && memcmp(pem, openssl_pem, sizeof pem) == 0, "a private key's file");
}

static void case_request(uint32_t cpu) {
    static const uint8_t name[] = {'a', '.', 'b'};
    const ch_dns_name names[] = {
        {.name = name, .len = sizeof name}
    };
    uint8_t priv[32];
    uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN];
    uint8_t der[CH_CERTIFICATE_REQUEST_LEN_MAX(sizeof name, 1)];
    size_t der_len = 0;
    memcpy(priv, openssl_priv, sizeof priv);
    memset(noise, 0x91, sizeof noise);
    CT_SECRET(priv, sizeof priv);
    CT_SECRET(noise, sizeof noise);
    int rc = ch_certificate_request_write(cpu, priv, noise, names, 1, der, sizeof der, &der_len);
    CT_PUBLIC(&rc, sizeof rc);
    CT_PUBLIC(&der_len, sizeof der_len);
    CT_PUBLIC(der, sizeof der);
    check(rc == CH_OK && der_len > sizeof openssl_pub && der[0] == 0x30, "a certificate request");
}

static void case_certificate(uint32_t cpu) {
    static const uint8_t name[] = {'a', '.', 'b'};
    static const uint8_t serial[CH_CERTIFICATE_SERIAL_LEN] = {0x43};
    uint8_t priv[32];
    uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN];
    uint8_t der[CH_CERTIFICATE_LEN_MAX(sizeof authority, sizeof name)];
    size_t der_len = 0;
    memcpy(priv, authority_priv, sizeof priv);
    memset(noise, 0x91, sizeof noise);
    CT_SECRET(priv, sizeof priv);
    CT_SECRET(noise, sizeof noise);
    const ch_certificate_order order = {
        .request = openssl_request,
        .request_len = sizeof openssl_request,
        .authority = authority,
        .authority_len = sizeof authority,
        .authority_priv = priv,
        .noise = noise,
        .serial = serial,
        .name = {.name = name, .len = sizeof name},
        .not_before = 0,
        .not_after = 1,
    };
    int rc = ch_certificate_sign(cpu, &order, der, sizeof der, &der_len);
    CT_PUBLIC(&rc, sizeof rc);
    CT_PUBLIC(&der_len, sizeof der_len);
    CT_PUBLIC(der, sizeof der);
    check(rc == CH_OK && der_len > sizeof openssl_pub && der[0] == 0x30, "a certificate");
}

// A root, which hashes the public key, and an intermediate under the vectors'
// authority.
static void case_ca_certificate(uint32_t cpu) {
    static const uint8_t name[] = {'C', 'A'};
    static const uint8_t serial[CH_CERTIFICATE_SERIAL_LEN] = {0x43};
    uint8_t priv[32];
    uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN];
    memcpy(priv, authority_priv, sizeof priv);
    memset(noise, 0x91, sizeof noise);
    CT_SECRET(priv, sizeof priv);
    CT_SECRET(noise, sizeof noise);
    ch_ca_certificate_order order = {
        .authority_priv = priv,
        .noise = noise,
        .serial = serial,
        .common_name = name,
        .common_name_len = sizeof name,
        .not_before = 0,
        .not_after = 1,
    };
    for (int intermediate = 0; intermediate <= 1; intermediate++) {
        uint8_t der[CH_CA_CERTIFICATE_LEN_MAX(sizeof authority)];
        size_t der_len = 0;
        if (intermediate) {
            order.request = openssl_request;
            order.request_len = sizeof openssl_request;
            order.authority = authority;
            order.authority_len = sizeof authority;
        }
        int rc = ch_ca_certificate_sign(cpu, &order, der, sizeof der, &der_len);
        CT_PUBLIC(&rc, sizeof rc);
        CT_PUBLIC(&der_len, sizeof der_len);
        CT_PUBLIC(der, sizeof der);
        check(rc == CH_OK && der_len > sizeof openssl_pub && der[0] == 0x30, "a CA's certificate");
    }
}

int main(int argc, char **argv) {
    test_take_cpu(argc, argv);
    (void)printf("%s Valgrind\n", CT_UNDER_VALGRIND() ? "under" : "not under");
    case_generate(test_cpu);
    case_file(test_cpu);
    case_request(test_cpu);
    case_certificate(test_cpu);
    case_ca_certificate(test_cpu);
    if (failures != 0) {
        (void)printf("ct_taint_certificate_request_test: %d cases failed\n", failures);
        return 1;
    }
    (void)printf("ct_taint_certificate_request_test: every case ran\n");
    return 0;
}
