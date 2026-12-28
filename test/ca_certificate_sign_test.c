// ch_ca_certificate_sign (docs/decisions.md 369) against certificates that
// OpenSSL wrote (ca_certificate_sign_vectors.h), under CH_CPU_PROBED and
// under the multiply bit. ch_certificate_sign then signs a server's and a
// client's certificate under the intermediate, and the walks of webpki.c
// take each one with the intermediate behind it and the root as the one
// anchor. The binary builds as a host object with CH_CERTIFICATE_REQUEST.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "ca_certificate_sign_vectors.h"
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
            printf("FAIL ca_certificate_sign: %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

static const uint32_t cpus[] = {CH_CPU_PROBED, CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY};
static const uint8_t noise[CH_CERTIFICATE_REQUEST_NOISE_LEN] = {1, 2, 3};
// The vectors' serial with its first two bits clear, which the call sets to 01.
static const uint8_t serial[CH_CERTIFICATE_SERIAL_LEN] = {
    0x01, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43};
static const uint8_t leaf_priv[32] = {7};
static const char host[] = "db-1.compute.internal";
static const char root_name[] = "Test Root";
static const char intermediate_name[] = "Test Intermediate";

// 2026-12-26T09:00:00Z, 30 days later, and the root's last second,
// 2060-01-01T00:00:00Z.
#define START UINT64_C(1798275600)
#define END (START + UINT64_C(30) * 86400)
#define ROOT_END UINT64_C(2840140800)

// One DER certificate and its length.
typedef struct {
    uint8_t der[1024];
    size_t len;
} certificate;

// The request for the key openssl_priv, which write_request writes.
static uint8_t request[CH_CERTIFICATE_REQUEST_LEN_MAX(sizeof host - 1, 1)];
static size_t request_len;

static ch_dns_name host_name(void) {
    return (ch_dns_name){.name = (const uint8_t *)host, .len = sizeof host - 1};
}

static void write_request(uint32_t cpu) {
    const ch_dns_name name = host_name();
    CHECK(ch_certificate_request_write(cpu, openssl_priv, noise, &name, 1, request, sizeof request,
                                       &request_len) == CH_OK);
}

static void set_name(ch_ca_certificate_order *order, const char *text) {
    order->common_name = (const uint8_t *)text;
    order->common_name_len = strlen(text);
}

static ch_ca_certificate_order root_order(void) {
    ch_ca_certificate_order order = {
        .authority_priv = authority_priv,
        .noise = noise,
        .serial = serial,
        .not_before = START,
        .not_after = ROOT_END,
    };
    set_name(&order, root_name);
    return order;
}

static ch_ca_certificate_order intermediate_order(const certificate *root) {
    ch_ca_certificate_order order = root_order();
    order.request = request;
    order.request_len = request_len;
    order.authority = root->der;
    order.authority_len = root->len;
    order.not_after = END;
    set_name(&order, intermediate_name);
    return order;
}

static int sign_rc(uint32_t cpu, const ch_ca_certificate_order *order, certificate *out) {
    out->len = 1;
    int rc = ch_ca_certificate_sign(cpu, order, out->der, sizeof out->der, &out->len);
    CHECK((rc == CH_OK) == (out->len != 0));
    CHECK(rc == CH_OK || rc == CH_EINVAL);
    return rc;
}

static void refused(uint32_t cpu, const ch_ca_certificate_order *order) {
    certificate out;
    CHECK(sign_rc(cpu, order, &out) == CH_EINVAL);
}

static void taken(uint32_t cpu, const ch_ca_certificate_order *order) {
    certificate out;
    CHECK(sign_rc(cpu, order, &out) == CH_OK);
}

static certificate good_root(uint32_t cpu) {
    const ch_ca_certificate_order order = root_order();
    certificate root;
    CHECK(sign_rc(cpu, &order, &root) == CH_OK);
    return root;
}

static certificate good_intermediate(uint32_t cpu, const certificate *root) {
    const ch_ca_certificate_order order = intermediate_order(root);
    certificate intermediate;
    CHECK(sign_rc(cpu, &order, &intermediate) == CH_OK);
    return intermediate;
}

// The signed part is OpenSSL's, byte for byte, behind the outer header of
// four bytes.
static void test_bytes(uint32_t cpu) {
    const certificate root = good_root(cpu);
    CHECK(root.len > 4 + sizeof openssl_root_info &&
          memcmp(root.der + 4, openssl_root_info, sizeof openssl_root_info) == 0);
    const certificate intermediate = good_intermediate(cpu, &root);
    CHECK(intermediate.len > 4 + sizeof openssl_intermediate_info &&
          memcmp(intermediate.der + 4, openssl_intermediate_info,
                 sizeof openssl_intermediate_info) == 0);
}

// The certificate that signer gives leaf_priv's key, for host.
static certificate leaf_under(uint32_t cpu, const certificate *signer, const uint8_t *signer_priv,
                              uint8_t purpose) {
    const ch_dns_name name = host_name();
    uint8_t leaf_request[sizeof request];
    ch_certificate_order order = {
        .request = leaf_request,
        .authority = signer->der,
        .authority_len = signer->len,
        .authority_priv = signer_priv,
        .noise = noise,
        .serial = serial,
        .name = name,
        .purpose = purpose,
        .not_before = START,
        .not_after = END,
    };
    CHECK(ch_certificate_request_write(cpu, leaf_priv, noise, &name, 1, leaf_request,
                                       sizeof leaf_request, &order.request_len) == CH_OK);
    certificate leaf = {.len = 0};
    CHECK(ch_certificate_sign(cpu, &order, leaf.der, sizeof leaf.der, &leaf.len) == CH_OK);
    return leaf;
}

static size_t write_list(uint8_t *list, size_t list_cap, const certificate *const *chain,
                         size_t count) {
    wbuf w;
    wb_init(&w, list, list_cap);
    for (size_t i = 0; i < count; i++) {
        wb_u24(&w, (uint32_t)chain[i]->len);
        wb_bytes(&w, chain[i]->der, chain[i]->len);
        wb_u16(&w, 0);
    }
    CHECK(!w.err);
    return w.len;
}

// The verdict of the peer that reads chain at now, with root as its one
// anchor: a client's session for a server's chain, a server's for a
// client's.
static int walk(uint32_t cpu, const certificate *const *chain, size_t count,
                const certificate *root, uint8_t purpose, uint64_t now) {
    static uint8_t list[4096];
    const size_t list_len = write_list(list, sizeof list, chain, count);
    webpki_cert parsed;
    uint8_t alert = 0;
    CHECK(webpki_parse_anchor_certificate(root->der, root->len, WEBPKI_ARM_ISSUER, &parsed,
                                          &alert) == CH_OK);
    const ch_trust_anchor anchor = {.name = parsed.subject,
                                    .name_len = parsed.subject_len,
                                    .spki = parsed.spki_tlv,
                                    .spki_len = parsed.spki_tlv_len,
                                    .certificate = root->der,
                                    .certificate_len = root->len};
    webpki_leaf_info leaf;
    if (purpose == CH_CERTIFICATE_PURPOSE_CLIENT) {
        const webpki_client_trust trust = {.anchors = &anchor, .anchor_count = 1, .cpu = cpu};
        uint8_t spki_hash[CH_SPKI_PIN_LEN];
        return webpki_verify_client_chain(list, list_len, &trust, now, &leaf, spki_hash, &alert);
    }
    ch_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.cpu = cpu;
    cfg.anchors = &anchor;
    cfg.anchor_count = 1;
    cfg.hostname = (const uint8_t *)host;
    cfg.hostname_len = sizeof host - 1;
    return webpki_verify_chain(list, list_len, &cfg, now, &leaf, &alert);
}

// A server's and a client's certificate under the intermediate pass with the
// intermediate behind them, and fail without it, after its end, after the
// root's end and under a root with another key. One directly under the root passes alone.
static void test_paths(uint32_t cpu) {
    const certificate root = good_root(cpu);
    ch_ca_certificate_order other_order = root_order();
    other_order.authority_priv = leaf_priv;
    certificate other_root;
    CHECK(sign_rc(cpu, &other_order, &other_root) == CH_OK);
    ch_ca_certificate_order short_order = root_order();
    short_order.not_after = START + 10;
    certificate short_root;
    CHECK(sign_rc(cpu, &short_order, &short_root) == CH_OK);
    const certificate intermediate = good_intermediate(cpu, &root);
    static const uint8_t purposes[] = {CH_CERTIFICATE_PURPOSE_SERVER,
                                       CH_CERTIFICATE_PURPOSE_CLIENT};
    for (size_t i = 0; i < COUNT(purposes); i++) {
        const uint8_t purpose = purposes[i];
        const certificate leaf = leaf_under(cpu, &intermediate, openssl_priv, purpose);
        const certificate *const chain[] = {&leaf, &intermediate};
        CHECK(walk(cpu, chain, 2, &root, purpose, START) == CH_OK);
        CHECK(walk(cpu, chain, 2, &root, purpose, END) == CH_OK);
        CHECK(walk(cpu, chain, 2, &root, purpose, END + 1) == CH_EAUTH);
        CHECK(walk(cpu, chain, 1, &root, purpose, START) == CH_EAUTH);
        CHECK(walk(cpu, chain, 2, &other_root, purpose, START) == CH_EAUTH);
        CHECK(walk(cpu, chain, 2, &short_root, purpose, START + 10) == CH_OK);
        CHECK(walk(cpu, chain, 2, &short_root, purpose, START + 11) == CH_EAUTH);
        const certificate direct = leaf_under(cpu, &root, authority_priv, purpose);
        const certificate *const alone[] = {&direct};
        CHECK(walk(cpu, alone, 1, &root, purpose, START) == CH_OK);
    }
}

// Under a root the pathLenConstraint is 1, or absent as in the vectors'
// authority. An intermediate, whose own is 0, signs no other one, here for a
// third key, because it also signs none for its own.
static void test_path_len(uint32_t cpu) {
    const certificate root = good_root(cpu);
    const certificate intermediate = good_intermediate(cpu, &root);
    const ch_dns_name name = host_name();
    uint8_t third_request[sizeof request];
    ch_ca_certificate_order order = intermediate_order(&root);
    CHECK(ch_certificate_request_write(cpu, leaf_priv, noise, &name, 1, third_request,
                                       sizeof third_request, &order.request_len) == CH_OK);
    order.request = third_request;
    order.authority = intermediate.der;
    order.authority_len = intermediate.len;
    order.authority_priv = openssl_priv;
    set_name(&order, "Another");
    refused(cpu, &order);
    order.authority = authority;
    order.authority_len = sizeof authority;
    order.authority_priv = authority_priv;
    taken(cpu, &order);
}

// An authority whose extendedKeyUsage names one purpose, either one, gives
// no intermediate, because a walk refuses the other purpose under it.
static void test_authority_purpose(uint32_t cpu) {
    const certificate root = good_root(cpu);
    uint8_t limited[sizeof authority_client_only];
    memcpy(limited, authority_client_only, sizeof limited);
    ch_ca_certificate_order order = intermediate_order(&root);
    order.authority = limited;
    order.authority_len = sizeof limited;
    refused(cpu, &order);
    limited[AUTHORITY_CLIENT_ONLY_PURPOSE_AT] = 0x01;
    refused(cpu, &order);
}

// The names and the lengths do not depend on the CPU value, so the slow
// portable path signs three of the 64.
static void test_names(uint32_t cpu) {
    const certificate root = good_root(cpu);
    char text[CH_CA_NAME_LEN_MAX + 2] = {0};
    for (size_t len = 1; len <= CH_CA_NAME_LEN_MAX; len++) {
        text[len - 1] = len % 2 == 1 ? ' ' : '~';
        if (cpu == CH_CPU_PROBED && len % 32 > 1) {
            continue;
        }
        ch_ca_certificate_order orders[] = {root_order(), intermediate_order(&root)};
        const size_t caps[] = {CH_CA_CERTIFICATE_LEN_MAX(0), CH_CA_CERTIFICATE_LEN_MAX(root.len)};
        for (size_t i = 0; i < COUNT(orders); i++) {
            set_name(&orders[i], text);
            certificate out;
            CHECK(ch_ca_certificate_sign(cpu, &orders[i], out.der, caps[i], &out.len) == CH_OK);
        }
    }
    ch_ca_certificate_order order = root_order();
    text[CH_CA_NAME_LEN_MAX] = 'a';
    set_name(&order, text);
    refused(cpu, &order);
    static const char *const bad[] = {"", "a\x1f", "\x7f", "a\x80"};
    for (size_t i = 0; i < COUNT(bad); i++) {
        set_name(&order, bad[i]);
        refused(cpu, &order);
    }
    // An intermediate with its issuer's name, and one with a name as long.
    order = intermediate_order(&root);
    set_name(&order, root_name);
    refused(cpu, &order);
    set_name(&order, "Test Roou");
    taken(cpu, &order);
}

// One byte of space less than a certificate can need is refused, and nothing
// is written past the buffer.
static void test_capacity(uint32_t cpu) {
    const ch_ca_certificate_order order = root_order();
    // The outer header, the info and its algorithm, and a BIT STRING of the
    // longest signature, 72 bytes.
    const size_t least = 4 + sizeof openssl_root_info + 12 + 3 + 72;
    const size_t caps[] = {0, 1, sizeof openssl_root_info, least - 1, least, least + 1};
    for (size_t i = 0; i < COUNT(caps); i++) {
        uint8_t der[CH_CA_CERTIFICATE_LEN_MAX(0)];
        size_t der_len = 1;
        memset(der, 0x5a, sizeof der);
        CHECK(ch_ca_certificate_sign(cpu, &order, der, caps[i], &der_len) ==
              (caps[i] < least ? CH_ECAP : CH_OK));
        CHECK(der_len <= caps[i] && (der_len == 0) == (caps[i] < least));
        for (size_t at = caps[i]; at < sizeof der; at++) {
            CHECK(der[at] == 0x5a);
        }
    }
}

static void test_dates(uint32_t cpu) {
    const certificate root = good_root(cpu);
    const struct {
        ch_ca_certificate_order order;
        uint64_t not_before;
        uint64_t not_after;
        int rc;
    } rows[] = {
        {root_order(),              START, START + 1,              CH_OK    },
        {root_order(),              START, START,                  CH_EINVAL},
        {root_order(),              START, UINT64_C(253402300799), CH_OK    },
        {root_order(),              START, UINT64_C(253402300800), CH_EINVAL},
        {intermediate_order(&root), START, ROOT_END,               CH_OK    },
        {intermediate_order(&root), START, ROOT_END + 1,           CH_EINVAL},
        {intermediate_order(&root), START, START,                  CH_EINVAL},
    };
    for (size_t i = 0; i < COUNT(rows); i++) {
        ch_ca_certificate_order order = rows[i].order;
        order.not_before = rows[i].not_before;
        order.not_after = rows[i].not_after;
        certificate out;
        CHECK(sign_rc(cpu, &order, &out) == rows[i].rc);
    }
}

// A request with one bit changed, wherever it is, and a root's certificate
// that is cut or is not for the root's key.
static void test_inputs_changed(uint32_t cpu) {
    const certificate root = good_root(cpu);
    ch_ca_certificate_order order = intermediate_order(&root);
    uint8_t changed[sizeof request];
    order.request = changed;
    for (size_t i = 0; i < request_len; i++) {
        memcpy(changed, request, request_len);
        changed[i] ^= (uint8_t)(1U << (i % 8));
        refused(cpu, &order);
    }
    order = intermediate_order(&root);
    order.authority_priv = openssl_priv;
    refused(cpu, &order);
    order = intermediate_order(&root);
    order.authority_len--;
    refused(cpu, &order);
}

// A request for the root's own key.
static void test_root_key(uint32_t cpu) {
    const certificate root = good_root(cpu);
    const ch_dns_name name = host_name();
    uint8_t root_request[sizeof request];
    ch_ca_certificate_order order = intermediate_order(&root);
    CHECK(ch_certificate_request_write(cpu, authority_priv, noise, &name, 1, root_request,
                                       sizeof root_request, &order.request_len) == CH_OK);
    order.request = root_request;
    refused(cpu, &order);
}

static void test_refusals(void) {
    static const uint8_t zeros[32];
    const uint32_t cpu = cpus[0];
    const certificate root = good_root(cpu);
    ch_ca_certificate_order order = intermediate_order(&root);
    for (size_t i = 0; i < TEST_CPU_VALUES; i++) {
        if (!test_cpu_taken(i)) {
            refused(test_cpu_values[i], &order);
        }
    }
    refused(cpu, NULL);
    // A request with no authority, an authority with no request, and each
    // other pointer. The last three are the key, the noise and the serial.
    const uint8_t **pointers[] = {&order.request,        &order.authority, &order.common_name,
                                  &order.authority_priv, &order.noise,     &order.serial};
    for (size_t i = 0; i < COUNT(pointers); i++) {
        const uint8_t *was = *pointers[i];
        *pointers[i] = NULL;
        refused(cpu, &order);
        if (i >= 3) {
            *pointers[i] = zeros;
            refused(cpu, &order);
        }
        *pointers[i] = was;
    }
    taken(cpu, &order);
}

int main(void) {
    for (size_t i = 0; i < COUNT(cpus); i++) {
        write_request(cpus[i]);
        test_bytes(cpus[i]);
        test_paths(cpus[i]);
        test_path_len(cpus[i]);
        test_authority_purpose(cpus[i]);
        test_names(cpus[i]);
        test_capacity(cpus[i]);
        test_dates(cpus[i]);
        test_inputs_changed(cpus[i]);
        test_root_key(cpus[i]);
    }
    test_refusals();
    if (failures == 0) {
        printf("ca_certificate_sign_test: every case passed\n");
    }
    return failures != 0;
}
