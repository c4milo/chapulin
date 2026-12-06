// The ML-DSA-87 arm of the certificate profile, x509.c under
// CH_PIN_MLDSA, against spec/lean/Spec/X509.lean's `parse .mldsa`, whose
// signature check is spec/lean/Spec/MlDsa.lean's ML-DSA.Verify
// (docs/decisions.md 157). Its own main, because the arm builds under
// PROFILE=cnsa2 alone and no row of bin/diff compiles that build.
//
// The spec signs no ML-DSA-87 certificate, so this side makes them: the
// test-only signer of test/mldsa_sign.c, which Wycheproof's 92 seeded
// signatures hold, signs each one with test/mldsa_cert.h's builder. Each
// run draws fresh keys and fresh name lengths, and holds x509_verify_leaf
// and the spec to one verdict, the leaf key and the epoch included, over
// the same CertificateEntry-list bytes:
//
// - a leaf under the root alone, and a leaf under an intermediate under
//   the root, each accepted, and each refused under a stranger's key;
// - the off-profile shapes: ML-DSA-65's identifier and NULL parameters in
//   the signature and the SPKI identifiers, a key and a signature one
//   byte short and long, a certificate at CH_X509_MAX and one byte over, a
//   third entry, and an intermediate with the leaf's extensions;
// - random byte flips anywhere in a flat list and in a chain.
//
// The same rows run once more through x509_verify_client_leaf, the copy
// that a server of the profile holds for the chain a client sends
// (x509_client.h, docs/decisions.md 257), against the spec's
// `parse .client .mldsa`: a leaf whose one purpose is clientAuth, which the
// server's walk refuses, and a server's leaf, which the copy refuses. The
// build defines CH_X509_CLIENT_TEST, which gives the copy to an object of
// the profile with no server role.
//
// The domain is the one both sides agree on: lists of the build's one
// algorithm with certificates up to CH_X509_MAX, 7808 bytes, the spec's
// `certMax .mldsa`. A last row holds hsa_signed_content, the bytes
// ML-DSA-87 signs in a CertificateVerify, to the spec's `verifyContent`
// at both transcript hash lengths.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ch_assert.h"
#include "diff_driver.h"
#include "handshake_auth.h"
#include "handshake_message.h"
#include "mldsa_cert.h"
#include "test_random.h" // ch_rand_bytes, which the linked handshake sources import
#include "x509.h"
#include "x509_client.h"

#if !defined(CH_PIN_MLDSA) || !defined(CH_TRUST_CA) || !defined(X509_CLIENT_MLDSA)
#error                                                                                             \
    "test/diff_x509_mldsa_test.c checks the ML-DSA-87 CA walks: build it with -DCH_PIN_MLDSA -DCH_TRUST_CA -DCH_X509_CLIENT_TEST"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static mldsa_test_key root;
static mldsa_test_key inter;
static mldsa_test_key leaf_key;
static mldsa_test_key stranger;

static uint8_t list[3 * (CH_X509_MAX + 5) + 64];
static size_t list_len;
static char request[2 * sizeof list + (size_t)2 * MLDSA87_PK_LEN + 64];
static char c_verdict[2 * MLDSA87_PK_LEN + 64];

static void list_put(const uint8_t *cert, size_t n) {
    wbuf w;
    wb_init(&w, list + list_len, sizeof list - list_len);
    wb_u24(&w, (uint32_t)n);
    wb_bytes(&w, cert, n);
    wb_u16(&w, 0);
    if (w.err) {
        die("the list buffer is too small");
    }
    list_len += w.len;
}

// Spells a walk's verdict as the spec spells its own: the leaf key and the
// epoch, or the refusal.
static void spell_verdict(int rc, const uint8_t *key, size_t key_len, int epoch_ok,
                          uint32_t epoch) {
    if (rc != CH_OK) {
        (void)snprintf(c_verdict, sizeof c_verdict, "ERR x509 reject");
        return;
    }
    size_t at = (size_t)snprintf(c_verdict, sizeof c_verdict, "ok ");
    at += hex_encode(c_verdict + at, key, key_len);
    if (epoch_ok) {
        (void)snprintf(c_verdict + at, sizeof c_verdict - at, " %u", (unsigned)epoch);
    } else {
        (void)snprintf(c_verdict + at, sizeof c_verdict - at, " -");
    }
}

// Sends the command over the CA key and the list, and holds the spec's
// reply to c_verdict.
static void ask_spec(const char *command, const uint8_t ca_key[MLDSA87_PK_LEN]) {
    size_t at = (size_t)snprintf(request, sizeof request, "%s mldsa ", command);
    at += hex_encode(request + at, ca_key, MLDSA87_PK_LEN);
    request[at++] = ' ';
    (void)hex_encode(request + at, list, list_len);
    expect(request, c_verdict);
}

// One row: x509_verify_leaf's verdict on the list under ca_key, and the
// spec's verdict on the same bytes.
static void row(const uint8_t ca_key[MLDSA87_PK_LEN]) {
    x509_leaf_info info;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    memset(&info, 0, sizeof info);
    int rc = x509_verify_leaf(list, list_len, ca_key, MLDSA87_PK_LEN, NULL, 0, &info, &alert);
    spell_verdict(rc, info.key, info.key_len, info.epoch_ok, info.epoch);
    ask_spec("x509parse", ca_key);
}

// One row of the chain a client sends: x509_verify_client_leaf's verdict
// on the list under ca_key, and the spec's `parse .client` on the same
// bytes.
static void client_row(const uint8_t ca_key[MLDSA87_PK_LEN]) {
    x509_client_leaf_info info;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    memset(&info, 0, sizeof info);
    int rc = x509_verify_client_leaf(X509_CLIENT_MLDSA87, ca_key, MLDSA87_PK_LEN, list, list_len,
                                     &info, &alert);
    spell_verdict(rc, info.key, info.key_len, info.epoch_ok, info.epoch);
    ask_spec("x509parse_client", ca_key);
}

// The server's leaf under issuer, named for it, in shape.
static size_t leaf_cert(uint8_t *out, const mldsa_test_key *issuer, const char *issuer_name,
                        const mldsa_cert_shape *shape) {
    size_t n = mldsa_cert_build(out, leaf_key.pk, "controller-01", issuer, issuer_name, shape);
    if (n == 0) {
        die("the test signer failed");
    }
    return n;
}

// The leaf alone under the root, in shape, verified under the root.
static void flat_row(const mldsa_cert_shape *shape) {
    static uint8_t cert[CH_X509_MAX + 64];
    list_len = 0;
    list_put(cert, leaf_cert(cert, &root, "fleet-root", shape));
    row(root.pk);
}

// The leaf under the intermediate, then the intermediate under the root
// with int_shape, and the third entry when with_third is set. The leaf's
// one purpose is clientAuth when client_auth is set.
static void chain_list(const mldsa_cert_shape *int_shape, int with_third, int client_auth) {
    static uint8_t cert[CH_X509_MAX + 64];
    mldsa_cert_shape leaf_shape = {0};
    leaf_shape.client_auth = client_auth;
    leaf_shape.name_pad = rng_below(40);
    list_len = 0;
    list_put(cert, leaf_cert(cert, &inter, "fleet-intermediate", &leaf_shape));
    size_t n =
        mldsa_cert_build(cert, inter.pk, "fleet-intermediate", &root, "fleet-root", int_shape);
    if (n == 0) {
        die("the test signer failed");
    }
    list_put(cert, n);
    if (with_third) {
        static const uint8_t third[16] = {0x30, 0x0e};
        list_put(third, sizeof third);
    }
}

// A list of one leaf of size bytes under the root, whose one purpose is
// clientAuth when client_auth is set.
static void sized_list(size_t size, int client_auth) {
    static uint8_t cert[CH_X509_MAX + 64];
    mldsa_cert_shape shape = {0};
    shape.client_auth = client_auth;
    size_t n = 0;
    for (int step = 0; step < 8 && n != size; step++) {
        n = leaf_cert(cert, &root, "fleet-root", &shape);
        shape.name_pad = (size_t)((long)shape.name_pad + (long)size - (long)n);
    }
    if (n != size) {
        die("no name length reached the certificate size");
    }
    list_len = 0;
    list_put(cert, n);
}

static void diff_accept_and_pins(void) {
    mldsa_cert_shape shape = {0};
    shape.name_pad = rng_below(40);
    flat_row(&shape);
    row(stranger.pk);
    mldsa_cert_shape int_shape = {0};
    int_shape.is_ca = 1;
    chain_list(&int_shape, 0, 0);
    row(root.pk);
    row(stranger.pk);
    chain_list(&int_shape, 1, 0);
    row(root.pk);
    // The intermediate under the leaf's extension arm.
    int_shape.is_ca = 0;
    chain_list(&int_shape, 0, 0);
    row(root.pk);
}

static void diff_shapes(void) {
    static const uint8_t mldsa65[] = {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                                      0x01, 0x65, 0x03, 0x04, 0x03, 0x12};
    static const uint8_t with_null[] = {0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                        0x65, 0x03, 0x04, 0x03, 0x13, 0x05, 0x00};
    const uint8_t *algs[] = {mldsa65, with_null};
    const size_t lens[] = {sizeof mldsa65, sizeof with_null};
    for (int i = 0; i < 2; i++) {
        mldsa_cert_shape shape = {0};
        shape.sigalg = algs[i];
        shape.sigalg_len = lens[i];
        flat_row(&shape);
        shape = (mldsa_cert_shape){0};
        shape.spki_alg = algs[i];
        shape.spki_alg_len = lens[i];
        flat_row(&shape);
    }
    static const int deltas[] = {-1, 1};
    for (int i = 0; i < 2; i++) {
        mldsa_cert_shape shape = {0};
        shape.key_delta = deltas[i];
        flat_row(&shape);
        shape = (mldsa_cert_shape){0};
        shape.sig_delta = deltas[i];
        flat_row(&shape);
    }
    // A certificate at CH_X509_MAX, then one byte over it.
    for (size_t size = CH_X509_MAX; size <= CH_X509_MAX + 1; size++) {
        sized_list(size, 0);
        row(root.pk);
    }
}

// Random single-byte flips of a flat list and of a chain.
static void diff_flips(void) {
    mldsa_cert_shape int_shape = {0};
    int_shape.is_ca = 1;
    for (int chain = 0; chain < 2; chain++) {
        for (int i = 0; i < 4; i++) {
            if (chain) {
                chain_list(&int_shape, 0, 0);
            } else {
                mldsa_cert_shape shape = {0};
                static uint8_t cert[CH_X509_MAX + 64];
                list_len = 0;
                list_put(cert, leaf_cert(cert, &root, "fleet-root", &shape));
            }
            list[rng_below(list_len)] ^= (uint8_t)(1U << rng_below(8));
            row(root.pk);
        }
    }
}

// The chain a client sends, through the copy and the spec's
// `parse .client`: a client's leaf alone and under the intermediate, each
// under the root and a stranger, and each through the server's walk too;
// a server's leaf, which the copy refuses; the copy's cap and one byte
// over it; and random flips of a client's list.
static void diff_client(void) {
    sized_list(CH_X509_MAX - rng_below(40), 1);
    client_row(root.pk);
    client_row(stranger.pk);
    row(root.pk);
    sized_list(CH_X509_MAX - rng_below(40), 0);
    client_row(root.pk);
    mldsa_cert_shape int_shape = {0};
    int_shape.is_ca = 1;
    chain_list(&int_shape, 0, 1);
    client_row(root.pk);
    client_row(stranger.pk);
    row(root.pk);
    for (size_t size = CH_X509_DEFAULT_MAX_MLDSA; size <= CH_X509_DEFAULT_MAX_MLDSA + 1; size++) {
        sized_list(size, 1);
        client_row(root.pk);
    }
    for (int i = 0; i < 4; i++) {
        chain_list(&int_shape, 0, 1);
        list[rng_below(list_len)] ^= (uint8_t)(1U << rng_below(8));
        client_row(root.pk);
    }
}

// hsa_signed_content against the spec's verifyContent, at the SHA-256
// and SHA-384 transcript hash lengths.
static void diff_signed_content(void) {
    static const size_t lens[] = {SHA256_LEN, SHA384_LEN};
    for (size_t i = 0; i < 2; i++) {
        uint8_t hash[SHA384_LEN];
        rng_fill(hash, lens[i]);
        uint8_t content[HSA_SIGNED_CONTENT_MAX];
        size_t n = hsa_signed_content(hash, lens[i], content);
        (void)hex_encode(c_verdict, content, n);
        size_t at = (size_t)snprintf(request, sizeof request, "hs_verify_content ");
        (void)hex_encode(request + at, hash, lens[i]);
        expect(request, c_verdict);
    }
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff x509 mldsa-87: seed 0x%016llx\n", (unsigned long long)rng_seed_from_env());
    uint8_t seed[32];
    rng_fill(seed, sizeof seed);
    mldsa_test_keygen(&root, seed);
    rng_fill(seed, sizeof seed);
    mldsa_test_keygen(&inter, seed);
    rng_fill(seed, sizeof seed);
    mldsa_test_keygen(&leaf_key, seed);
    rng_fill(seed, sizeof seed);
    mldsa_test_keygen(&stranger, seed);
    spawn_spec(path);
    expect("selftest", "ok");
    diff_accept_and_pins();
    diff_shapes();
    diff_flips();
    diff_client();
    diff_signed_content();
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    (void)printf("diff x509 mldsa-87: %ld comparisons, C == spec\n", comparisons);
    return 0;
}
