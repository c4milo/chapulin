// The device arm of a server of PROFILE=cnsa2 (src/srv_client_auth_mldsa.c,
// docs/decisions.md 257): srv_client_device_verify_chain against the
// spec's verifyMldsa (spec/lean/Spec/X509Client.lean), under the pins and
// the CA key a row draws. Its own main, over the sources the profile's
// server object packages, because no other differential builds that
// object.
//
// The lists come from a small set of shapes, each signed once by the
// test-only signer with fresh keys and fresh name lengths: a leaf under
// the root, a leaf and its intermediate, a server's leaf, a leaf whose
// key is one byte short or long, a leaf of ML-DSA-65's identifier, the
// leaf with a second entry of random bytes, and three entries. A row
// takes one of them, and flips one bit of it in one row of four.
//
// A row's pins are zero to three whole keys: the leaf's own key, at any
// index and at most twice, the keys of the other certificates, the
// leaf's key with one bit flipped, and random bytes. A row with no pin
// names a CA key: the root's, the intermediate's or a stranger's.
//
// An accepted row compares the whole reply: which of the two matched, the
// pin's index or the count of entries, and the key the handshake state
// holds. A refused row takes the refusal's name from the spec and holds
// the C's code and alert to it, as test/diff_x509_client_verdict.h does:
// the verifier under the CA key chooses among several alerts, and the
// spec's parse gives none.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ch_assert.h"
#include "diff_driver.h"
#include "handshake_message.h"
#include "handshake_record.h"
#include "mldsa_cert.h"
#include "session.h"
#include "session_report.h"
#include "srv_client_auth_device.h"
#include "test_random.h" // ch_rand_bytes, which the object imports

#ifndef CH_PROFILE_CNSA2
#error "test/diff_srv_client_mldsa_test.c runs the server of PROFILE=cnsa2"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

enum { cap = CH_X509_DEFAULT_MAX_MLDSA, pins_max = 3, rows = 240 };

static mldsa_test_key root;
static mldsa_test_key inter;
static mldsa_test_key leaf_key;
static mldsa_test_key stranger;

// The shapes a row draws from, each a whole CertificateEntry list.
enum {
    SHAPE_LEAF,
    SHAPE_CHAIN,
    SHAPE_SERVER_LEAF,
    SHAPE_KEY_SHORT,
    SHAPE_KEY_LONG,
    SHAPE_ALGORITHM,
    SHAPE_SECOND_ENTRY,
    SHAPE_THREE,
    SHAPES
};
static uint8_t shapes[SHAPES][3 * (cap + 5)];
static size_t shape_len[SHAPES];

static uint8_t list[3 * (cap + 5)];
static size_t list_len;

static uint8_t pins[pins_max * MLDSA87_PK_LEN];
static size_t pin_count;

static char cmd[2 * (sizeof list + sizeof pins + MLDSA87_PK_LEN) + 64];
static char got[2 * MLDSA87_PK_LEN + 64];
static char want[2 * MLDSA87_PK_LEN + 64];

static long pin_rows;
static long ca_rows;
static long refused_rows;

static size_t put_entry(uint8_t *out, size_t at, const uint8_t *cert, size_t n) {
    out[at] = (uint8_t)(n >> 16);
    out[at + 1] = (uint8_t)(n >> 8);
    out[at + 2] = (uint8_t)n;
    memcpy(out + at + 3, cert, n);
    out[at + 3 + n] = 0;
    out[at + 4 + n] = 0;
    return at + 5 + n;
}

static size_t cert_of(uint8_t *out, const uint8_t *pk, const char *subject,
                      const mldsa_test_key *issuer, const char *issuer_name,
                      const mldsa_cert_shape *shape) {
    size_t n = mldsa_cert_build(out, pk, subject, issuer, issuer_name, shape);
    if (n == 0) {
        die("the test signer failed");
    }
    return n;
}

// The leaf of the client's key under the root, in shape, alone.
static void shape_leaf(int index, const mldsa_cert_shape *shape) {
    static uint8_t cert[cap];
    size_t n = cert_of(cert, leaf_key.pk, "device-07", &root, "fleet-root", shape);
    shape_len[index] = put_entry(shapes[index], 0, cert, n);
}

// The leaf under the intermediate, then the intermediate under the root,
// and a third entry when third is set.
static void shape_chain(int index, int third) {
    static uint8_t cert[cap];
    mldsa_cert_shape leaf_shape = {0};
    leaf_shape.client_auth = 1;
    leaf_shape.name_pad = rng_below(40);
    size_t n = cert_of(cert, leaf_key.pk, "device-07", &inter, "fleet-intermediate", &leaf_shape);
    size_t at = put_entry(shapes[index], 0, cert, n);
    mldsa_cert_shape int_shape = {0};
    int_shape.is_ca = 1;
    n = cert_of(cert, inter.pk, "fleet-intermediate", &root, "fleet-root", &int_shape);
    at = put_entry(shapes[index], at, cert, n);
    if (third) {
        static const uint8_t extra[16] = {0x30, 0x0e};
        at = put_entry(shapes[index], at, extra, sizeof extra);
    }
    shape_len[index] = at;
}

static void build_shapes(void) {
    // id-ml-dsa-65, parameters absent (RFC 9881 section 2).
    static const uint8_t mldsa65[] = {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                                      0x01, 0x65, 0x03, 0x04, 0x03, 0x12};
    mldsa_cert_shape shape = {0};
    shape.client_auth = 1;
    shape.name_pad = rng_below(40);
    shape_leaf(SHAPE_LEAF, &shape);
    shape_chain(SHAPE_CHAIN, 0);
    shape_chain(SHAPE_THREE, 1);
    mldsa_cert_shape server_shape = {0};
    shape_leaf(SHAPE_SERVER_LEAF, &server_shape);
    shape.key_delta = -1;
    shape_leaf(SHAPE_KEY_SHORT, &shape);
    shape.key_delta = 1;
    shape_leaf(SHAPE_KEY_LONG, &shape);
    shape.key_delta = 0;
    shape.spki_alg = mldsa65;
    shape.spki_alg_len = sizeof mldsa65;
    shape_leaf(SHAPE_ALGORITHM, &shape);
    // The leaf, then an entry of random bytes.
    uint8_t noise[64];
    rng_fill(noise, sizeof noise);
    memcpy(shapes[SHAPE_SECOND_ENTRY], shapes[SHAPE_LEAF], shape_len[SHAPE_LEAF]);
    shape_len[SHAPE_SECOND_ENTRY] = put_entry(shapes[SHAPE_SECOND_ENTRY], shape_len[SHAPE_LEAF],
                                              noise, 1 + rng_below(sizeof noise));
}

// A list of one shape, with one bit flipped in one row of four.
static void draw_list(void) {
    size_t shape = rng_below(SHAPES);
    list_len = shape_len[shape];
    memcpy(list, shapes[shape], list_len);
    if (rng_below(4) == 0) {
        list[rng_below(list_len)] ^= (uint8_t)(1U << rng_below(8));
    }
}

// One pin: the leaf's key, another certificate's key, the leaf's key with
// one bit flipped, or random bytes.
static void draw_pin(uint8_t *pin, int named) {
    size_t pick = rng_below(5);
    const mldsa_test_key *keys[] = {&root, &inter, &stranger};
    if (pick == 0 && named) {
        memcpy(pin, leaf_key.pk, MLDSA87_PK_LEN);
    } else if (pick <= 2) {
        memcpy(pin, keys[rng_below(3)]->pk, MLDSA87_PK_LEN);
    } else if (pick == 3) {
        memcpy(pin, leaf_key.pk, MLDSA87_PK_LEN);
        pin[rng_below(MLDSA87_PK_LEN)] ^= (uint8_t)(1U << rng_below(8));
    } else {
        rng_fill(pin, MLDSA87_PK_LEN);
    }
}

// Zero to three pins. Half of the sets that hold one or more name the
// leaf's key at one index, and may name it at a second.
static void draw_pins(void) {
    pin_count = rng_below(pins_max + 1);
    int named = rng_below(2) == 0;
    for (size_t i = 0; i < pin_count; i++) {
        draw_pin(pins + i * MLDSA87_PK_LEN, named);
    }
    if (named && pin_count > 0) {
        memcpy(pins + rng_below(pin_count) * MLDSA87_PK_LEN, leaf_key.pk, MLDSA87_PK_LEN);
    }
}

// The request "x509client_verify_mldsa <pins> <CA key> <list>".
static void request(const uint8_t *ca) {
    size_t at = (size_t)snprintf(cmd, sizeof cmd, "x509client_verify_mldsa ");
    if (pin_count == 0) {
        cmd[at++] = '-';
    }
    for (size_t i = 0; i < pin_count; i++) {
        if (i > 0) {
            cmd[at++] = ',';
        }
        at += hex_encode(cmd + at, pins + i * MLDSA87_PK_LEN, MLDSA87_PK_LEN);
    }
    cmd[at++] = ' ';
    if (ca == NULL) {
        cmd[at++] = '-';
    } else {
        at += hex_encode(cmd + at, ca, MLDSA87_PK_LEN);
    }
    cmd[at++] = ' ';
    (void)hex_encode(cmd + at, list, list_len);
}

static void mismatch(const char *c_side) {
    (void)fprintf(stderr, "diff mismatch:\n  cmd:  %.400s...\n  C:    %.400s\n  spec: %.400s\n",
                  cmd, c_side, got);
    exit(1);
}

// The C's code and alert of each refusal the spec names. "chain" holds the
// C to a refusal alone, and "internal_error" matches nothing: the spec's
// parse never gives a chain of three entries.
static int refusal_matches(const char *name, int rc, uint8_t alert) {
    if (strcmp(name, "bad_certificate") == 0) {
        return rc == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE;
    }
    if (strcmp(name, "unsupported_extension") == 0) {
        return rc == CH_EPROTO && alert == ALERT_UNSUPPORTED_EXTENSION;
    }
    if (strcmp(name, "unpinned") == 0) {
        return rc == CH_EAUTH && alert == ALERT_BAD_CERTIFICATE;
    }
    if (strcmp(name, "chain") == 0) {
        return rc != CH_OK;
    }
    return 0;
}

// The reply of an accepted list, from what the C wrote: the key in the
// handshake state, and the session's report.
static void want_verdict(const ch_tls_priv *t, const handshake_state *h, uint8_t entries) {
    const x509_client_leaf_info *leaf = &h->client_leaf;
    if (leaf->key_len != MLDSA87_PK_LEN || leaf->algorithm != X509_CLIENT_MLDSA87) {
        die("x509client_verify_mldsa: an accepted leaf with no ML-DSA-87 key");
    }
    size_t at = 0;
    if (t->client_matched == CH_CLIENT_MATCHED_PIN) {
        if (entries != 1) {
            die("x509client_verify_mldsa: a pinned leaf with a path of more than itself");
        }
        pin_rows++;
        at = (size_t)snprintf(want, sizeof want, "pin %zu ", t->client_match_index);
        (void)hex_encode(want + at, leaf->key, leaf->key_len);
        return;
    }
    if (t->client_matched != CH_CLIENT_MATCHED_CA_KEY || t->client_match_index != 0) {
        die("x509client_verify_mldsa: an accepted list that matched neither");
    }
    ca_rows++;
    at = (size_t)snprintf(want, sizeof want, "ca ");
    at += hex_encode(want + at, leaf->key, leaf->key_len);
    (void)snprintf(want + at, sizeof want - at, " %u", (unsigned)entries);
}

// One row over the list, the pins and ca, which is NULL for a server that
// names pins alone.
static void row(const uint8_t *ca) {
    static ch_tls_priv t;
    static handshake_state h;
    memset(&t, 0, sizeof t);
    memset(&h, 0, sizeof h);
    h.t = &t;
    t.cfg.srv.client_pins = pin_count > 0 ? pins : NULL;
    t.cfg.srv.client_pin_count = pin_count;
    t.cfg.srv.client_ca_key = ca;
    t.cfg.srv.client_ca_key_len = ca == NULL ? 0 : MLDSA87_PK_LEN;
    uint8_t entries = 0;
    int rc = srv_client_device_verify_chain(&h, list, list_len, &entries);
    request(ca);
    query(cmd, got, sizeof got);
    comparisons++;
    if (rc == CH_OK) {
        want_verdict(&t, &h, entries);
        if (strcmp(got, want) != 0) {
            mismatch(want);
        }
        return;
    }
    refused_rows++;
    if (t.client_matched != 0) {
        die("x509client_verify_mldsa: a refusal that wrote the session's report");
    }
    if (strncmp(got, "refused ", 8) != 0 || !refusal_matches(got + 8, rc, h.alert)) {
        (void)snprintf(want, sizeof want, "refused, code %d and alert %u", rc, (unsigned)h.alert);
        mismatch(want);
    }
}

// A server names a CA key, pins or both, so a row with no pin draws a CA
// key: the root's in half of the rows, the intermediate's or a stranger's
// in the rest.
static void diff_verify(void) {
    const uint8_t *cas[] = {root.pk, root.pk, inter.pk, stranger.pk};
    for (int i = 0; i < rows; i++) {
        draw_list();
        draw_pins();
        size_t choice = rng_below(4 + (pin_count > 0 ? 1 : 0));
        row(choice < 4 ? cas[choice] : NULL);
    }
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff srv client mldsa-87: seed 0x%016llx\n",
                 (unsigned long long)rng_seed_from_env());
    uint8_t seed[32];
    mldsa_test_key *keys[] = {&root, &inter, &leaf_key, &stranger};
    for (size_t i = 0; i < 4; i++) {
        rng_fill(seed, sizeof seed);
        mldsa_test_keygen(keys[i], seed);
    }
    build_shapes();
    spawn_spec(path);
    expect("selftest", "ok");
    diff_verify();
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    (void)printf("diff srv client mldsa-87: %ld comparisons (%ld pin, %ld CA key, %ld refused), "
                 "C == spec\n",
                 comparisons, pin_rows, ca_rows, refused_rows);
    return 0;
}
