// The device arm of a host server whose client holds an ML-DSA-87 key
// (src/srv_client_auth_device.c, docs/decisions.md 297):
// srv_client_device_verify_chain against the spec's verifyHost
// (spec/lean/Spec/X509Client.lean), under the pins and the CA key a row
// draws. Its own main, over the sources of a host server object, which
// signs ML-DSA-87 and so takes a client's ML-DSA-87 key.
//
// The lists come from test/diff_srv_client_mldsa_shapes.h, the shapes
// that test/diff_srv_client_mldsa_test.c draws for the profile's server.
//
// A pin here is the SHA-256 of a SubjectPublicKeyInfo, as for the other
// two algorithms. A row's pins are zero to three of these: the pin of the
// leaf of the row's shape, at any index and at most twice, the pins of
// the other shapes' leaves and of the other keys, and random bytes. So
// the leaf of a key one byte short or long, or of ML-DSA-65's identifier,
// meets its own pin and gets unsupported_certificate. A row with no pin
// names a CA key: the root's, the intermediate's, a stranger's, or 64
// random bytes as a P-256 key. One row in eight cuts the list at a random
// length.
//
// A second set of rows names the root's key alone, over the shapes of a
// chain. A third set flips one bit of the leaf's SubjectPublicKeyInfo and
// pins the changed bytes. A change to the key leaves a key that the pin
// passes, and a change to the key's algorithm or to a length leaves one
// that the server refuses.
//
// An accepted row compares the whole reply, the hash the session reports
// too. A refused row takes the refusal's name from the spec and holds the
// C's code and alert to it, as test/diff_x509_client_verdict.h does. The
// run fails when a verdict of the spec's, or a refusal other than
// unsupported_extension, has no row.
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
#include "sha256.h"
#include "srv_client_auth_device.h"
#include "test_random.h" // ch_rand_bytes, which the object imports
#include "x509_client.h"

#if !defined(CH_SIGN_MLDSA) || defined(CH_PROFILE_CNSA2)
#error "test/diff_srv_client_mldsa_host_test.c runs a host server outside PROFILE=cnsa2"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#include "diff_srv_client_mldsa_shapes.h"

enum {
    pins_max = 3,
    rows = 240,
    ca_only_rows = 60,
    key_rows = 120,
    spki_max = MLDSA87_PK_LEN + 64
};

// The pin of the leaf of each shape, and of the root, the intermediate
// and the stranger, each as a leaf of the default shape.
static uint8_t shape_pin[SHAPES][SHA256_LEN];
static uint8_t key_pin[3][SHA256_LEN];

static uint8_t pins[pins_max * SHA256_LEN];
static size_t pin_count;

// The CA keys a row draws from: an ML-DSA-87 key three times, the root's
// in two of them, and 64 random bytes as a P-256 key.
typedef struct {
    const char *name;
    uint8_t algorithm;
    const uint8_t *key;
    size_t key_len;
} ca_choice;
static uint8_t p256_noise[64];
static const ca_choice ca_choices[] = {
    {"mldsa", CH_CLIENT_CA_MLDSA87,    root.pk,     MLDSA87_PK_LEN   },
    {"mldsa", CH_CLIENT_CA_MLDSA87,    root.pk,     MLDSA87_PK_LEN   },
    {"mldsa", CH_CLIENT_CA_MLDSA87,    inter.pk,    MLDSA87_PK_LEN   },
    {"mldsa", CH_CLIENT_CA_MLDSA87,    stranger.pk, MLDSA87_PK_LEN   },
    {"p256",  CH_CLIENT_CA_ECDSA_P256, p256_noise,  sizeof p256_noise},
};
#define CA_CHOICES (sizeof ca_choices / sizeof ca_choices[0])

static char cmd[2 * (sizeof list + sizeof pins + MLDSA87_PK_LEN) + 64];
static char got[2 * MLDSA87_PK_LEN + 256];
static char want[2 * MLDSA87_PK_LEN + 256];

static long pin_rows;
static long ca_rows;
// The refusals the spec's verdict names, and the rows that got each.
static const char *const refusal_names[] = {"bad_certificate", "unsupported_extension",
                                            "unsupported_certificate", "unpinned", "chain"};
#define REFUSALS (sizeof refusal_names / sizeof refusal_names[0])
static long refusal_rows[REFUSALS];

// The pin of the SubjectPublicKeyInfo that mldsa_cert_build writes for pk
// in shape.
static void pin_of(const uint8_t *pk, const mldsa_cert_shape *shape, uint8_t *pin) {
    static uint8_t spki[spki_max];
    sha256_of(spki, mldsa_cert_spki(spki, pk, shape), pin);
}

static void make_pins(void) {
    for (size_t i = 0; i < SHAPES; i++) {
        pin_of(leaf_key.pk, &leaf_shape_of[i], shape_pin[i]);
    }
    const mldsa_cert_shape plain = {0};
    const mldsa_test_key *keys[] = {&root, &inter, &stranger};
    for (size_t i = 0; i < 3; i++) {
        pin_of(keys[i]->pk, &plain, key_pin[i]);
    }
}

// Zero to three pins. Half of the sets that hold one or more pins hold
// the pin of the leaf of the list's shape at one index, and may hold it
// at a second.
static void draw_pins(void) {
    pin_count = rng_below(pins_max + 1);
    int named = rng_below(2) == 0;
    for (size_t i = 0; i < pin_count; i++) {
        uint8_t *pin = pins + i * SHA256_LEN;
        size_t pick = rng_below(4);
        if (pick == 0) {
            rng_fill(pin, SHA256_LEN);
        } else if (pick == 1 && named) {
            memcpy(pin, shape_pin[list_shape], SHA256_LEN);
        } else if (pick == 2) {
            memcpy(pin, key_pin[rng_below(3)], SHA256_LEN);
        } else {
            memcpy(pin, shape_pin[rng_below(SHAPES)], SHA256_LEN);
        }
    }
    if (named && pin_count > 0) {
        memcpy(pins + rng_below(pin_count) * SHA256_LEN, shape_pin[list_shape], SHA256_LEN);
    }
}

// The request "x509client_verify_host <pins> <algorithm> <CA key> <list>".
static void request(const ca_choice *ca) {
    size_t at = (size_t)snprintf(cmd, sizeof cmd, "x509client_verify_host ");
    if (pin_count == 0) {
        cmd[at++] = '-';
    }
    for (size_t i = 0; i < pin_count; i++) {
        if (i > 0) {
            cmd[at++] = ',';
        }
        at += hex_encode(cmd + at, pins + i * SHA256_LEN, SHA256_LEN);
    }
    if (ca == NULL) {
        at += (size_t)snprintf(cmd + at, sizeof cmd - at, " - - ");
    } else {
        at += (size_t)snprintf(cmd + at, sizeof cmd - at, " %s ", ca->name);
        at += hex_encode(cmd + at, ca->key, ca->key_len);
        cmd[at++] = ' ';
    }
    (void)hex_encode(cmd + at, list, list_len);
}

static void mismatch(const char *c_side) {
    (void)fprintf(stderr, "diff mismatch:\n  cmd:  %.400s...\n  C:    %.400s\n  spec: %.400s\n",
                  cmd, c_side, got);
    exit(1);
}

// The code and the alert of each refusal the spec names, in the order of
// refusal_names. "chain" holds the C to a refusal alone, and
// "internal_error" matches nothing: the spec's parse never gives a chain
// of three entries. Counts the row of a refusal that matches.
static int refusal_matches(const char *name, int rc, uint8_t alert) {
    const int matches[REFUSALS] = {
        rc == CH_EPROTO && alert == ALERT_BAD_CERTIFICATE,
        rc == CH_EPROTO && alert == ALERT_UNSUPPORTED_EXTENSION,
        rc == CH_EPROTO && alert == ALERT_UNSUPPORTED_CERTIFICATE,
        rc == CH_EAUTH && alert == ALERT_BAD_CERTIFICATE,
        rc != CH_OK,
    };
    for (size_t i = 0; i < REFUSALS; i++) {
        if (strcmp(name, refusal_names[i]) == 0) {
            refusal_rows[i] += matches[i];
            return matches[i];
        }
    }
    return 0;
}

static const char *algorithm_name(uint8_t algorithm) {
    if (algorithm == X509_CLIENT_ECDSA_P256) {
        return "p256";
    }
    return algorithm == X509_CLIENT_RSA_PSS ? "rsa" : "mldsa";
}

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf verdict_leaf;

// The reply of an accepted list, from what the C wrote: the key in the
// buffer of the client's leaf, and the session's report.
static void want_verdict(const ch_tls_priv *t, uint8_t entries) {
    const x509_client_leaf_info *leaf = t->cfg.srv.client_leaf;
    if (leaf->key_len != MLDSA87_PK_LEN || leaf->algorithm != X509_CLIENT_MLDSA87) {
        die("x509client_verify_host: an accepted leaf with no ML-DSA-87 key");
    }
    size_t at = 0;
    if (t->client_matched == CH_CLIENT_MATCHED_PIN) {
        if (entries != 1) {
            die("x509client_verify_host: a pinned leaf with a path of more than itself");
        }
        pin_rows++;
        at = (size_t)snprintf(want, sizeof want, "pin %zu %s ", t->client_match_index,
                              algorithm_name(leaf->algorithm));
        at += hex_encode(want + at, leaf->key, leaf->key_len);
    } else {
        if (t->client_matched != CH_CLIENT_MATCHED_CA_KEY || t->client_match_index != 0) {
            die("x509client_verify_host: an accepted list that matched neither");
        }
        ca_rows++;
        at = (size_t)snprintf(want, sizeof want, "ca %s ", algorithm_name(leaf->algorithm));
        at += hex_encode(want + at, leaf->key, leaf->key_len);
        at += (size_t)snprintf(want + at, sizeof want - at, " %u", (unsigned)entries);
    }
    want[at++] = ' ';
    (void)hex_encode(want + at, t->client_spki_hash, SHA256_LEN);
}

// One row over the list, the pins and ca, which is NULL for a server that
// names pins alone.
static void row(const ca_choice *ca) {
    static ch_tls_priv t;
    static handshake_state h;
    memset(&t, 0, sizeof t);
    memset(&h, 0, sizeof h);
    h.t = &t;
    t.cfg.cpu = CH_CPU_PROBED;
    t.cfg.srv.client_pins = pin_count > 0 ? pins : NULL;
    t.cfg.srv.client_pin_count = pin_count;
    t.cfg.srv.client_leaf = &verdict_leaf;
    if (ca != NULL) {
        t.cfg.srv.client_ca_key = ca->key;
        t.cfg.srv.client_ca_key_len = ca->key_len;
        t.cfg.srv.client_ca_algorithm = ca->algorithm;
    }
    uint8_t entries = 0;
    int rc = srv_client_device_verify_chain(&h, list, list_len, &entries);
    request(ca);
    query(cmd, got, sizeof got);
    comparisons++;
    if (rc == CH_OK) {
        want_verdict(&t, entries);
        if (strcmp(got, want) != 0) {
            mismatch(want);
        }
        return;
    }
    if (t.client_matched != 0) {
        die("x509client_verify_host: a refusal that wrote the session's report");
    }
    if (strncmp(got, "refused ", 8) != 0 || !refusal_matches(got + 8, rc, h.alert)) {
        (void)snprintf(want, sizeof want, "refused, code %d and alert %u", rc, (unsigned)h.alert);
        mismatch(want);
    }
}

// A server names a CA key, pins or both, so a row with no pin draws a CA
// key. One row in eight cuts the list, which the spec's reader refuses as
// bad_certificate unless the cut falls between two entries.
static void diff_verify(void) {
    for (int i = 0; i < rows; i++) {
        draw_list();
        if (rng_below(8) == 0) {
            list_len = rng_below(list_len);
        }
        draw_pins();
        size_t choice = rng_below(CA_CHOICES + (pin_count > 0 ? 1 : 0));
        row(choice < CA_CHOICES ? &ca_choices[choice] : NULL);
    }
}

// Lists of a chain's shapes under the root's key alone: a leaf, a leaf and
// its intermediate, three entries, and a server's leaf.
static void diff_verify_ca(void) {
    const size_t chains[] = {SHAPE_LEAF, SHAPE_CHAIN, SHAPE_THREE, SHAPE_SERVER_LEAF};
    for (int i = 0; i < ca_only_rows; i++) {
        list_shape = chains[rng_below(sizeof chains / sizeof chains[0])];
        list_len = shape_len[list_shape];
        memcpy(list, shapes[list_shape], list_len);
        pin_count = 0;
        row(&ca_choices[0]);
    }
}

// The offset of the n bytes of part inside whole, which holds them.
static size_t offset_of(const uint8_t *whole, size_t whole_len, const uint8_t *part, size_t n) {
    for (size_t at = 0; at + n <= whole_len; at++) {
        if (memcmp(whole + at, part, n) == 0) {
            return at;
        }
    }
    die("x509client_verify_host: a leaf that does not hold its key");
    return 0;
}

// The leaf alone with one bit of its SubjectPublicKeyInfo changed, under
// the pin of the changed bytes. The server names the pin alone, or the pin
// and the root's key, which signed the leaf before the change.
static void diff_verify_pinned_keys(void) {
    static uint8_t spki[spki_max];
    size_t spki_len = mldsa_cert_spki(spki, leaf_key.pk, &leaf_shape_of[SHAPE_LEAF]);
    size_t at = offset_of(shapes[SHAPE_LEAF], shape_len[SHAPE_LEAF], spki, spki_len);
    for (int i = 0; i < key_rows; i++) {
        list_shape = SHAPE_LEAF;
        list_len = shape_len[SHAPE_LEAF];
        memcpy(list, shapes[SHAPE_LEAF], list_len);
        list[at + rng_below(spki_len)] ^= (uint8_t)(1U << rng_below(8));
        pin_count = 1;
        sha256_of(list + at, spki_len, pins);
        row(rng_below(2) == 0 ? &ca_choices[0] : NULL);
    }
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff srv client mldsa-87 host: seed 0x%016llx\n",
                 (unsigned long long)rng_seed_from_env());
    make_keys();
    build_shapes();
    make_pins();
    rng_fill(p256_noise, sizeof p256_noise);
    spawn_spec(path);
    expect("selftest", "ok");
    diff_verify();
    diff_verify_ca();
    diff_verify_pinned_keys();
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    long refused = 0;
    for (size_t i = 0; i < REFUSALS; i++) {
        refused += refusal_rows[i];
        // A refusal of unsupported_extension needs an entry with extensions,
        // which a changed bit makes in few runs.
        if (refusal_rows[i] == 0 && i != 1) {
            (void)fprintf(stderr, "diff srv client mldsa-87 host: no row was refused as %s\n",
                          refusal_names[i]);
            return 1;
        }
    }
    if (pin_rows == 0 || ca_rows == 0) {
        die("diff srv client mldsa-87 host: a verdict of the spec's has no row");
    }
    (void)printf(
        "diff srv client mldsa-87 host: %ld comparisons (%ld pin, %ld CA key, %ld refused: "
        "%ld unsupported_certificate, %ld unpinned), C == spec\n",
        comparisons, pin_rows, ca_rows, refused, refusal_rows[2], refusal_rows[3]);
    return 0;
}
