// The device arm of a server of PROFILE=cnsa2 (src/srv_client_auth_mldsa.c,
// docs/decisions.md 257): srv_client_device_verify_chain against the
// spec's verifyMldsa (spec/lean/Spec/X509Client.lean), under the pins and
// the CA key a row draws. Its own main, over the sources the profile's
// server object packages, because no other differential builds that
// object.
//
// The lists come from test/diff_srv_client_mldsa_shapes.h, which
// test/diff_srv_client_mldsa_host_test.c draws from too.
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
#include "x509_client.h"

#ifndef CH_PROFILE_CNSA2
#error "test/diff_srv_client_mldsa_test.c runs the server of PROFILE=cnsa2"
#endif

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

#include "diff_srv_client_mldsa_shapes.h"

enum { pins_max = 3, rows = 240 };

static uint8_t pins[pins_max * MLDSA87_PK_LEN];
static size_t pin_count;

static char cmd[2 * (sizeof list + sizeof pins + MLDSA87_PK_LEN) + 64];
static char got[2 * MLDSA87_PK_LEN + 64];
static char want[2 * MLDSA87_PK_LEN + 64];

static long pin_rows;
static long ca_rows;
static long refused_rows;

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

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf verdict_leaf;

// The reply of an accepted list, from what the C wrote: the key in the
// buffer of the client's leaf, and the session's report.
static void want_verdict(const ch_tls_priv *t, uint8_t entries) {
    const x509_client_leaf_info *leaf = t->cfg.srv.client_leaf;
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
    t.cfg.srv.client_leaf = &verdict_leaf;
    t.cfg.srv.client_ca_key = ca;
    t.cfg.srv.client_ca_key_len = ca == NULL ? 0 : MLDSA87_PK_LEN;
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
    make_keys();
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
