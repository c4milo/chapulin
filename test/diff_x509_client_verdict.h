// The verdict rows of test/diff_x509_client_test.c:
// srv_client_auth_device.c's srv_client_device_verify_chain against the
// spec's verify (spec/lean/Spec/X509Client.lean), under the pins and the
// CA key a row draws.
//
// An accepted row compares the whole reply: which of the two matched,
// the pin's index or the count of entries, the key the handshake state
// holds and the hash the session reports. A refused row takes the
// refusal's name from the spec and holds the C's code and alert to it,
// because the verifier under the CA key chooses among several alerts and
// the spec's parse gives none.
//
// Included by test/diff_x509_client_test.c alone, after its list, its
// pool and its requests.
#ifndef CH_TEST_DIFF_X509_CLIENT_VERDICT_H
#define CH_TEST_DIFF_X509_CLIENT_VERDICT_H

// The four CA keys a verdict row draws from: each algorithm's CA key,
// P-256's first as list_chain counts them, and each algorithm's leaf
// key, which signed no certificate.
typedef struct {
    const char *name;
    uint8_t algorithm;
    const uint8_t *key;
    size_t key_len;
} ca_choice;
static const ca_choice ca_choices[] = {
    {"p256", CH_CLIENT_CA_ECDSA_P256, clientv_ca_p256,       sizeof clientv_ca_p256      },
    {"rsa",  CH_CLIENT_CA_RSA_PSS,    clientv_ca_rsa,        sizeof clientv_ca_rsa       },
    {"p256", CH_CLIENT_CA_ECDSA_P256, clientv_leaf_p256_key, sizeof clientv_leaf_p256_key},
    {"rsa",  CH_CLIENT_CA_RSA_PSS,    clientv_leaf_rsa_key,  sizeof clientv_leaf_rsa_key },
};
#define CA_CHOICES (sizeof ca_choices / sizeof ca_choices[0])

// The pin of the list's leaf as the spec's reader gives it, where it
// reads the list.
static uint8_t list_pin[SHA256_LEN];
static int list_pin_known;

static long pin_verdicts;
static long ca_verdicts;
// The refusals the spec's verdict names, and the rows that got each.
static const char *const refusal_names[] = {"bad_certificate", "unsupported_extension",
                                            "unsupported_certificate", "unpinned", "chain"};
#define REFUSALS (sizeof refusal_names / sizeof refusal_names[0])
static long refusal_rows[REFUSALS];

// The pin of the list's leaf, for a verdict row's pins.
static void read_list_pin(void) {
    list_pin_known = spec_leaf(NULL, list_pin) != 0;
}

// Zero to three pins. Half of the sets that hold one or more pins hold
// the pin of the list's leaf, at any index and at most twice: the pin
// the spec's reader gave of this list, or of its first certificate
// before a break where the spec refuses the list. The others hold pins
// of other certificates and random values.
static void draw_pins(void) {
    const uint8_t *leaf_pin = list_pin_known ? list_pin : pool_pin[list_first];
    pin_count = rng_below(PINS_MAX + 1);
    int named = rng_below(2) == 0;
    for (size_t i = 0; i < pin_count; i++) {
        uint8_t *pin = pins + i * SHA256_LEN;
        size_t pick = rng_below(3);
        if (pick == 0) {
            rng_fill(pin, SHA256_LEN);
        } else if (pick == 1 && named) {
            memcpy(pin, leaf_pin, SHA256_LEN);
        } else {
            memcpy(pin, pool_pin[rng_below(POOL_COUNT)], SHA256_LEN);
        }
    }
    if (named && pin_count > 0) {
        memcpy(pins + rng_below(pin_count) * SHA256_LEN, leaf_pin, SHA256_LEN);
    }
}

// The request "x509client_verify <pins> <algorithm> <CA key> <list>".
static void request_verify(const ca_choice *ca) {
    size_t at = (size_t)snprintf(cmd, sizeof cmd, "x509client_verify ");
    if (pin_count == 0) {
        cmd[at++] = '-';
    }
    for (size_t i = 0; i < pin_count; i++) {
        if (i > 0) {
            cmd[at++] = ',';
        }
        at += put_hex(cmd + at, pins + i * SHA256_LEN, SHA256_LEN);
    }
    if (ca == NULL) {
        at += (size_t)snprintf(cmd + at, sizeof cmd - at, " - - ");
    } else {
        at += (size_t)snprintf(cmd + at, sizeof cmd - at, " %s ", ca->name);
        at += put_hex(cmd + at, ca->key, ca->key_len);
        cmd[at++] = ' ';
    }
    (void)put_hex(cmd + at, list, list_len);
}

static void mismatch(const char *c_side) {
    (void)fprintf(stderr, "diff mismatch:\n  cmd:  %s\n  C:    %s\n  spec: %s\n", cmd, c_side, got);
    exit(1);
}

// The code and the alert of each refusal the spec names, in the order
// of refusal_names. The verifier under the CA key chooses among several
// alerts, and the spec's parse gives none, so "chain" holds the C to a
// refusal alone. Counts the row of a refusal that matches.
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

// The buffer where the server keeps the key of its client's leaf (srv_cfg.h).
static ch_client_leaf verdict_leaf;

// The reply of an accepted list, from what the C wrote: the key in the
// buffer of the client's leaf, and the session's report.
static void want_verdict(const ch_tls_priv *t, uint8_t path_entries) {
    const x509_client_leaf_info *leaf = t->cfg.srv.client_leaf;
    size_t at = 0;
    if (t->client_matched == CH_CLIENT_MATCHED_PIN) {
        if (path_entries != 1) {
            die("x509client_verify: a pinned leaf with a path of more than itself");
        }
        pin_verdicts++;
        at = (size_t)snprintf(want, sizeof want, "pin %zu %s ", t->client_match_index,
                              algorithm_name(leaf->algorithm));
        at += put_hex(want + at, leaf->key, leaf->key_len);
    } else {
        if (t->client_matched != CH_CLIENT_MATCHED_CA_KEY || t->client_match_index != 0) {
            die("x509client_verify: an accepted list that matched neither");
        }
        ca_verdicts++;
        at = (size_t)snprintf(want, sizeof want, "ca %s ", algorithm_name(leaf->algorithm));
        at += put_hex(want + at, leaf->key, leaf->key_len);
        at += (size_t)snprintf(want + at, sizeof want - at, " %u", (unsigned)path_entries);
    }
    want[at++] = ' ';
    (void)put_hex(want + at, t->client_spki_hash, SHA256_LEN);
}

// One x509client_verify row over the list, the pins and ca, which is
// NULL for a server that names pins alone.
static void row_verify(const ca_choice *ca) {
    static ch_tls_priv t;
    static handshake_state h;
    memset(&t, 0, sizeof t);
    memset(&h, 0, sizeof h);
    h.t = &t;
    t.cfg.srv.client_pins = pin_count > 0 ? pins : NULL;
    t.cfg.srv.client_pin_count = pin_count;
    t.cfg.srv.client_leaf = &verdict_leaf;
    if (ca != NULL) {
        t.cfg.srv.client_ca_key = ca->key;
        t.cfg.srv.client_ca_key_len = ca->key_len;
        t.cfg.srv.client_ca_algorithm = ca->algorithm;
    }
    uint8_t path_entries = 0;
    int rc = srv_client_device_verify_chain(&h, list, list_len, &path_entries);
    request_verify(ca);
    ask();
    comparisons++;
    if (rc == CH_OK) {
        accepted++;
        want_verdict(&t, path_entries);
        if (strcmp(got, want) != 0) {
            mismatch(want);
        }
        return;
    }
    if (t.client_matched != 0) {
        die("x509client_verify: a refusal that wrote the session's report");
    }
    if (strncmp(got, "refused ", 8) != 0 || !refusal_matches(got + 8, rc, h.alert)) {
        (void)snprintf(want, sizeof want, "refused, code %d and alert %u", rc, (unsigned)h.alert);
        mismatch(want);
    }
}

// A server names a CA key, pins or both, so a row with no pin draws a CA
// key. Half of the rows whose list has the shape of a chain take the CA
// key of that chain.
#define VERIFY_ROWS 1500
static void diff_verify(void) {
    for (int i = 0; i < VERIFY_ROWS; i++) {
        draw_row_list();
        read_list_pin();
        draw_pins();
        size_t choice = rng_below(CA_CHOICES + (pin_count > 0 ? 1 : 0));
        if (list_chain != LIST_NO_CHAIN && rng_below(2) == 0) {
            choice = list_chain;
        }
        row_verify(choice < CA_CHOICES ? &ca_choices[choice] : NULL);
    }
}

// The offset of the n bytes of part inside whole, which holds them.
static size_t offset_of(const uint8_t *whole, size_t whole_len, const uint8_t *part, size_t n) {
    for (size_t at = 0; at + n <= whole_len; at++) {
        if (memcmp(whole + at, part, n) == 0) {
            return at;
        }
    }
    die("x509client: a certificate that does not hold its key");
    return 0;
}

// A leaf of each algorithm with one bit of its SubjectPublicKeyInfo
// changed, alone in its list, under one pin: the pin of the changed key
// where the spec's reader reads the leaf. The server names the pin alone,
// or the pin and the CA key that signed the leaf before the change. A
// change to a coordinate or to the modulus leaves a key that a pin
// passes. A change to the key's algorithm or to its form leaves one that
// the server refuses with unsupported_certificate, and a change to a
// length one that the reader refuses.
#define PINNED_KEY_ROWS 600
static void diff_verify_pinned_keys(void) {
    static uint8_t der[sizeof clientv_leaf_rsa];
    for (int i = 0; i < PINNED_KEY_ROWS; i++) {
        size_t algorithm = rng_below(2);
        list_first = algorithm * POOL_EACH + POOL_LEAF;
        const pool_cert *leaf = &pool[list_first];
        size_t spki_len = pool_spki_len[list_first];
        size_t at = offset_of(leaf->der, leaf->len, pool_spki[list_first], spki_len);
        memcpy(der, leaf->der, leaf->len);
        der[at + rng_below(spki_len)] ^= (uint8_t)(1U << rng_below(8));
        list_len = 0;
        list_add(der, leaf->len);
        read_list_pin();
        pin_count = 1;
        memcpy(pins, list_pin_known ? list_pin : pool_pin[list_first], SHA256_LEN);
        row_leaf();
        row_verify(rng_below(2) == 0 ? &ca_choices[algorithm] : NULL);
    }
}

#endif
