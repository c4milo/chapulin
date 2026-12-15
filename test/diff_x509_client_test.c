// The device arm of a server's client authentication, held to
// spec/lean/Spec/X509Client.lean (docs/decisions.md 257). Three rows:
//  - x509_client.c's x509_client_read_leaf against the spec's readLeaf;
//  - x509_client.c's x509_client_read_key against the spec's readKey;
//  - srv_client_auth_device.c's srv_client_device_verify_chain against
//    the spec's verify.
// The spec module is written from RFC 9846 §4.5.1, RFC 5280 §4.1 and that
// decision, and never from these files. Every row asserts that the C and
// the spec reach the same verdict, and on acceptance the same bytes.
//
// Its own main, as test/diff_pem_files_test.c is: the verdict exists only
// in an object with a server role, and bin/diff compiles none. The
// Makefile builds it as the ROLE=both TRANSPORT=tcp-blocking object's
// sources, with a pinned server key.
//
// The certificates are test/x509_client_vectors.h's, sixteen of them,
// eight of each algorithm. A row frames one to three of them as a list,
// and half of the rows then break the list: a bit changed, the list cut,
// bytes after it, an entry with extensions, or an entry with no
// certificate. A verdict row (test/diff_x509_client_verdict.h) draws up
// to three pins and one of four CA keys or none. Half of its pin sets hold the pin of the list's leaf,
// which the spec's reader gives, so a pin names the leaf of a chain that
// the CA key also verifies, and of one it refuses. A last family changes
// one bit of a leaf's SubjectPublicKeyInfo and pins the result, so a pin
// names a key that no verifier of the server takes. The run fails when a
// verdict or a refusal of the spec's has no row.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ch_assert.h"

#include "diff_driver.h"

#include "handshake_message.h"
#include "handshake_record.h"
#include "session.h"
#include "session_report.h"
#include "sha256.h"
#include "srv_client_auth_device.h"
#include "x509_client.h"

#include "x509_client_vectors.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

// The object imports it, and no row draws from it.
void ch_rand_bytes(uint8_t *p, size_t n) {
    memset(p, 0, n);
}

// One certificate of the vectors.
typedef struct {
    const uint8_t *der;
    size_t len;
} pool_cert;
#define POOL_CERT(name) {name, sizeof name}
// The first eight are P-256's and the last eight RSA's, in one order.
static const pool_cert pool[] = {
    POOL_CERT(clientv_leaf_p256),         POOL_CERT(clientv_int_p256),
    POOL_CERT(clientv_leaf_via_int_p256), POOL_CERT(clientv_leaf_server_p256),
    POOL_CERT(clientv_leaf_both_p256),    POOL_CERT(clientv_leaf_no_eku_p256),
    POOL_CERT(clientv_leaf_cap_p256),     POOL_CERT(clientv_leaf_over_p256),
    POOL_CERT(clientv_leaf_rsa),          POOL_CERT(clientv_int_rsa),
    POOL_CERT(clientv_leaf_via_int_rsa),  POOL_CERT(clientv_leaf_server_rsa),
    POOL_CERT(clientv_leaf_both_rsa),     POOL_CERT(clientv_leaf_no_eku_rsa),
    POOL_CERT(clientv_leaf_cap_rsa),      POOL_CERT(clientv_leaf_over_rsa),
};
#define POOL_COUNT (sizeof pool / sizeof pool[0])
// How many certificates of the pool one algorithm has, and where each
// kind sits among them.
#define POOL_EACH 8
#define POOL_LEAF 0
#define POOL_INTERMEDIATE 1
#define POOL_LEAF_VIA_INTERMEDIATE 2

// The longest SubjectPublicKeyInfo of the pool: an RSA key of 3,072 bits.
#define SPKI_MAX 448
// What the spec's reader gave of each certificate alone, when the run
// began: its SubjectPublicKeyInfo and the pin of it.
static uint8_t pool_spki[POOL_COUNT][SPKI_MAX];
static size_t pool_spki_len[POOL_COUNT];
static uint8_t pool_pin[POOL_COUNT][SHA256_LEN];

// The most entries a row frames, and the most bytes a break adds.
#define ENTRIES_MAX 3
#define BREAK_EXTRA 8
// Room for the longest list: three certificates of 1,537 bytes, each
// behind 5 bytes of framing, and a break's bytes.
#define LIST_MAX 5120
static uint8_t list[LIST_MAX];
static size_t list_len;
// The pool index of the list's first certificate.
static size_t list_first;
// The algorithm, 0 for P-256 and 1 for RSA, of the CA key that the list's
// shape verifies under, before a break, and LIST_NO_CHAIN for a list of
// any certificates.
#define LIST_NO_CHAIN 2
static size_t list_chain;

// The most pins a row names.
#define PINS_MAX 3
static uint8_t pins[PINS_MAX * SHA256_LEN];
static size_t pin_count;

// Room for the longest request: the list and the pins as hex, a CA key
// of 384 bytes as hex, and the words between them.
#define CMD_MAX (2 * LIST_MAX + 2 * PINS_MAX * SHA256_LEN + 2 * X509_CLIENT_KEY_MAX + 128)
static char cmd[CMD_MAX];
// Room for the longest reply: a SubjectPublicKeyInfo, a key and a hash as
// hex, and the words between them.
#define REPLY_MAX (2 * SPKI_MAX + 2 * X509_CLIENT_KEY_MAX + 2 * SHA256_LEN + 128)
static char want[REPLY_MAX];
static char got[REPLY_MAX];
// Rows whose answer is an acceptance, so a run that only ever refused
// shows as such.
static long accepted;

static size_t put_hex(char *dst, const uint8_t *p, size_t n) {
    return hex_encode(dst, p, n);
}

// One CertificateEntry with no extensions at the end of the list.
static void list_add(const uint8_t *cert, size_t n) {
    if (list_len + 3 + n + 2 > sizeof list) {
        die("x509client: a list over LIST_MAX");
    }
    list[list_len] = (uint8_t)(n >> 16);
    list[list_len + 1] = (uint8_t)(n >> 8);
    list[list_len + 2] = (uint8_t)n;
    memcpy(list + list_len + 3, cert, n);
    list_len += 3 + n;
    list[list_len] = 0;
    list[list_len + 1] = 0;
    list_len += 2;
}

static void list_add_pool(size_t index) {
    list_add(pool[index].der, pool[index].len);
}

// A list of one to three certificates. Two rows of five hold a chain
// that verifies under its CA key: the leaf alone, or the leaf under the
// intermediate. The others hold any certificates of the pool.
static void draw_list(void) {
    size_t algorithm = rng_below(2);
    size_t base = algorithm * POOL_EACH;
    list_len = 0;
    list_chain = LIST_NO_CHAIN;
    switch (rng_below(5)) {
    case 0:
        list_first = base + POOL_LEAF;
        list_chain = algorithm;
        list_add_pool(list_first);
        break;
    case 1:
        list_first = base + POOL_LEAF_VIA_INTERMEDIATE;
        list_chain = algorithm;
        list_add_pool(list_first);
        list_add_pool(base + POOL_INTERMEDIATE);
        break;
    default: {
        size_t count = 1 + rng_below(ENTRIES_MAX);
        list_first = rng_below(POOL_COUNT);
        list_add_pool(list_first);
        for (size_t i = 1; i < count; i++) {
            list_add_pool(rng_below(POOL_COUNT));
        }
        break;
    }
    }
}

// Breaks the list one way. Each way keeps it inside LIST_MAX.
static void break_list(void) {
    switch (rng_below(5)) {
    case 0: // one bit of one byte
        list[rng_below(list_len)] ^= (uint8_t)(1U << rng_below(8));
        break;
    case 1: // the list cut
        list_len = rng_below(list_len);
        break;
    case 2: { // bytes after the last entry
        size_t extra = 1 + rng_below(BREAK_EXTRA);
        rng_fill(list + list_len, extra);
        list_len += extra;
        break;
    }
    case 3: // the last entry states extensions
        list[list_len - 1] = (uint8_t)(1 + rng_below(255));
        break;
    default: // an entry with no certificate, after the others
        memset(list + list_len, 0, 5);
        list_len += 5;
        break;
    }
}

static void draw_row_list(void) {
    draw_list();
    if (rng_below(2) == 0) {
        break_list();
    }
}

static const char *alert_name(uint8_t alert) {
    switch (alert) {
    case ALERT_BAD_CERTIFICATE:
        return "bad_certificate";
    case ALERT_UNSUPPORTED_EXTENSION:
        return "unsupported_extension";
    case ALERT_UNSUPPORTED_CERTIFICATE:
        return "unsupported_certificate";
    default:
        die("x509client: an alert outside the readers' table");
        return "";
    }
}

static const char *algorithm_name(uint8_t algorithm) {
    if (algorithm == X509_CLIENT_ECDSA_P256) {
        return "p256";
    }
    if (algorithm != X509_CLIENT_RSA_PSS) {
        die("x509client: an accepted key of no algorithm");
    }
    return "rsa";
}

// The request "x509client_leaf <hex of the list>" in cmd.
static void request_leaf(void) {
    size_t at = (size_t)snprintf(cmd, sizeof cmd, "x509client_leaf ");
    (void)put_hex(cmd + at, list, list_len);
}

// Sends cmd and reads the spec's reply into got, whatever it is: a
// refusal is an answer of each op here.
static void ask(void) {
    (void)fputs(cmd, to_spec);
    (void)fputc('\n', to_spec);
    (void)fflush(to_spec);
    if (fgets(got, (int)sizeof got, from_spec) == NULL) {
        die("spec process closed the pipe (did spec/lean/.lake/build/bin/diffspec build?)");
    }
    char *nl = strchr(got, '\n');
    if (nl != NULL) {
        *nl = '\0';
    }
}

// Asks the spec's reader for the list. Where it reads the list, writes
// the SubjectPublicKeyInfo of the leaf to spki, when spki is not NULL,
// and its pin to pin, and returns the key's length. Returns 0 where it
// refuses the list.
static size_t spec_leaf(uint8_t *spki, uint8_t pin[SHA256_LEN]) {
    request_leaf();
    ask();
    if (strncmp(got, "ok ", 3) != 0) {
        return 0;
    }
    const char *spki_hex = got + 3;
    const char *space = strchr(spki_hex, ' ');
    if (space == NULL) {
        die("x509client: a reply of the spec's reader with no hash");
    }
    size_t spki_len = (size_t)(space - spki_hex) / 2;
    if (spki_len == 0 || spki_len > SPKI_MAX || strlen(space + 1) < 2 * SHA256_LEN ||
        (spki != NULL && !hex_decode(spki, spki_hex, spki_len)) ||
        !hex_decode(pin, space + 1, SHA256_LEN)) {
        die("x509client: a reply of the spec's reader that does not decode");
    }
    return spki_len;
}

// The reply of an accepted read: "ok <spki> <sha256> <entries>".
static void want_leaf(const x509_client_leaf_read *leaf) {
    size_t at = (size_t)snprintf(want, sizeof want, "ok ");
    at += put_hex(want + at, leaf->spki, leaf->spki_len);
    want[at++] = ' ';
    at += put_hex(want + at, leaf->spki_sha256, SHA256_LEN);
    (void)snprintf(want + at, sizeof want - at, " %zu", leaf->entries);
}

// One x509client_leaf row over the list.
static void row_leaf(void) {
    x509_client_leaf_read leaf;
    uint8_t alert = 0;
    memset(&leaf, 0xa5, sizeof leaf);
    int rc = x509_client_read_leaf(0, list, list_len, &leaf, &alert);
    request_leaf();
    if (rc == CH_OK) {
        accepted++;
        want_leaf(&leaf);
    } else {
        if (rc != CH_EPROTO) {
            die("x509client_leaf: a refusal that is not CH_EPROTO");
        }
        (void)snprintf(want, sizeof want, "ERR x509client_leaf %s", alert_name(alert));
    }
    expect(cmd, want);
}

// One x509client_key row over n bytes of spki.
static void row_key(const uint8_t *spki, size_t n) {
    static x509_client_leaf_info key;
    memset(&key, 0xa5, sizeof key);
    int ok = x509_client_read_key(spki, n, &key);
    size_t at = (size_t)snprintf(cmd, sizeof cmd, "x509client_key ");
    (void)put_hex(cmd + at, spki, n);
    if (ok) {
        accepted++;
        if (key.ca_slot != 0 || key.epoch != 0 || key.epoch_ok != 0) {
            die("x509client_key: an accepted key beside a field that is not 0");
        }
        at = (size_t)snprintf(want, sizeof want, "ok %s ", algorithm_name(key.algorithm));
        (void)put_hex(want + at, key.key, key.key_len);
    } else {
        (void)snprintf(want, sizeof want, "ERR x509client_key reject");
    }
    expect(cmd, want);
}

// Asks the spec's reader for each certificate alone, and keeps the
// SubjectPublicKeyInfo and the pin it gives. The C reader must give the
// same, which row_leaf then asserts for the same list.
static void read_pool(void) {
    for (size_t i = 0; i < POOL_COUNT; i++) {
        list_len = 0;
        list_add_pool(i);
        pool_spki_len[i] = spec_leaf(pool_spki[i], pool_pin[i]);
        if (pool_spki_len[i] == 0) {
            die("x509client: the spec reads no key from a certificate of the vectors");
        }
        row_leaf();
    }
    // The script's OpenSSL wrote these two pins, so the spec's SHA-256 of
    // the spec's bytes equals a value neither side of this run computed.
    if (memcmp(pool_pin[POOL_LEAF], clientv_leaf_p256_pin, SHA256_LEN) != 0 ||
        memcmp(pool_pin[POOL_EACH + POOL_LEAF], clientv_leaf_rsa_pin, SHA256_LEN) != 0) {
        die("x509client: the spec's pin of a leaf is not the vectors'");
    }
}

#define LEAF_ROWS 1500
static void diff_leaf(void) {
    for (int i = 0; i < LEAF_ROWS; i++) {
        draw_row_list();
        row_leaf();
    }
}

// Each key of the pool whole, then two of three rows with one break: a
// bit changed, the key cut, or bytes after it.
#define KEY_ROWS 1200
static void diff_key(void) {
    static uint8_t spki[SPKI_MAX + BREAK_EXTRA];
    for (size_t i = 0; i < POOL_COUNT; i++) {
        row_key(pool_spki[i], pool_spki_len[i]);
    }
    for (int i = 0; i < KEY_ROWS; i++) {
        size_t from = rng_below(POOL_COUNT);
        size_t n = pool_spki_len[from];
        memcpy(spki, pool_spki[from], n);
        switch (rng_below(4)) {
        case 0:
            spki[rng_below(n)] ^= (uint8_t)(1U << rng_below(8));
            break;
        case 1:
            n = rng_below(n);
            break;
        case 2: {
            size_t extra = 1 + rng_below(BREAK_EXTRA);
            rng_fill(spki + n, extra);
            n += extra;
            break;
        }
        default:
            break;
        }
        row_key(spki, n);
    }
}

#include "diff_x509_client_verdict.h"

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "spec/lean/.lake/build/bin/diffspec";
    (void)printf("diff x509 client: seed 0x%016llx\n", (unsigned long long)rng_seed_from_env());
    spawn_spec(path);
    expect("selftest", "ok");
    read_pool();
    diff_leaf();
    diff_key();
    diff_verify();
    diff_verify_pinned_keys();
    if (fclose(to_spec) != 0 || fclose(from_spec) != 0) {
        die("closing spec pipes failed");
    }
    int status = 0;
    (void)waitpid(spec_pid, &status, 0);
    if (pin_verdicts == 0 || ca_verdicts == 0) {
        die("x509client: a run with no pin verdict or no CA key verdict");
    }
    (void)printf("diff x509 client: %ld comparisons, %ld of them acceptances (%ld by a pin, %ld "
                 "by the CA key), C == spec\n",
                 comparisons, accepted, pin_verdicts, ca_verdicts);
    for (size_t i = 0; i < REFUSALS; i++) {
        (void)printf("diff x509 client: %ld verdict rows refused as %s\n", refusal_rows[i],
                     refusal_names[i]);
        if (refusal_rows[i] == 0) {
            die("x509client: a refusal of the spec's verdict that no row got");
        }
    }
    return 0;
}
