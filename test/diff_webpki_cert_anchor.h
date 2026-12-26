// The parse of an anchor's own certificate (docs/decisions.md 263,
// webpki_parse_anchor_certificate in webpki_cert.c) against
// spec/lean/Spec/WebpkiCert.lean's parseAnchorCertificate?, under the
// issuer arm of a server's chain and of a client's, and under the RFC5280
// issuer arm (docs/decisions.md 296).
//
// The certificates: every issuer entry of every corpus and capture row
// and every anchor certificate a row carries, each whole, with its
// serial, its signature algorithm and its dates rewritten
// (test/webpki_anchor_variants.h), and each of those cut short and with
// DIFF_ANCHOR_SAMPLES single bytes changed.
//
// The reply carries every range as an offset and a length into the
// certificate, so the C side's pointers are compared, not only its
// verdict.
//
// Included by test/diff_test.c after diff_webpki_cert.h (single
// translation unit). spec/lean/Main.lean serves the op:
//   webpki_anchor_cert <0|1|2> <cert> -> "ok <subject off len> <not_before> <not_after>
//                                      <spki off len> <san off len | - 0> <seen> <is_ca>
//                                      <path_len | ->" / "ERR webpki_anchor_cert reject"
#ifndef CH_DIFF_WEBPKI_CERT_ANCHOR_H
#define CH_DIFF_WEBPKI_CERT_ANCHOR_H

#include <inttypes.h>

#include "webpki.h"
#include "webpki_anchor_variants.h"
#include "webpki_corpus.h"

// Space for a corpus issuer and a rewrite's growth.
#define DIFF_ANCHOR_MAX (CH_WEBPKI_CERT_MAX + ANCHOR_VARIANT_GROWTH)
#define DIFF_ANCHOR_LINE_MAX (2 * DIFF_ANCHOR_MAX + 32)
#define DIFF_ANCHOR_REPLY_MAX 256
// Bytes changed one at a time in each certificate and each rewrite.
#define DIFF_ANCHOR_SAMPLES 24

static long diff_anchor_rows;
static long diff_anchor_accepted;

// The issuer arm of each value of the op's first field.
static const int diff_anchor_arms[] = {WEBPKI_ARM_ISSUER, WEBPKI_ARM_CLIENT_ISSUER,
                                       WEBPKI_ARM_ISSUER_RFC5280};

// The C side of webpki_anchor_cert: the reply the spec gives.
static void diff_anchor_c_reply(const uint8_t *cert, size_t n, int arm, char *reply, size_t cap) {
    webpki_cert c;
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    if (webpki_parse_anchor_certificate(cert, n, arm, &c, &alert) != CH_OK) {
        (void)snprintf(reply, cap, "ERR webpki_anchor_cert reject");
        return;
    }
    if (c.sigalg != WEBPKI_SIG_NOT_READ) {
        die("webpki_anchor_cert: an accepted certificate with an algorithm read");
    }
    char san[48];
    char path_len[16];
    if (c.san != NULL) {
        (void)snprintf(san, sizeof san, "%zu %zu", (size_t)(c.san - cert), c.san_len);
    } else {
        (void)snprintf(san, sizeof san, "- 0");
    }
    if (c.path_len >= 0) {
        (void)snprintf(path_len, sizeof path_len, "%d", c.path_len);
    } else {
        (void)snprintf(path_len, sizeof path_len, "-");
    }
    (void)snprintf(reply, cap, "ok %zu %zu %" PRIu64 " %" PRIu64 " %zu %zu %s %u %u %s",
                   (size_t)(c.subject - cert), c.subject_len, c.not_before, c.not_after,
                   (size_t)(c.spki_tlv - cert), c.spki_tlv_len, san, (unsigned)c.seen,
                   (unsigned)c.is_ca, path_len);
}

// One certificate under the three issuer arms.
static void diff_anchor_compare(const uint8_t *cert, size_t n) {
    static char cmd[DIFF_ANCHOR_LINE_MAX];
    static char want[DIFF_ANCHOR_REPLY_MAX];
    if (n > DIFF_ANCHOR_MAX) {
        die("webpki_anchor_cert: a driver certificate over DIFF_ANCHOR_MAX");
    }
    for (int choice = 0; choice < 3; choice++) {
        int at = snprintf(cmd, sizeof cmd, "webpki_anchor_cert %d ", choice);
        (void)hex_encode(cmd + at, cert, n);
        diff_anchor_c_reply(cert, n, diff_anchor_arms[choice], want, sizeof want);
        diff_anchor_rows++;
        diff_anchor_accepted += want[0] == 'o';
        expect(cmd, want);
    }
}

// cert whole, cut short, and with DIFF_ANCHOR_SAMPLES bytes changed,
// one drawn from each stride.
static void diff_anchor_changes(const uint8_t *cert, size_t n) {
    static uint8_t changed[DIFF_ANCHOR_MAX];
    diff_anchor_compare(cert, n);
    diff_anchor_compare(cert, rng_below(n));
    memcpy(changed, cert, n);
    size_t stride = n < DIFF_ANCHOR_SAMPLES ? 1 : n / DIFF_ANCHOR_SAMPLES;
    for (size_t start = 0; start + stride <= n; start += stride) {
        size_t at = start + (stride > 1 ? rng_below(stride) : 0);
        uint8_t delta = (uint8_t)(1 + rng_below(255));
        changed[at] ^= delta;
        diff_anchor_compare(changed, n);
        changed[at] ^= delta;
    }
}

// One certificate and each rewrite of it that its shape admits.
static void diff_anchor_certificate(const uint8_t *cert, size_t n) {
    static uint8_t variant[DIFF_ANCHOR_MAX];
    if (n > CH_WEBPKI_CERT_MAX) {
        return; // over the cap: webpki_cert compares that refusal
    }
    diff_anchor_changes(cert, n);
    for (int kind = 0; kind < ANCHOR_VARIANT_COUNT; kind++) {
        size_t variant_len = anchor_variant(cert, n, kind, variant, sizeof variant);
        if (variant_len != 0) {
            diff_anchor_changes(variant, variant_len);
        }
    }
}

// An issuer entry of a Certificate message; the leaf, entry 0, is left
// out. diff_cert_entries calls it for each entry.
static void diff_anchor_issuer(const uint8_t *cert, size_t n, size_t index) {
    if (index > 0) {
        diff_anchor_certificate(cert, n);
    }
}

// The anchor certificates the rows carry, each compared once: many rows
// share one array.
#define DIFF_ANCHOR_CARRIED_MAX 64
static const uint8_t *diff_anchor_carried[DIFF_ANCHOR_CARRIED_MAX];
static size_t diff_anchor_carried_count;

static void diff_anchor_carried_once(const uint8_t *cert, size_t n) {
    for (size_t i = 0; i < diff_anchor_carried_count; i++) {
        if (diff_anchor_carried[i] == cert) {
            return;
        }
    }
    if (diff_anchor_carried_count == DIFF_ANCHOR_CARRIED_MAX) {
        die("webpki_anchor_cert: more anchor certificates than DIFF_ANCHOR_CARRIED_MAX");
    }
    diff_anchor_carried[diff_anchor_carried_count++] = cert;
    diff_anchor_certificate(cert, n);
}

// Every distinct message's issuers and every row's anchor certificates.
static void diff_anchor_table(const webpki_corpus_chain *rows, size_t row_count) {
    for (size_t i = 0; i < row_count; i++) {
        int seen_before = 0;
        for (size_t j = 0; j < i; j++) {
            seen_before |= rows[j].message == rows[i].message;
        }
        if (!seen_before) {
            diff_cert_entries(rows[i].message, rows[i].message_len, diff_anchor_issuer);
        }
        for (size_t k = 0; k < rows[i].anchor_count; k++) {
            if (rows[i].anchors[k].certificate_len > 0) {
                diff_anchor_carried_once(rows[i].anchors[k].certificate,
                                         rows[i].anchors[k].certificate_len);
            }
        }
    }
}

static void diff_webpki_anchor_cert(void) {
    diff_anchor_table(webpki_corpus_chains,
                      sizeof webpki_corpus_chains / sizeof webpki_corpus_chains[0]);
    diff_anchor_table(webpki_capture_chains,
                      sizeof webpki_capture_chains / sizeof webpki_capture_chains[0]);
    (void)printf("diff: webpki_anchor_cert: %ld rows (%ld accepted), C == spec\n", diff_anchor_rows,
                 diff_anchor_accepted);
}

#endif
