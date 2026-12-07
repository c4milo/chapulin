// The four readers webpki_cert.c hands fields to, as contract stubs that
// assert what the parser passes them and havoc their outputs within
// exactly what their own harnesses prove: webpki_read_sigalg
// (webpki_sigalg: 15 or 12 bytes, one of four values), webpki_read_time
// and webpki_read_anchor_time (webpki_time: 15 or 17 bytes, a packed date
// in range), webpki_read_spki
// (webpki_spki: at most 550 bytes, the key inside them, one of three
// algorithms) and webpki_read_extensions (webpki_ext: the arm's bits,
// is_ca set for the three issuer arms alone, path_len from -1 to 32767, san
// NULL or inside the bytes consumed, and not NULL on a server's leaf under
// the web profile; values
// kept, or moved from WEBPKI_VALUES_HOLD to WEBPKI_VALUES_REFUSED). The arm
// is any value: one that names no arm reads as a server's leaf (webpki.h). Each stub may fail at
// any point, consuming any prefix and setting err, as the real readers may. extensions_reads counts
// the calls to the last one, which webpki_cert_key reads to show the key reader never calls the
// extensions reader. x509_extension_name, the check of a Name's values
// (docs/decisions.md 265), is a stub that asserts the Name is readable and
// answers either verdict; names_reads counts its calls.
//
// Shared by proof/webpki_cert_harness.c and proof/webpki_cert_key_harness.c,
// each of which includes it after harness.h, buf.h, handshake_message.h and
// webpki.h and before webpki_cert.c.
#ifndef CH_PROOF_WEBPKI_CERT_STUBS_H
#define CH_PROOF_WEBPKI_CERT_STUBS_H

// x509_extension_name's declaration and its ch_x509_range, which no
// header a harness includes before this file brings.
#include "x509_extension_check.h"

int nondet_int(void);
uint64_t nondet_u64(void);

// webpki_spki's proven bound on an accepted SubjectPublicKeyInfo.
#define SPKI_MAX 550
#define PACKED_MIN UINT64_C(19500101000000)
#define PACKED_ANCHOR_MIN UINT64_C(101000000) // 0000-01-01T00:00:00Z
#define PACKED_MAX UINT64_C(99991231235959)

// Set by a harness around webpki_parse_anchor_certificate. The anchor
// parse reads its dates with webpki_read_anchor_time and never calls
// webpki_read_sigalg or webpki_read_time, and the other parses never
// call webpki_read_anchor_time.
static int stub_anchor_parse;

// The seen bits webpki_read_extensions requires of each arm (webpki_ext):
// the RFC5280 issuer arm basicConstraints alone, the RFC5280 leaf arm
// none, and the web profile's issuer arms a critical basicConstraints
// beside keyUsage (docs/decisions.md 296). A value that names no arm
// reads as a server's leaf.
static uint8_t arm_required(int arm) {
    if (arm == WEBPKI_ARM_ISSUER_RFC5280) {
        return WEBPKI_EXT_BASIC_CONSTRAINTS;
    }
    if (arm == WEBPKI_ARM_SERVER_LEAF_RFC5280) {
        return 0;
    }
    if (arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER) {
        return WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_BASIC_CONSTRAINTS |
               WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL;
    }
    return arm == WEBPKI_ARM_CLIENT_LEAF
               ? (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE)
               : (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE | WEBPKI_EXT_SAN);
}

// The three issuer arms.
static int arm_is_ca(int arm) {
    return arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER ||
           arm == WEBPKI_ARM_ISSUER_RFC5280;
}

// A reader failure: any prefix of what remains consumed, err maybe set.
static int havoc_failure(rbuf *r) {
    size_t take = nondet_size_t();
    __CPROVER_assume(take <= rb_left(r));
    rb_skip(r, take);
    if (nondet_u8() & 1) {
        r->err = 1;
    }
    return 0;
}

// The start of a successful read of exactly take bytes, which a reader
// can only start with err clear and take bytes left. Returns a pointer
// to the bytes the read consumes, the base the stub's outputs point into.
static const uint8_t *consume(rbuf *r, size_t take) {
    __CPROVER_assume(!r->err && take <= rb_left(r));
    const uint8_t *start = rb_bytes(r, take);
    __CPROVER_assert(start != NULL, "stub: the consumed bytes are readable");
    return start;
}

int webpki_read_sigalg(rbuf *r, uint8_t *sigalg) {
    __CPROVER_assert(!stub_anchor_parse, "sigalg stub: not called by the anchor parse");
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "sigalg stub: rbuf writable");
    __CPROVER_assert(__CPROVER_w_ok(sigalg, sizeof *sigalg), "sigalg stub: out writable");
    if (nondet_u8() & 1) {
        return havoc_failure(r);
    }
    uint8_t value = nondet_u8();
    __CPROVER_assume(value >= WEBPKI_SIG_RSA_SHA256 && value <= WEBPKI_SIG_ECDSA_SHA384);
    (void)consume(r, value <= WEBPKI_SIG_RSA_SHA384 ? 15U : 12U);
    *sigalg = value;
    return 1;
}

int webpki_read_time(rbuf *r, uint64_t *packed) {
    __CPROVER_assert(!stub_anchor_parse, "time stub: not called by the anchor parse");
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "time stub: rbuf writable");
    __CPROVER_assert(__CPROVER_w_ok(packed, sizeof *packed), "time stub: out writable");
    if (nondet_u8() & 1) {
        return havoc_failure(r);
    }
    uint64_t value = nondet_u64();
    __CPROVER_assume(value >= PACKED_MIN && value <= PACKED_MAX);
    (void)consume(r, (nondet_u8() & 1) ? 15U : 17U);
    *packed = value;
    return 1;
}

int webpki_read_anchor_time(rbuf *r, uint64_t *packed) {
    __CPROVER_assert(stub_anchor_parse, "anchor time stub: called by the anchor parse alone");
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "anchor time stub: rbuf writable");
    __CPROVER_assert(__CPROVER_w_ok(packed, sizeof *packed), "anchor time stub: out writable");
    if (nondet_u8() & 1) {
        return havoc_failure(r);
    }
    uint64_t value = nondet_u64();
    __CPROVER_assume(value >= PACKED_ANCHOR_MIN && value <= PACKED_MAX);
    (void)consume(r, (nondet_u8() & 1) ? 15U : 17U);
    *packed = value;
    return 1;
}

int webpki_read_spki(rbuf *r, webpki_spki *out) {
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "spki stub: rbuf writable");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "spki stub: out writable");
    if (nondet_u8() & 1) {
        return havoc_failure(r);
    }
    size_t take = nondet_size_t();
    __CPROVER_assume(take <= SPKI_MAX);
    const uint8_t *start = consume(r, take);
    size_t key_off = nondet_size_t();
    size_t key_len = nondet_size_t();
    __CPROVER_assume(key_len <= take && key_off <= take - key_len);
    uint8_t alg = nondet_u8();
    __CPROVER_assume(alg >= WEBPKI_KEY_RSA && alg <= WEBPKI_KEY_P384);
    out->alg = alg;
    out->key = start + key_off;
    out->key_len = key_len;
    return 1;
}

static size_t extensions_reads;
static size_t names_reads;

int x509_extension_name(const ch_x509_range *name) {
    names_reads++;
    __CPROVER_assert(!stub_anchor_parse, "name stub: not called by the anchor parse");
    __CPROVER_assert(__CPROVER_r_ok(name, sizeof *name), "name stub: range readable");
    __CPROVER_assert(name->len == 0 || __CPROVER_r_ok(name->bytes, name->len),
                     "name stub: the Name's bytes readable");
    return nondet_u8() & 1;
}

int webpki_read_extensions(rbuf *t, int arm, webpki_cert *out, uint8_t *alert) {
    int is_ca = arm_is_ca(arm);
    extensions_reads++;
    __CPROVER_assert(__CPROVER_w_ok(t, sizeof *t), "extensions stub: rbuf writable");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "extensions stub: out writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "extensions stub: alert writable");
    __CPROVER_assert(out->values ==
                         (stub_anchor_parse ? WEBPKI_VALUES_NOT_READ : WEBPKI_VALUES_HOLD),
                     "extensions stub: the parse sets values before the walk");
    if (out->values == WEBPKI_VALUES_HOLD && (nondet_u8() & 1)) {
        out->values = WEBPKI_VALUES_REFUSED;
    }
    out->seen = nondet_u8();
    out->is_ca = nondet_u8();
    out->path_len = nondet_int();
    out->san = NULL;
    out->san_len = 0;
    if (nondet_u8() & 1) {
        if (nondet_u8() & 1) {
            *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        }
        (void)havoc_failure(t);
        return CH_EPROTO;
    }
    size_t take = nondet_size_t();
    const uint8_t *start = consume(t, take);
    uint8_t required = arm_required(arm);
    __CPROVER_assume((out->seen & required) == required);
    out->is_ca = (uint8_t)is_ca;
    __CPROVER_assume(out->path_len >= -1 && out->path_len <= 32767);
    __CPROVER_assume(is_ca || out->path_len == -1);
    // A server's leaf under the web profile always records its
    // subjectAltName. An issuer, the leaf a client presents and a leaf under
    // the RFC5280 arm record one when they carry it.
    int san_required =
        !is_ca && arm != WEBPKI_ARM_CLIENT_LEAF && arm != WEBPKI_ARM_SERVER_LEAF_RFC5280;
    if (san_required || (nondet_u8() & 1)) {
        size_t san_off = nondet_size_t();
        size_t san_len = nondet_size_t();
        __CPROVER_assume(san_len <= take && san_off <= take - san_len);
        out->san = start + san_off;
        out->san_len = san_len;
    }
    return CH_OK;
}

#endif
