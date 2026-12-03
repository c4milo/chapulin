// Proves: the check of a client's path against the server's certificate
// revocation lists (webpki_crl_check.c, docs/decisions.md 262) is
// memory-safe and UB-free over any certificate list of up to
// CH_PROOF_LIST_LEN bytes, any path of 1 or 2 certificates, 1 or 2 CRLs,
// either scope, any anchors and any clock. It holds webpki_crl.h's
// contract:
//
//   - CH_OK leaves *alert as it was. It comes only after each checked
//     certificate had a CRL that applied to it and did not list it: the
//     leaf alone under CH_CRL_SCOPE_LEAF, and each certificate of the path
//     under CH_CRL_SCOPE_CHAIN;
//   - a CRL is asked whether it lists a certificate only after its
//     signature verified, and one that lists it ends the check with
//     CH_EAUTH and certificate_revoked;
//   - every other answer is CH_EAUTH, with certificate_unknown for a
//     certificate that no CRL applies to, or with the alert that the entry
//     reader or the parser chose.
//
// Layered: webpki_crl_read and webpki_crl_lists (webpki_crl), and
// webpki_read_entry, webpki_parse_certificate, webpki_read_spki,
// webpki_verify_signed and webpki_pack_seconds, are contract stubs. buf.c,
// ct.c and the DER primitives of x509_der.c are real.
//
// Not proved here: that a CRL lists a serial number. webpki_crl proves
// the reader, and test/webpki_crl_test.c runs the check over the r2 chain
// with CRLs that OpenSSL signed.
#include "harness.h"

#include "buf.h"
#include "handshake_message.h"
#include "webpki.h"
#include "webpki_crl.h"

int nondet_int(void);
uint64_t nondet_u64(void);

#define PACKED_MIN UINT64_C(19500101000000)
#define PACKED_MAX UINT64_C(99991231235959)
#define SPKI_MAX 550

#ifndef CH_PROOF_LIST_LEN
#define CH_PROOF_LIST_LEN 48
#endif
#define PATH_MAX_PROOF 2
#define CRLS_MAX_PROOF 2
#define CRL_LEN_PROOF 8

// What the stubs saw: the certificates the entry reader gave, in order;
// for each, whether a CRL that verified did not list it; the tbs of the
// last CRL whose signature verified; and whether a CRL listed one.
static const uint8_t *entry_der[PATH_MAX_PROOF];
static size_t entry_len[PATH_MAX_PROOF];
static size_t entry_reads;
static int unlisted[PATH_MAX_PROOF];
static const uint8_t *verified_tbs;
static int listed_seen;

int webpki_read_entry(rbuf *r, size_t cert_max, const uint8_t **cert, size_t *cert_len,
                      uint8_t *alert) {
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "entry stub: rbuf writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "entry stub: alert writable");
    *alert = nondet_u8(); // the real reader writes its alert on entry
    size_t n = nondet_size_t();
    if ((nondet_u8() & 1) || r->err || n == 0 || n > cert_max || rb_left(r) < 5 ||
        n > rb_left(r) - 5) {
        return CH_EPROTO;
    }
    const uint8_t *start = rb_bytes(r, 3 + n + 2);
    __CPROVER_assert(start != NULL, "entry stub: the entry is readable");
    *cert = start + 3;
    *cert_len = n;
    __CPROVER_assume(entry_reads < PATH_MAX_PROOF);
    entry_der[entry_reads] = *cert;
    entry_len[entry_reads] = n;
    entry_reads++;
    return CH_OK;
}

// Any n bytes inside the len bytes at base, or NULL with 0.
static const uint8_t *slice(const uint8_t *base, size_t len, size_t *n) {
    size_t off = nondet_size_t();
    *n = nondet_size_t();
    __CPROVER_assume(*n <= len && off <= len - *n);
    return base + off;
}

int webpki_parse_certificate(const uint8_t *cert, size_t cert_len, int arm, webpki_cert *out,
                             uint8_t *alert) {
    __CPROVER_assert(__CPROVER_r_ok(cert, cert_len), "parse stub: the certificate is readable");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "parse stub: out writable");
    __CPROVER_assert(arm == (entry_reads == 1 ? WEBPKI_ARM_CLIENT_LEAF : WEBPKI_ARM_CLIENT_ISSUER),
                     "parse stub: the client's leaf arm first, then its chain's issuer arm");
    *alert = nondet_u8();
    if (nondet_u8() & 1) {
        return CH_EPROTO;
    }
    out->issuer = slice(cert, cert_len, &out->issuer_len);
    out->spki.key = slice(cert, cert_len, &out->spki.key_len);
    out->spki.alg = nondet_u8();
    return CH_OK;
}

int webpki_read_spki(rbuf *r, webpki_spki *out) {
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "spki stub: out writable");
    if ((nondet_u8() & 1) || r->err) {
        return 0;
    }
    size_t left = rb_left(r);
    const uint8_t *start = rb_bytes(r, left);
    __CPROVER_assert(left == 0 || start != NULL, "spki stub: the key's bytes are readable");
    out->key = left == 0 ? NULL : slice(start, left, &out->key_len);
    if (left == 0) {
        out->key_len = 0;
    }
    out->alg = nondet_u8();
    return 1;
}

uint64_t webpki_pack_seconds(uint64_t now_seconds) {
    (void)now_seconds;
    uint64_t packed = nondet_u64();
    __CPROVER_assume(packed >= PACKED_MIN && packed <= PACKED_MAX);
    return packed;
}

int webpki_crl_read(const uint8_t *der, size_t len, webpki_crl *out) {
    __CPROVER_assert(len == 0 || __CPROVER_r_ok(der, len), "crl read stub: the CRL is readable");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "crl read stub: out writable");
    if (nondet_u8() & 1) {
        return 0;
    }
    out->tbs = slice(der, len, &out->tbs_len);
    out->issuer = slice(out->tbs, out->tbs_len, &out->issuer_len);
    out->revoked = NULL;
    out->revoked_len = 0;
    out->sig = slice(der, len, &out->sig_len);
    out->this_update = nondet_u64();
    out->next_update = nondet_u64();
    out->sigalg = nondet_u8();
    return 1;
}

int webpki_verify_signed(uint32_t cpu, const uint8_t *tbs, size_t tbs_len, uint8_t sigalg,
                         const uint8_t *sig, size_t sig_len, const webpki_spki *signer) {
    (void)cpu;
    (void)sigalg;
    __CPROVER_assert(tbs_len == 0 || __CPROVER_r_ok(tbs, tbs_len), "verify stub: tbs readable");
    __CPROVER_assert(sig_len == 0 || __CPROVER_r_ok(sig, sig_len), "verify stub: sig readable");
    __CPROVER_assert(signer->key_len == 0 || __CPROVER_r_ok(signer->key, signer->key_len),
                     "verify stub: the signer's key is readable");
    int verified = (int)(nondet_u8() & 1);
    verified_tbs = verified ? tbs : NULL;
    return verified;
}

int webpki_crl_lists(const webpki_crl *crl, const uint8_t *serial, size_t serial_len) {
    __CPROVER_assert(crl->tbs == verified_tbs, "lists stub: asked of a CRL that verified");
    __CPROVER_assert(serial_len >= 1 && __CPROVER_r_ok(serial, serial_len),
                     "lists stub: the serial is readable");
    int listed = (int)(nondet_u8() & 1);
    for (size_t i = 0; i < entry_reads; i++) {
        if (serial >= entry_der[i] && serial < entry_der[i] + entry_len[i] && !listed) {
            unlisted[i] = 1;
        }
    }
    listed_seen |= listed;
    return listed;
}

#include "webpki_crl_check.c"

int main(void) {
    uint8_t list[CH_PROOF_LIST_LEN];
    fill_nondet(list, sizeof list);
    size_t list_len = nondet_size_t();
    __CPROVER_assume(list_len <= sizeof list);

    uint8_t crl_bytes[CRLS_MAX_PROOF][CRL_LEN_PROOF];
    ch_crl crls[CRLS_MAX_PROOF];
    for (size_t i = 0; i < CRLS_MAX_PROOF; i++) {
        crls[i] = (ch_crl){crl_bytes[i], nondet_size_t()};
        __CPROVER_assume(crls[i].len <= CRL_LEN_PROOF);
    }
    uint8_t anchor_spki[8];
    fill_nondet(anchor_spki, sizeof anchor_spki);
    ch_trust_anchor anchors[1] = {
        {anchor_spki, 2, anchor_spki, sizeof anchor_spki}
    };

    webpki_leaf_info path;
    path.path_entries = nondet_u8();
    path.anchor_index = 0;
    __CPROVER_assume(path.path_entries >= 1 && path.path_entries <= PATH_MAX_PROOF);
    webpki_crl_trust trust = {crls, nondet_size_t(), nondet_u8(), anchors, nondet_u32()};
    __CPROVER_assume(trust.crl_count >= 1 && trust.crl_count <= CRLS_MAX_PROOF);
    __CPROVER_assume(trust.scope == CH_CRL_SCOPE_LEAF || trust.scope == CH_CRL_SCOPE_CHAIN);

    uint8_t before = nondet_u8();
    uint8_t alert = before;
    int rc = webpki_check_client_crls(list, list_len, &path, &trust, nondet_u64(), &alert);
    __CPROVER_assert(rc == CH_OK || rc == CH_EAUTH, "check: CH_OK or CH_EAUTH");
    size_t checked = trust.scope == CH_CRL_SCOPE_LEAF ? 1 : path.path_entries;
    if (rc == CH_OK) {
        __CPROVER_assert(alert == before, "check: CH_OK leaves the alert as it was");
        __CPROVER_assert(!listed_seen, "check: CH_OK only where no CRL listed a certificate");
        for (size_t i = 0; i < checked; i++) {
            __CPROVER_assert(unlisted[i], "check: CH_OK only where a CRL covers each checked one");
        }
    }
    if (listed_seen) {
        __CPROVER_assert(rc == CH_EAUTH && alert == ALERT_CERTIFICATE_REVOKED,
                         "check: a listed certificate ends with certificate_revoked");
    }
    return 0;
}
