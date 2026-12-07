// Proves: webpki_verify_chain (webpki.c) is memory-safe and UB-free
// over any CertificateEntry list of up to CH_PROOF_LIST_LEN bytes, any
// anchor array of up to CH_PROOF_ANCHORS entries with unconstrained
// bytes, any hostname and any clock, and its result contract holds. It
// returns CH_OK, CH_EPROTO or CH_EAUTH; a refusal names one of the five
// alerts webpki.h's table lists; and CH_OK leaves a leaf key the
// message buffer's reuse cannot disturb — copied into out, at most
// CH_WEBPKI_KEY_MAX bytes, under one of the three key algorithms — and
// the path the SPKI pins may name: path_entries is the count of
// certificates the walk parsed from the list, 1 to CH_WEBPKI_CHAIN_MAX,
// and the key that verified the last of them lies inside the spki of the
// anchor at anchor_index, which is below anchor_count. Each anchor carries
// no certificate or one of 1 to CH_PROOF_ANCHOR_LEN bytes, which the walk
// parses under an issuer arm alone and reads only inside
// (docs/decisions.md 263), and any flags. The parse stub asserts the arm
// of each certificate: the RFC5280 arms when an anchor of the
// configuration holds CH_ANCHOR_RFC5280, and the issuer arm of the web
// profile for the certificate of an anchor without it
// (docs/decisions.md 296).
//
// Layered, the webpki_cert pattern. The ten calls the walk makes are
// stubs that assert what the walk passes them and havoc their outputs
// within exactly what their own harnesses prove:
//
//   - webpki_parse_certificate and webpki_parse_anchor_certificate
//     (webpki_cert), the second for an anchor's certificate alone and
//     the first for the list's entries alone: CH_OK or CH_EPROTO, the
//     alert left or set to unsupported_certificate, and on CH_OK every
//     pointer inside the certificate, the dates ordered and in range,
//     sigalg and spki.alg in range, the key at most CH_WEBPKI_KEY_MAX
//     bytes (webpki_spki proves a modulus at most CH_RSA_MODULUS_MAX
//     and the two EC keys at 64 and 96), is_ca the arm asked for,
//     path_len from -1 to 32767, and values WEBPKI_VALUES_HOLD or
//     WEBPKI_VALUES_REFUSED for an entry, WEBPKI_VALUES_NOT_READ for an
//     anchor's certificate. On CH_OK no entry the walk parsed answered
//     WEBPKI_VALUES_REFUSED (docs/decisions.md 265)
//   - webpki_read_spki (webpki_spki): at most 550 bytes consumed, the
//     key inside them, one of three algorithms
//   - webpki_verify, webpki_match_san and webpki_match_common_name
//     (webpki_sigalg, webpki_name): a nondet verdict over inputs the
//     stub asserts are readable
//   - webpki_web_profile_holds (webpki_ext): a nondet verdict over a
//     certificate the stub asserts is readable. Every answer is one the
//     walk must take, so the stub covers the call's answer on any arm;
//     test/webpki_cert_test.c tests that answer arm by arm
//   - webpki_pack_seconds (webpki_time): a packed date in range
//   - webpki_values_ok (webpki_values): a nondet verdict over a
//     certificate the stub asserts is readable and is an anchor's: the
//     walk takes an entry's answer from its parse
//   - ct_memeq (ct): it may read n bytes of each operand, which the stub
//     asserts, and answers 0 or 1. For each certificate it reads, the
//     walk compares two Names once for each anchor, once for the
//     issuer and once for the self-issued test, and the real loop,
//     unrolled to the list's length at each of them, is what took the
//     solver past the runner's address-space cap (proof/run.sh has the
//     measurements)
//
// So the object under proof is the walk itself: the entry framing, the
// anchor loop with each anchor's own certificate, the count of
// certificates read and of the non-self-issued ones below each issuer,
// the pathLenConstraint arithmetic and the memcpy of the leaf key.
//
// Not proved here: that the walk accepts only a chain whose signatures
// verify. The stubs answer a nondet verdict, so the formula says
// nothing about which chains reach CH_OK. spec/lean/Spec/Webpki.lean states
// that property and test/webpki_chain_test.c tests it over the corpus.
//
// The same file proves the walk a server runs over a client's chain,
// webpki_verify_client_chain, when CH_PROOF_CLIENT_CHAIN is defined, which
// proof/webpki_client_chain_harness.c does (docs/decisions.md 257). The
// parse stub requires the arm of each position under either entry: the
// entry's leaf arm for the first certificate and the issuer arm for each
// one after it. Under the client entry the hostname stub must not run,
// and three stubs stand for SHA-256: on CH_OK the walk hashed the leaf's
// SubjectPublicKeyInfo, whole and once, into the caller's 32 bytes, and
// on a refusal it hashed nothing.
#include "harness.h"

#include "buf.h"
#include "ct.h"
#include "handshake_message.h"
#include "webpki.h"
#ifdef CH_PROOF_CLIENT_CHAIN
#include "sha256.h"
#define LEAF_ARM WEBPKI_ARM_CLIENT_LEAF
#define ISSUER_ARM WEBPKI_ARM_CLIENT_ISSUER
// A client's chain has one set of arms, whatever the anchors' flags hold.
#define LEAF_ARM_RFC5280 WEBPKI_ARM_CLIENT_LEAF
#define ISSUER_ARM_RFC5280 WEBPKI_ARM_CLIENT_ISSUER
#else
#define LEAF_ARM WEBPKI_ARM_SERVER_LEAF
#define ISSUER_ARM WEBPKI_ARM_ISSUER
#define LEAF_ARM_RFC5280 WEBPKI_ARM_SERVER_LEAF_RFC5280
#define ISSUER_ARM_RFC5280 WEBPKI_ARM_ISSUER_RFC5280
#endif

int nondet_int(void);
uint64_t nondet_u64(void);

// The list this harness drives the walk over. Three entries of a few
// bytes each fit, which is one more than the two the walk reads before
// CH_WEBPKI_CHAIN_MAX stops it.
#ifndef CH_PROOF_LIST_LEN
#define CH_PROOF_LIST_LEN 24
#endif
// Anchors the configuration carries.
#ifndef CH_PROOF_ANCHORS
#define CH_PROOF_ANCHORS 2
#endif
// The caller's anchor bytes and hostname, unconstrained.
#define CH_PROOF_ANCHOR_LEN 8
#define CH_PROOF_HOST_LEN 8

// webpki_spki's proven bound on an accepted SubjectPublicKeyInfo.
#define SPKI_MAX 550
#define PACKED_MIN UINT64_C(19500101000000)
#define PACKED_ANCHOR_MIN UINT64_C(101000000) // 0000-01-01T00:00:00Z
#define PACKED_MAX UINT64_C(99991231235959)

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

int webpki_read_spki(rbuf *r, webpki_spki *out) {
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "spki stub: rbuf writable");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "spki stub: out writable");
    if (nondet_u8() & 1) {
        return havoc_failure(r);
    }
    size_t take = nondet_size_t();
    __CPROVER_assume(take <= SPKI_MAX && !r->err && take <= rb_left(r));
    const uint8_t *start = rb_bytes(r, take);
    __CPROVER_assert(start != NULL, "spki stub: the consumed bytes are readable");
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

// The certificates the anchors may carry. A parse of one of them is an
// anchor's, which the walk makes under its issuer arm; every other parse
// is of an entry of the list.
static uint8_t anchor_certificates[CH_PROOF_ANCHORS][CH_PROOF_ANCHOR_LEN];

static int anchor_certificate(const uint8_t *cert) {
    return __CPROVER_same_object(cert, anchor_certificates);
}

// The configured anchors, and whether one of the first anchor_count holds
// CH_ANCHOR_RFC5280: main sets both before the walk runs.
static ch_trust_anchor anchors[CH_PROOF_ANCHORS];
static int walk_rfc5280;

// Whether the anchor whose certificate cert is holds CH_ANCHOR_RFC5280.
// cert lies in anchor_certificates, one row of CH_PROOF_ANCHOR_LEN bytes
// for each anchor.
static int certificate_anchor_rfc5280(const uint8_t *cert) {
    size_t index = (size_t)(cert - &anchor_certificates[0][0]) / CH_PROOF_ANCHOR_LEN;
    __CPROVER_assert(index < CH_PROOF_ANCHORS, "parse stub: an anchor's own row");
    return (anchors[index].flags & CH_ANCHOR_RFC5280) != 0;
}

// Entries the walk parsed, anchor certificates it parsed, the signer key
// of the last signature the verify stub accepted, and the
// SubjectPublicKeyInfo of the first entry the parse stub accepted, which
// is the leaf.
static size_t parse_calls;
static size_t anchor_parses;
// The parses of entries of the list that answered WEBPKI_VALUES_REFUSED.
static size_t values_refused_parses;
static const uint8_t *verified_key;
static size_t verified_key_len;
static const uint8_t *leaf_spki_tlv;
static size_t leaf_spki_tlv_len;

// The stub of both parses: from_anchor names
// webpki_parse_anchor_certificate, which the walk calls for an anchor's
// certificate alone, and webpki_parse_certificate for the list's entries
// alone. The anchor parse's dates reach back to the year 0000 and its
// sigalg is WEBPKI_SIG_NOT_READ (webpki_cert's own harness proves both).
static int parse_stub(const uint8_t *cert, size_t cert_len, int arm, int from_anchor,
                      webpki_cert *out, uint8_t *alert) {
    int is_ca = arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER ||
                arm == WEBPKI_ARM_ISSUER_RFC5280;
    __CPROVER_assert(cert_len == 0 || __CPROVER_r_ok(cert, cert_len),
                     "parse stub: the certificate is readable");
    __CPROVER_assert(__CPROVER_w_ok(out, sizeof *out), "parse stub: out writable");
    __CPROVER_assert(__CPROVER_w_ok(alert, sizeof *alert), "parse stub: alert writable");
    __CPROVER_assert(from_anchor == anchor_certificate(cert),
                     "parse stub: the anchor parse for an anchor's certificate alone");
    if (from_anchor) {
        anchor_parses++;
        __CPROVER_assert(
            parse_calls >= 1 &&
                arm == (certificate_anchor_rfc5280(cert) ? ISSUER_ARM_RFC5280 : ISSUER_ARM),
            "parse stub: an anchor's certificate under the issuer arm its flag "
            "names, after the leaf");
    } else {
        parse_calls++;
        int leaf_arm = walk_rfc5280 ? LEAF_ARM_RFC5280 : LEAF_ARM;
        int issuer_arm = walk_rfc5280 ? ISSUER_ARM_RFC5280 : ISSUER_ARM;
        __CPROVER_assert(arm == (parse_calls == 1 ? leaf_arm : issuer_arm),
                         "parse stub: the chain's leaf arm first, then its issuer arm");
    }
    if (nondet_u8() & 1) {
        if (nondet_u8() & 1) {
            *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        }
        return CH_EPROTO;
    }
    __CPROVER_assume(cert_len <= CH_WEBPKI_CERT_MAX && cert_len > 0);
    // Every pointer webpki.h says points into the certificate does, and
    // the walk reads the Names, the key and the dates through them.
    size_t tbs_off = nondet_size_t();
    size_t tbs_len = nondet_size_t();
    __CPROVER_assume(tbs_len <= cert_len && tbs_off <= cert_len - tbs_len);
    size_t issuer_off = nondet_size_t();
    size_t issuer_len = nondet_size_t();
    __CPROVER_assume(issuer_len <= cert_len && issuer_off <= cert_len - issuer_len);
    size_t subject_off = nondet_size_t();
    size_t subject_len = nondet_size_t();
    __CPROVER_assume(subject_len <= cert_len && subject_off <= cert_len - subject_len);
    size_t key_off = nondet_size_t();
    size_t key_len = nondet_size_t();
    __CPROVER_assume(key_len <= CH_WEBPKI_KEY_MAX && key_len <= cert_len &&
                     key_off <= cert_len - key_len);
    size_t san_off = nondet_size_t();
    size_t san_len = nondet_size_t();
    __CPROVER_assume(san_len <= cert_len && san_off <= cert_len - san_len);
    size_t spki_off = nondet_size_t();
    size_t spki_len = nondet_size_t();
    __CPROVER_assume(spki_len <= SPKI_MAX && spki_len <= cert_len &&
                     spki_off <= cert_len - spki_len);
    uint64_t not_before = nondet_u64();
    uint64_t not_after = nondet_u64();
    __CPROVER_assume(not_before >= (from_anchor ? PACKED_ANCHOR_MIN : PACKED_MIN) &&
                     not_after <= PACKED_MAX && not_before <= not_after);
    uint8_t sigalg = nondet_u8();
    __CPROVER_assume(from_anchor
                         ? sigalg == WEBPKI_SIG_NOT_READ
                         : sigalg >= WEBPKI_SIG_RSA_SHA256 && sigalg <= WEBPKI_SIG_ECDSA_SHA384);
    uint8_t alg = nondet_u8();
    __CPROVER_assume(alg >= WEBPKI_KEY_RSA && alg <= WEBPKI_KEY_P384);
    int path_len = nondet_int();
    __CPROVER_assume(path_len >= -1 && path_len <= 32767);
    __CPROVER_assume(is_ca || path_len == -1);
    out->tbs = cert + tbs_off;
    out->tbs_len = tbs_len;
    out->issuer = cert + issuer_off;
    out->issuer_len = issuer_len;
    out->subject = cert + subject_off;
    out->subject_len = subject_len;
    out->not_before = not_before;
    out->not_after = not_after;
    out->spki.alg = alg;
    out->spki.key = cert + key_off;
    out->spki.key_len = key_len;
    out->spki_tlv = cert + spki_off;
    out->spki_tlv_len = spki_len;
    if (parse_calls == 1 && !from_anchor) {
        leaf_spki_tlv = out->spki_tlv;
        leaf_spki_tlv_len = spki_len;
    }
    out->sigalg = sigalg;
    out->sig = cert;
    out->sig_len = cert_len;
    out->san = (nondet_u8() & 1) ? cert + san_off : NULL;
    out->san_len = out->san == NULL ? 0 : san_len;
    out->seen = nondet_u8();
    out->is_ca = (uint8_t)is_ca;
    out->path_len = path_len;
    out->values = WEBPKI_VALUES_NOT_READ;
    if (!from_anchor) {
        out->values = (nondet_u8() & 1) ? WEBPKI_VALUES_HOLD : WEBPKI_VALUES_REFUSED;
        values_refused_parses += (size_t)(out->values == WEBPKI_VALUES_REFUSED);
    }
    return CH_OK;
}

int webpki_parse_certificate(const uint8_t *cert, size_t cert_len, int arm, webpki_cert *out,
                             uint8_t *alert) {
    return parse_stub(cert, cert_len, arm, 0, out, alert);
}

int webpki_parse_anchor_certificate(const uint8_t *cert, size_t cert_len, int arm, webpki_cert *out,
                                    uint8_t *alert) {
    return parse_stub(cert, cert_len, arm, 1, out, alert);
}

int webpki_verify(uint32_t cpu, const webpki_cert *cert, const webpki_spki *signer) {
    (void)cpu; // the harness builds a device object, whose verifier reads no cpu value
    __CPROVER_assert(__CPROVER_r_ok(cert, sizeof *cert), "verify stub: certificate readable");
    __CPROVER_assert(__CPROVER_r_ok(signer, sizeof *signer), "verify stub: signer readable");
    __CPROVER_assert(signer->key_len == 0 || __CPROVER_r_ok(signer->key, signer->key_len),
                     "verify stub: the signer key is readable");
    int verified = (int)(nondet_u8() & 1);
    if (verified) {
        verified_key = signer->key;
        verified_key_len = signer->key_len;
    }
    return verified;
}

int webpki_values_ok(const uint8_t *cert, size_t cert_len) {
    __CPROVER_assert(cert_len == 0 || __CPROVER_r_ok(cert, cert_len),
                     "values stub: the certificate is readable");
    __CPROVER_assert(anchor_certificate(cert), "values stub: an anchor's certificate alone");
    return (int)(nondet_u8() & 1);
}

#include "webpki_chain_stubs.h"

uint64_t webpki_pack_seconds(uint64_t now_seconds) {
    (void)now_seconds;
    uint64_t packed = nondet_u64();
    __CPROVER_assume(packed >= PACKED_MIN && packed <= PACKED_MAX);
    return packed;
}

#ifdef CH_PROOF_CLIENT_CHAIN
// SHA-256's three calls, as the sha256 harness proves them: the update
// reads n bytes at p, and the final writes SHA256_LEN bytes. The stubs
// record what was hashed and where the digest went.
static size_t hash_updates;
static size_t hash_finals;
static const uint8_t *hashed;
static size_t hashed_len;
static const uint8_t *digest_at;

void sha256_init(sha256 *s) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
}

void sha256_update(sha256 *s, const uint8_t *p, size_t n) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(p, n), "sha256 stub: the input is readable");
    hash_updates++;
    hashed = p;
    hashed_len = n;
}

void sha256_final(sha256 *s, uint8_t out[SHA256_LEN]) {
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 stub: the state is writable");
    __CPROVER_assert(__CPROVER_w_ok(out, SHA256_LEN), "sha256 stub: the digest is writable");
    hash_finals++;
    digest_at = out;
    for (size_t i = 0; i < SHA256_LEN; i++) {
        out[i] = nondet_u8();
    }
}
#endif

#include "webpki.c"

// 1 when [inner, inner + inner_len) lies inside [outer, outer + outer_len).
static int inside(const uint8_t *outer, size_t outer_len, const uint8_t *inner, size_t inner_len) {
    return inner >= outer && inner_len <= outer_len &&
           (size_t)(inner - outer) <= outer_len - inner_len;
}

int main(void) {
    static uint8_t list[CH_PROOF_LIST_LEN];
    static uint8_t anchor_bytes[CH_PROOF_ANCHORS][CH_PROOF_ANCHOR_LEN];
    static uint8_t spki_bytes[CH_PROOF_ANCHORS][CH_PROOF_ANCHOR_LEN];
    static uint8_t host[CH_PROOF_HOST_LEN];
    fill_nondet(list, sizeof list);
    fill_nondet(host, sizeof host);
    size_t anchor_count = nondet_size_t();
    __CPROVER_assume(anchor_count <= CH_PROOF_ANCHORS);
    walk_rfc5280 = 0;
    for (size_t i = 0; i < CH_PROOF_ANCHORS; i++) {
        fill_nondet(anchor_bytes[i], CH_PROOF_ANCHOR_LEN);
        fill_nondet(spki_bytes[i], CH_PROOF_ANCHOR_LEN);
        size_t name_len = nondet_size_t();
        size_t spki_len = nondet_size_t();
        __CPROVER_assume(name_len <= CH_PROOF_ANCHOR_LEN && spki_len <= CH_PROOF_ANCHOR_LEN);
        anchors[i].name = anchor_bytes[i];
        anchors[i].name_len = name_len;
        anchors[i].spki = spki_bytes[i];
        anchors[i].spki_len = spki_len;
        // No certificate, NULL with a length of 0, or one of 1 to
        // CH_PROOF_ANCHOR_LEN bytes, as the webpki config rules admit.
        fill_nondet(anchor_certificates[i], CH_PROOF_ANCHOR_LEN);
        int carries = nondet_u8() & 1;
        size_t certificate_len = carries ? nondet_size_t() : 0;
        __CPROVER_assume(!carries ||
                         (certificate_len >= 1 && certificate_len <= CH_PROOF_ANCHOR_LEN));
        anchors[i].certificate = carries ? anchor_certificates[i] : NULL;
        anchors[i].certificate_len = certificate_len;
        anchors[i].flags = nondet_u32();
        walk_rfc5280 |= i < anchor_count && (anchors[i].flags & CH_ANCHOR_RFC5280) != 0;
    }
#ifdef CH_PROOF_CLIENT_CHAIN
    walk_rfc5280 = 0;
#endif
    size_t list_len = nondet_size_t();
    __CPROVER_assume(list_len <= sizeof list);
    size_t host_len = nondet_size_t();
    __CPROVER_assume(host_len <= sizeof host);

    ch_cfg cfg;
    __CPROVER_havoc_object(&cfg);
    cfg.anchors = anchors;
    cfg.anchor_count = anchor_count;
    cfg.hostname = host;
    cfg.hostname_len = host_len;
    webpki_leaf_info out;
#ifdef CH_PROOF_CLIENT_CHAIN
    const webpki_client_trust trust = {anchors, anchor_count, nondet_u32()};
    uint8_t spki_hash[CH_SPKI_PIN_LEN];
    hash_updates = 0;
    hash_finals = 0;
    hashed = NULL;
    hashed_len = 0;
    digest_at = NULL;
#endif
    // hsa_server_auth seeds bad_certificate, and so does this. The walk
    // writes its own alert on every refusal, including the entry
    // framing one, so the assert below reads what the walk wrote rather
    // than what this line left.
    uint8_t alert = ALERT_BAD_CERTIFICATE;
    parse_calls = 0;
    anchor_parses = 0;
    values_refused_parses = 0;
    verified_key = NULL;
    verified_key_len = 0;
    leaf_spki_tlv = NULL;
    leaf_spki_tlv_len = 0;

    // webpki_pack_seconds is stubbed above and answers any instant, so the
    // instant passed here is any value too.
#ifdef CH_PROOF_CLIENT_CHAIN
    int rc =
        webpki_verify_client_chain(list, list_len, &trust, nondet_u64(), &out, spki_hash, &alert);
    __CPROVER_assert(rc == CH_OK ? (hash_updates == 1 && hash_finals == 1)
                                 : (hash_updates == 0 && hash_finals == 0),
                     "client walk: the leaf key is hashed once on CH_OK and never on a refusal");
    __CPROVER_assert(
        rc != CH_OK ||
            (hashed == leaf_spki_tlv && hashed_len == leaf_spki_tlv_len && digest_at == spki_hash),
        "client walk: the hash is the leaf's SubjectPublicKeyInfo, in the caller's room");
#else
    int rc = webpki_verify_chain(list, list_len, &cfg, nondet_u64(), &out, &alert);
#endif
    __CPROVER_assert(rc == CH_OK || rc == CH_EPROTO || rc == CH_EAUTH,
                     "walk: CH_OK, CH_EPROTO or CH_EAUTH");
    if (rc != CH_OK) {
        __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE || alert == ALERT_UNSUPPORTED_CERTIFICATE ||
                             alert == ALERT_CERTIFICATE_EXPIRED || alert == ALERT_UNKNOWN_CA ||
                             alert == ALERT_UNSUPPORTED_EXTENSION,
                         "walk: a refusal names one of the five alerts");
        return 0;
    }
    __CPROVER_assert(alert == ALERT_BAD_CERTIFICATE, "walk: success keeps the alert");
    __CPROVER_assert(out.alg >= WEBPKI_KEY_RSA && out.alg <= WEBPKI_KEY_P384,
                     "walk: the leaf key algorithm is one of the three");
    __CPROVER_assert(out.key_len <= CH_WEBPKI_KEY_MAX,
                     "walk: the leaf key fits webpki_leaf_info.key");
    __CPROVER_assert(out.path_entries >= 1 && out.path_entries <= CH_WEBPKI_CHAIN_MAX &&
                         out.path_entries == parse_calls,
                     "walk: path_entries counts the certificates the walk parsed");
    __CPROVER_assert(values_refused_parses == 0,
                     "walk: no certificate of the path answered WEBPKI_VALUES_REFUSED");
    __CPROVER_assert(out.anchor_index < anchor_count,
                     "walk: anchor_index names a configured anchor");
    __CPROVER_assert(inside(anchors[out.anchor_index].spki, anchors[out.anchor_index].spki_len,
                            verified_key, verified_key_len),
                     "walk: the anchor at anchor_index verified the last certificate");
    return 0;
}
