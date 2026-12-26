// The chain walk for the web PKI trust mode (TRUST=webpki): the
// Certificate message's CertificateEntry list, the leaf's clock and
// hostname checks, and the walk from the leaf to a trust anchor the
// caller configured. Contract in webpki.h; the order of the steps in
// docs/webpki.md, "The chain walk". x509.c's x509_verify_leaf is the ca
// mode's walk over the same message, and this file keeps its entry
// reading and its alert convention. webpki_read_entry, the framing of
// one entry, is here too, because webpki_pin.c reads a raw public key's
// one entry with it, and so is webpki_read_leaf_entry, the framing of a
// whole list with no cap on its entry count and the pins-alone cap on
// each entry, which webpki_pin.c reads a leaf pinned without anchors
// with.
//
// Every byte here is public: a certificate the peer sent, a Name, a
// public key and the caller's own anchors. The code is variable time
// and reads no secret.
#include "webpki.h"

#include <string.h>

#include "buf.h"
#include "cpu.h"
#include "ct.h"
#include "handshake_message.h"
#include "rsa.h" // CH_RSA_MODULUS_MAX, the widest key webpki_read_spki returns
#ifdef CH_WEBPKI_CLIENT_CHAIN
#include "sha256.h"
#endif

// webpki_leaf_info.key holds whatever key the leaf carried, so the
// largest modulus webpki_read_spki admits must fit it. The two EC keys
// are 64 and 96 bytes and fit under any value this assertion admits.
_Static_assert(CH_WEBPKI_KEY_MAX >= CH_RSA_MODULUS_MAX,
               "webpki_leaf_info.key must hold the widest modulus webpki_read_spki returns");
// webpki_leaf_info.path_entries holds a count of certificates read, at
// most CH_WEBPKI_CHAIN_MAX. anchor_index is a size_t, as anchor_count is,
// so no assertion bounds it.
_Static_assert(CH_WEBPKI_CHAIN_MAX <= UINT8_MAX, "webpki_leaf_info.path_entries is one byte");

// What one walk judges a chain against: the anchors it may end at, the
// arms it reads the certificates under, and the hostname a server's leaf
// must name. A client's leaf is matched against no hostname, and its walk
// reads neither hostname field (docs/decisions.md 257). A server's chain
// with an anchor that holds CH_ANCHOR_RFC5280 is read under the RFC5280
// arms, and web_issuer_arm is then the arm that an anchor without the bit
// reads its own certificate under (docs/decisions.md 296). cpu is the
// session's ch_cfg.cpu, which each signature check takes.
typedef struct {
    const ch_trust_anchor *anchors;
    size_t anchor_count;
    const uint8_t *hostname;
    size_t hostname_len;
    int leaf_arm;       // WEBPKI_ARM_SERVER_LEAF, _CLIENT_LEAF or _SERVER_LEAF_RFC5280
    int issuer_arm;     // the issuer arm of the same chain
    int web_issuer_arm; // WEBPKI_ARM_ISSUER or WEBPKI_ARM_CLIENT_ISSUER
    uint32_t cpu;
} walk_rules;

// One CertificateEntry list, framed but not parsed: one pointer and one
// length per certificate. The walk indexes this array and parses only
// the entries it needs, so the bytes of a trailing entry are framed and
// never read (docs/webpki.md, "The chain walk").
typedef struct {
    const uint8_t *cert[CH_WEBPKI_FLIGHT_ENTRIES];
    size_t cert_len[CH_WEBPKI_FLIGHT_ENTRIES];
    size_t count;
} certificate_list;

int webpki_read_entry(rbuf *r, size_t cert_max, const uint8_t **cert, size_t *cert_len,
                      uint8_t *alert) {
    *alert = ALERT_BAD_CERTIFICATE;
    size_t len = rb_u24(r);
    if (r->err || len == 0 || len > cert_max) {
        return CH_EPROTO;
    }
    const uint8_t *bytes = rb_bytes(r, len);
    size_t extensions_len = rb_u16(r);
    if (bytes == NULL || r->err) {
        return CH_EPROTO;
    }
    if (extensions_len != 0) {
        *alert = ALERT_UNSUPPORTED_EXTENSION;
        return CH_EPROTO;
    }
    *cert = bytes;
    *cert_len = len;
    return CH_OK;
}

// The CertificateEntry list of RFC 9846 §4.5.1, one webpki_read_entry
// per entry. Returns CH_OK when the list holds 1 to
// CH_WEBPKI_FLIGHT_ENTRIES entries of at most CH_WEBPKI_CERT_MAX bytes
// each, every extensions vector is empty, and the entries fill the list
// exactly. Otherwise CH_EPROTO, with *alert naming which rule failed:
// bad_certificate for the framing, unsupported_extension for a non-empty
// extensions vector. The framing of every entry is read, the trailing
// ones included, so a CertificateEntry extension is refused wherever it
// sits: this client offers no extension a CertificateEntry could answer,
// and RFC 9846 §4.3 names unsupported_extension for a reply to an
// extension the peer never sent (docs/webpki.md, "Decisions").
static int read_entries(const uint8_t *list, size_t list_len, certificate_list *out,
                        uint8_t *alert) {
    rbuf r;
    rb_init(&r, list, list_len);
    out->count = 0;
    *alert = ALERT_BAD_CERTIFICATE;
    while (rb_left(&r) > 0) {
        if (out->count == CH_WEBPKI_FLIGHT_ENTRIES) {
            return CH_EPROTO;
        }
        int rc = webpki_read_entry(&r, CH_WEBPKI_CERT_MAX, &out->cert[out->count],
                                   &out->cert_len[out->count], alert);
        if (rc != CH_OK) {
            return rc;
        }
        out->count++;
    }
    return out->count > 0 ? CH_OK : CH_EPROTO;
}

// Frames every entry the way read_entries does, but stores only entry 0,
// so no CH_WEBPKI_FLIGHT_ENTRIES cap applies: each later entry is framed
// and then skipped, and list_len alone bounds how many there are. Each
// entry may take CH_WEBPKI_LEAF_PIN_CERT_MAX bytes, the largest a
// Certificate message can carry, where the walk takes CH_WEBPKI_CERT_MAX
// (docs/decisions.md 65).
int webpki_read_leaf_entry(const uint8_t *list, size_t list_len, const uint8_t **leaf,
                           size_t *leaf_len, uint8_t *alert) {
    rbuf r;
    rb_init(&r, list, list_len);
    int rc = webpki_read_entry(&r, CH_WEBPKI_LEAF_PIN_CERT_MAX, leaf, leaf_len, alert);
    if (rc != CH_OK) {
        return rc;
    }
    while (rb_left(&r) > 0) {
        const uint8_t *cert = NULL;
        size_t cert_len = 0;
        rc = webpki_read_entry(&r, CH_WEBPKI_LEAF_PIN_CERT_MAX, &cert, &cert_len, alert);
        if (rc != CH_OK) {
            return rc;
        }
    }
    return CH_OK;
}

// Two whole Name TLVs, byte for byte. RFC 5280 §7.1 allows a richer
// comparison of the strings inside a Name; this mode compares the
// encodings, which is what every chain docs/webpki.md captures needs.
static int names_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    return a_len == b_len && ct_memeq(a, b, a_len) != 0;
}

// notBefore <= now <= notAfter, both ends inclusive (RFC 5280 §4.1.2.5
// and docs/webpki.md, "Validity"). The dates and the clock are packed
// decimal numbers, so each end is one integer compare.
static int validity_covers(const webpki_cert *cert, uint64_t now) {
    return cert->not_before <= now && now <= cert->not_after;
}

// One anchor's DER SubjectPublicKeyInfo. The caller configured these
// bytes, so an anchor the reader refuses is a provisioning mistake
// rather than peer input: the walk skips that anchor, and a chain that
// reaches no other one ends at unknown_ca.
static int read_anchor_key(const ch_trust_anchor *anchor, webpki_spki *key) {
    rbuf r;
    rb_init(&r, anchor->spki, anchor->spki_len);
    return webpki_read_spki(&r, key) && !r.err && rb_left(&r) == 0;
}

// RFC 5280 §4.2.1.9 and §6.1.4 (l): pathLenConstraint is the number of
// CA certificates that may follow this one on the path down to the end
// entity, the self-issued ones not counted. below is that count for
// the issuer in hand: the certificates the walk read as issuers so far
// that are not self-issued. An absent constraint, which webpki_ext.c
// records as -1, admits any count.
static int path_len_admits(const webpki_cert *issuer, size_t below) {
    return issuer->path_len < 0 || (size_t)issuer->path_len >= below;
}

// Whether the anchor holds the chains it ends to RFC 5280's rules
// (docs/decisions.md 296). No anchor of a client's chain holds the bit:
// srv_client_auth.c refuses it there.
static int anchor_rfc5280(const ch_trust_anchor *anchor) {
    return (anchor->flags & CH_ANCHOR_RFC5280) != 0;
}

// Step 6a for an anchor that carries its certificate
// (docs/decisions.md 263): the certificate parses under the walk's
// issuer arm, or the web profile's for an anchor without
// CH_ANCHOR_RFC5280, which checks its profile and its chain's purpose,
// with its serial and its signature on itself not judged
// (webpki_parse_anchor_certificate), names
// the anchor's subject and key byte for byte, is valid at the clock, and
// has a pathLenConstraint that admits the below CA certificates under
// it, and holds its values to webpki_values_ok (docs/decisions.md 265).
// Returns CH_OK, or a refusal with its alert. A certificate of
// another subject or key reads as unknown_ca: it is not this anchor's.
static int anchor_certificate_admits(const walk_rules *rules, const ch_trust_anchor *anchor,
                                     size_t below, uint64_t now, uint8_t *alert) {
    webpki_cert root;
    int arm = anchor_rfc5280(anchor) ? rules->issuer_arm : rules->web_issuer_arm;
    int rc = webpki_parse_anchor_certificate(anchor->certificate, anchor->certificate_len, arm,
                                             &root, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (!names_equal(root.subject, root.subject_len, anchor->name, anchor->name_len) ||
        !names_equal(root.spki_tlv, root.spki_tlv_len, anchor->spki, anchor->spki_len)) {
        *alert = ALERT_UNKNOWN_CA;
        return CH_EAUTH;
    }
    if (!validity_covers(&root, now)) {
        *alert = ALERT_CERTIFICATE_EXPIRED;
        return CH_EAUTH;
    }
    if (!path_len_admits(&root, below)) {
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    if (!webpki_values_ok(anchor->certificate, anchor->certificate_len)) {
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EPROTO;
    }
    return CH_OK;
}

// Step 6a for an anchor whose key verified: an anchor without
// CH_ANCHOR_RFC5280 refuses a path whose certificates fail the web
// profile, path_web 0, with the off-profile alert of webpki_ext.c
// (docs/decisions.md 296). Then the anchor's own certificate, when it
// carries one, admits the path or refuses it.
static int anchor_admits(const walk_rules *rules, const ch_trust_anchor *anchor, size_t below,
                         uint64_t now, uint8_t path_web, uint8_t *alert) {
    if (!path_web && !anchor_rfc5280(anchor)) {
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    if (anchor->certificate == NULL) {
        return CH_OK;
    }
    return anchor_certificate_admits(rules, anchor, below, now, alert);
}

// Step 6a: the anchors, consulted before any further entry is read. For
// every anchor whose subject Name equals cert's issuer Name, this
// verifies cert's signature under that anchor's key. The first anchor
// that verifies, and that admits the path, ends the walk: this returns
// 1, writes its index in
// rules->anchors to *index, and leaves *alert as it was. Every anchor
// naming the issuer is tried, so a root re-keyed or renewed under one
// Name works. When none ends the walk, this returns 0, and *refused
// holds CH_OK, or the refusal of the first anchor that verified and
// whose certificate did not admit the path, with its alert in *alert.
static int anchor_ends_path(const walk_rules *rules, const webpki_cert *cert, size_t below,
                            uint64_t now, uint8_t path_web, size_t *index, int *refused,
                            uint8_t *alert) {
    *refused = CH_OK;
    uint8_t refused_alert = *alert;
    for (size_t i = 0; i < rules->anchor_count; i++) {
        const ch_trust_anchor *anchor = &rules->anchors[i];
        if (!names_equal(anchor->name, anchor->name_len, cert->issuer, cert->issuer_len)) {
            continue;
        }
        webpki_spki key;
        if (!read_anchor_key(anchor, &key) || !webpki_verify(rules->cpu, cert, &key)) {
            continue;
        }
        uint8_t anchor_alert = ALERT_BAD_CERTIFICATE;
        int rc = anchor_admits(rules, anchor, below, now, path_web, &anchor_alert);
        if (rc == CH_OK) {
            *index = i;
            return 1;
        }
        if (*refused == CH_OK) {
            *refused = rc;
            refused_alert = anchor_alert;
        }
    }
    *alert = refused_alert;
    return 0;
}

// RFC 5280 §6.1: a certificate is self-issued when its subject Name
// equals its issuer Name. A CA re-keying under its own Name issues one
// for the new key under the old key, and RFC 5280 §6.1.4 (l) leaves it
// out of the pathLenConstraint count (docs/webpki.md, "Decisions").
static int self_issued(const webpki_cert *cert) {
    return names_equal(cert->subject, cert->subject_len, cert->issuer, cert->issuer_len);
}

// Steps 6c to 6f for the entry at index, which the walk reads as the
// issuer of the certificate in hand: parse it under the walk's issuer
// arm, check the clock against its validity, check it is the certificate
// this one names, check its pathLenConstraint admits the below CA
// certificates under it, and verify this certificate's signature under
// its key, with rules->cpu, the session's ch_cfg.cpu.
static int read_issuer(const walk_rules *rules, const certificate_list *entries, size_t index,
                       size_t below, uint64_t now, const webpki_cert *cert, webpki_cert *issuer,
                       uint8_t *alert) {
    int rc = webpki_parse_certificate(entries->cert[index], entries->cert_len[index],
                                      rules->issuer_arm, issuer, alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (!validity_covers(issuer, now)) {
        *alert = ALERT_CERTIFICATE_EXPIRED;
        return CH_EAUTH;
    }
    if (!names_equal(issuer->subject, issuer->subject_len, cert->issuer, cert->issuer_len)) {
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    if (!path_len_admits(issuer, below)) {
        *alert = ALERT_UNSUPPORTED_CERTIFICATE;
        return CH_EPROTO;
    }
    if (!webpki_verify(rules->cpu, cert, &issuer->spki)) {
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EAUTH;
    }
    return CH_OK;
}

// Steps 2 to 5 for entry 0: parse it under the walk's leaf arm, check
// the clock against its validity, and match the hostname against the
// subjectAltName of a server's leaf. webpki_match_san refuses an
// extnValue that is not a GeneralNames, so a leaf whose subjectAltName
// holds anything else fails as a hostname that does not match. A leaf
// with no subjectAltName passed the RFC5280 arm alone, and matches by its
// subject's commonName (docs/decisions.md 296). A client's leaf skips
// step 5: a server holds no name to match it with.
static int read_leaf(const certificate_list *entries, const walk_rules *rules, uint64_t now,
                     webpki_cert *leaf, uint8_t *alert) {
    int rc = webpki_parse_certificate(entries->cert[0], entries->cert_len[0], rules->leaf_arm, leaf,
                                      alert);
    if (rc != CH_OK) {
        return rc;
    }
    if (!validity_covers(leaf, now)) {
        *alert = ALERT_CERTIFICATE_EXPIRED;
        return CH_EAUTH;
    }
    if (rules->leaf_arm == WEBPKI_ARM_CLIENT_LEAF) {
        return CH_OK;
    }
    int matched =
        (leaf->seen & WEBPKI_EXT_SAN) != 0
            ? webpki_match_san(leaf->san, leaf->san_len, rules->hostname, rules->hostname_len)
            : webpki_match_common_name(leaf->subject, leaf->subject_len, rules->hostname,
                                       rules->hostname_len);
    if (!matched) {
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EAUTH;
    }
    return CH_OK;
}

// The leaf's key, copied out of the message buffer, which the session
// reuses before CertificateVerify arrives.
static void copy_leaf_key(const webpki_spki *leaf_key, webpki_leaf_info *out) {
    out->alg = leaf_key->alg;
    out->key_len = leaf_key->key_len;
    memcpy(out->key, leaf_key->key, leaf_key->key_len);
}

// A path of read entries, the leaf first, that the anchor at index anchor
// ended. Step 7 of docs/webpki.md (docs/decisions.md 265): values_refused
// is 1 when the parse of one of those entries wrote WEBPKI_VALUES_REFUSED,
// and the path then fails. Otherwise out takes the leaf's key and the path
// that the pins may name (webpki_pin.h).
static int accept_path(size_t read, size_t anchor, const webpki_cert *leaf, uint8_t values_refused,
                       webpki_leaf_info *out, uint8_t *alert) {
    if (values_refused) {
        *alert = ALERT_BAD_CERTIFICATE;
        return CH_EPROTO;
    }
    copy_leaf_key(&leaf->spki, out);
    out->path_entries = (uint8_t)read;
    out->anchor_index = anchor;
    return CH_OK;
}

// The walk both entries below run. leaf is the caller's buffer for the
// parsed leaf, whose pointers point into list.
static int walk(const uint8_t *list, size_t list_len, const walk_rules *rules, uint64_t now_seconds,
                webpki_cert *leaf, webpki_leaf_info *out, uint8_t *alert) {
    certificate_list entries;
    // The caller seeds an alert, and read_entries writes its own on
    // every refusal: a refusal that names its alert here is one the
    // proof reads, rather than one that rests on what the caller left.
    int rc = read_entries(list, list_len, &entries, alert);
    if (rc != CH_OK) {
        return rc;
    }
    // The one division in the mode, on the caller's clock and never on
    // peer input (docs/webpki.md, "Validity").
    uint64_t now = webpki_pack_seconds(now_seconds);
    rc = read_leaf(&entries, rules, now, leaf, alert);
    if (rc != CH_OK) {
        return rc;
    }
    webpki_cert cert = *leaf;
    // 1 once the parse of an entry the walk read wrote
    // WEBPKI_VALUES_REFUSED. accept_path judges it at step 7.
    uint8_t values_refused = (uint8_t)(leaf->values != WEBPKI_VALUES_HOLD);
    // 1 while every certificate read meets the web profile, which an
    // anchor without CH_ANCHOR_RFC5280 requires (docs/decisions.md 296).
    uint8_t path_web = (uint8_t)webpki_web_profile_holds(leaf, rules->leaf_arm);

    // read counts the certificates parsed so far; the leaf is the first.
    // CH_WEBPKI_CHAIN_MAX caps them. A step checks the signature of the
    // certificate in hand under each anchor whose Name is its issuer, and
    // then under the next entry. Let k be the largest number of the
    // caller's anchors that share one Name. An unauthenticated peer then
    // forces at most k + 1 signature checks in a step, and
    // CH_WEBPKI_CHAIN_MAX * (k + 1) - 1 in a walk (docs/webpki.md).
    // below counts the issuers among them that are not self-issued, the
    // number a pathLenConstraint bounds.
    size_t below = 0;
    for (size_t read = 1; read <= CH_WEBPKI_CHAIN_MAX; read++) {
        size_t anchor = 0;
        int refused = CH_OK;
        if (anchor_ends_path(rules, &cert, below, now, path_web, &anchor, &refused, alert)) {
            return accept_path(read, anchor, leaf, values_refused, out, alert);
        }
        if (refused != CH_OK) {
            return refused; // an anchor verified, and its own certificate refused the path
        }
        if (read == CH_WEBPKI_CHAIN_MAX || read == entries.count) {
            break; // the walk's cap, or the entries ran out
        }
        webpki_cert issuer;
        rc = read_issuer(rules, &entries, read, below, now, &cert, &issuer, alert);
        if (rc != CH_OK) {
            return rc;
        }
        below += self_issued(&issuer) ? 0U : 1U;
        values_refused |= (uint8_t)(issuer.values != WEBPKI_VALUES_HOLD);
        path_web &= (uint8_t)webpki_web_profile_holds(&issuer, rules->issuer_arm);
        cert = issuer;
    }
    *alert = ALERT_UNKNOWN_CA;
    return CH_EAUTH;
}

int webpki_anchors_rfc5280(const ch_trust_anchor *anchors, size_t anchor_count) {
    // The caller's array holds anchor_count entries, and the loop reads
    // each once.
    for (size_t i = 0; i < anchor_count; i++) {
        if ((anchors[i].flags & CH_ANCHOR_RFC5280) != 0) {
            return 1;
        }
    }
    return 0;
}

int webpki_verify_chain(const uint8_t *list, size_t list_len, const ch_cfg *cfg,
                        uint64_t now_seconds, webpki_leaf_info *out, uint8_t *alert) {
    // With no anchor flagged the walk reads every certificate under the
    // web profile, as it did before the flag (docs/decisions.md 296).
    int rfc5280 = webpki_anchors_rfc5280(cfg->anchors, cfg->anchor_count);
    const walk_rules rules = {cfg->anchors,
                              cfg->anchor_count,
                              cfg->hostname,
                              cfg->hostname_len,
                              rfc5280 ? WEBPKI_ARM_SERVER_LEAF_RFC5280 : WEBPKI_ARM_SERVER_LEAF,
                              rfc5280 ? WEBPKI_ARM_ISSUER_RFC5280 : WEBPKI_ARM_ISSUER,
                              WEBPKI_ARM_ISSUER,
                              CH_CFG_CPU(*cfg)};
    webpki_cert leaf;
    return walk(list, list_len, &rules, now_seconds, &leaf, out, alert);
}

#ifdef CH_WEBPKI_CLIENT_CHAIN
_Static_assert(CH_SPKI_PIN_LEN == SHA256_LEN, "spki_hash holds one SHA-256 digest");

int webpki_verify_client_chain(const uint8_t *list, size_t list_len,
                               const webpki_client_trust *trust, uint64_t now_seconds,
                               webpki_leaf_info *out, uint8_t spki_hash[CH_SPKI_PIN_LEN],
                               uint8_t *alert) {
    const walk_rules rules = {
        trust->anchors,           trust->anchor_count,      NULL,      0, WEBPKI_ARM_CLIENT_LEAF,
        WEBPKI_ARM_CLIENT_ISSUER, WEBPKI_ARM_CLIENT_ISSUER, trust->cpu};
    webpki_cert leaf;
    int rc = walk(list, list_len, &rules, now_seconds, &leaf, out, alert);
    if (rc != CH_OK) {
        return rc;
    }
    // The hash runs where trust->cpu puts the session's SHA-256
    // (docs/decisions.md 334).
    sha256 s;
    sha256_init(&s);
    SHA256_UPDATE_CPU(trust->cpu, &s, leaf.spki_tlv, leaf.spki_tlv_len);
    SHA256_FINAL_CPU(trust->cpu, &s, spki_hash);
    return CH_OK;
}
#endif
