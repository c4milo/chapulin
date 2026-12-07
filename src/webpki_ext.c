// Certificate extensions for the web PKI trust mode (TRUST=webpki): the
// walk over one certificate's extensions [3] field, which judges the
// four extensions the profile reads, decodes the two key identifiers,
// refuses a repeat of any extension, and skips or refuses the rest. It
// also records in webpki_cert.values whether each extension's value holds
// to x509_extension_value_ok, which the walk judges at step 7.
// Contract in webpki.h; the profile in docs/webpki.md ("The chain
// walk", steps 3 and 6c, and "What the mode does not check"). x509.c's
// parse_extensions is the ca mode's walk over the same grammar. That
// walk byte-compares each extension value against the one value the ca
// profile admits. Public CAs write several values for each extension,
// so this walk decodes keyUsage, extendedKeyUsage and basicConstraints.
// Every byte here is public, so variable time is fine and deliberate.
#include "webpki.h"

#include "buf.h"
#include "ct.h"
#include "handshake_message.h"
#include "x509_der.h"
#include "x509_extension_check.h"

// DER tags this file reads.
#define TAG_BOOLEAN 0x01
#define TAG_INTEGER 0x02
#define TAG_OCTET_STRING 0x04
#define TAG_OBJECT_IDENTIFIER 0x06
#define TAG_SEQUENCE 0x30
#define TAG_EXTENSIONS 0xa3 // [3] EXPLICIT, constructed
// The three fields of an AuthorityKeyIdentifier, each IMPLICIT (RFC 5280
// §4.2.1.1): keyIdentifier [0] and authorityCertSerialNumber [2]
// primitive, authorityCertIssuer [1] constructed.
#define TAG_KEY_IDENTIFIER 0x80
#define TAG_AUTHORITY_ISSUER 0xa1
#define TAG_AUTHORITY_SERIAL 0x82

// Extension OID contents, arc 2.5.29 (RFC 5280 §4.2.1).
static const uint8_t oid_key_usage[] = {0x55, 0x1d, 0x0f};
static const uint8_t oid_subject_alt_name[] = {0x55, 0x1d, 0x11};
static const uint8_t oid_basic_constraints[] = {0x55, 0x1d, 0x13};
static const uint8_t oid_name_constraints[] = {0x55, 0x1d, 0x1e};
static const uint8_t oid_ext_key_usage[] = {0x55, 0x1d, 0x25};
static const uint8_t oid_subject_key_identifier[] = {0x55, 0x1d, 0x0e};
static const uint8_t oid_authority_key_identifier[] = {0x55, 0x1d, 0x23};

// id-kp-serverAuth, 1.3.6.1.5.5.7.3.1 (RFC 5280 §4.2.1.12), content octets,
// and id-kp-clientAuth, 1.3.6.1.5.5.7.3.2, which a client's leaf needs.
static const uint8_t oid_server_auth[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
static const uint8_t oid_client_auth[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
_Static_assert(sizeof oid_server_auth == sizeof oid_client_auth,
               "read_purpose compares a KeyPurposeId with either OID at one length");

// cA TRUE: the one DER encoding of a BOOLEAN TRUE. A FALSE cA is the
// DEFAULT, so DER leaves it absent (X.690 §11.5).
static const uint8_t ca_true[] = {TAG_BOOLEAN, 0x01, 0xff};

// The keyUsage bits each arm needs, in x509_read_keyusage's mask over
// the first named-bit octet (RFC 5280 §4.2.1.3).
#define KEY_USAGE_DIGITAL_SIGNATURE 0x80
#define KEY_USAGE_KEY_CERT_SIGN 0x04

// pathLenConstraint content octets: two hold every value up to 32767,
// far past CH_WEBPKI_CHAIN_MAX.
#define PATH_LEN_CONTENT_MAX 2

// The bits webpki_read_extensions requires in out->seen, per arm. A
// client's leaf needs no subjectAltName: no hostname is matched against
// it (docs/decisions.md 257). The RFC5280 issuer arm needs the
// basicConstraints alone, and the RFC5280 leaf arm needs no extension
// (docs/decisions.md 296).
#define LEAF_REQUIRED (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE | WEBPKI_EXT_SAN)
#define CLIENT_LEAF_REQUIRED (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_EXT_KEY_USAGE)
#define ISSUER_REQUIRED (WEBPKI_EXT_KEY_USAGE | WEBPKI_EXT_BASIC_CONSTRAINTS)

// One extnID the walk read: its content, inside the certificate.
typedef struct {
    const uint8_t *oid;
    size_t oid_len;
} extension_id;

// The extnIDs the walk read so far, in the order of the list.
typedef struct {
    extension_id id[CH_WEBPKI_EXT_COUNT_MAX];
    size_t count;
} extension_ids;

// Whether an arm reads an issuer: one of the three issuer arms.
static int arm_is_issuer(int arm) {
    return arm == WEBPKI_ARM_ISSUER || arm == WEBPKI_ARM_CLIENT_ISSUER ||
           arm == WEBPKI_ARM_ISSUER_RFC5280;
}

// Whether an arm reads a certificate of a client's chain, whose purpose is
// id-kp-clientAuth. Every other arm reads one of a server's chain.
static int arm_is_client(int arm) {
    return arm == WEBPKI_ARM_CLIENT_LEAF || arm == WEBPKI_ARM_CLIENT_ISSUER;
}

// The bits an arm requires. Any value but the six named ones reads as the
// server's leaf, the arm that requires the most.
static uint8_t required_bits(int arm) {
    if (arm == WEBPKI_ARM_ISSUER_RFC5280) {
        // RFC 5280 §6.1.4 (k): an issuer's basicConstraints is present
        // and asserts cA. §6.1.4 (n) checks keyCertSign only where a
        // keyUsage is present.
        return WEBPKI_EXT_BASIC_CONSTRAINTS;
    }
    if (arm == WEBPKI_ARM_SERVER_LEAF_RFC5280) {
        // RFC 5280 §4.2.1.3 and §4.2.1.12: an absent keyUsage or
        // extendedKeyUsage restricts nothing.
        return 0;
    }
    if (arm_is_issuer(arm)) {
        return ISSUER_REQUIRED;
    }
    return arm == WEBPKI_ARM_CLIENT_LEAF ? CLIENT_LEAF_REQUIRED : LEAF_REQUIRED;
}

static int bytes_are(const uint8_t *got, size_t n, const uint8_t *want, size_t want_n) {
    return n == want_n && ct_memeq(got, want, want_n) != 0;
}

// The WEBPKI_EXT_* bit an extnID names, or 0 for an extnID this walk
// does not read.
static uint8_t extension_bit(const x509_extension *ext) {
    if (bytes_are(ext->oid, ext->oid_len, oid_key_usage, sizeof oid_key_usage)) {
        return WEBPKI_EXT_KEY_USAGE;
    }
    if (bytes_are(ext->oid, ext->oid_len, oid_ext_key_usage, sizeof oid_ext_key_usage)) {
        return WEBPKI_EXT_EXT_KEY_USAGE;
    }
    if (bytes_are(ext->oid, ext->oid_len, oid_basic_constraints, sizeof oid_basic_constraints)) {
        return WEBPKI_EXT_BASIC_CONSTRAINTS;
    }
    if (bytes_are(ext->oid, ext->oid_len, oid_subject_alt_name, sizeof oid_subject_alt_name)) {
        return WEBPKI_EXT_SAN;
    }
    return 0;
}

// Sets *alert to ALERT_UNSUPPORTED_CERTIFICATE and returns CH_EPROTO:
// the extension is well-formed and breaks the profile.
static int off_profile(uint8_t *alert) {
    *alert = ALERT_UNSUPPORTED_CERTIFICATE;
    return CH_EPROTO;
}

// One KeyPurposeId: an OBJECT IDENTIFIER with content. Sets *found to 1
// when it is wanted, the purpose the arm needs, byte for byte, and leaves
// it alone otherwise; no other OID is interpreted. Returns 1, or 0 on
// malformed DER.
static int read_purpose(rbuf *v, const uint8_t *wanted, int *found) {
    size_t oid_len = 0;
    if (!x509_read_header(v, TAG_OBJECT_IDENTIFIER, &oid_len) || oid_len == 0) {
        return 0;
    }
    const uint8_t *oid = rb_bytes(v, oid_len);
    if (oid == NULL) {
        return 0;
    }
    if (bytes_are(oid, oid_len, wanted, sizeof oid_server_auth)) {
        *found = 1;
    }
    return 1;
}

// ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId, filling
// the extnValue exactly. Sets *found to 1 when one KeyPurposeId is
// wanted, id-kp-serverAuth or id-kp-clientAuth, and to 0 otherwise.
// Returns 1, or 0 on malformed DER.
static int read_ext_key_usage(const uint8_t *value, size_t value_len, const uint8_t *wanted,
                              int *found) {
    rbuf v;
    rb_init(&v, value, value_len);
    size_t list_len = 0;
    if (!x509_read_header(&v, TAG_SEQUENCE, &list_len) || list_len == 0 ||
        list_len != rb_left(&v)) {
        return 0;
    }
    *found = 0;
    while (rb_left(&v) > 0) {
        if (!read_purpose(&v, wanted, found)) {
            return 0;
        }
    }
    return !v.err;
}

// pathLenConstraint INTEGER (0..MAX) in canonical DER: one or two
// content octets, non-negative, and no 0x00 pad the value does not
// need. Returns 1 and sets *path_len, or 0.
static int read_path_len(rbuf *v, int *path_len) {
    size_t len = 0;
    if (!x509_read_header(v, TAG_INTEGER, &len) || len == 0 || len > PATH_LEN_CONTENT_MAX) {
        return 0;
    }
    const uint8_t *c = rb_bytes(v, len);
    if (c == NULL || (c[0] & 0x80) != 0) {
        return 0; // negative
    }
    if (len == 1) {
        *path_len = c[0];
        return 1;
    }
    if (c[0] == 0 && (c[1] & 0x80) == 0) {
        return 0; // a pad the value does not need
    }
    *path_len = (int)c[0] * 256 + (int)c[1];
    return 1;
}

// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
// pathLenConstraint INTEGER (0..MAX) OPTIONAL } (RFC 5280 §4.2.1.9),
// filling the extnValue exactly. Sets *ca to 1 when cA is present,
// which DER allows only as TRUE, and *path_len to the constraint or -1
// when absent. Returns 1, or 0 on malformed DER.
static int read_basic_constraints(const uint8_t *value, size_t value_len, int *ca, int *path_len) {
    rbuf v;
    rb_init(&v, value, value_len);
    size_t seq_len = 0;
    if (!x509_read_header(&v, TAG_SEQUENCE, &seq_len) || seq_len != rb_left(&v)) {
        return 0;
    }
    *ca = 0;
    *path_len = -1;
    rbuf next = v;
    if (rb_left(&v) > 0 && rb_u8(&next) == TAG_BOOLEAN) {
        if (!x509_read_exact(&v, ca_true, sizeof ca_true)) {
            return 0; // FALSE written out, or TRUE in a non-DER byte
        }
        *ca = 1;
    }
    if (rb_left(&v) > 0 && !read_path_len(&v, path_len)) {
        return 0;
    }
    return !v.err && rb_left(&v) == 0;
}

// SubjectKeyIdentifier ::= KeyIdentifier ::= OCTET STRING (RFC 5280
// §4.2.1.2), filling the extnValue exactly. Returns 1, or 0 on malformed
// DER.
static int read_subject_key_identifier(const uint8_t *value, size_t value_len) {
    rbuf v;
    rb_init(&v, value, value_len);
    size_t len = 0;
    return x509_read_header(&v, TAG_OCTET_STRING, &len) && len == rb_left(&v);
}

// 1 when the next byte of v is tag.
static int tag_follows(const rbuf *v, uint8_t tag) {
    rbuf next = *v;
    return rb_left(v) > 0 && rb_u8(&next) == tag;
}

// authorityCertSerialNumber, a CertificateSerialNumber ::= INTEGER of
// one content byte or more in its shortest form, whatever its sign.
// Returns 1, or 0 on malformed DER.
static int read_authority_serial(rbuf *v) {
    size_t len = 0;
    if (!x509_read_header(v, TAG_AUTHORITY_SERIAL, &len) || len == 0) {
        return 0;
    }
    const uint8_t *c = rb_bytes(v, len);
    if (c == NULL) {
        return 0;
    }
    if (len == 1) {
        return 1;
    }
    // X.690 §8.3.2: the first nine bits are not all 0 and not all 1.
    int next_top_bit = (c[1] & 0x80) != 0;
    return !(c[0] == 0x00 && !next_top_bit) && !(c[0] == 0xff && next_top_bit);
}

// AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OPTIONAL,
// authorityCertIssuer [1] GeneralNames OPTIONAL,
// authorityCertSerialNumber [2] OPTIONAL } (RFC 5280 §4.2.1.1), filling
// the extnValue exactly, each field at most once and in the order of its
// tag. The GeneralNames is read for its tag and length alone, as
// ch_x509_authority_key_identifier_read reads it. Returns 1, or 0 on
// malformed DER.
static int read_authority_key_identifier(const uint8_t *value, size_t value_len) {
    rbuf v;
    rb_init(&v, value, value_len);
    size_t seq_len = 0;
    if (!x509_read_header(&v, TAG_SEQUENCE, &seq_len) || seq_len != rb_left(&v)) {
        return 0;
    }
    if (tag_follows(&v, TAG_KEY_IDENTIFIER) && !x509_skip(&v, TAG_KEY_IDENTIFIER)) {
        return 0;
    }
    size_t issuer_len = 0;
    if (tag_follows(&v, TAG_AUTHORITY_ISSUER) &&
        (!x509_read_header(&v, TAG_AUTHORITY_ISSUER, &issuer_len) || issuer_len == 0 ||
         rb_bytes(&v, issuer_len) == NULL)) {
        return 0; // RFC 5280 §4.2.1.6: GeneralNames is SIZE (1..MAX)
    }
    if (tag_follows(&v, TAG_AUTHORITY_SERIAL) && !read_authority_serial(&v)) {
        return 0;
    }
    return !v.err && rb_left(&v) == 0;
}

// The two key identifiers, which the walk decodes and does not judge: a
// value that does not decode refuses the certificate, and any other
// extension passes. Returns 1, or 0 on malformed DER.
static int key_identifier_decodes(const x509_extension *ext) {
    if (bytes_are(ext->oid, ext->oid_len, oid_subject_key_identifier,
                  sizeof oid_subject_key_identifier)) {
        return read_subject_key_identifier(ext->value, ext->value_len);
    }
    if (bytes_are(ext->oid, ext->oid_len, oid_authority_key_identifier,
                  sizeof oid_authority_key_identifier)) {
        return read_authority_key_identifier(ext->value, ext->value_len);
    }
    return 1;
}

// basicConstraints against the arm. The leaf asserts no CA. An issuer
// marks the extension critical and asserts CA (RFC 5280 §4.2.1.9 makes
// both a MUST for a CA that signs certificates). The RFC5280 issuer arm
// takes a non-critical one, as RFC 5280 §6.1.4 (k) does
// (docs/decisions.md 296). A pathLenConstraint without cA TRUE breaks
// §4.2.1.9 on every arm. Records cA, the constraint and a critical
// extension in out.
static int judge_basic_constraints(const x509_extension *ext, int arm, webpki_cert *out,
                                   uint8_t *alert) {
    int is_ca = arm_is_issuer(arm);
    int critical_required = is_ca && arm != WEBPKI_ARM_ISSUER_RFC5280;
    int ca = 0;
    int path_len = -1;
    if (!read_basic_constraints(ext->value, ext->value_len, &ca, &path_len)) {
        return CH_EPROTO;
    }
    if (ca != is_ca || (critical_required && !ext->critical) || (!ca && path_len >= 0)) {
        return off_profile(alert);
    }
    out->is_ca = (uint8_t)ca;
    out->path_len = path_len;
    out->seen |= (uint8_t)(ext->critical ? WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL : 0);
    return CH_OK;
}

// One recognized extension, its seen bit already recorded. keyUsage
// needs the arm's bit and admits others beside it: an RSA leaf often
// asserts keyEncipherment too, and an issuer cRLSign.
// extendedKeyUsage needs the purpose of the arm's chain on every arm:
// id-kp-serverAuth in a server's chain and id-kp-clientAuth in a
// client's. RFC 5280 §4.2.1.12 limits a certificate that carries the
// extension to the purposes it lists, and an issuer's list limits the
// certificates below it (docs/decisions.md 263). anyExtendedKeyUsage is
// not the purpose. subjectAltName is recorded for webpki_match_san and
// not read here.
static int judge_extension(const x509_extension *ext, uint8_t bit, int arm, webpki_cert *out,
                           uint8_t *alert) {
    int is_ca = arm_is_issuer(arm);
    if (bit == WEBPKI_EXT_KEY_USAGE) {
        uint8_t required = is_ca ? KEY_USAGE_KEY_CERT_SIGN : KEY_USAGE_DIGITAL_SIGNATURE;
        // x509_read_keyusage answers one 0 for malformed DER and for a
        // missing bit, so both report the off-profile alert, as x509.c's do.
        return x509_read_keyusage(ext->value, ext->value_len, required) ? CH_OK
                                                                        : off_profile(alert);
    }
    if (bit == WEBPKI_EXT_EXT_KEY_USAGE) {
        int found = 0;
        const uint8_t *wanted = arm_is_client(arm) ? oid_client_auth : oid_server_auth;
        if (!read_ext_key_usage(ext->value, ext->value_len, wanted, &found)) {
            return CH_EPROTO;
        }
        // RFC 5280 §4.2.1.12: a certificate that lists purposes serves those alone.
        return found ? CH_OK : off_profile(alert);
    }
    if (bit == WEBPKI_EXT_BASIC_CONSTRAINTS) {
        return judge_basic_constraints(ext, arm, out, alert);
    }
    out->san = ext->value;
    out->san_len = ext->value_len;
    return CH_OK;
}

// Whether the walk refuses an extension it does not read.
static int unread_extension_refused(const x509_extension *ext) {
    // RFC 5280 §4.2.1.10: nameConstraints limits the names of every
    // certificate below the CA. The walk does not apply it, and a CA
    // whose constraint is skipped issues for every name, so it is
    // refused whether or not it is critical (docs/webpki.md).
    if (bytes_are(ext->oid, ext->oid_len, oid_name_constraints, sizeof oid_name_constraints)) {
        return 1;
    }
    // RFC 5280 §4.2: an unrecognized critical extension MUST be refused.
    // This is the rule that refuses the policy extensions and the CT
    // poison extension.
    return ext->critical != 0;
}

// One Extension TLV of at most CH_WEBPKI_EXT_TLV_MAX bytes. Writes its
// extnID to *id, which the walk compares with the ones before it.
static int read_one_extension(rbuf *list, int arm, webpki_cert *out, extension_id *id,
                              uint8_t *alert) {
    x509_extension ext;
    if (!x509_read_extension(list, CH_WEBPKI_EXT_TLV_MAX, &ext)) {
        return CH_EPROTO;
    }
    // The value's own rules (docs/decisions.md 265), before any return
    // below, so every Extension of an accepted certificate takes them.
    // The walk refuses a path whose value fails them at step 7, so the
    // answer refuses nothing here. x509_extension_value_ok exists in a
    // TRUST=webpki build alone; a test binary of another mode links this
    // file and never runs the walk.
#ifdef CH_TRUST_WEBPKI
    if (out->values == WEBPKI_VALUES_HOLD &&
        !x509_extension_value_ok(ext.oid, ext.oid_len, ext.value, ext.value_len)) {
        out->values = WEBPKI_VALUES_REFUSED;
    }
#endif
    id->oid = ext.oid;
    id->oid_len = ext.oid_len;
    if (!key_identifier_decodes(&ext)) {
        return CH_EPROTO;
    }
    uint8_t bit = extension_bit(&ext);
    if (bit == 0) {
        return unread_extension_refused(&ext) ? off_profile(alert) : CH_OK;
    }
    out->seen |= bit;
    return judge_extension(&ext, bit, arm, out, alert);
}

// 1 when id equals one of the extnIDs in ids.
static int id_repeats(const extension_ids *ids, const extension_id *id) {
    for (size_t i = 0; i < ids->count; i++) {
        if (bytes_are(id->oid, id->oid_len, ids->id[i].oid, ids->id[i].oid_len)) {
            return 1;
        }
    }
    return 0;
}

int webpki_read_extensions(rbuf *t, int arm, webpki_cert *out, uint8_t *alert) {
    out->seen = 0;
    out->is_ca = 0;
    out->path_len = -1;
    out->san = NULL;
    out->san_len = 0;
    size_t wrap_len = 0;
    if (!x509_read_header(t, TAG_EXTENSIONS, &wrap_len)) {
        return CH_EPROTO;
    }
    const uint8_t *wrap = rb_bytes(t, wrap_len);
    if (wrap == NULL) {
        return CH_EPROTO;
    }
    rbuf list;
    rb_init(&list, wrap, wrap_len);
    size_t list_len = 0;
    if (!x509_read_header(&list, TAG_SEQUENCE, &list_len) || list_len == 0 ||
        list_len != rb_left(&list)) {
        return CH_EPROTO; // Extensions is SIZE (1..MAX) and fills its wrapper
    }
    extension_ids ids;
    ids.count = 0;
    while (rb_left(&list) > 0) {
        if (ids.count == CH_WEBPKI_EXT_COUNT_MAX) {
            return CH_EPROTO; // a cap, so the caller's ALERT_BAD_CERTIFICATE (webpki.h)
        }
        extension_id id;
        int rc = read_one_extension(&list, arm, out, &id, alert);
        if (rc != CH_OK) {
            return rc;
        }
        if (id_repeats(&ids, &id)) {
            // RFC 5280 §4.2: a certificate MUST NOT include more than one
            // instance of a particular extension, whichever it is.
            return off_profile(alert);
        }
        ids.id[ids.count] = id;
        ids.count++;
    }
    uint8_t required = required_bits(arm);
    if ((out->seen & required) != required) {
        return off_profile(alert);
    }
    return CH_OK;
}

int webpki_web_profile_holds(const webpki_cert *cert, int arm) {
    if (arm == WEBPKI_ARM_SERVER_LEAF_RFC5280) {
        return (cert->seen & LEAF_REQUIRED) == LEAF_REQUIRED;
    }
    if (arm == WEBPKI_ARM_ISSUER_RFC5280) {
        // The web profile's issuer carries a critical basicConstraints.
        uint8_t web = ISSUER_REQUIRED | WEBPKI_EXT_BASIC_CONSTRAINTS_CRITICAL;
        return (cert->seen & web) == web;
    }
    return 1;
}
