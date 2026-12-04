// ch_x509_extension_value_check (docs/decisions.md 261): the table of the
// extensions it names, the checks of the simplest values, and the
// readers that x509_extension_names.c, x509_extension_or_address.c,
// x509_extension_policies.c and x509_extension_resources.c share.
// Contract in x509_fields.h and x509_extension_check.h. This is a
// certificate file (INV-5), as x509_fields.c is: it reads bytes that a
// reader of that file gave, through those readers and x509_der.c's, and
// a session calls it only through webpki_values.c (docs/decisions.md
// 262). Outside a TRUST=webpki build it holds nothing, and the public
// call outside an X509_FIELDS build.
#include "x509_fields.h"

#ifdef CH_TRUST_WEBPKI

#include "ct.h"
#include "x509_der.h"
#include "x509_extension_check.h"
#include "x509_fields_content.h"
#include "x509_fields_read.h"

#define TAG_INTEGER 0x02
#define TAG_BIT_STRING 0x03
#define TAG_OBJECT_IDENTIFIER 0x06
#define TAG_SEQUENCE 0x30
#define TAG_SET 0x31
// A tag byte whose low five bits are all 1 starts a tag number of 31 or
// more (X.690 section 8.1.2.4). No type of these modules takes one.
#define TAG_NUMBER_LONG_FORM 0x1f
// PolicyConstraints' two fields, each a SkipCerts tagged IMPLICIT (RFC
// 5280 section 4.2.1.11).
#define TAG_REQUIRE_EXPLICIT_POLICY 0x80
#define TAG_INHIBIT_POLICY_MAPPING 0x81
// The top bit of an INTEGER's first byte, its sign (X.690 section 8.3.3).
#define INTEGER_SIGN_BIT 0x80

int x509_extension_tag_follows(const rbuf *r, uint8_t tag) {
    rbuf next = *r;
    uint8_t got = rb_u8(&next);
    return !next.err && got == tag;
}

int x509_extension_end(const rbuf *r) {
    return !r->err && rb_left(r) == 0;
}

int x509_extension_bytes_are(const uint8_t *a, size_t len, const uint8_t *want, size_t want_len) {
    return len == want_len && ct_memeq(a, want, want_len) != 0;
}

int x509_extension_open(rbuf *r, uint8_t tag, ch_x509_range *content) {
    size_t len = 0;
    if (!x509_read_header(r, tag, &len)) {
        return 0;
    }
    const uint8_t *bytes = rb_bytes(r, len);
    if (bytes == NULL) {
        return 0;
    }
    content->bytes = bytes;
    content->len = len;
    return 1;
}

int x509_extension_any(rbuf *r, uint8_t *tag) {
    uint8_t got = rb_u8(r);
    size_t len = 0;
    if (r->err || (got & TAG_NUMBER_LONG_FORM) == TAG_NUMBER_LONG_FORM || !x509_read_len(r, &len)) {
        return 0;
    }
    const uint8_t *bytes = rb_bytes(r, len);
    if (bytes == NULL || !x509_value_ok(got, bytes, len)) {
        return 0;
    }
    if (tag != NULL) {
        *tag = got;
    }
    return 1;
}

int x509_extension_oid(rbuf *r, ch_x509_range *oid) {
    return x509_extension_open(r, TAG_OBJECT_IDENTIFIER, oid) &&
           x509_object_identifier_ok(oid->bytes, oid->len);
}

int x509_extension_unsigned(rbuf *r, uint8_t tag, uint8_t *zero) {
    ch_x509_range content;
    // x509_value_ok holds the content to an INTEGER's rules whatever tag
    // the field carries: one byte or more, in its shortest form (X.690
    // section 8.3.2). The length is checked here too, before the read of
    // the sign bit, so that read does not rest on another file's rule.
    if (!x509_extension_open(r, tag, &content) || content.len == 0 ||
        !x509_value_ok(TAG_INTEGER, content.bytes, content.len) ||
        (content.bytes[0] & INTEGER_SIGN_BIT) != 0) {
        return 0;
    }
    if (zero != NULL) {
        *zero = content.len == 1 && content.bytes[0] == 0;
    }
    return 1;
}

// The whole value is one TLV of tag. *content becomes a reader over its
// content.
static int whole(const ch_x509_range *value, uint8_t tag, rbuf *content) {
    rbuf r;
    ch_x509_range opened;
    rb_init(&r, value->bytes, value->len);
    if (!x509_extension_open(&r, tag, &opened) || !x509_extension_end(&r)) {
        return 0;
    }
    rb_init(content, opened.bytes, opened.len);
    return 1;
}

// SubjectKeyIdentifier ::= KeyIdentifier ::= OCTET STRING (RFC 5280
// section 4.2.1.2).
static int subject_key_identifier_ok(const ch_x509_range *value) {
    ch_x509_range identifier;
    return x509_subject_key_identifier_read(value, &identifier) == CH_OK;
}

// AuthorityKeyIdentifier (RFC 5280 section 4.2.1.1), whose issuer holds
// GeneralNames.
static int authority_key_identifier_ok(const ch_x509_range *value) {
    ch_x509_authority_key_identifier identifier;
    if (x509_authority_key_identifier_read(value, &identifier) != CH_OK) {
        return 0;
    }
    // RFC 5280 Appendix A.2: "authorityCertIssuer and
    // authorityCertSerialNumber MUST both be present or both be absent".
    // The reader holds each one present to one byte or more.
    if ((identifier.issuer.len == 0) != (identifier.serial.len == 0)) {
        return 0;
    }
    return identifier.issuer.len == 0 ||
           x509_extension_general_names(&identifier.issuer, X509_IP_ANY, NULL);
}

// KeyUsage ::= BIT STRING (RFC 5280 section 4.2.1.3).
static int key_usage_ok(const ch_x509_range *value) {
    uint16_t bits = 0;
    // RFC 5280 section 4.2.1.3: "at least one of the bits MUST be set to
    // 1".
    return x509_key_usage_read(value, &bits) == CH_OK && bits != 0;
}

// BasicConstraints (RFC 5280 section 4.2.1.9), whose pathLenConstraint
// the reader holds to INTEGER (0..MAX).
static int basic_constraints_ok(const ch_x509_range *value) {
    ch_x509_basic_constraints constraints;
    return x509_basic_constraints_read(value, &constraints) == CH_OK;
}

// ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId (RFC 5280
// section 4.2.1.12).
static int extended_key_usage_ok(const ch_x509_range *value) {
    ch_x509_range rest;
    ch_x509_range purpose;
    if (x509_sequence_open(value, &rest) != CH_OK || rest.len == 0) {
        return 0;
    }
    int got = 1;
    // Each purpose takes bytes off rest, so the loop ends within its length.
    while (got == 1) {
        got = x509_object_next(&rest, &purpose);
    }
    return got == 0;
}

// InhibitAnyPolicy ::= SkipCerts ::= INTEGER (0..MAX) (RFC 5280 section
// 4.2.1.14).
static int inhibit_any_policy_ok(const ch_x509_range *value) {
    rbuf r;
    rb_init(&r, value->bytes, value->len);
    return x509_extension_unsigned(&r, TAG_INTEGER, NULL) && x509_extension_end(&r);
}

// PolicyConstraints ::= SEQUENCE { requireExplicitPolicy [0] SkipCerts
// OPTIONAL, inhibitPolicyMapping [1] SkipCerts OPTIONAL } (RFC 5280
// section 4.2.1.11).
static int policy_constraints_ok(const ch_x509_range *value) {
    rbuf r;
    if (!whole(value, TAG_SEQUENCE, &r)) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_REQUIRE_EXPLICIT_POLICY) &&
        !x509_extension_unsigned(&r, TAG_REQUIRE_EXPLICIT_POLICY, NULL)) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_INHIBIT_POLICY_MAPPING) &&
        !x509_extension_unsigned(&r, TAG_INHIBIT_POLICY_MAPPING, NULL)) {
        return 0;
    }
    return x509_extension_end(&r);
}

// Attribute ::= SEQUENCE { type AttributeType, values SET OF
// AttributeValue -- at least one value is required } (RFC 5280 Appendix
// A.1). Each value is ANY, which x509_value_ok holds to X.690.
static int directory_attribute_ok(rbuf *list) {
    ch_x509_range attribute;
    ch_x509_range type;
    ch_x509_range values;
    rbuf a;
    if (!x509_extension_open(list, TAG_SEQUENCE, &attribute)) {
        return 0;
    }
    rb_init(&a, attribute.bytes, attribute.len);
    if (!x509_extension_oid(&a, &type) || !x509_extension_open(&a, TAG_SET, &values) ||
        !x509_extension_end(&a) || values.len == 0) {
        return 0;
    }
    rbuf v;
    rb_init(&v, values.bytes, values.len);
    // Each value takes two bytes or more off v.
    while (rb_left(&v) > 0) {
        if (!x509_extension_any(&v, NULL)) {
            return 0;
        }
    }
    return x509_extension_end(&v);
}

// SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute (RFC
// 5280 section 4.2.1.8).
static int directory_attributes_ok(const ch_x509_range *value) {
    rbuf list;
    if (!whole(value, TAG_SEQUENCE, &list) || rb_left(&list) == 0) {
        return 0;
    }
    // Each attribute takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!directory_attribute_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

// nsCertType, Netscape's certificate type: a BIT STRING (decision 261).
static int netscape_certificate_type_ok(const ch_x509_range *value) {
    rbuf r;
    ch_x509_range bits;
    rb_init(&r, value->bytes, value->len);
    return x509_extension_open(&r, TAG_BIT_STRING, &bits) && x509_extension_end(&r) &&
           x509_bit_string_ok(bits.bytes, bits.len);
}

// The extnID contents that the table names. Arc 2.5.29 is id-ce (RFC
// 5280 section 4.2.1), arc 1.3.6.1.5.5.7.1 is id-pe (RFC 5280 section
// 4.2.2, RFC 3779 sections 2.2.1 and 3.2.1, RFC 3820 section 3.8), and
// 2.16.840.1.113730.1.1 is nsCertType.
static const uint8_t id_directory_attributes[] = {0x55, 0x1d, 0x09};
static const uint8_t id_subject_key_identifier[] = {0x55, 0x1d, 0x0e};
static const uint8_t id_key_usage[] = {0x55, 0x1d, 0x0f};
static const uint8_t id_subject_alt_name[] = {0x55, 0x1d, 0x11};
static const uint8_t id_issuer_alt_name[] = {0x55, 0x1d, 0x12};
static const uint8_t id_basic_constraints[] = {0x55, 0x1d, 0x13};
static const uint8_t id_name_constraints[] = {0x55, 0x1d, 0x1e};
static const uint8_t id_distribution_points[] = {0x55, 0x1d, 0x1f};
static const uint8_t id_certificate_policies[] = {0x55, 0x1d, 0x20};
static const uint8_t id_policy_mappings[] = {0x55, 0x1d, 0x21};
static const uint8_t id_authority_key_identifier[] = {0x55, 0x1d, 0x23};
static const uint8_t id_policy_constraints[] = {0x55, 0x1d, 0x24};
static const uint8_t id_extended_key_usage[] = {0x55, 0x1d, 0x25};
static const uint8_t id_freshest_crl[] = {0x55, 0x1d, 0x2e};
static const uint8_t id_inhibit_any_policy[] = {0x55, 0x1d, 0x36};
static const uint8_t id_authority_info_access[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01};
static const uint8_t id_address_blocks[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x07};
static const uint8_t id_as_identifiers[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x08};
static const uint8_t id_subject_info_access[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0b};
static const uint8_t id_proxy_certificate_info[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e};
static const uint8_t id_netscape_certificate_type[] = {0x60, 0x86, 0x48, 0x01, 0x86,
                                                       0xf8, 0x42, 0x01, 0x01};

typedef struct {
    const uint8_t *id;
    size_t id_len;
    int (*check)(const ch_x509_range *value);
} extension_rule;

#define RULE(id, check) {id, sizeof id, check}

// freshestCRL ::= CRLDistributionPoints (RFC 5280 section 4.2.1.15), and
// subjectInfoAccess takes AuthorityInfoAccessSyntax's form (RFC 5280
// section 4.2.2.2).
static const extension_rule rules[] = {
    RULE(id_directory_attributes, directory_attributes_ok),
    RULE(id_subject_key_identifier, subject_key_identifier_ok),
    RULE(id_key_usage, key_usage_ok),
    RULE(id_subject_alt_name, x509_extension_alternative_names_ok),
    RULE(id_issuer_alt_name, x509_extension_alternative_names_ok),
    RULE(id_basic_constraints, basic_constraints_ok),
    RULE(id_name_constraints, x509_extension_name_constraints_ok),
    RULE(id_distribution_points, x509_extension_distribution_points_ok),
    RULE(id_certificate_policies, x509_extension_policies_ok),
    RULE(id_policy_mappings, x509_extension_policy_mappings_ok),
    RULE(id_authority_key_identifier, authority_key_identifier_ok),
    RULE(id_policy_constraints, policy_constraints_ok),
    RULE(id_extended_key_usage, extended_key_usage_ok),
    RULE(id_freshest_crl, x509_extension_distribution_points_ok),
    RULE(id_inhibit_any_policy, inhibit_any_policy_ok),
    RULE(id_authority_info_access, x509_extension_access_ok),
    RULE(id_address_blocks, x509_extension_address_blocks_ok),
    RULE(id_as_identifiers, x509_extension_as_identifiers_ok),
    RULE(id_subject_info_access, x509_extension_access_ok),
    RULE(id_proxy_certificate_info, x509_extension_proxy_ok),
    RULE(id_netscape_certificate_type, netscape_certificate_type_ok),
};

int x509_extension_value_ok(const uint8_t *id, size_t id_len, const uint8_t *value,
                            size_t value_len) {
    const ch_x509_range range = {value, value_len};
    for (size_t i = 0; i < sizeof rules / sizeof rules[0]; i++) {
        if (x509_extension_bytes_are(id, id_len, rules[i].id, rules[i].id_len)) {
            return rules[i].check(&range);
        }
    }
    return 1;
}

#ifdef CH_X509_FIELDS

int ch_x509_extension_value_check(const ch_x509_extension *extension) {
    if (extension == NULL || (extension->id.bytes == NULL && extension->id.len != 0) ||
        (extension->value.bytes == NULL && extension->value.len != 0)) {
        return CH_EINVAL;
    }
    return x509_extension_value_ok(extension->id.bytes, extension->id.len, extension->value.bytes,
                                   extension->value.len)
               ? CH_OK
               : CH_EPROTO;
}

#endif // CH_X509_FIELDS

#endif // CH_TRUST_WEBPKI
