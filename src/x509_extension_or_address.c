// The check of an x400Address's content for ch_x509_extension_value_check
// (docs/decisions.md 264): one ORAddress, held to RFC 5280 Appendix A.1's
// notation. Contract in x509_extension_check.h. A certificate file
// (INV-5), as x509_extension_check.c is. Outside a TRUST=webpki build it
// holds nothing.
//
// The module of Appendix A.1 tags EXPLICIT unless a field says IMPLICIT,
// and a tag on a CHOICE or an ANY is explicit in either case (X.680
// section 31.2.7). The call reads no string's characters and measures no
// string's length, as for every other value (docs/decisions.md 264).
#include "x509_fields.h"

#ifdef CH_TRUST_WEBPKI

#include "x509_extension_check.h"

#define TAG_SEQUENCE 0x30
#define TAG_SET 0x31
#define TAG_NUMERIC_STRING 0x12
#define TAG_PRINTABLE_STRING 0x13
// BuiltInStandardAttributes' fields, in the order of the SEQUENCE:
// country-name and administration-domain-name are CHOICEs under
// [APPLICATION 1] and [APPLICATION 2], private-domain-name a CHOICE under
// [2], and the other five IMPLICIT: three strings under [0], [1] and [3],
// a NumericString under [4], a SET under [5] and a SEQUENCE OF under [6].
#define TAG_COUNTRY_NAME 0x61
#define TAG_ADMINISTRATION_DOMAIN 0x62
#define TAG_NETWORK_ADDRESS 0x80
#define TAG_TERMINAL_IDENTIFIER 0x81
#define TAG_PRIVATE_DOMAIN 0xa2
#define TAG_ORGANIZATION_NAME 0x83
#define TAG_NUMERIC_USER_IDENTIFIER 0x84
#define TAG_PERSONAL_NAME 0xa5
#define TAG_ORGANIZATIONAL_UNITS 0xa6
// PersonalName's four fields, each a PrintableString tagged IMPLICIT. DER
// writes a SET's fields in the order of their tags (X.690 section 10.3).
#define TAG_SURNAME 0x80
#define TAG_GIVEN_NAME 0x81
#define TAG_INITIALS 0x82
#define TAG_GENERATION_QUALIFIER 0x83
// ExtensionAttribute's two fields: extension-attribute-type [0] IMPLICIT
// INTEGER, and extension-attribute-value [1], an ANY.
#define TAG_ATTRIBUTE_TYPE 0x80
#define TAG_ATTRIBUTE_VALUE 0xa1

// ub-organizational-units, ub-domain-defined-attributes and
// ub-extension-attributes (RFC 5280 Appendix A.1): the most units, domain
// attributes and extension attributes, and the largest
// extension-attribute-type.
#define ORGANIZATIONAL_UNITS_MAX 4
#define DOMAIN_ATTRIBUTES_MAX 4
#define EXTENSION_ATTRIBUTES_MAX 256
// An extension-attribute-type of at most 256 takes two bytes at most. In
// two bytes, 128 to 255 start with 0x00 and 256 is 0x01 0x00.
#define ATTRIBUTE_TYPE_LEN_MAX 2
#define ATTRIBUTE_TYPE_SIGN_PADDING 0x00
#define ATTRIBUTE_TYPE_MAX_HIGH 0x01
#define ATTRIBUTE_TYPE_MAX_LOW 0x00

// One field of the tag byte tag, whose content the call does not read.
static int field_ok(rbuf *r, uint8_t tag) {
    ch_x509_range content;
    return x509_extension_open(r, tag, &content);
}

// The field of tag where it is next, and nothing where it is not.
static int optional_field_ok(rbuf *r, uint8_t tag) {
    return !x509_extension_tag_follows(r, tag) || field_ok(r, tag);
}

// One CHOICE { NumericString, PrintableString } under the explicit tag
// tag: CountryName, AdministrationDomainName and PrivateDomainName.
static int numeric_or_printable_ok(rbuf *r, uint8_t tag) {
    rbuf s;
    ch_x509_range wrapped;
    if (!x509_extension_tag_follows(r, tag)) {
        return 1;
    }
    if (!x509_extension_open(r, tag, &wrapped)) {
        return 0;
    }
    rb_init(&s, wrapped.bytes, wrapped.len);
    if (!x509_extension_tag_follows(&s, TAG_NUMERIC_STRING) &&
        !x509_extension_tag_follows(&s, TAG_PRINTABLE_STRING)) {
        return 0;
    }
    return x509_extension_any(&s, NULL) && x509_extension_end(&s);
}

// PersonalName ::= SET { surname [0], given-name [1] OPTIONAL, initials
// [2] OPTIONAL, generation-qualifier [3] OPTIONAL }, under its IMPLICIT
// [5].
static int personal_name_ok(rbuf *r) {
    rbuf p;
    ch_x509_range content;
    if (!x509_extension_tag_follows(r, TAG_PERSONAL_NAME)) {
        return 1;
    }
    if (!x509_extension_open(r, TAG_PERSONAL_NAME, &content)) {
        return 0;
    }
    rb_init(&p, content.bytes, content.len);
    return field_ok(&p, TAG_SURNAME) && optional_field_ok(&p, TAG_GIVEN_NAME) &&
           optional_field_ok(&p, TAG_INITIALS) && optional_field_ok(&p, TAG_GENERATION_QUALIFIER) &&
           x509_extension_end(&p);
}

// OrganizationalUnitNames ::= SEQUENCE SIZE (1..ub-organizational-units)
// OF OrganizationalUnitName, a PrintableString, under its IMPLICIT [6].
static int organizational_units_ok(rbuf *r) {
    rbuf u;
    ch_x509_range content;
    size_t count = 0;
    if (!x509_extension_tag_follows(r, TAG_ORGANIZATIONAL_UNITS)) {
        return 1;
    }
    if (!x509_extension_open(r, TAG_ORGANIZATIONAL_UNITS, &content)) {
        return 0;
    }
    rb_init(&u, content.bytes, content.len);
    // Each unit takes two bytes or more off u.
    while (rb_left(&u) > 0 && count < ORGANIZATIONAL_UNITS_MAX) {
        if (!field_ok(&u, TAG_PRINTABLE_STRING)) {
            return 0;
        }
        count++;
    }
    return count != 0 && x509_extension_end(&u);
}

// BuiltInStandardAttributes ::= SEQUENCE { country-name,
// administration-domain-name, network-address, terminal-identifier,
// private-domain-name, organization-name, numeric-user-identifier,
// personal-name, organizational-unit-names }, each OPTIONAL.
static int standard_attributes_ok(rbuf *r) {
    rbuf s;
    ch_x509_range content;
    if (!x509_extension_open(r, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&s, content.bytes, content.len);
    return numeric_or_printable_ok(&s, TAG_COUNTRY_NAME) &&
           numeric_or_printable_ok(&s, TAG_ADMINISTRATION_DOMAIN) &&
           optional_field_ok(&s, TAG_NETWORK_ADDRESS) &&
           optional_field_ok(&s, TAG_TERMINAL_IDENTIFIER) &&
           numeric_or_printable_ok(&s, TAG_PRIVATE_DOMAIN) &&
           optional_field_ok(&s, TAG_ORGANIZATION_NAME) &&
           optional_field_ok(&s, TAG_NUMERIC_USER_IDENTIFIER) && personal_name_ok(&s) &&
           organizational_units_ok(&s) && x509_extension_end(&s);
}

// BuiltInDomainDefinedAttribute ::= SEQUENCE { type PrintableString,
// value PrintableString }.
static int domain_attribute_ok(rbuf *list) {
    rbuf a;
    ch_x509_range content;
    if (!x509_extension_open(list, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&a, content.bytes, content.len);
    return field_ok(&a, TAG_PRINTABLE_STRING) && field_ok(&a, TAG_PRINTABLE_STRING) &&
           x509_extension_end(&a);
}

// BuiltInDomainDefinedAttributes ::= SEQUENCE SIZE
// (1..ub-domain-defined-attributes) OF BuiltInDomainDefinedAttribute.
static int domain_attributes_ok(rbuf *r) {
    rbuf list;
    ch_x509_range content;
    size_t count = 0;
    if (!x509_extension_open(r, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each attribute takes two bytes or more off list.
    while (rb_left(&list) > 0 && count < DOMAIN_ATTRIBUTES_MAX) {
        if (!domain_attribute_ok(&list)) {
            return 0;
        }
        count++;
    }
    return count != 0 && x509_extension_end(&list);
}

// Whether an INTEGER's content, which x509_extension_unsigned took, is at
// most ub-extension-attributes.
static int attribute_type_in_range(const ch_x509_range *content) {
    if (content->len != ATTRIBUTE_TYPE_LEN_MAX) {
        return content->len < ATTRIBUTE_TYPE_LEN_MAX;
    }
    return content->bytes[0] == ATTRIBUTE_TYPE_SIGN_PADDING ||
           (content->bytes[0] == ATTRIBUTE_TYPE_MAX_HIGH &&
            content->bytes[1] == ATTRIBUTE_TYPE_MAX_LOW);
}

// ExtensionAttribute ::= SEQUENCE { extension-attribute-type [0]
// IMPLICIT INTEGER (0..ub-extension-attributes),
// extension-attribute-value [1] ANY DEFINED BY extension-attribute-type
// }. The call reads the value as ANY, which x509_value_ok holds to X.690
// (docs/decisions.md 264).
static int extension_attribute_ok(rbuf *list) {
    rbuf a;
    rbuf type_reader;
    rbuf v;
    ch_x509_range content;
    ch_x509_range type;
    ch_x509_range wrapped;
    if (!x509_extension_open(list, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&a, content.bytes, content.len);
    // A copy of the reader opens the type, and the reader holds it to
    // INTEGER (0..MAX).
    type_reader = a;
    if (!x509_extension_open(&type_reader, TAG_ATTRIBUTE_TYPE, &type) ||
        !x509_extension_unsigned(&a, TAG_ATTRIBUTE_TYPE, NULL) || !attribute_type_in_range(&type) ||
        !x509_extension_open(&a, TAG_ATTRIBUTE_VALUE, &wrapped) || !x509_extension_end(&a)) {
        return 0;
    }
    rb_init(&v, wrapped.bytes, wrapped.len);
    return x509_extension_any(&v, NULL) && x509_extension_end(&v);
}

// ExtensionAttributes ::= SET SIZE (1..ub-extension-attributes) OF
// ExtensionAttribute.
static int extension_attributes_ok(rbuf *r) {
    rbuf list;
    ch_x509_range content;
    size_t count = 0;
    if (!x509_extension_open(r, TAG_SET, &content)) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each attribute takes two bytes or more off list.
    while (rb_left(&list) > 0 && count < EXTENSION_ATTRIBUTES_MAX) {
        if (!extension_attribute_ok(&list)) {
            return 0;
        }
        count++;
    }
    return count != 0 && x509_extension_end(&list);
}

// ORAddress ::= SEQUENCE { built-in-standard-attributes
// BuiltInStandardAttributes, built-in-domain-defined-attributes
// BuiltInDomainDefinedAttributes OPTIONAL, extension-attributes
// ExtensionAttributes OPTIONAL } (RFC 5280 Appendix A.1): content is the
// SEQUENCE's, under x400Address's IMPLICIT [3] (RFC 5280 section
// 4.2.1.6).
int x509_extension_or_address(const ch_x509_range *content) {
    rbuf r;
    rb_init(&r, content->bytes, content->len);
    if (!standard_attributes_ok(&r)) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_SEQUENCE) && !domain_attributes_ok(&r)) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_SET) && !extension_attributes_ok(&r)) {
        return 0;
    }
    return x509_extension_end(&r);
}

#endif // CH_TRUST_WEBPKI
