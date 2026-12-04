// The checks of ch_x509_extension_value_check (docs/decisions.md 264)
// for the values that hold names: a GeneralName of each type, the two
// alternative names, the two information accesses, nameConstraints and
// the two lists of CRL distribution points. Contract in
// x509_extension_check.h. A certificate file (INV-5), as
// x509_extension_check.c is. Outside a TRUST=webpki build it holds
// nothing.
#include "x509_fields.h"

#ifdef CH_TRUST_WEBPKI

#include "x509_extension_check.h"
#include "x509_fields_content.h"
#include "x509_fields_read.h"

#define TAG_SEQUENCE 0x30
// The string types of a DirectoryString (RFC 5280 Appendix A.1).
#define TAG_TELETEX_STRING 0x14
// The two fields of an EDIPartyName, each a DirectoryString, and of an
// AnotherName, its value: each a CHOICE or an ANY, so each tag is
// explicit and constructed (X.680 section 31.2.7).
#define TAG_FIELD_0 0xa0
#define TAG_FIELD_1 0xa1
// A DistributionPoint's three fields (RFC 5280 section 4.2.1.13):
// distributionPoint [0] explicit, since DistributionPointName is a CHOICE;
// reasons [1] IMPLICIT, a BIT STRING; cRLIssuer [2] IMPLICIT, a
// GeneralNames. DistributionPointName's fullName [0] and
// nameRelativeToCRLIssuer [1] are IMPLICIT, and constructed.
#define TAG_POINT_NAME 0xa0
#define TAG_POINT_REASONS 0x81
#define TAG_POINT_ISSUER 0xa2
#define TAG_FULL_NAME 0xa0
#define TAG_RELATIVE_NAME 0xa1
// GeneralSubtrees under NameConstraints' [0] and [1], and a
// GeneralSubtree's minimum [0] and maximum [1], each IMPLICIT (RFC 5280
// section 4.2.1.10).
#define TAG_PERMITTED 0xa0
#define TAG_EXCLUDED 0xa1
#define TAG_MINIMUM 0x80
#define TAG_MAXIMUM 0x81
// The lengths of an iPAddress: an IPv4 and an IPv6 address (RFC 5280
// section 4.2.1.6), and in a name constraint each with its mask (RFC 5280
// section 4.2.1.10).
#define IPV4_ADDRESS_LEN 4
#define IPV6_ADDRESS_LEN 16
#define IPV4_RANGE_LEN 8
#define IPV6_RANGE_LEN 32
// The most unused bits a BIT STRING's first byte counts (X.690 section
// 8.6.2.2).
#define BIT_STRING_UNUSED_MAX 7

// What is left of r, as a range. r is at its end after.
static void rest_of(rbuf *r, ch_x509_range *rest) {
    rest->len = rb_left(r);
    rest->bytes = rb_bytes(r, rest->len);
}

// AnotherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0]
// EXPLICIT ANY DEFINED BY type-id } (RFC 5280 section 4.2.1.6): content
// is the SEQUENCE's, under otherName's IMPLICIT [0].
static int other_name_ok(const ch_x509_range *content) {
    rbuf r;
    rbuf v;
    ch_x509_range type;
    ch_x509_range wrapped;
    rb_init(&r, content->bytes, content->len);
    if (!x509_extension_oid(&r, &type) || !x509_extension_open(&r, TAG_FIELD_0, &wrapped) ||
        !x509_extension_end(&r)) {
        return 0;
    }
    rb_init(&v, wrapped.bytes, wrapped.len);
    return x509_extension_any(&v, NULL) && x509_extension_end(&v);
}

int x509_extension_attributes(const ch_x509_range *content) {
    ch_x509_range rest = *content;
    ch_x509_attribute attribute;
    size_t count = 0;
    int got = 1;
    // Each attribute takes bytes off rest, so the loop ends within its
    // length.
    while (got == 1) {
        got = x509_attribute_next(&rest, &attribute);
        count += got == 1;
    }
    // RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
    // AttributeTypeAndValue (RFC 5280 section 4.1.2.4).
    return got == 0 && count != 0;
}

// A directoryName [4] Name: Name is a CHOICE, so the tag is explicit, and
// content is one Name (RFC 5280 section 4.2.1.6). An RDNSequence may hold
// no RelativeDistinguishedName. webpki_values.c holds a certificate's
// issuer and subject to the same rules (docs/decisions.md 265).
int x509_extension_name(const ch_x509_range *content) {
    ch_x509_range rest;
    ch_x509_range set;
    if (x509_sequence_open(content, &rest) != CH_OK) {
        return 0;
    }
    int got = 1;
    // Each name takes bytes off rest, so the loop ends within its length.
    while (got == 1) {
        got = x509_name_next(&rest, &set);
        if (got == 1 && !x509_extension_attributes(&set)) {
            return 0;
        }
    }
    return got == 0;
}

// Whether a tag byte is one of a DirectoryString's: TeletexString,
// PrintableString, UniversalString, UTF8String or BMPString (RFC 5280
// Appendix A.1).
static int directory_string_tag(uint8_t tag) {
    return tag == TAG_TELETEX_STRING || tag == CH_X509_STRING_PRINTABLE ||
           tag == CH_X509_STRING_UNIVERSAL || tag == CH_X509_STRING_UTF8 ||
           tag == CH_X509_STRING_BMP;
}

// One DirectoryString under the explicit tag tag.
static int directory_string_ok(rbuf *r, uint8_t tag) {
    rbuf s;
    ch_x509_range wrapped;
    uint8_t got = 0;
    if (!x509_extension_open(r, tag, &wrapped)) {
        return 0;
    }
    rb_init(&s, wrapped.bytes, wrapped.len);
    return x509_extension_any(&s, &got) && x509_extension_end(&s) && directory_string_tag(got);
}

// EDIPartyName ::= SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL,
// partyName [1] DirectoryString } (RFC 5280 section 4.2.1.6): content is
// the SEQUENCE's, under ediPartyName's IMPLICIT [5].
static int edi_party_name_ok(const ch_x509_range *content) {
    rbuf r;
    rb_init(&r, content->bytes, content->len);
    if (x509_extension_tag_follows(&r, TAG_FIELD_0) && !directory_string_ok(&r, TAG_FIELD_0)) {
        return 0;
    }
    return directory_string_ok(&r, TAG_FIELD_1) && x509_extension_end(&r);
}

static int ip_address_ok(size_t len, x509_ip_rule rule) {
    switch (rule) {
    case X509_IP_ADDRESS:
        // RFC 5280 section 4.2.1.6: "exactly four octets" for IPv4 and
        // "exactly sixteen octets" for IPv6.
        return len == IPV4_ADDRESS_LEN || len == IPV6_ADDRESS_LEN;
    case X509_IP_RANGE:
        // RFC 5280 section 4.2.1.10: "eight (8) octets" for IPv4 and "32
        // octets" for IPv6.
        return len == IPV4_RANGE_LEN || len == IPV6_RANGE_LEN;
    default:
        return 1;
    }
}

int x509_extension_general_name(const ch_x509_general_name *name, x509_ip_rule ip_rule) {
    switch (name->tag) {
    case CH_X509_GENERAL_NAME_OTHER:
        return other_name_ok(&name->value);
    case CH_X509_GENERAL_NAME_X400:
        return x509_extension_or_address(&name->value);
    case CH_X509_GENERAL_NAME_DIRECTORY:
        return x509_extension_name(&name->value);
    case CH_X509_GENERAL_NAME_EDI_PARTY:
        return edi_party_name_ok(&name->value);
    case CH_X509_GENERAL_NAME_IP:
        return ip_address_ok(name->value.len, ip_rule);
    default:
        // The three IA5Strings, whose characters the call does not read
        // (docs/decisions.md 264), and a registeredID, which
        // ch_x509_general_name_next held to its rule.
        return 1;
    }
}

int x509_extension_general_names(const ch_x509_range *content, x509_ip_rule ip_rule,
                                 size_t *directory_names) {
    ch_x509_range rest = *content;
    ch_x509_general_name name;
    size_t count = 0;
    size_t directories = 0;
    int got = 1;
    // Each name takes bytes off rest, so the loop ends within its length.
    while (got == 1) {
        got = x509_general_name_next(&rest, &name);
        if (got == 1 && !x509_extension_general_name(&name, ip_rule)) {
            return 0;
        }
        count += got == 1;
        directories += got == 1 && name.tag == CH_X509_GENERAL_NAME_DIRECTORY;
    }
    if (directory_names != NULL) {
        *directory_names = directories;
    }
    // GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName (RFC 5280
    // section 4.2.1.6).
    return got == 0 && count != 0;
}

// SubjectAltName ::= GeneralNames (RFC 5280 section 4.2.1.6), and
// IssuerAltName, which "MUST be encoded as in 4.2.1.6" (RFC 5280 section
// 4.2.1.7).
int x509_extension_alternative_names_ok(const ch_x509_range *value) {
    ch_x509_range content;
    return x509_sequence_open(value, &content) == CH_OK &&
           x509_extension_general_names(&content, X509_IP_ADDRESS, NULL);
}

// AccessDescription ::= SEQUENCE { accessMethod OBJECT IDENTIFIER,
// accessLocation GeneralName } (RFC 5280 section 4.2.2.1).
static int access_description_ok(rbuf *list) {
    rbuf r;
    ch_x509_range description;
    ch_x509_range method;
    ch_x509_range rest;
    ch_x509_general_name location;
    if (!x509_extension_open(list, TAG_SEQUENCE, &description)) {
        return 0;
    }
    rb_init(&r, description.bytes, description.len);
    if (!x509_extension_oid(&r, &method)) {
        return 0;
    }
    rest_of(&r, &rest);
    return x509_general_name_next(&rest, &location) == 1 && rest.len == 0 &&
           x509_extension_general_name(&location, X509_IP_ANY);
}

// AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF
// AccessDescription (RFC 5280 section 4.2.2.1), and
// SubjectInfoAccessSyntax, of the same form (RFC 5280 section 4.2.2.2).
int x509_extension_access_ok(const ch_x509_range *value) {
    rbuf list;
    ch_x509_range content;
    if (x509_sequence_open(value, &content) != CH_OK || content.len == 0) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each description takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!access_description_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

// GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0]
// BaseDistance DEFAULT 0, maximum [1] BaseDistance OPTIONAL },
// BaseDistance ::= INTEGER (0..MAX) (RFC 5280 section 4.2.1.10).
static int subtree_ok(rbuf *list) {
    rbuf r;
    ch_x509_range subtree;
    ch_x509_general_name base;
    uint8_t zero = 0;
    if (!x509_extension_open(list, TAG_SEQUENCE, &subtree) ||
        x509_general_name_next(&subtree, &base) != 1 ||
        !x509_extension_general_name(&base, X509_IP_RANGE)) {
        return 0;
    }
    rb_init(&r, subtree.bytes, subtree.len);
    // DER leaves out a value equal to its DEFAULT (X.690 section 11.5), so
    // a minimum present is not 0.
    if (x509_extension_tag_follows(&r, TAG_MINIMUM) &&
        (!x509_extension_unsigned(&r, TAG_MINIMUM, &zero) || zero)) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_MAXIMUM) &&
        !x509_extension_unsigned(&r, TAG_MAXIMUM, NULL)) {
        return 0;
    }
    return x509_extension_end(&r);
}

// GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree, under the
// IMPLICIT tag tag (RFC 5280 section 4.2.1.10).
static int subtrees_ok(rbuf *r, uint8_t tag) {
    rbuf list;
    ch_x509_range content;
    if (!x509_extension_open(r, tag, &content) || content.len == 0) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each subtree takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!subtree_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

// NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees
// OPTIONAL, excludedSubtrees [1] GeneralSubtrees OPTIONAL } (RFC 5280
// section 4.2.1.10).
int x509_extension_name_constraints_ok(const ch_x509_range *value) {
    rbuf r;
    ch_x509_range content;
    if (x509_sequence_open(value, &content) != CH_OK) {
        return 0;
    }
    rb_init(&r, content.bytes, content.len);
    if (x509_extension_tag_follows(&r, TAG_PERMITTED) && !subtrees_ok(&r, TAG_PERMITTED)) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_EXCLUDED) && !subtrees_ok(&r, TAG_EXCLUDED)) {
        return 0;
    }
    return x509_extension_end(&r);
}

// DistributionPointName ::= CHOICE { fullName [0] GeneralNames,
// nameRelativeToCRLIssuer [1] RelativeDistinguishedName } (RFC 5280
// section 4.2.1.13), the content of distributionPoint's explicit [0].
// *relative becomes 1 for nameRelativeToCRLIssuer.
static int point_name_ok(const ch_x509_range *wrapped, uint8_t *relative) {
    rbuf r;
    ch_x509_range content;
    rb_init(&r, wrapped->bytes, wrapped->len);
    *relative = !x509_extension_tag_follows(&r, TAG_FULL_NAME);
    if (*relative == 0) {
        return x509_extension_open(&r, TAG_FULL_NAME, &content) && x509_extension_end(&r) &&
               x509_extension_general_names(&content, X509_IP_ANY, NULL);
    }
    return x509_extension_open(&r, TAG_RELATIVE_NAME, &content) && x509_extension_end(&r) &&
           x509_extension_attributes(&content);
}

// ReasonFlags ::= BIT STRING, a named bit list (RFC 5280 section
// 4.2.1.13). RFC 5280 Appendix B: "When DER encoding a named bit list,
// trailing zeros MUST be omitted", so the last bit is 1, or the string
// holds no bit (X.690 section 11.2.2). x509_bit_string_ok holds the count
// of unused bits to 0 to 7 (X.690 section 8.6.2.2). The count is checked
// here too, before the shift, so the shift does not rest on another
// file's rule.
static int reasons_ok(rbuf *r) {
    ch_x509_range bits;
    if (!x509_extension_open(r, TAG_POINT_REASONS, &bits) || bits.len == 0 ||
        bits.bytes[0] > BIT_STRING_UNUSED_MAX || !x509_bit_string_ok(bits.bytes, bits.len)) {
        return 0;
    }
    return bits.len == 1 || ((bits.bytes[bits.len - 1] >> bits.bytes[0]) & 1U) == 1U;
}

// The cRLIssuer of a DistributionPoint, where present. *names becomes the
// count of its directoryNames.
static int point_issuer_ok(rbuf *r, int *present, size_t *names) {
    ch_x509_range content;
    *present = x509_extension_tag_follows(r, TAG_POINT_ISSUER);
    *names = 0;
    return !*present || (x509_extension_open(r, TAG_POINT_ISSUER, &content) &&
                         x509_extension_general_names(&content, X509_IP_ANY, names));
}

// DistributionPoint ::= SEQUENCE { distributionPoint [0]
// DistributionPointName OPTIONAL, reasons [1] ReasonFlags OPTIONAL,
// cRLIssuer [2] GeneralNames OPTIONAL } (RFC 5280 section 4.2.1.13).
static int distribution_point_ok(rbuf *list) {
    rbuf r;
    ch_x509_range point;
    ch_x509_range wrapped;
    uint8_t relative = 0;
    int named = 0;
    int issued = 0;
    size_t issuer_names = 0;
    if (!x509_extension_open(list, TAG_SEQUENCE, &point)) {
        return 0;
    }
    rb_init(&r, point.bytes, point.len);
    named = x509_extension_tag_follows(&r, TAG_POINT_NAME);
    if (named && (!x509_extension_open(&r, TAG_POINT_NAME, &wrapped) ||
                  !point_name_ok(&wrapped, &relative))) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_POINT_REASONS) && !reasons_ok(&r)) {
        return 0;
    }
    if (!point_issuer_ok(&r, &issued, &issuer_names) || !x509_extension_end(&r)) {
        return 0;
    }
    // RFC 5280 section 4.2.1.13: "either distributionPoint or cRLIssuer
    // MUST be present", and "The DistributionPointName MUST NOT use the
    // nameRelativeToCRLIssuer alternative when cRLIssuer contains more
    // than one distinguished name."
    return (named || issued) && !(relative && issuer_names > 1);
}

// CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
// (RFC 5280 section 4.2.1.13), and FreshestCRL, of the same form (RFC 5280
// section 4.2.1.15).
int x509_extension_distribution_points_ok(const ch_x509_range *value) {
    rbuf list;
    ch_x509_range content;
    if (x509_sequence_open(value, &content) != CH_OK || content.len == 0) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each point takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!distribution_point_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

#endif // CH_TRUST_WEBPKI
