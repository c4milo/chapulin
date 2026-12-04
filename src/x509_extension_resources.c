// The checks of ch_x509_extension_value_check (docs/decisions.md 264)
// for RFC 3779's two extensions, of IP addresses and of autonomous
// system identifiers, and RFC 3820's proxyCertInfo. Each value is held to
// its RFC's notation alone. RFC 3779's rules of order and overlap need
// the addresses' arithmetic, and the call does not judge them. Contract in
// x509_extension_check.h. A certificate file (INV-5), as
// x509_extension_check.c is. Outside a TRUST=webpki build it holds
// nothing.
#include "x509_fields.h"

#ifdef CH_TRUST_WEBPKI

#include "x509_extension_check.h"
#include "x509_fields_content.h"
#include "x509_fields_read.h"

#define TAG_INTEGER 0x02
#define TAG_BIT_STRING 0x03
#define TAG_OCTET_STRING 0x04
#define TAG_NULL 0x05
#define TAG_SEQUENCE 0x30
// ASIdentifiers' two fields, each an ASIdentifierChoice under an explicit
// tag: the module tags EXPLICIT (RFC 3779 Appendix A).
#define TAG_AS_NUMBERS 0xa0
#define TAG_ROUTING_DOMAINS 0xa1
// addressFamily ::= OCTET STRING (SIZE (2..3)): an AFI, and a SAFI or
// none (RFC 3779 section 2.2.3).
#define ADDRESS_FAMILY_LEN_MIN 2
#define ADDRESS_FAMILY_LEN_MAX 3

// IPAddress ::= BIT STRING (RFC 3779 section 2.2.3).
static int address_ok(rbuf *r) {
    ch_x509_range bits;
    return x509_extension_open(r, TAG_BIT_STRING, &bits) &&
           x509_bit_string_ok(bits.bytes, bits.len);
}

// IPAddressOrRange ::= CHOICE { addressPrefix IPAddress, addressRange
// IPAddressRange }, IPAddressRange ::= SEQUENCE { min IPAddress, max
// IPAddress } (RFC 3779 section 2.2.3).
static int address_or_range_ok(rbuf *r) {
    rbuf g;
    ch_x509_range range;
    if (x509_extension_tag_follows(r, TAG_BIT_STRING)) {
        return address_ok(r);
    }
    if (!x509_extension_open(r, TAG_SEQUENCE, &range)) {
        return 0;
    }
    rb_init(&g, range.bytes, range.len);
    return address_ok(&g) && address_ok(&g) && x509_extension_end(&g);
}

// IPAddressChoice ::= CHOICE { inherit NULL, addressesOrRanges SEQUENCE OF
// IPAddressOrRange } (RFC 3779 section 2.2.3).
static int address_choice_ok(rbuf *r) {
    rbuf list;
    ch_x509_range content;
    if (x509_extension_tag_follows(r, TAG_NULL)) {
        return x509_extension_any(r, NULL);
    }
    if (!x509_extension_open(r, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each address or range takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!address_or_range_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

// IPAddressFamily ::= SEQUENCE { addressFamily OCTET STRING (SIZE
// (2..3)), ipAddressChoice IPAddressChoice } (RFC 3779 section 2.2.3).
static int address_family_ok(rbuf *list) {
    rbuf f;
    ch_x509_range content;
    ch_x509_range family;
    if (!x509_extension_open(list, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&f, content.bytes, content.len);
    return x509_extension_open(&f, TAG_OCTET_STRING, &family) &&
           family.len >= ADDRESS_FAMILY_LEN_MIN && family.len <= ADDRESS_FAMILY_LEN_MAX &&
           address_choice_ok(&f) && x509_extension_end(&f);
}

// IPAddrBlocks ::= SEQUENCE OF IPAddressFamily (RFC 3779 section 2.2.3).
int x509_extension_address_blocks_ok(const ch_x509_range *value) {
    rbuf list;
    ch_x509_range content;
    if (x509_sequence_open(value, &content) != CH_OK) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each family takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!address_family_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

// ASId ::= INTEGER (RFC 3779 section 3.2.3), which x509_value_ok holds to
// its shortest form.
static int as_id_ok(rbuf *r) {
    return x509_extension_tag_follows(r, TAG_INTEGER) && x509_extension_any(r, NULL);
}

// ASIdOrRange ::= CHOICE { id ASId, range ASRange }, ASRange ::= SEQUENCE
// { min ASId, max ASId } (RFC 3779 section 3.2.3).
static int as_id_or_range_ok(rbuf *r) {
    rbuf g;
    ch_x509_range range;
    if (x509_extension_tag_follows(r, TAG_INTEGER)) {
        return as_id_ok(r);
    }
    if (!x509_extension_open(r, TAG_SEQUENCE, &range)) {
        return 0;
    }
    rb_init(&g, range.bytes, range.len);
    return as_id_ok(&g) && as_id_ok(&g) && x509_extension_end(&g);
}

// ASIdentifierChoice ::= CHOICE { inherit NULL, asIdsOrRanges SEQUENCE OF
// ASIdOrRange } (RFC 3779 section 3.2.3), under the explicit tag tag.
static int as_choice_ok(rbuf *r, uint8_t tag) {
    rbuf c;
    rbuf list;
    ch_x509_range wrapped;
    ch_x509_range content;
    if (!x509_extension_open(r, tag, &wrapped)) {
        return 0;
    }
    rb_init(&c, wrapped.bytes, wrapped.len);
    if (x509_extension_tag_follows(&c, TAG_NULL)) {
        return x509_extension_any(&c, NULL) && x509_extension_end(&c);
    }
    if (!x509_extension_open(&c, TAG_SEQUENCE, &content) || !x509_extension_end(&c)) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each identifier or range takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!as_id_or_range_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

// ASIdentifiers ::= SEQUENCE { asnum [0] ASIdentifierChoice OPTIONAL, rdi
// [1] ASIdentifierChoice OPTIONAL } (RFC 3779 section 3.2.3).
int x509_extension_as_identifiers_ok(const ch_x509_range *value) {
    rbuf r;
    ch_x509_range content;
    if (x509_sequence_open(value, &content) != CH_OK) {
        return 0;
    }
    rb_init(&r, content.bytes, content.len);
    if (x509_extension_tag_follows(&r, TAG_AS_NUMBERS) && !as_choice_ok(&r, TAG_AS_NUMBERS)) {
        return 0;
    }
    if (x509_extension_tag_follows(&r, TAG_ROUTING_DOMAINS) &&
        !as_choice_ok(&r, TAG_ROUTING_DOMAINS)) {
        return 0;
    }
    return x509_extension_end(&r);
}

// ProxyCertInfo ::= SEQUENCE { pCPathLenConstraint INTEGER (0..MAX)
// OPTIONAL, proxyPolicy ProxyPolicy }, ProxyPolicy ::= SEQUENCE {
// policyLanguage OBJECT IDENTIFIER, policy OCTET STRING OPTIONAL } (RFC
// 3820 section 3.8). Appendix A writes pCPathLenConstraint as an INTEGER
// with no range, and the call takes section 3.8's (docs/decisions.md 264).
int x509_extension_proxy_ok(const ch_x509_range *value) {
    rbuf r;
    rbuf p;
    ch_x509_range content;
    ch_x509_range policy;
    ch_x509_range language;
    ch_x509_range text;
    if (x509_sequence_open(value, &content) != CH_OK) {
        return 0;
    }
    rb_init(&r, content.bytes, content.len);
    if (x509_extension_tag_follows(&r, TAG_INTEGER) &&
        !x509_extension_unsigned(&r, TAG_INTEGER, NULL)) {
        return 0;
    }
    if (!x509_extension_open(&r, TAG_SEQUENCE, &policy) || !x509_extension_end(&r)) {
        return 0;
    }
    rb_init(&p, policy.bytes, policy.len);
    if (!x509_extension_oid(&p, &language)) {
        return 0;
    }
    return x509_extension_end(&p) ||
           (x509_extension_open(&p, TAG_OCTET_STRING, &text) && x509_extension_end(&p));
}

#endif // CH_TRUST_WEBPKI
