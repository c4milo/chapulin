// The checks of ch_x509_extension_value_check (docs/decisions.md 264)
// for the two extensions of policies: certificatePolicies, with its
// qualifiers, and policyMappings. Contract in x509_extension_check.h. A
// certificate file (INV-5), as x509_extension_check.c is. Outside a
// TRUST=webpki build it holds nothing.
#include "x509_fields.h"

#ifdef CH_TRUST_WEBPKI

#include "x509_extension_check.h"
#include "x509_fields_read.h"

#define TAG_INTEGER 0x02
#define TAG_SEQUENCE 0x30
// The string types of a DisplayText (RFC 5280 section 4.2.1.4).
#define TAG_VISIBLE_STRING 0x1a

// anyPolicy, 2.5.29.32.0, and the two qualifiers that RFC 5280 section
// 4.2.1.4 identifies: id-qt-cps, 1.3.6.1.5.5.7.2.1, and id-qt-unotice,
// 1.3.6.1.5.5.7.2.2. Each is an identifier's content.
static const uint8_t id_any_policy[] = {0x55, 0x1d, 0x20, 0x00};
static const uint8_t id_qualifier_cps[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01};
static const uint8_t id_qualifier_notice[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02};

static int is_any_policy(const ch_x509_range *id) {
    return x509_extension_bytes_are(id->bytes, id->len, id_any_policy, sizeof id_any_policy);
}

// DisplayText ::= CHOICE { ia5String IA5String, visibleString
// VisibleString, bmpString BMPString, utf8String UTF8String } (RFC 5280
// section 4.2.1.4). The call reads no character and measures no length
// (docs/decisions.md 264).
static int display_text_ok(rbuf *r) {
    uint8_t tag = 0;
    return x509_extension_any(r, &tag) && (tag == CH_X509_STRING_IA5 || tag == TAG_VISIBLE_STRING ||
                                           tag == CH_X509_STRING_BMP || tag == CH_X509_STRING_UTF8);
}

// NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers
// SEQUENCE OF INTEGER } (RFC 5280 section 4.2.1.4).
static int notice_reference_ok(rbuf *r) {
    rbuf n;
    rbuf numbers;
    ch_x509_range content;
    ch_x509_range list;
    if (!x509_extension_open(r, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&n, content.bytes, content.len);
    if (!display_text_ok(&n) || !x509_extension_open(&n, TAG_SEQUENCE, &list) ||
        !x509_extension_end(&n)) {
        return 0;
    }
    rb_init(&numbers, list.bytes, list.len);
    // Each number takes two bytes or more off numbers.
    while (rb_left(&numbers) > 0) {
        uint8_t tag = 0;
        if (!x509_extension_any(&numbers, &tag) || tag != TAG_INTEGER) {
            return 0;
        }
    }
    return x509_extension_end(&numbers);
}

// UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL,
// explicitText DisplayText OPTIONAL } (RFC 5280 section 4.2.1.4).
static int user_notice_ok(rbuf *r) {
    rbuf u;
    ch_x509_range content;
    if (!x509_extension_open(r, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&u, content.bytes, content.len);
    if (x509_extension_tag_follows(&u, TAG_SEQUENCE) && !notice_reference_ok(&u)) {
        return 0;
    }
    return x509_extension_end(&u) || (display_text_ok(&u) && x509_extension_end(&u));
}

// PolicyQualifierInfo ::= SEQUENCE { policyQualifierId
// PolicyQualifierId, qualifier ANY DEFINED BY policyQualifierId } (RFC
// 5280 section 4.2.1.4). A CPSuri is an IA5String. A qualifier of another
// identifier is ANY, which x509_value_ok holds to X.690.
static int qualifier_ok(rbuf *list, int any_policy) {
    rbuf q;
    ch_x509_range content;
    ch_x509_range id;
    uint8_t tag = 0;
    int read = 0;
    if (!x509_extension_open(list, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&q, content.bytes, content.len);
    if (!x509_extension_oid(&q, &id)) {
        return 0;
    }
    if (x509_extension_bytes_are(id.bytes, id.len, id_qualifier_cps, sizeof id_qualifier_cps)) {
        read = x509_extension_any(&q, &tag) && tag == CH_X509_STRING_IA5;
    } else if (x509_extension_bytes_are(id.bytes, id.len, id_qualifier_notice,
                                        sizeof id_qualifier_notice)) {
        read = user_notice_ok(&q);
    } else {
        // RFC 5280 section 4.2.1.4: "When qualifiers are used with the
        // special policy anyPolicy, they MUST be limited to the qualifiers
        // identified in this section."
        read = !any_policy && x509_extension_any(&q, NULL);
    }
    return read && x509_extension_end(&q);
}

// PolicyInformation ::= SEQUENCE { policyIdentifier CertPolicyId,
// policyQualifiers SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL
// } (RFC 5280 section 4.2.1.4). *id becomes the policy's identifier.
static int policy_ok(rbuf *list, ch_x509_range *id) {
    rbuf p;
    rbuf qualifiers;
    ch_x509_range content;
    ch_x509_range qualifier_list;
    if (!x509_extension_open(list, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&p, content.bytes, content.len);
    if (!x509_extension_oid(&p, id)) {
        return 0;
    }
    if (x509_extension_end(&p)) {
        return 1;
    }
    if (!x509_extension_open(&p, TAG_SEQUENCE, &qualifier_list) || !x509_extension_end(&p) ||
        qualifier_list.len == 0) {
        return 0;
    }
    rb_init(&qualifiers, qualifier_list.bytes, qualifier_list.len);
    // Each qualifier takes two bytes or more off qualifiers.
    while (rb_left(&qualifiers) > 0) {
        if (!qualifier_ok(&qualifiers, is_any_policy(id))) {
            return 0;
        }
    }
    return x509_extension_end(&qualifiers);
}

// Whether one of the first count policies of the list content, each of
// which policy_ok took, has the identifier id.
static int policy_seen(const ch_x509_range *content, size_t count, const ch_x509_range *id) {
    rbuf list;
    ch_x509_range earlier;
    rb_init(&list, content->bytes, content->len);
    for (size_t i = 0; i < count; i++) {
        if (!policy_ok(&list, &earlier)) {
            return 0;
        }
        if (x509_extension_bytes_are(earlier.bytes, earlier.len, id->bytes, id->len)) {
            return 1;
        }
    }
    return 0;
}

// CertificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation
// (RFC 5280 section 4.2.1.4).
int x509_extension_policies_ok(const ch_x509_range *value) {
    rbuf list;
    ch_x509_range content;
    ch_x509_range id;
    size_t count = 0;
    if (x509_sequence_open(value, &content) != CH_OK || content.len == 0) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each policy takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        // RFC 5280 section 4.2.1.4: "A certificate policy OID MUST NOT
        // appear more than once in a certificate policies extension."
        if (!policy_ok(&list, &id) || policy_seen(&content, count, &id)) {
            return 0;
        }
        count++;
    }
    return x509_extension_end(&list);
}

// One SEQUENCE { issuerDomainPolicy CertPolicyId, subjectDomainPolicy
// CertPolicyId } of PolicyMappings (RFC 5280 section 4.2.1.5).
static int mapping_ok(rbuf *list) {
    rbuf m;
    ch_x509_range content;
    ch_x509_range issuer_policy;
    ch_x509_range subject_policy;
    if (!x509_extension_open(list, TAG_SEQUENCE, &content)) {
        return 0;
    }
    rb_init(&m, content.bytes, content.len);
    if (!x509_extension_oid(&m, &issuer_policy) || !x509_extension_oid(&m, &subject_policy) ||
        !x509_extension_end(&m)) {
        return 0;
    }
    // RFC 5280 section 4.2.1.5: "Policies MUST NOT be mapped either to or
    // from the special value anyPolicy".
    return !is_any_policy(&issuer_policy) && !is_any_policy(&subject_policy);
}

// PolicyMappings ::= SEQUENCE SIZE (1..MAX) OF SEQUENCE { ... } (RFC 5280
// section 4.2.1.5).
int x509_extension_policy_mappings_ok(const ch_x509_range *value) {
    rbuf list;
    ch_x509_range content;
    if (x509_sequence_open(value, &content) != CH_OK || content.len == 0) {
        return 0;
    }
    rb_init(&list, content.bytes, content.len);
    // Each mapping takes two bytes or more off list.
    while (rb_left(&list) > 0) {
        if (!mapping_ok(&list)) {
            return 0;
        }
    }
    return x509_extension_end(&list);
}

#endif // CH_TRUST_WEBPKI
