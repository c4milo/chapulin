// webpki_match_common_name (docs/decisions.md 296): the one commonName
// of each string type the reader takes and of three it refuses, the
// match rules a dNSName has, a commonName among other attributes, two
// commonNames or none, and each Name shape the reader cannot frame.
//
// Included by test/webpki_name_test.c, whose CHECK it uses.
#ifndef CH_TEST_WEBPKI_NAME_COMMON_NAME_H
#define CH_TEST_WEBPKI_NAME_COMMON_NAME_H

#include <stdint.h>
#include <string.h>

#include "webpki.h"

#define NAME_CAP 400
#define TAG_UTF8 0x0c
#define TAG_PRINTABLE 0x13
#define TAG_IA5 0x16
#define TAG_TELETEX 0x14
#define TAG_UNIVERSAL 0x1c
#define TAG_BMP 0x1e

static const uint8_t oid_cn[] = {0x55, 0x04, 0x03};
static const uint8_t oid_o[] = {0x55, 0x04, 0x0a};

// One AttributeTypeAndValue: its type's OID content, and its value's tag
// and content. rdn names the RelativeDistinguishedName it joins: a new
// one starts where rdn changes.
typedef struct {
    int rdn;
    const uint8_t *oid;
    size_t oid_len;
    uint8_t tag;
    const char *value;
    size_t value_len;
} attribute;

// Writes tag, the DER length of len and content at out, and returns the
// bytes written. A length of 128 or more takes the two-byte long form.
static size_t put_tlv(uint8_t *out, uint8_t tag, const uint8_t *content, size_t len) {
    size_t n = 0;
    out[n++] = tag;
    if (len >= 0x80) {
        out[n++] = 0x81;
    }
    out[n++] = (uint8_t)len;
    memmove(out + n, content, len);
    return n + len;
}

// One AttributeTypeAndValue SEQUENCE at out.
static size_t put_attribute(uint8_t *out, const attribute *a) {
    uint8_t body[NAME_CAP] = {0};
    size_t n = put_tlv(body, 0x06, a->oid, a->oid_len);
    n += put_tlv(body + n, a->tag, (const uint8_t *)a->value, a->value_len);
    return put_tlv(out, 0x30, body, n);
}

// A Name of count attributes: a SET for each run of one rdn value, all
// inside one SEQUENCE.
static size_t build_name(uint8_t *out, const attribute *attributes, size_t count) {
    uint8_t rdns[NAME_CAP] = {0};
    size_t n = 0;
    size_t i = 0;
    while (i < count) {
        uint8_t set[NAME_CAP] = {0};
        size_t set_len = 0;
        int rdn = attributes[i].rdn;
        while (i < count && attributes[i].rdn == rdn) {
            set_len += put_attribute(set + set_len, &attributes[i]);
            i++;
        }
        n += put_tlv(rdns + n, 0x31, set, set_len);
    }
    return put_tlv(out, 0x30, rdns, n);
}

static int name_matches(const uint8_t *name, size_t name_len, const char *host) {
    return webpki_match_common_name(name, name_len, (const uint8_t *)host, strlen(host));
}

// A Name of one commonName with tag and value, against host.
static int common_name_matches(uint8_t tag, const char *value, const char *host) {
    uint8_t name[NAME_CAP] = {0};
    attribute cn = {0, oid_cn, sizeof oid_cn, tag, value, strlen(value)};
    size_t n = build_name(name, &cn, 1);
    return name_matches(name, n, host);
}

static void test_common_name_types(void) {
    CHECK(common_name_matches(TAG_PRINTABLE, "s3.example.test", "s3.example.test") == 1);
    CHECK(common_name_matches(TAG_IA5, "s3.example.test", "s3.example.test") == 1);
    CHECK(common_name_matches(TAG_UTF8, "s3.example.test", "s3.example.test") == 1);
    CHECK(common_name_matches(TAG_TELETEX, "s3.example.test", "s3.example.test") == 0);
    CHECK(common_name_matches(TAG_UNIVERSAL, "s3.example.test", "s3.example.test") == 0);
    CHECK(common_name_matches(TAG_BMP, "s3.example.test", "s3.example.test") == 0);
    CHECK(common_name_matches(0x04, "s3.example.test", "s3.example.test") == 0);
}

// The commonName is matched as one dNSName is.
static void test_common_name_match_rules(void) {
    CHECK(common_name_matches(TAG_UTF8, "S3.Example.TEST", "s3.example.test") == 1);
    CHECK(common_name_matches(TAG_UTF8, "s3.example.test", "S3.EXAMPLE.TEST") == 1);
    CHECK(common_name_matches(TAG_UTF8, "s4.example.test", "s3.example.test") == 0);
    CHECK(common_name_matches(TAG_UTF8, "s3.example.test.", "s3.example.test") == 0);
    CHECK(common_name_matches(TAG_UTF8, "", "s3.example.test") == 0);
    CHECK(common_name_matches(TAG_UTF8, "*.example.test", "s3.example.test") == 1);
    CHECK(common_name_matches(TAG_UTF8, "*.example.test", "a.b.example.test") == 0);
    CHECK(common_name_matches(TAG_UTF8, "*.test", "example.test") == 0);
    CHECK(common_name_matches(TAG_UTF8, "s3*.example.test", "s3x.example.test") == 0);
    // A byte outside ASCII equals no byte of the host.
    CHECK(common_name_matches(TAG_UTF8, "s\xc3\xa9.example.test", "se.example.test") == 0);
    // A NUL in the value, with the host before it.
    static const char nul[] = "s3.example.test\0.evil.test";
    uint8_t name[NAME_CAP] = {0};
    attribute cn = {0, oid_cn, sizeof oid_cn, TAG_UTF8, nul, sizeof nul - 1};
    size_t n = build_name(name, &cn, 1);
    CHECK(name_matches(name, n, "s3.example.test") == 0);
}

// The commonName among other attributes: before them, after them and in
// one RelativeDistinguishedName with one of them. Then two commonNames,
// none, and a commonName of a type the reader refuses beside one it
// takes.
static void test_common_name_count(void) {
    const char *host = "s3.example.test";
    uint8_t name[NAME_CAP] = {0};
    attribute cn_first[] = {
        {0, oid_cn, 3, TAG_UTF8, host,  15},
        {1, oid_o,  3, TAG_UTF8, "Org", 3 }
    };
    CHECK(name_matches(name, build_name(name, cn_first, 2), host) == 1);
    attribute cn_last[] = {
        {0, oid_o,  3, TAG_UTF8, "Org", 3 },
        {1, oid_cn, 3, TAG_UTF8, host,  15}
    };
    CHECK(name_matches(name, build_name(name, cn_last, 2), host) == 1);
    attribute one_rdn[] = {
        {0, oid_o,  3, TAG_UTF8, "Org", 3 },
        {0, oid_cn, 3, TAG_UTF8, host,  15}
    };
    CHECK(name_matches(name, build_name(name, one_rdn, 2), host) == 1);
    attribute two_rdns[] = {
        {0, oid_cn, 3, TAG_UTF8, host, 15},
        {1, oid_cn, 3, TAG_UTF8, host, 15}
    };
    CHECK(name_matches(name, build_name(name, two_rdns, 2), host) == 0);
    attribute two_in_one[] = {
        {0, oid_cn, 3, TAG_UTF8, host, 15},
        {0, oid_cn, 3, TAG_UTF8, host, 15}
    };
    CHECK(name_matches(name, build_name(name, two_in_one, 2), host) == 0);
    attribute teletex_too[] = {
        {0, oid_cn, 3, TAG_TELETEX, host, 15},
        {1, oid_cn, 3, TAG_UTF8,    host, 15}
    };
    CHECK(name_matches(name, build_name(name, teletex_too, 2), host) == 0);
    attribute org_only[] = {
        {0, oid_o, 3, TAG_UTF8, host, 15}
    };
    CHECK(name_matches(name, build_name(name, org_only, 1), host) == 0);
    // An OID that starts as id-at-commonName and goes on, and one that
    // stops short of it.
    static const uint8_t longer[] = {0x55, 0x04, 0x03, 0x01};
    attribute cn_longer[] = {
        {0, longer, 4, TAG_UTF8, host, 15}
    };
    CHECK(name_matches(name, build_name(name, cn_longer, 1), host) == 0);
    attribute cn_shorter[] = {
        {0, oid_cn, 2, TAG_UTF8, host, 15}
    };
    CHECK(name_matches(name, build_name(name, cn_shorter, 1), host) == 0);
    // A Name over 127 bytes, whose lengths take the long form.
    static const char wide[] = "an organization whose name is long enough to push this Name past "
                               "one hundred and twenty-seven bytes of content";
    attribute long_name[] = {
        {0, oid_o,  3, TAG_UTF8, wide, sizeof wide - 1},
        {1, oid_cn, 3, TAG_UTF8, host, 15             }
    };
    size_t n = build_name(name, long_name, 2);
    CHECK(name[1] == 0x81 && name_matches(name, n, host) == 1);
    CHECK(name_matches(name, 2, host) == 0);
    CHECK(name_matches((const uint8_t *)"\x30\x00", 2, host) == 0);
}

// Each Name this reader cannot frame matches nothing, even where it holds
// the host's one commonName.
static void test_common_name_malformed(void) {
    const char *host = "s3.example.test";
    uint8_t name[NAME_CAP] = {0};
    attribute cn = {0, oid_cn, 3, TAG_UTF8, host, 15};
    size_t n = build_name(name, &cn, 1);
    CHECK(name_matches(name, n, host) == 1);
    // A byte after the Name, and a Name cut short.
    name[n] = 0x00;
    CHECK(name_matches(name, n + 1, host) == 0);
    CHECK(name_matches(name, n - 1, host) == 0);
    // Another tag on the Name, the SET and the OID.
    uint8_t edit[NAME_CAP] = {0};
    const size_t tag_at[] = {0, 2, 4, 6};
    for (size_t i = 0; i < sizeof tag_at / sizeof tag_at[0]; i++) {
        memcpy(edit, name, n);
        edit[tag_at[i]] = (uint8_t)(edit[tag_at[i]] ^ 0x01);
        CHECK(name_matches(edit, n, host) == 0);
    }
    // An empty SET after the commonName's.
    memcpy(edit, name, n);
    edit[1] = (uint8_t)(edit[1] + 2);
    edit[n] = 0x31;
    edit[n + 1] = 0x00;
    CHECK(name_matches(edit, n + 2, host) == 0);
    // A byte after the value inside the attribute, which the SET and the
    // Name count.
    attribute grown = {0, oid_cn, 3, TAG_UTF8, host, 15};
    n = build_name(edit, &grown, 1);
    edit[1]++;
    edit[3]++;
    edit[5]++;
    edit[n] = 0x00;
    CHECK(name_matches(edit, n + 1, host) == 0);
    // A value length in the long form where the short form fits.
    static const uint8_t long_form[] = {0x30, 0x1b, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04,
                                        0x03, 0x0c, 0x81, 0x0f, 's',  '3',  '.',  'e',  'x',  'a',
                                        'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    CHECK(name_matches(long_form, sizeof long_form, host) == 0);
}

static void test_common_name(void) {
    test_common_name_types();
    test_common_name_match_rules();
    test_common_name_count();
    test_common_name_malformed();
}

#undef NAME_CAP
#undef TAG_UTF8
#undef TAG_PRINTABLE
#undef TAG_IA5
#undef TAG_TELETEX
#undef TAG_UNIVERSAL
#undef TAG_BMP

#endif
