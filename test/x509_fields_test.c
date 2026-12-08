// x509_fields.h's calls (docs/decisions.md 259) against certificates
// OpenSSL minted, whose fields the Python package `cryptography` read
// (test/gen_x509_fields_vectors.py), and at each refusal x509_fields.h
// states. test/x509_fields_shapes.h builds the certificates that no tool
// mints: the least ones, and one field wrong at a time. The binary
// builds as a host object with CH_X509_FIELDS.
#include <stdio.h>
#include <stdlib.h>
#include <stdnoreturn.h>
#include <string.h>

#include "cfg.h" // CH_SRV_P521, in a host server build
#include "ch_assert.h"
#include "x509_fields.h"
#include "x509_fields_vectors.h"

noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "ASSERT %s:%d: %s\n", file, line, cond);
    abort();
}

static int failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            printf("FAIL x509_fields: %s:%d: %s\n", __FILE__, __LINE__, #cond);                    \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

// Whether a range the calls gave holds the bytes a vector expects.
static int same(const ch_x509_range *got, const fields_bytes *want) {
    return got->len == want->len &&
           (want->len == 0 || memcmp(got->bytes, want->bytes, want->len) == 0);
}

// Whether a range lies inside a certificate's bytes. A field that is
// absent has no bytes and may have no pointer.
static int inside(const ch_x509_range *range, const fields_bytes *der) {
    if (range->len == 0 && range->bytes == NULL) {
        return 1;
    }
    return range->bytes >= der->bytes && range->bytes + range->len <= der->bytes + der->len;
}

static void check_ranges_inside(const ch_x509_fields *f, const fields_bytes *der) {
    const ch_x509_range *ranges[] = {
        &f->tbs,
        &f->serial,
        &f->issuer,
        &f->subject,
        &f->not_before,
        &f->not_after,
        &f->public_key_info,
        &f->extensions,
        &f->signature_algorithm,
        &f->signature_parameters,
        &f->signature,
    };
    for (size_t i = 0; i < COUNT(ranges); i++) {
        CHECK(inside(ranges[i], der));
    }
}

// A Name's attributes, in order, with the index of each one's
// RelativeDistinguishedName.
static void check_name(const ch_x509_range *name, const fields_attribute *want, size_t want_count) {
    ch_x509_range names;
    ch_x509_range attributes;
    ch_x509_attribute attribute;
    size_t seen = 0;
    size_t rdn = 0;
    int got = 0;
    CHECK(ch_x509_sequence_open(name, &names) == CH_OK);
    while ((got = ch_x509_name_next(&names, &attributes)) == 1) {
        int inner = 0;
        while ((inner = ch_x509_attribute_next(&attributes, &attribute)) == 1) {
            CHECK(seen < want_count);
            if (seen < want_count) {
                CHECK(want[seen].rdn == rdn && attribute.value_tag == want[seen].tag);
                CHECK(same(&attribute.type, &want[seen].type));
                CHECK(same(&attribute.value, &want[seen].value));
            }
            seen++;
        }
        CHECK(inner == 0);
        rdn++;
    }
    CHECK(got == 0 && seen == want_count);
}

// subjectAltName's identifier: 2.5.29.17 (RFC 5280 section 4.2.1.6).
static const uint8_t subject_alt_name[] = {0x55, 0x1d, 0x11};

static void check_general_names(const ch_x509_range *value, const fields_vector *v) {
    ch_x509_range names;
    ch_x509_general_name name;
    size_t seen = 0;
    int got = 0;
    CHECK(ch_x509_sequence_open(value, &names) == CH_OK);
    while ((got = ch_x509_general_name_next(&names, &name)) == 1) {
        CHECK(seen < v->name_count);
        if (seen < v->name_count) {
            CHECK(name.tag == v->names[seen].tag && same(&name.value, &v->names[seen].value));
        }
        seen++;
    }
    CHECK(got == 0 && seen == v->name_count);
}

static void check_extensions(const ch_x509_fields *f, const fields_vector *v) {
    ch_x509_range rest = f->extensions;
    ch_x509_extension extension;
    size_t seen = 0;
    int names_seen = 0;
    int got = 0;
    while ((got = ch_x509_extension_next(&rest, &extension)) == 1) {
        CHECK(seen < v->extension_count);
        if (seen < v->extension_count) {
            const fields_extension *want = &v->extensions[seen];
            CHECK(extension.critical == want->critical && same(&extension.id, &want->id));
            CHECK(same(&extension.value, &want->value));
        }
        CHECK(ch_x509_extension_value_check(&extension) == CH_OK);
        if (extension.id.len == sizeof subject_alt_name &&
            memcmp(extension.id.bytes, subject_alt_name, sizeof subject_alt_name) == 0) {
            check_general_names(&extension.value, v);
            names_seen = 1;
        }
        seen++;
    }
    CHECK(got == 0 && seen == v->extension_count);
    CHECK(names_seen == (v->name_count != 0));
}

static void check_vector(const fields_vector *v) {
    ch_x509_fields f;
    int rc = ch_x509_fields_read(v->der.bytes, v->der.len, &f);
    CHECK(rc == CH_OK);
    if (rc != CH_OK) {
        printf("FAIL x509_fields: the %s certificate is refused\n", v->name);
        return;
    }
    CHECK(f.version == v->version);
    CHECK(same(&f.serial, &v->serial) && same(&f.tbs, &v->tbs));
    CHECK(same(&f.issuer, &v->issuer) && same(&f.subject, &v->subject));
    CHECK(same(&f.not_before, &v->not_before) && same(&f.not_after, &v->not_after));
    CHECK(same(&f.public_key_info, &v->public_key_info) && same(&f.signature, &v->signature));
    CHECK(same(&f.signature_algorithm, &v->signature_algorithm));
    CHECK(same(&f.signature_parameters, &v->signature_parameters));
    check_ranges_inside(&f, &v->der);
    check_name(&f.subject, v->subject_attributes, v->subject_attribute_count);
    check_name(&f.issuer, v->issuer_attributes, v->issuer_attribute_count);
    check_extensions(&f, v);
}

// A certificate cut short at any byte, and one with a byte after it, is
// refused, and a refusal leaves the caller's fields as they were.
static void check_cut(const fields_vector *v) {
    static uint8_t longer[4096];
    ch_x509_fields f;
    memset(&f, 0, sizeof f);
    f.version = 9;
    for (size_t n = 0; n < v->der.len; n++) {
        CHECK(ch_x509_fields_read(v->der.bytes, n, &f) == CH_EPROTO);
    }
    CHECK(v->der.len < sizeof longer);
    memcpy(longer, v->der.bytes, v->der.len);
    longer[v->der.len] = 0;
    CHECK(ch_x509_fields_read(longer, v->der.len + 1, &f) == CH_EPROTO);
    CHECK(f.version == 9 && f.tbs.bytes == NULL && f.signature.bytes == NULL);
}

static void vectors_hold(void) {
    for (size_t i = 0; i < COUNT(fields_vectors); i++) {
        check_vector(&fields_vectors[i]);
        check_cut(&fields_vectors[i]);
    }
}

#include "x509_fields_arcs.h"
#include "x509_fields_characters.h"
#include "x509_fields_extension_names.h"
#include "x509_fields_extension_values.h"
#include "x509_fields_integers.h"
#include "x509_fields_keys.h"
#include "x509_fields_public_keys.h"
#include "x509_fields_shapes.h"
#include "x509_fields_times.h"
#include "x509_fields_values.h"
#include "x509_fields_webpki_values.h"

int main(void) {
    // The list readers come first. Every later check runs the library's
    // loops over them, and each loop ends because each item takes bytes off
    // its list. A reader that leaves its list as it was holds such a loop
    // for good, so a failure here ends the run before one starts
    // (test/violations/inv85-x509-fields-values-object-list-not-moved).
    lists_hold();
    values_hold();
    if (failures != 0) {
        return 1;
    }
    vectors_hold();
    shapes_hold();
    contents_hold();
    integers_hold();
    characters_hold();
    keys_hold();
    public_keys_hold();
    extension_names_hold();
    extension_values_hold();
    webpki_values_hold();
    times_hold();
    arcs_hold();
    if (failures != 0) {
        return 1;
    }
    printf("x509_fields: %zu certificates read as a second reader read them, their keys and "
           "key identifiers too, each cut at every byte, the least certificates, every INTEGER "
           "of one byte and of two, every character of Unicode, every KeyUsage of up to two "
           "bytes of bits, %zu extensions' values held to their RFCs' notation, keys held to "
           "their algorithms' RFCs with secp521r1 %s, each RSA key's modulus and exponent read, "
           "every day of 113 years read as a Time, every identifier of up to two bytes read as "
           "arcs, and every refusal x509_fields.h states\n",
           COUNT(fields_vectors), COUNT(extension_name_cases) + COUNT(extension_value_cases),
           PUBLIC_KEYS_P521);
    return 0;
}
