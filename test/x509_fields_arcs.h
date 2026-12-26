// ch_x509_object_arcs_read (docs/decisions.md 281): identifiers whose
// arcs their standards print, every content of one and two bytes against
// a reading of this file's own, arcs at each edge of a subidentifier's
// bytes and of 64 bits written by an encoder of this file's own, the
// identifiers of the minted certificates, and the refusals x509_fields.h
// states. A refusal writes nothing. Included by test/x509_fields_test.c
// after its helpers.
#ifndef CH_TEST_X509_FIELDS_ARCS_H
#define CH_TEST_X509_FIELDS_ARCS_H

#define ARCS_MAX 16
#define ARCS_CONTENT_MAX 40
#define ARCS_SENTINEL UINT64_C(0xa5a5a5a5a5a5a5a5)
#define ARCS_COUNT_SENTINEL ((size_t)0xa5a5)

static void arcs_fill(uint64_t *arcs, size_t *count) {
    for (size_t i = 0; i < ARCS_MAX; i++) {
        arcs[i] = ARCS_SENTINEL;
    }
    *count = ARCS_COUNT_SENTINEL;
}

// Whether arcs[from] to arcs[ARCS_MAX - 1] hold the sentinel.
static int arcs_untouched_from(const uint64_t *arcs, size_t from) {
    for (size_t i = from; i < ARCS_MAX; i++) {
        if (arcs[i] != ARCS_SENTINEL) {
            return 0;
        }
    }
    return 1;
}

static int arcs_untouched(const uint64_t *arcs, size_t count) {
    return count == ARCS_COUNT_SENTINEL && arcs_untouched_from(arcs, 0);
}

static int arcs_read(const uint8_t *content, size_t len, size_t arc_max, uint64_t *arcs,
                     size_t *count) {
    ch_x509_range oid = {content, len};
    arcs_fill(arcs, count);
    return ch_x509_object_arcs_read(&oid, arcs, arc_max, count);
}

// Whether the call reads content to the want_count arcs at want, and
// writes no arc past them.
static int arcs_are(const uint8_t *content, size_t len, const uint64_t *want, size_t want_count) {
    uint64_t arcs[ARCS_MAX];
    size_t count = 0;
    if (arcs_read(content, len, len + 1, arcs, &count) != CH_OK || count != want_count) {
        return 0;
    }
    for (size_t i = 0; i < want_count; i++) {
        if (arcs[i] != want[i]) {
            return 0;
        }
    }
    return arcs_untouched_from(arcs, want_count);
}

// This file's encoder: value in base 128 at out, most significant digit
// first, in its fewest bytes. Returns the count of bytes.
static size_t arcs_put_subidentifier(uint8_t *out, uint64_t value) {
    uint8_t digits[10];
    size_t n = 0;
    do {
        digits[n++] = (uint8_t)(value & 0x7f);
        value >>= 7;
    } while (value != 0);
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)(digits[n - 1 - i] | (i + 1 < n ? 0x80 : 0));
    }
    return n;
}

// The content of the identifier of count arcs at arcs, count 2 or more.
static size_t arcs_encode(uint8_t *out, const uint64_t *arcs, size_t count) {
    size_t len = arcs_put_subidentifier(out, arcs[0] * 40 + arcs[1]);
    for (size_t i = 2; i < count; i++) {
        len += arcs_put_subidentifier(out + len, arcs[i]);
    }
    return len;
}

// Identifiers whose arcs their standards print: X.690 section 8.19.5's
// example, RFC 4055's sha256WithRSAEncryption, RFC 5280's
// subjectAltName, RFC 4519's domainComponent, RFC 8410's id-Ed25519 and
// RFC 5480's secp384r1.
static void arcs_published(void) {
    static const uint8_t example[] = {0x88, 0x37, 0x03};
    static const uint64_t example_arcs[] = {2, 999, 3};
    static const uint8_t sha256_rsa[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b};
    static const uint64_t sha256_rsa_arcs[] = {1, 2, 840, 113549, 1, 1, 11};
    static const uint8_t alt_name[] = {0x55, 0x1d, 0x11};
    static const uint64_t alt_name_arcs[] = {2, 5, 29, 17};
    static const uint8_t dc[] = {0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19};
    static const uint64_t dc_arcs[] = {0, 9, 2342, 19200300, 100, 1, 25};
    static const uint8_t ed25519[] = {0x2b, 0x65, 0x70};
    static const uint64_t ed25519_arcs[] = {1, 3, 101, 112};
    static const uint8_t secp384r1[] = {0x2b, 0x81, 0x04, 0x00, 0x22};
    static const uint64_t secp384r1_arcs[] = {1, 3, 132, 0, 34};
    CHECK(arcs_are(example, sizeof example, example_arcs, COUNT(example_arcs)));
    CHECK(arcs_are(sha256_rsa, sizeof sha256_rsa, sha256_rsa_arcs, COUNT(sha256_rsa_arcs)));
    CHECK(arcs_are(alt_name, sizeof alt_name, alt_name_arcs, COUNT(alt_name_arcs)));
    CHECK(arcs_are(dc, sizeof dc, dc_arcs, COUNT(dc_arcs)));
    CHECK(arcs_are(ed25519, sizeof ed25519, ed25519_arcs, COUNT(ed25519_arcs)));
    CHECK(arcs_are(secp384r1, sizeof secp384r1, secp384r1_arcs, COUNT(secp384r1_arcs)));
}

// This file's reading of one subidentifier of up to two bytes: the
// division by 40 that X.690 section 8.19.4 writes, with 2 as the most.
static void arcs_split(uint64_t first, uint64_t *x, uint64_t *y) {
    *x = first / 40 > 2 ? 2 : first / 40;
    *y = first - *x * 40;
}

// Every content of one byte and of two bytes, against this file's
// reading: the call takes exactly those whose subidentifiers end at the
// last byte and start with no byte of 0x80.
static void arcs_short_contents(void) {
    for (unsigned b0 = 0; b0 <= UINT8_MAX; b0++) {
        uint8_t one[1] = {(uint8_t)b0};
        uint64_t x = 0;
        uint64_t y = 0;
        arcs_split(b0, &x, &y);
        uint64_t want[3] = {x, y, 0};
        if (b0 < 0x80) {
            CHECK(arcs_are(one, 1, want, 2));
        } else {
            uint64_t arcs[ARCS_MAX];
            size_t count = 0;
            CHECK(arcs_read(one, 1, 2, arcs, &count) == CH_EPROTO && arcs_untouched(arcs, count));
        }
        for (unsigned b1 = 0; b1 <= UINT8_MAX; b1++) {
            uint8_t two[2] = {(uint8_t)b0, (uint8_t)b1};
            uint64_t arcs[ARCS_MAX];
            size_t count = 0;
            int rc = arcs_read(two, 2, 3, arcs, &count);
            if (b1 >= 0x80 || b0 == 0x80) {
                CHECK(rc == CH_EPROTO && arcs_untouched(arcs, count));
            } else if (b0 > 0x80) {
                arcs_split(((uint64_t)(b0 & 0x7f) << 7) | b1, &x, &y);
                want[0] = x;
                want[1] = y;
                CHECK(arcs_are(two, 2, want, 2));
            } else {
                want[2] = b1;
                CHECK(arcs_are(two, 2, want, 3));
            }
        }
    }
}

// Arcs at each edge of a subidentifier's bytes up to 64 bits, in the
// first subidentifier and after it, through this file's encoder.
static void arcs_edges(void) {
    static const uint64_t values[] = {
        0,
        1,
        0x7f,
        0x80,
        0x3fff,
        0x4000,
        UINT64_C(0x00ffffffffffffff),
        UINT64_C(0x01ffffffffffffff),
        UINT64_C(0x0200000000000000),
        UINT64_C(0x7fffffffffffffff),
        UINT64_C(0x8000000000000000),
        UINT64_MAX,
    };
    for (size_t i = 0; i < COUNT(values); i++) {
        for (uint64_t x = 0; x <= 2; x++) {
            uint64_t want[3] = {x, x < 2 ? values[i] % 40 : values[i], values[i]};
            if (x == 2 && values[i] > UINT64_MAX - 80) {
                want[1] = values[i] - 80;
            }
            uint8_t content[ARCS_CONTENT_MAX];
            size_t len = arcs_encode(content, want, 3);
            CHECK(arcs_are(content, len, want, 3));
        }
    }
    // The first subidentifier at 39, 40, 79, 80 and 2^64 - 1.
    static const uint8_t f39[] = {0x27};
    static const uint8_t f40[] = {0x28};
    static const uint8_t f79[] = {0x4f};
    static const uint8_t f80[] = {0x50};
    static const uint8_t f_max[] = {0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
    static const uint64_t a39[] = {0, 39};
    static const uint64_t a40[] = {1, 0};
    static const uint64_t a79[] = {1, 39};
    static const uint64_t a80[] = {2, 0};
    static const uint64_t a_max[] = {2, UINT64_MAX - 80};
    CHECK(arcs_are(f39, sizeof f39, a39, 2));
    CHECK(arcs_are(f40, sizeof f40, a40, 2));
    CHECK(arcs_are(f79, sizeof f79, a79, 2));
    CHECK(arcs_are(f80, sizeof f80, a80, 2));
    CHECK(arcs_are(f_max, sizeof f_max, a_max, 2));
}

// A subidentifier of 65 bits, 2^64, in the first place and after it, and
// one of 70 bits, whose ten digits are each 0x7f.
static void arcs_past_64_bits(void) {
    static const uint8_t first[] = {0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
    static const uint8_t later[] = {0x2a, 0x82, 0x80, 0x80, 0x80, 0x80,
                                    0x80, 0x80, 0x80, 0x80, 0x00};
    static const uint8_t wide[] = {0x2a, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0xff, 0x7f};
    uint64_t arcs[ARCS_MAX];
    size_t count = 0;
    CHECK(arcs_read(first, sizeof first, ARCS_MAX, arcs, &count) == CH_ECAP &&
          arcs_untouched(arcs, count));
    CHECK(arcs_read(later, sizeof later, ARCS_MAX, arcs, &count) == CH_ECAP &&
          arcs_untouched(arcs, count));
    CHECK(arcs_read(wide, sizeof wide, ARCS_MAX, arcs, &count) == CH_ECAP &&
          arcs_untouched(arcs, count));
}

// arc_max at oid->len + 1, which the call takes even where the arcs are
// fewer, and at oid->len, which it refuses even where they would fit.
static void arcs_capacity(void) {
    static const uint8_t sha256_rsa[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b};
    static const uint8_t short_arcs[] = {0x2a, 0x03};
    uint64_t arcs[ARCS_MAX];
    size_t count = 0;
    CHECK(arcs_read(sha256_rsa, sizeof sha256_rsa, sizeof sha256_rsa + 1, arcs, &count) == CH_OK &&
          count == 7);
    CHECK(arcs_read(sha256_rsa, sizeof sha256_rsa, sizeof sha256_rsa, arcs, &count) == CH_ECAP &&
          arcs_untouched(arcs, count));
    CHECK(arcs_read(short_arcs, sizeof short_arcs, 3, arcs, &count) == CH_OK && count == 3);
    CHECK(arcs_read(short_arcs, sizeof short_arcs, 2, arcs, &count) == CH_ECAP &&
          arcs_untouched(arcs, count));
}

static void arcs_refusals(void) {
    static const uint8_t alt_name[] = {0x55, 0x1d, 0x11};
    static const uint8_t padded[] = {0x55, 0x80, 0x1d};
    static const uint8_t cut[] = {0x55, 0x1d, 0x91};
    ch_x509_range oid = {alt_name, sizeof alt_name};
    uint64_t arcs[ARCS_MAX];
    size_t count = 0;
    arcs_fill(arcs, &count);
    CHECK(ch_x509_object_arcs_read(NULL, arcs, ARCS_MAX, &count) == CH_EINVAL &&
          arcs_untouched(arcs, count));
    CHECK(ch_x509_object_arcs_read(&oid, NULL, ARCS_MAX, &count) == CH_EINVAL &&
          arcs_untouched(arcs, count));
    CHECK(ch_x509_object_arcs_read(&oid, arcs, ARCS_MAX, NULL) == CH_EINVAL &&
          arcs_untouched(arcs, count));
    ch_x509_range no_bytes = {NULL, sizeof alt_name};
    CHECK(ch_x509_object_arcs_read(&no_bytes, arcs, ARCS_MAX, &count) == CH_EINVAL &&
          arcs_untouched(arcs, count));
    ch_x509_range empty = {NULL, 0};
    CHECK(ch_x509_object_arcs_read(&empty, arcs, ARCS_MAX, &count) == CH_EPROTO &&
          arcs_untouched(arcs, count));
    CHECK(arcs_read(padded, sizeof padded, ARCS_MAX, arcs, &count) == CH_EPROTO &&
          arcs_untouched(arcs, count));
    CHECK(arcs_read(cut, sizeof cut, ARCS_MAX, arcs, &count) == CH_EPROTO &&
          arcs_untouched(arcs, count));
}

// Each minted certificate's signatureAlgorithm and its key's algorithm:
// this file's encoder writes the arcs that the call gives back to the
// content it read.
static void arcs_check_minted(const ch_x509_range *oid) {
    uint64_t arcs[ARCS_MAX];
    size_t count = 0;
    uint8_t again[ARCS_CONTENT_MAX];
    CHECK(oid->len < ARCS_MAX);
    CHECK(arcs_read(oid->bytes, oid->len, oid->len + 1, arcs, &count) == CH_OK && count >= 2);
    CHECK(arcs_encode(again, arcs, count) == oid->len && memcmp(again, oid->bytes, oid->len) == 0);
}

static void arcs_minted(void) {
    for (size_t i = 0; i < COUNT(fields_vectors); i++) {
        ch_x509_fields f;
        ch_x509_public_key key;
        const fields_vector *v = &fields_vectors[i];
        CHECK(ch_x509_fields_read(v->der.bytes, v->der.len, &f) == CH_OK);
        CHECK(ch_x509_public_key_read(&f.public_key_info, &key) == CH_OK);
        arcs_check_minted(&f.signature_algorithm);
        arcs_check_minted(&key.algorithm);
    }
}

static void arcs_hold(void) {
    arcs_published();
    arcs_short_contents();
    arcs_edges();
    arcs_past_64_bits();
    arcs_capacity();
    arcs_refusals();
    arcs_minted();
}

#endif
