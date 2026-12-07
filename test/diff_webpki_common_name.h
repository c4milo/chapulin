// TRUST=webpki commonName differential section (webpki_name.c's
// webpki_match_common_name against Spec.WebpkiName.matchCommonName,
// docs/decisions.md 296).
//
// Each row builds a subject Name of zero to three RelativeDistinguishedNames,
// each a SET of one or two AttributeTypeAndValues, and one SET in eight
// empty. An attribute is a commonName on half the draws, else
// organizationName, organizationalUnitName or a type of one random last
// byte. Its value is a UTF8String, PrintableString or IA5String on most
// draws, else a BMPString, a TeletexString or a random tag, over the SAN
// section's name alphabet. One attribute in sixteen holds a byte after its
// value, which the value then does not fill. The host comes from the first commonName on
// half the rows that hold one, with the SAN section's case flips and
// wildcard labels, and is drawn fresh on the rest. One row in six then
// has a byte changed, and one in twelve loses or gains a trailing byte.
//
// Included by test/diff_test.c after diff_webpki.h (single translation
// unit). spec/lean/Main.lean serves the op:
//   webpki_common_name <subject> <host> -> "1" / "0"
#ifndef CH_DIFF_WEBPKI_COMMON_NAME_H
#define CH_DIFF_WEBPKI_COMMON_NAME_H

// Three RDNs of two attributes, each at most 9 bytes of header and type,
// WEBPKI_DIFF_NAME_MAX of value and one byte after it, with their SET and
// Name headers, and the one byte a damaged row may gain.
#define WEBPKI_DIFF_SUBJECT_MAX 192
#define WEBPKI_DIFF_COMMON_NAME_ROWS 2000

static long webpki_diff_common_name_matches;

// The last byte of the attribute type under 2.5.4: commonName (3) on half
// the draws, else organizationName (10), organizationalUnitName (11) or a
// random byte.
static uint8_t webpki_diff_attribute_type(void) {
    switch (rng_below(6)) {
    case 0:
    case 1:
    case 2:
        return 0x03;
    case 3:
        return 0x0a;
    case 4:
        return 0x0b;
    default:
        return (uint8_t)rng_next();
    }
}

// The value's tag: UTF8String, PrintableString or IA5String on most
// draws, which the reader keeps, else BMPString, TeletexString or a
// random byte, which it counts and refuses.
static uint8_t webpki_diff_value_tag(void) {
    switch (rng_below(8)) {
    case 0:
    case 1:
        return 0x0c;
    case 2:
    case 3:
        return 0x13;
    case 4:
        return 0x16;
    case 5:
        return 0x1e;
    case 6:
        return 0x14;
    default:
        return (uint8_t)rng_next();
    }
}

// One AttributeTypeAndValue at out, and on one draw in sixteen a byte
// after its value inside the SEQUENCE. The first commonName's value goes
// to *first and *first_len when *first is still NULL. Returns its length.
static size_t webpki_diff_attribute(uint8_t *out, const uint8_t **first, size_t *first_len) {
    size_t value_len = rng_below(WEBPKI_DIFF_NAME_MAX + 1);
    size_t after = rng_below(16) == 0 ? 1 : 0;
    uint8_t type = webpki_diff_attribute_type();
    out[0] = 0x30;
    out[1] = (uint8_t)(7 + value_len + after);
    out[2] = 0x06;
    out[3] = 3;
    out[4] = 0x55;
    out[5] = 0x04;
    out[6] = type;
    out[7] = webpki_diff_value_tag();
    out[8] = (uint8_t)value_len;
    webpki_diff_name(out + 9, value_len);
    if (after != 0) {
        out[9 + value_len] = (uint8_t)rng_next();
    }
    if (type == 0x03 && *first == NULL) {
        *first = out + 9;
        *first_len = value_len;
    }
    return 9 + value_len + after;
}

// Builds a subject Name into subject and picks the host. Returns the
// Name's length.
static size_t webpki_diff_build_subject(uint8_t *subject, uint8_t *host, size_t *host_len) {
    const uint8_t *first = NULL;
    size_t first_len = 0;
    size_t n = 2;
    size_t rdn_count = rng_below(4);
    for (size_t r = 0; r < rdn_count; r++) {
        size_t set_at = n;
        n += 2;
        size_t attribute_count = rng_below(8) == 0 ? 0 : 1 + rng_below(2);
        for (size_t a = 0; a < attribute_count; a++) {
            n += webpki_diff_attribute(subject + n, &first, &first_len);
        }
        subject[set_at] = 0x31;
        subject[set_at + 1] = (uint8_t)(n - set_at - 2);
    }
    subject[0] = 0x30;
    subject[1] = (uint8_t)(n - 2);
    if (first != NULL && rng_below(2) == 0) {
        *host_len = webpki_diff_derive_host(first, first_len, host);
    } else {
        *host_len = rng_below(WEBPKI_DIFF_NAME_MAX + 1);
        webpki_diff_name(host, *host_len);
    }
    return n;
}

static void diff_webpki_common_name(void) {
    for (int i = 0; i < WEBPKI_DIFF_COMMON_NAME_ROWS; i++) {
        uint8_t subject[WEBPKI_DIFF_SUBJECT_MAX];
        uint8_t host[WEBPKI_DIFF_NAME_MAX];
        size_t host_len = 0;
        size_t n = webpki_diff_build_subject(subject, host, &host_len);
        n = webpki_diff_damage_san(subject, n);
        int matched = webpki_match_common_name(subject, n, host, host_len);
        webpki_diff_common_name_matches += matched;
        char subject_hex[2 * WEBPKI_DIFF_SUBJECT_MAX + 2];
        (void)hex_encode(subject_hex, subject, n);
        char host_hex[2 * WEBPKI_DIFF_NAME_MAX + 2];
        (void)hex_encode(host_hex, host, host_len);
        char cmd[2 * WEBPKI_DIFF_SUBJECT_MAX + 2 * WEBPKI_DIFF_NAME_MAX + 32];
        (void)snprintf(cmd, sizeof cmd, "webpki_common_name %s %s", subject_hex, host_hex);
        expect(cmd, matched ? "1" : "0");
    }
    (void)printf("diff: webpki: %ld of %d commonNames matched, C == spec\n",
                 webpki_diff_common_name_matches, WEBPKI_DIFF_COMMON_NAME_ROWS);
}

#endif
