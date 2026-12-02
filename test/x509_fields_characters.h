// ch_x509_character_next (x509_fields.h): every character of Unicode
// through its UTF-8, every window of three bytes against an encoder
// written here, each string type, and each refusal the header states.
// Included by test/x509_fields_test.c.
#ifndef CH_TEST_X509_FIELDS_CHARACTERS_H
#define CH_TEST_X509_FIELDS_CHARACTERS_H

#define CHARACTER_MAX 0x10ffffU
#define CHARACTER_MARK 0xffffffffU
#define UTF8_LEN_MAX 4

static int is_surrogate(uint32_t c) {
    return c >= 0xd800 && c <= 0xdfff;
}

// RFC 3629 section 3's encoding of a character, written apart from the
// reader's table. Returns its length.
static size_t utf8_write(uint32_t c, uint8_t out[UTF8_LEN_MAX]) {
    if (c < 0x80) {
        out[0] = (uint8_t)c;
        return 1;
    }
    if (c < 0x800) {
        out[0] = (uint8_t)(0xc0 | (c >> 6));
        out[1] = (uint8_t)(0x80 | (c & 0x3f));
        return 2;
    }
    if (c < 0x10000) {
        out[0] = (uint8_t)(0xe0 | (c >> 12));
        out[1] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
        out[2] = (uint8_t)(0x80 | (c & 0x3f));
        return 3;
    }
    out[0] = (uint8_t)(0xf0 | (c >> 18));
    out[1] = (uint8_t)(0x80 | ((c >> 12) & 0x3f));
    out[2] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
    out[3] = (uint8_t)(0x80 | (c & 0x3f));
    return 4;
}

// The call's answer for one string, with the caller's character set to
// a mark first. A call that takes no character leaves the mark and the
// string.
static int character_answer(uint8_t tag, const uint8_t *bytes, size_t len, ch_x509_range *rest,
                            uint32_t *character) {
    *rest = (ch_x509_range){bytes, len};
    *character = CHARACTER_MARK;
    int got = ch_x509_character_next(tag, rest, character);
    if (got != 1) {
        CHECK(*character == CHARACTER_MARK && rest->bytes == bytes && rest->len == len);
    }
    return got;
}

// The call takes the encoding of every character and of no surrogate.
static void every_character_holds(void) {
    ch_x509_range rest;
    uint32_t got = 0;
    for (uint32_t c = 0; c <= CHARACTER_MAX; c++) {
        uint8_t bytes[UTF8_LEN_MAX];
        size_t n = utf8_write(c, bytes);
        int rc = character_answer(CH_X509_STRING_UTF8, bytes, n, &rest, &got);
        if (is_surrogate(c)) {
            CHECK(rc == CH_EPROTO);
        } else {
            CHECK(rc == 1 && got == c && rest.len == 0 && rest.bytes == bytes + n);
        }
    }
}

// Every string of three bytes: the call takes a character only where its
// bytes are that character's one encoding, so it takes no longer form.
static void every_window_holds(void) {
    ch_x509_range rest;
    uint32_t got = 0;
    unsigned long taken = 0;
    for (uint32_t window = 0; window < 0x1000000; window++) {
        const uint8_t bytes[3] = {(uint8_t)(window >> 16), (uint8_t)(window >> 8), (uint8_t)window};
        uint8_t again[UTF8_LEN_MAX];
        int rc = character_answer(CH_X509_STRING_UTF8, bytes, sizeof bytes, &rest, &got);
        if (rc != 1) {
            CHECK(rc == CH_EPROTO);
            continue;
        }
        size_t n = utf8_write(got, again);
        taken++;
        CHECK(n == sizeof bytes - rest.len && memcmp(again, bytes, n) == 0);
    }
    // 128 * 65536 windows start with one byte of ASCII, 1920 * 256 with a
    // character of two bytes, and 61440 are a character of three.
    CHECK(taken == 128UL * 65536 + 1920UL * 256 + 61440);
}

static void utf8_refusals_hold(void) {
    static const struct {
        uint8_t bytes[UTF8_LEN_MAX];
        size_t len;
    } refused[] = {
        {{0xc0, 0x80},             2}, // U+0000 in two bytes
        {{0xe0, 0x9f, 0xbf},       3}, // U+07FF in three
        {{0xf0, 0x8f, 0xbf, 0xbf}, 4}, // U+FFFF in four
        {{0xf4, 0x90, 0x80, 0x80}, 4}, // U+110000
        {{0xf8, 0x88, 0x80, 0x80}, 4}, // a first byte of a form of five
        {{0x80},                   1}, // a continuation byte first
        {{0xed, 0xa0, 0x80},       3}, // U+D800, a surrogate
        {{0xc3},                   1}, // cut after its first byte
        {{0xe6, 0x97},             2}, // cut after its second
        {{0xc3, 0x41},             2}, // no continuation byte
        {{0xc3, 0xc1},             2}, // a first byte where one belongs
    };
    ch_x509_range rest;
    uint32_t got = 0;
    for (size_t i = 0; i < COUNT(refused); i++) {
        CHECK(character_answer(CH_X509_STRING_UTF8, refused[i].bytes, refused[i].len, &rest,
                               &got) == CH_EPROTO);
    }
    // The last character of each length, and the first of the next.
    static const uint8_t bounds[] = {0x7f, 0xc2, 0x80, 0xdf, 0xbf, 0xe0, 0xa0, 0x80, 0xef, 0xbf,
                                     0xbf, 0xf0, 0x90, 0x80, 0x80, 0xf4, 0x8f, 0xbf, 0xbf};
    static const uint32_t wanted[] = {0x7f, 0x80, 0x7ff, 0x800, 0xffff, 0x10000, CHARACTER_MAX};
    rest = (ch_x509_range){bounds, sizeof bounds};
    for (size_t i = 0; i < COUNT(wanted); i++) {
        CHECK(ch_x509_character_next(CH_X509_STRING_UTF8, &rest, &got) == 1 && got == wanted[i]);
    }
    CHECK(ch_x509_character_next(CH_X509_STRING_UTF8, &rest, &got) == 0 && rest.len == 0);
}

// A BMPString and a UniversalString: each character in 2 or 4 bytes, and
// no surrogate, no value above U+10FFFF and no string cut inside one.
static void wide_strings_hold(void) {
    static const uint8_t bmp[] = {0x00, 0xf1, 0x65, 0xe5, 0xff, 0xff, 0xd8, 0x00};
    static const uint8_t universal[] = {0x00, 0x01, 0xf6, 0x00, 0x00, 0x10,
                                        0xff, 0xff, 0x00, 0x11, 0x00, 0x00};
    static const uint8_t surrogate[] = {0x00, 0x00, 0xdf, 0xff};
    ch_x509_range rest = {bmp, sizeof bmp};
    uint32_t got = 0;
    CHECK(ch_x509_character_next(CH_X509_STRING_BMP, &rest, &got) == 1 && got == 0xf1);
    CHECK(ch_x509_character_next(CH_X509_STRING_BMP, &rest, &got) == 1 && got == 0x65e5);
    CHECK(ch_x509_character_next(CH_X509_STRING_BMP, &rest, &got) == 1 && got == 0xffff);
    CHECK(ch_x509_character_next(CH_X509_STRING_BMP, &rest, &got) == CH_EPROTO && rest.len == 2);
    CHECK(character_answer(CH_X509_STRING_BMP, bmp, 1, &rest, &got) == CH_EPROTO);
    CHECK(character_answer(CH_X509_STRING_BMP, bmp, 0, &rest, &got) == 0);

    rest = (ch_x509_range){universal, sizeof universal};
    CHECK(ch_x509_character_next(CH_X509_STRING_UNIVERSAL, &rest, &got) == 1 && got == 0x1f600);
    CHECK(ch_x509_character_next(CH_X509_STRING_UNIVERSAL, &rest, &got) == 1 &&
          got == CHARACTER_MAX);
    CHECK(ch_x509_character_next(CH_X509_STRING_UNIVERSAL, &rest, &got) == CH_EPROTO &&
          rest.len == 4);
    CHECK(character_answer(CH_X509_STRING_UNIVERSAL, universal, 3, &rest, &got) == CH_EPROTO);
    CHECK(character_answer(CH_X509_STRING_UNIVERSAL, surrogate, 4, &rest, &got) == CH_EPROTO);
}

// The five types of one byte a character take every byte, and a tag of
// no string type is refused, with bytes and with none.
static void narrow_strings_hold(void) {
    static const uint8_t narrow[] = {CH_X509_STRING_NUMERIC, CH_X509_STRING_PRINTABLE,
                                     CH_X509_STRING_T61, CH_X509_STRING_IA5,
                                     CH_X509_STRING_VISIBLE};
    static const uint8_t known[] = {
        CH_X509_STRING_UTF8, CH_X509_STRING_NUMERIC, CH_X509_STRING_PRINTABLE, CH_X509_STRING_T61,
        CH_X509_STRING_IA5,  CH_X509_STRING_VISIBLE, CH_X509_STRING_UNIVERSAL, CH_X509_STRING_BMP};
    ch_x509_range rest;
    uint32_t got = 0;
    for (size_t i = 0; i < COUNT(narrow); i++) {
        for (unsigned value = 0; value < 0x100; value++) {
            const uint8_t bytes[2] = {(uint8_t)value, 0x41};
            CHECK(character_answer(narrow[i], bytes, 2, &rest, &got) == 1);
            CHECK(got == value && rest.len == 1 && rest.bytes == bytes + 1);
        }
    }
    for (unsigned tag = 0; tag < 0x100; tag++) {
        // One character of each type: U+0000, or U+0041 in four bytes.
        const uint8_t bytes[4] = {0x00, 0x00, 0x00, 0x41};
        int is_known = memchr(known, (int)tag, sizeof known) != NULL;
        CHECK((character_answer((uint8_t)tag, bytes, 4, &rest, &got) == 1) == is_known);
        CHECK(character_answer((uint8_t)tag, bytes, 0, &rest, &got) == (is_known ? 0 : CH_EPROTO));
    }
    rest = (ch_x509_range){narrow, sizeof narrow};
    CHECK(ch_x509_character_next(CH_X509_STRING_UTF8, NULL, &got) == CH_EINVAL);
    CHECK(ch_x509_character_next(CH_X509_STRING_UTF8, &rest, NULL) == CH_EINVAL);
    rest = (ch_x509_range){NULL, 1};
    CHECK(ch_x509_character_next(CH_X509_STRING_UTF8, &rest, &got) == CH_EINVAL);
}

static void characters_hold(void) {
    every_character_holds();
    every_window_holds();
    utf8_refusals_hold();
    wide_strings_hold();
    narrow_strings_hold();
}

#endif
