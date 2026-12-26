// ch_x509_integer_read (x509_fields.h) on contents built by hand: each
// answer of the call, every content of one byte and of two against C's
// own arithmetic, the carry of a negation through bytes of 0, and both
// sides of each bound. Included by test/x509_fields_test.c.
#ifndef CH_TEST_X509_FIELDS_INTEGERS_H
#define CH_TEST_X509_FIELDS_INTEGERS_H

#define INTEGER_CAP 24
// The longest content the call takes (x509_fields.h).
#define INTEGER_LEN_MAX 65535

typedef struct {
    uint8_t content[INTEGER_CAP];
    size_t content_len;
    uint8_t negative;
    uint8_t abs[INTEGER_CAP];
    size_t abs_len;
} integer_case;

static const integer_case integer_cases[] = {
    {{0x00},                   1, 0, {0x00},             1},
    {{0x01},                   1, 0, {0x01},             1},
    {{0x7f},                   1, 0, {0x7f},             1},
    // A positive value whose top bit is set has a byte of 0 before it.
    {{0x00, 0x80},             2, 0, {0x80},             1},
    {{0x00, 0xff, 0xff},       3, 0, {0xff, 0xff},       2},
    {{0x01, 0x00},             2, 0, {0x01, 0x00},       2},
    {{0x7f, 0xff, 0x00},       3, 0, {0x7f, 0xff, 0x00}, 3},
    {{0xff},                   1, 1, {0x01},             1},
    {{0x80},                   1, 1, {0x80},             1},
    // -129: the negation leaves a leading byte of 0, which is not written.
    {{0xff, 0x7f},             2, 1, {0x81},             1},
    // -256 and -65,536: the 1 carries through each byte of 0.
    {{0xff, 0x00},             2, 1, {0x01, 0x00},       2},
    {{0xff, 0x00, 0x00},       3, 1, {0x01, 0x00, 0x00}, 3},
    {{0x80, 0x00, 0x00},       3, 1, {0x80, 0x00, 0x00}, 3},
    {{0xfe, 0xff, 0x00},       3, 1, {0x01, 0x01, 0x00}, 3},
    {{0xff, 0x7f, 0xff, 0xff}, 4, 1, {0x80, 0x00, 0x01}, 3},
};

// The call's answer for content, with the buffer and the two results set
// to marks first. A call that does not answer CH_OK leaves each mark.
static int integer_answer(const uint8_t *content, size_t len, size_t cap, uint8_t *out,
                          size_t *out_len, uint8_t *negative) {
    const ch_x509_range range = {content, len};
    memset(out, 0xaa, INTEGER_CAP);
    *out_len = 99;
    *negative = 9;
    int got = ch_x509_integer_read(&range, out, cap, out_len, negative);
    if (got != CH_OK) {
        CHECK(out[0] == 0xaa && out[INTEGER_CAP - 1] == 0xaa && *out_len == 99 && *negative == 9);
    }
    return got;
}

static void integer_cases_hold(void) {
    uint8_t out[INTEGER_CAP];
    size_t out_len = 0;
    uint8_t negative = 0;
    for (size_t i = 0; i < COUNT(integer_cases); i++) {
        const integer_case *c = &integer_cases[i];
        CHECK(integer_answer(c->content, c->content_len, c->content_len, out, &out_len,
                             &negative) == CH_OK);
        CHECK(negative == c->negative && out_len == c->abs_len &&
              memcmp(out, c->abs, c->abs_len) == 0);
        // The call writes no byte past the absolute value's buffer.
        CHECK(c->content_len == INTEGER_CAP || out[c->content_len] == 0xaa);
        // A buffer one byte shorter than the content is refused.
        CHECK(integer_answer(c->content, c->content_len, c->content_len - 1, out, &out_len,
                             &negative) == CH_ECAP);
    }
}

// Whether two bytes are an INTEGER's content in its shortest form
// (X.690 section 8.3.2), written apart from the call's own test.
static int two_bytes_shortest(unsigned first, unsigned second) {
    return !(first == 0x00 && second < 0x80) && !(first == 0xff && second >= 0x80);
}

// Every content of one byte and of two, against the value C reads from
// the same bytes.
static void small_integers_hold(void) {
    uint8_t out[INTEGER_CAP];
    size_t out_len = 0;
    uint8_t negative = 0;
    for (unsigned value = 0; value < 0x10000; value++) {
        const uint8_t two[2] = {(uint8_t)(value >> 8), (uint8_t)value};
        int got = integer_answer(two, 2, 2, out, &out_len, &negative);
        if (!two_bytes_shortest(two[0], two[1])) {
            CHECK(got == CH_EPROTO);
            continue;
        }
        long read = value < 0x8000 ? (long)value : (long)value - 0x10000;
        unsigned long abs = (unsigned long)(read < 0 ? -read : read);
        unsigned long written = out_len == 2 ? ((unsigned long)out[0] << 8) | out[1] : out[0];
        CHECK(got == CH_OK && negative == (read < 0) && written == abs);
        CHECK(out_len == (abs > 0xff ? 2U : 1U));
    }
    for (unsigned value = 0; value < 0x100; value++) {
        const uint8_t one[1] = {(uint8_t)value};
        long read = value < 0x80 ? (long)value : (long)value - 0x100;
        CHECK(integer_answer(one, 1, 1, out, &out_len, &negative) == CH_OK);
        CHECK(negative == (read < 0) && out_len == 1 && out[0] == (read < 0 ? -read : read));
    }
}

static void integer_refusals_hold(void) {
    static uint8_t longest[INTEGER_LEN_MAX + 1];
    static uint8_t buffer[INTEGER_LEN_MAX + 1];
    static const uint8_t one[] = {0x01};
    uint8_t out[INTEGER_CAP];
    size_t out_len = 0;
    uint8_t negative = 0;
    const ch_x509_range range = {one, sizeof one};
    const ch_x509_range no_bytes = {NULL, 1};

    CHECK(ch_x509_integer_read(NULL, out, sizeof out, &out_len, &negative) == CH_EINVAL);
    CHECK(ch_x509_integer_read(&no_bytes, out, sizeof out, &out_len, &negative) == CH_EINVAL);
    CHECK(ch_x509_integer_read(&range, NULL, sizeof out, &out_len, &negative) == CH_EINVAL);
    CHECK(ch_x509_integer_read(&range, out, sizeof out, NULL, &negative) == CH_EINVAL);
    CHECK(ch_x509_integer_read(&range, out, sizeof out, &out_len, NULL) == CH_EINVAL);

    // No byte, and the four contents of two bytes with a byte too many.
    CHECK(integer_answer(one, 0, INTEGER_CAP, out, &out_len, &negative) == CH_EPROTO);
    CHECK(integer_answer((const uint8_t[]){0x00, 0x00}, 2, 2, out, &out_len, &negative) ==
          CH_EPROTO);
    CHECK(integer_answer((const uint8_t[]){0x00, 0x7f}, 2, 2, out, &out_len, &negative) ==
          CH_EPROTO);
    CHECK(integer_answer((const uint8_t[]){0xff, 0x80}, 2, 2, out, &out_len, &negative) ==
          CH_EPROTO);
    CHECK(integer_answer((const uint8_t[]){0xff, 0xff}, 2, 2, out, &out_len, &negative) ==
          CH_EPROTO);

    // The longest content the call takes, and one byte more.
    memset(longest, 0x5a, sizeof longest);
    const ch_x509_range at_the_bound = {longest, INTEGER_LEN_MAX};
    const ch_x509_range past_the_bound = {longest, INTEGER_LEN_MAX + 1};
    out_len = 0;
    CHECK(ch_x509_integer_read(&at_the_bound, buffer, sizeof buffer, &out_len, &negative) == CH_OK);
    CHECK(out_len == INTEGER_LEN_MAX && negative == 0 &&
          memcmp(buffer, longest, INTEGER_LEN_MAX) == 0);
    out_len = 99;
    CHECK(ch_x509_integer_read(&past_the_bound, buffer, sizeof buffer, &out_len, &negative) ==
          CH_EPROTO);
    CHECK(out_len == 99);
}

// The longest serial number RFC 5280 section 4.1.2.2 admits: 20 bytes
// with the top bit set, behind the byte of 0.
static void longest_serial_holds(void) {
    static const uint8_t content[] = {0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
                                      0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33,
                                      0x22, 0x11, 0x00, 0x01, 0x02, 0x03, 0x04};
    uint8_t out[INTEGER_CAP];
    size_t out_len = 0;
    uint8_t negative = 0;
    CHECK(integer_answer(content, sizeof content, sizeof content, out, &out_len, &negative) ==
          CH_OK);
    CHECK(negative == 0 && out_len == sizeof content - 1 &&
          memcmp(out, content + 1, sizeof content - 1) == 0);
}

static void integers_hold(void) {
    integer_cases_hold();
    longest_serial_holds();
    small_integers_hold();
    integer_refusals_hold();
}

#endif
