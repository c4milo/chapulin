// The characters of a certificate's strings. Contract in x509_fields.h.
// This is a certificate file (INV-5), as x509_fields.c is: it reads the
// content of one string, which a reader of that file gave, one character
// a call. It returns no verdict about a certificate, and a session calls
// it only through webpki_values.c (docs/decisions.md 265). Outside a
// TRUST=webpki build it holds nothing, and
// x509_fields.h's includes keep the unit from being empty.
#include "x509_fields.h"

#ifdef CH_TRUST_WEBPKI

#include "buf.h"
#include "x509_fields_read.h"

// The last code point of Unicode, and the surrogates, which are no
// characters (RFC 3629 section 3).
#define CODE_POINT_MAX 0x10ffffU
#define SURROGATE_FIRST 0xd800U
#define SURROGATE_LAST 0xdfffU

// How a string type writes one character: UTF-8, or a fixed count of
// bytes.
#define WIDTH_UTF8 0
#define WIDTH_UNKNOWN 0xff

// One form of UTF-8 (RFC 3629 section 3): the first byte under mask is
// lead, more bytes follow it, and the form writes no code point under
// least, which has a shorter form.
typedef struct {
    uint8_t mask;
    uint8_t lead;
    uint8_t more;
    uint32_t least;
} utf8_form;

static const utf8_form utf8_forms[] = {
    {0x80, 0x00, 0, 0x000000},
    {0xe0, 0xc0, 1, 0x000080},
    {0xf0, 0xe0, 2, 0x000800},
    {0xf8, 0xf0, 3, 0x010000},
};
#define UTF8_FORM_COUNT (sizeof utf8_forms / sizeof utf8_forms[0])

static int is_character(uint32_t value) {
    return value <= CODE_POINT_MAX && !(value >= SURROGATE_FIRST && value <= SURROGATE_LAST);
}

// The form whose first byte is first, or NULL for a byte that starts no
// form: a continuation byte, or 0xf8 and above.
static const utf8_form *utf8_form_of(uint8_t first) {
    for (size_t i = 0; i < UTF8_FORM_COUNT; i++) {
        if ((first & utf8_forms[i].mask) == utf8_forms[i].lead) {
            return &utf8_forms[i];
        }
    }
    return NULL;
}

// Reads one character of UTF-8 in its shortest form.
static int read_utf8(rbuf *r, uint32_t *value) {
    uint8_t first = rb_u8(r);
    const utf8_form *form = utf8_form_of(first);
    if (r->err || form == NULL) {
        return 0;
    }
    uint32_t read = first & (uint8_t)~form->mask;
    for (size_t i = 0; i < form->more; i++) {
        uint8_t next = rb_u8(r);
        // A continuation byte is 10xxxxxx. A reader past its end gives
        // 0, which is none.
        if ((next & 0xc0) != 0x80) {
            return 0;
        }
        read = (read << 6) | (next & 0x3fU);
    }
    *value = read;
    return read >= form->least && is_character(read);
}

// Reads one character of width bytes, most significant byte first.
static int read_fixed(rbuf *r, size_t width, uint32_t *value) {
    uint32_t read = 0;
    for (size_t i = 0; i < width; i++) {
        read = (read << 8) | rb_u8(r);
    }
    *value = read;
    return !r->err && is_character(read);
}

// The bytes a string type writes a character in, WIDTH_UTF8 for a
// UTF8String, or WIDTH_UNKNOWN for a tag of no type this file reads.
static uint8_t width_of(uint8_t tag) {
    switch (tag) {
    case CH_X509_STRING_UTF8:
        return WIDTH_UTF8;
    case CH_X509_STRING_NUMERIC:
    case CH_X509_STRING_PRINTABLE:
    case CH_X509_STRING_T61:
    case CH_X509_STRING_IA5:
    case CH_X509_STRING_VISIBLE:
        return 1;
    case CH_X509_STRING_BMP:
        return 2;
    case CH_X509_STRING_UNIVERSAL:
        return 4;
    default:
        return WIDTH_UNKNOWN;
    }
}

int x509_character_next(uint8_t tag, ch_x509_range *rest, uint32_t *character) {
    if (rest == NULL || character == NULL || (rest->bytes == NULL && rest->len != 0)) {
        return CH_EINVAL;
    }
    uint8_t width = width_of(tag);
    if (width == WIDTH_UNKNOWN) {
        return CH_EPROTO;
    }
    if (rest->len == 0) {
        return 0;
    }
    rbuf r;
    uint32_t read = 0;
    rb_init(&r, rest->bytes, rest->len);
    int taken = width == WIDTH_UTF8 ? read_utf8(&r, &read) : read_fixed(&r, width, &read);
    if (!taken) {
        return CH_EPROTO;
    }
    *character = read;
    rest->len = rb_left(&r);
    rest->bytes = rb_bytes(&r, rest->len);
    return 1;
}

#endif // CH_TRUST_WEBPKI
