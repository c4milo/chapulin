// A name and a string as text: X509_NAME_print_ex and
// ASN1_STRING_print_ex. Contract in openssl/x509.h and openssl/asn1.h.
//
// chapulin's reader gives each character of a string (x509_fields.h,
// ch_x509_character_next). This file writes each one in UTF-8 and
// escapes it as RFC 2253 asks, which is what OpenSSL writes under
// ASN1_STRFLGS_RFC2253. It reads no byte of a certificate.
#include "x509_object.h"

#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/objects.h>

#include "error_queue.h"

// The string flags the two calls take: RFC 2253's, with each byte above
// 0x7f escaped or written as it is.
#define STRING_FLAGS_RAW_MSB (ASN1_STRFLGS_RFC2253 & ~ASN1_STRFLGS_ESC_MSB)

// The longest UTF-8 form of one character, in bytes (RFC 3629).
#define UTF8_LEN_MAX 4

// Where text goes: a BIO, or nowhere for the pass that counts and checks
// before the pass that writes.
typedef struct {
    BIO *out;       // NULL: count alone
    int escape_msb; // 1: a byte above 0x7f is written as \XX
    int written;    // the bytes of text so far
    int failed;     // 1 once the BIO took fewer bytes than it was given
} text_writer;

static void text_put(text_writer *w, const char *bytes, int len) {
    if (w->out != NULL && BIO_write(w->out, bytes, len) != len) {
        w->failed = 1;
    }
    w->written += len;
}

// Writes one byte as a backslash and two hexadecimal digits.
static void text_put_hex(text_writer *w, uint8_t byte) {
    static const char digits[] = "0123456789ABCDEF";
    const char escaped[3] = {'\\', digits[byte >> 4], digits[byte & 0x0f]};
    text_put(w, escaped, sizeof escaped);
}

// 1 for a character of ASCII that RFC 2253 section 2.4 writes behind a
// backslash: one of the seven below anywhere, a space or '#' first, and
// a space last.
static int takes_backslash(uint8_t byte, int first, int last) {
    static const char always[] = {',', '+', '"', '\\', '<', '>', ';'};
    if (memchr(always, byte, sizeof always) != NULL) {
        return 1;
    }
    return (first && (byte == ' ' || byte == '#')) || (last && byte == ' ');
}

// Writes one byte of a character's UTF-8, with its escape.
static void text_put_byte(text_writer *w, uint8_t byte, int first, int last) {
    const char plain[2] = {'\\', (char)byte};
    if (byte > 0x7f) {
        if (w->escape_msb) {
            text_put_hex(w, byte);
        } else {
            text_put(w, plain + 1, 1);
        }
    } else if (takes_backslash(byte, first, last)) {
        text_put(w, plain, sizeof plain);
    } else if (byte < 0x20 || byte == 0x7f) {
        text_put_hex(w, byte); // a control character
    } else {
        text_put(w, plain + 1, 1);
    }
}

// Writes the UTF-8 of one character, which chapulin's reader gave: a
// code point of at most 0x10ffff.
static void text_put_character(text_writer *w, uint32_t c, int first, int last) {
    uint8_t utf8[UTF8_LEN_MAX];
    size_t len = 0;
    if (c < 0x80) {
        utf8[len++] = (uint8_t)c;
    } else if (c < 0x800) {
        utf8[len++] = (uint8_t)(0xc0 | (c >> 6));
    } else if (c < 0x10000) {
        utf8[len++] = (uint8_t)(0xe0 | (c >> 12));
        utf8[len++] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
    } else {
        utf8[len++] = (uint8_t)(0xf0 | (c >> 18));
        utf8[len++] = (uint8_t)(0x80 | ((c >> 12) & 0x3f));
        utf8[len++] = (uint8_t)(0x80 | ((c >> 6) & 0x3f));
    }
    if (c >= 0x80) {
        utf8[len++] = (uint8_t)(0x80 | (c & 0x3f));
    }
    for (size_t i = 0; i < len; i++) {
        text_put_byte(w, utf8[i], first, last);
    }
}

// Writes a string's characters. Returns 0 for a string whose type
// chapulin's reader does not read, or whose bytes are no characters of
// its type.
static int text_put_string(text_writer *w, const ASN1_STRING *str) {
    ch_x509_range rest = {str->data, (size_t)str->length};
    uint32_t character = 0;
    int first = 1;
    int got = 0;
    if (str->type < 0 || str->type > UINT8_MAX || str->length < 0) {
        return 0;
    }
    while ((got = ch_x509_character_next((uint8_t)str->type, &rest, &character)) == 1) {
        text_put_character(w, character, first, rest.len == 0);
        first = 0;
    }
    return got == 0;
}

// Writes a name in RFC 2253's form: the last RelativeDistinguishedName
// first, ',' between two of them and '+' between two attributes of one,
// each attribute as its type's short name, '=' and its value. Returns 0
// where text_put_string does, and for an attribute type the layer has no
// name for.
static int text_put_name(text_writer *w, const X509_NAME *name, int indent) {
    for (int i = 0; i < indent; i++) {
        text_put(w, " ", 1);
    }
    for (int i = name->count - 1; i >= 0; i--) {
        const X509_NAME_ENTRY *entry = &name->entries[i];
        const char *type = entry->object.nid != NID_undef ? OBJ_nid2sn(entry->object.nid) : NULL;
        if (type == NULL) {
            return 0;
        }
        if (i != name->count - 1) {
            text_put(w, entry->set == name->entries[i + 1].set ? "+" : ",", 1);
        }
        text_put(w, type, (int)strlen(type));
        text_put(w, "=", 1);
        if (!text_put_string(w, &entry->value)) {
            return 0;
        }
    }
    return 1;
}

static int refused(const char *detail) {
    ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED, detail);
    return -1;
}

int ASN1_STRING_print_ex(BIO *out, const ASN1_STRING *str, unsigned long flags) {
    if (str == NULL || (flags != ASN1_STRFLGS_RFC2253 && flags != STRING_FLAGS_RAW_MSB)) {
        return refused("the layer prints a string under ASN1_STRFLGS_RFC2253, with or without "
                       "ASN1_STRFLGS_ESC_MSB");
    }
    int escape_msb = (flags & ASN1_STRFLGS_ESC_MSB) != 0;
    text_writer count = {NULL, escape_msb, 0, 0};
    text_writer text = {out, escape_msb, 0, 0};
    // The first pass writes nothing, so a string that does not print
    // leaves the BIO as it was.
    if (!text_put_string(&count, str)) {
        return refused("the string has a type or a character that chapulin's reader does not take");
    }
    (void)text_put_string(&text, str);
    return text.failed ? -1 : text.written;
}

int X509_NAME_print_ex(BIO *out, const X509_NAME *nm, int indent, unsigned long flags) {
    if (nm == NULL || flags != XN_FLAG_RFC2253) {
        return refused("the layer prints a name under XN_FLAG_RFC2253 alone");
    }
    int spaces = indent > 0 ? indent : 0;
    text_writer count = {NULL, 1, 0, 0};
    text_writer text = {out, 1, 0, 0};
    if (!text_put_name(&count, nm, spaces)) {
        return refused("the name has an attribute type the layer has no name for, or a string "
                       "that chapulin's reader does not take");
    }
    (void)text_put_name(&text, nm, spaces);
    return text.failed ? -1 : text.written;
}
