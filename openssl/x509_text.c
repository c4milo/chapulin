// A name and a string as text: X509_NAME_print_ex, ASN1_STRING_print_ex,
// ASN1_STRING_to_UTF8 and ASN1_STRING_print. Contracts in openssl/x509.h
// and openssl/asn1.h.
//
// chapulin's reader gives each character of a string (x509_fields.h,
// ch_x509_character_next). This file writes each one in UTF-8 and
// escapes it as RFC 2253 asks, which is what OpenSSL writes under
// ASN1_STRFLGS_RFC2253, or puts the value between double quotes, as
// OpenSSL does under ASN1_STRFLGS_ESC_QUOTE. It reads no byte of a
// certificate. ASN1_STRING_print alone takes no character from the
// reader: it writes a string's bytes, whatever they encode.
#include "x509_object.h"

#include <limits.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/objects.h>

#include "error_queue.h"

// The string flags the two calls take: RFC 2253's, with each byte above
// 0x7f escaped or written as it is.
#define STRING_FLAGS_RAW_MSB (ASN1_STRFLGS_RFC2253 & ~ASN1_STRFLGS_ESC_MSB)
// The flags of a name on one line that a program may leave out or
// change: the text between two RelativeDistinguishedNames, the spaces
// around '=', and the escape of a byte above 0x7f.
#define NAME_FLAGS_FREE (XN_FLAG_SEP_MASK | XN_FLAG_SPC_EQ | ASN1_STRFLGS_ESC_MSB)

// The longest UTF-8 form of one character, in bytes (RFC 3629).
#define UTF8_LEN_MAX 4
// The bytes ASN1_STRING_print hands a BIO in one write, as OpenSSL does.
#define PRINT_CHUNK_LEN 80
// The buffer for the arcs of an attribute type the layer has no name for:
// OpenSSL writes 79 characters of them at most.
#define TYPE_ARCS_CAP 80

// Where text goes: a BIO, or nowhere for the pass that counts and checks
// before the pass that writes.
typedef struct {
    BIO *out;       // NULL: count alone
    int escape_msb; // 1: a byte above 0x7f is written as \XX
    int quote;      // 1: ASN1_STRFLGS_ESC_QUOTE's form of a value
    int quoted;     // 1 once a character asked for double quotes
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
// a space last. OpenSSL reads the one character of a value as its last
// and not as its first, so a lone '#' is none of them.
static int takes_backslash(uint8_t byte, int first, int last) {
    static const char always[] = {',', '+', '"', '\\', '<', '>', ';'};
    if (memchr(always, byte, sizeof always) != NULL) {
        return 1;
    }
    return (first && !last && (byte == ' ' || byte == '#')) || (last && byte == ' ');
}

// Writes one byte of a character's UTF-8, with its escape. Under
// ASN1_STRFLGS_ESC_QUOTE a character of takes_backslash is written as it
// is and asks for double quotes around its value, but '"' and '\\',
// which keep the backslash.
static void text_put_byte(text_writer *w, uint8_t byte, int first, int last) {
    const char plain[2] = {'\\', (char)byte};
    if (byte > 0x7f) {
        if (w->escape_msb) {
            text_put_hex(w, byte);
        } else {
            text_put(w, plain + 1, 1);
        }
    } else if (takes_backslash(byte, first, last)) {
        if (w->quote && byte != '"' && byte != '\\') {
            w->quoted = 1;
            text_put(w, plain + 1, 1);
        } else {
            text_put(w, plain, sizeof plain);
        }
    } else if (byte < 0x20 || byte == 0x7f) {
        text_put_hex(w, byte); // a control character
    } else {
        text_put(w, plain + 1, 1);
    }
}

// Writes the UTF-8 of one character to utf8, which chapulin's reader
// gave: a code point of at most 0x10ffff. Returns its bytes.
static size_t utf8_of(uint32_t c, uint8_t utf8[UTF8_LEN_MAX]) {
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
    return len;
}

// Whether a string has a type and a length that chapulin's reader may
// be given: a tag's number of one byte, and no length below zero.
static int string_is_readable(const ASN1_STRING *str) {
    return str->type >= 0 && str->type <= UINT8_MAX && str->length >= 0;
}

// Writes a string's characters. Returns 0 for a string whose type
// chapulin's reader does not read, or whose bytes are no characters of
// its type.
static int text_put_string(text_writer *w, const ASN1_STRING *str) {
    ch_x509_range rest = {str->data, (size_t)str->length};
    uint32_t character = 0;
    int first = 1;
    int got = 0;
    if (!string_is_readable(str)) {
        return 0;
    }
    while ((got = ch_x509_character_next((uint8_t)str->type, &rest, &character)) == 1) {
        uint8_t utf8[UTF8_LEN_MAX];
        size_t len = utf8_of(character, utf8);
        for (size_t i = 0; i < len; i++) {
            text_put_byte(w, utf8[i], first, rest.len == 0);
        }
        first = 0;
    }
    return got == 0;
}

// Writes one value of a name: its string, between double quotes where
// the writer's form is ASN1_STRFLGS_ESC_QUOTE's and a character asks for
// them. Returns 0 where text_put_string does.
static int text_put_value(text_writer *w, const ASN1_STRING *str) {
    text_writer probe = {NULL, w->escape_msb, w->quote, 0, 0, 0};
    if (!text_put_string(&probe, str)) {
        return 0;
    }
    if (probe.quoted) {
        text_put(w, "\"", 1);
    }
    (void)text_put_string(w, str);
    if (probe.quoted) {
        text_put(w, "\"", 1);
    }
    return 1;
}

// How a name is written: its order, and the text between its parts.
typedef struct {
    int last_first;           // 1: the last RelativeDistinguishedName first
    const char *between_rdns; // between two RelativeDistinguishedNames
    const char *between_set;  // between two attributes of one of them
    const char *equals;       // between a type and its value
    int arcs_name_a_type;     // 1: a type with no name is written as its arcs
} name_form;

// Reads the flags of X509_NAME_print_ex: RFC 2253's form, or a form of
// one line. Returns 0 for flags that are neither.
static int name_form_read(unsigned long flags, name_form *form, text_writer *w) {
    static const name_form rfc2253 = {1, ",", "+", "=", 0};
    unsigned long separator = flags & XN_FLAG_SEP_MASK;
    w->escape_msb = (flags & ASN1_STRFLGS_ESC_MSB) != 0;
    if (flags == XN_FLAG_RFC2253) {
        *form = rfc2253;
        return 1;
    }
    if ((flags & ~(unsigned long)NAME_FLAGS_FREE) !=
            (unsigned long)(XN_FLAG_ONELINE & ~NAME_FLAGS_FREE) ||
        (separator != XN_FLAG_SEP_CPLUS_SPC && separator != XN_FLAG_SEP_SPLUS_SPC)) {
        return 0;
    }
    w->quote = 1;
    form->last_first = 0;
    form->between_rdns = separator == XN_FLAG_SEP_CPLUS_SPC ? ", " : "; ";
    form->between_set = " + ";
    form->equals = (flags & XN_FLAG_SPC_EQ) != 0 ? " = " : "=";
    form->arcs_name_a_type = 1;
    return 1;
}

static void text_put_text(text_writer *w, const char *text) {
    text_put(w, text, (int)strlen(text));
}

// Writes an attribute's type: its short name, or, in a form of one
// line, the arcs of a type the layer has no name for. Returns 0 for a
// type that the form does not write.
static int text_put_type(text_writer *w, const ASN1_OBJECT *object, const name_form *form) {
    char arcs[TYPE_ARCS_CAP];
    const char *type = NULL;
    if (object->nid != NID_undef) {
        type = OBJ_nid2sn(object->nid);
    } else if (form->arcs_name_a_type && object_arcs_text(object, arcs, sizeof arcs) > 0) {
        type = arcs;
    }
    if (type == NULL) {
        return 0;
    }
    text_put_text(w, type);
    return 1;
}

// Writes a name in a form: indent spaces, then each attribute as its
// type, the form's equals and its value, in the form's order, with the
// form's text between two of them. Returns 0 where text_put_value and
// text_put_type do.
static int text_put_name(text_writer *w, const X509_NAME *name, int indent, const name_form *form) {
    const X509_NAME_ENTRY *before = NULL;
    for (int i = 0; i < indent; i++) {
        text_put(w, " ", 1);
    }
    for (int i = 0; i < name->count; i++) {
        const X509_NAME_ENTRY *entry = &name->entries[form->last_first ? name->count - 1 - i : i];
        if (before != NULL) {
            text_put_text(w, entry->set == before->set ? form->between_set : form->between_rdns);
        }
        before = entry;
        if (!text_put_type(w, &entry->object, form)) {
            return 0;
        }
        text_put_text(w, form->equals);
        if (!text_put_value(w, &entry->value)) {
            return 0;
        }
    }
    return 1;
}

static int refused(const char *detail) {
    ERRQ_PUT_TEXT(ERR_LIB_X509, ERR_R_UNSUPPORTED, detail);
    return -1;
}

int ASN1_STRING_print_ex(BIO *out, const ASN1_STRING *str, unsigned long flags) {
    if (str == NULL || (flags != ASN1_STRFLGS_RFC2253 && flags != STRING_FLAGS_RAW_MSB)) {
        return refused("the layer prints a string under ASN1_STRFLGS_RFC2253, with or without "
                       "ASN1_STRFLGS_ESC_MSB");
    }
    int escape_msb = (flags & ASN1_STRFLGS_ESC_MSB) != 0;
    text_writer count = {NULL, escape_msb, 0, 0, 0, 0};
    text_writer text = {out, escape_msb, 0, 0, 0, 0};
    // The first pass writes nothing, so a string that does not print
    // leaves the BIO as it was.
    if (!text_put_string(&count, str)) {
        return refused("the string has a type or a character that chapulin's reader does not take");
    }
    (void)text_put_string(&text, str);
    return text.failed ? -1 : text.written;
}

int X509_NAME_print_ex(BIO *out, const X509_NAME *nm, int indent, unsigned long flags) {
    name_form form = {0};
    text_writer count = {0};
    if (nm == NULL || !name_form_read(flags, &form, &count)) {
        return refused("the layer prints a name under XN_FLAG_RFC2253, and under "
                       "XN_FLAG_ONELINE with either separator of one line");
    }
    int spaces = indent > 0 ? indent : 0;
    text_writer text = count;
    text.out = out;
    if (!text_put_name(&count, nm, spaces, &form)) {
        return refused("the name has an attribute type that the form does not write, or a "
                       "string that chapulin's reader does not take");
    }
    (void)text_put_name(&text, nm, spaces, &form);
    return text.failed ? -1 : text.written;
}

// The UTF-8 of a string's characters in buffer, or their count alone with
// a NULL buffer. Returns the bytes, or -1 where text_put_string returns 0
// and for text of more than INT_MAX bytes.
static int utf8_of_string(const ASN1_STRING *str, uint8_t *buffer) {
    ch_x509_range rest = {str->data, (size_t)str->length};
    uint32_t character = 0;
    int len = 0;
    int got = 0;
    if (!string_is_readable(str)) {
        return -1;
    }
    while (len <= INT_MAX - UTF8_LEN_MAX &&
           (got = ch_x509_character_next((uint8_t)str->type, &rest, &character)) == 1) {
        uint8_t utf8[UTF8_LEN_MAX];
        size_t character_len = utf8_of(character, utf8);
        if (buffer != NULL) {
            memcpy(buffer + len, utf8, character_len);
        }
        len += (int)character_len;
    }
    return got == 0 ? len : -1;
}

int ASN1_STRING_to_UTF8(unsigned char **out, const ASN1_STRING *in) {
    int len = out != NULL && in != NULL ? utf8_of_string(in, NULL) : -1;
    if (len < 0) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_UNSUPPORTED,
                 "the string has a type or a character that chapulin's reader does not take");
        return -1;
    }
    unsigned char *text = OPENSSL_malloc((size_t)len + 1);
    if (text == NULL) {
        ERRQ_PUT(ERR_LIB_ASN1, ERR_R_MALLOC_FAILURE, "no memory for a string's UTF-8");
        return -1;
    }
    (void)utf8_of_string(in, text);
    text[len] = '\0';
    *out = text;
    return len;
}

// What ASN1_STRING_print writes for one byte of a string.
static char printed_byte(uint8_t byte) {
    int kept = (byte >= ' ' && byte <= '~') || byte == '\n' || byte == '\r';
    return kept ? (char)byte : '.';
}

int ASN1_STRING_print(BIO *bp, const ASN1_STRING *v) {
    if (v == NULL) {
        return 0;
    }
    char chunk[PRINT_CHUNK_LEN];
    for (int at = 0; at < v->length; at += PRINT_CHUNK_LEN) {
        int len = v->length - at < PRINT_CHUNK_LEN ? v->length - at : PRINT_CHUNK_LEN;
        for (int i = 0; i < len; i++) {
            chunk[i] = printed_byte(v->data[at + i]);
        }
        if (BIO_write(bp, chunk, len) != len) {
            return 0;
        }
    }
    return 1;
}
