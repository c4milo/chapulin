// DH parameters, of which the layer keeps nothing. Contracts in
// openssl/dh.h and openssl/pem.h.
//
// A server of TLS 1.2 or older runs DHE over the parameters a program
// sets. TLS 1.3 negotiates a named group in the key_share and
// supported_groups extensions (RFC 9846 §4.2.7, §4.2.8) and reads no
// parameters, in OpenSSL as in chapulin. So SSL_CTX_set_tmp_dh keeps
// nothing (ssl_ctx.c), and DH_check calls no parameters good
// (docs/decisions.md 253).
//
// The reads still refuse a file that holds no block of DH parameters,
// so a program learns that it named the wrong file. This file splits the
// text into lines and compares the block's two armour lines with
// constants. chapulin decodes the base64 (scram.h, ch_base64_decode) and
// opens the DER SEQUENCE (x509_fields.h, ch_x509_sequence_open). The
// reads take no INTEGER out of that SEQUENCE, because no call uses one.
#include "chapulin_object.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "error_queue.h"

// The most bytes of text a read takes before the block's end line: far
// above any file of DH parameters. OpenSSL's largest modulus, 10,000
// bits, makes a block of under 2 kB.
#define DH_TEXT_LEN_MAX ((size_t)1 << 20)
// The most base64 characters a block holds, for 3,072 bytes of DER.
#define DH_BASE64_LEN_MAX 4096
#define DH_DER_LEN_MAX CH_BASE64_DECODED_LEN_MAX(DH_BASE64_LEN_MAX)
// The longest line a read keeps, without its line break. RFC 7468 §2
// writes 64 base64 characters a line. A longer line before the block is
// read and dropped, and a longer line inside it is refused.
#define DH_LINE_LEN_MAX 80

#define DH_BEGIN_LINE "-----BEGIN " PEM_STRING_DHPARAMS "-----"
#define DH_END_LINE "-----END " PEM_STRING_DHPARAMS "-----"

struct dh_st {
    // OpenSSL counts the references to each object. The layer has no
    // DH_up_ref, so the count is 1 until DH_free.
    int references;
};

// The text of a read, one byte at a time: from a BIO or from a FILE.
typedef struct {
    int (*next)(void *source); // the next byte, or -1 at the end
    void *source;
    size_t taken; // the bytes read so far
    char line[DH_LINE_LEN_MAX];
    size_t line_len;
    int line_long; // 1 for a line of more than DH_LINE_LEN_MAX bytes
} text_reader;

static int bio_next(void *source) {
    unsigned char byte = 0;
    return BIO_read((BIO *)source, &byte, 1) == 1 ? byte : -1;
}

static int file_next(void *source) {
    int c = getc((FILE *)source);
    return c == EOF ? -1 : c;
}

// Reads one line, without its line break. Returns 1 for a line, and 0
// where the text ended or DH_TEXT_LEN_MAX bytes were read before one.
// The read stops after the line break, so a BIO keeps the bytes after it.
static int read_line(text_reader *reader) {
    reader->line_len = 0;
    reader->line_long = 0;
    int read_any = 0;
    while (reader->taken < DH_TEXT_LEN_MAX) {
        int c = reader->next(reader->source);
        if (c < 0) {
            break;
        }
        reader->taken++;
        read_any = 1;
        if (c == '\n') {
            return 1;
        }
        if (reader->line_len == sizeof reader->line) {
            reader->line_long = 1;
        } else {
            reader->line[reader->line_len++] = (char)c;
        }
    }
    return read_any;
}

// The line's length without the spaces, tabs and carriage return that
// end it.
static size_t line_trimmed_len(const text_reader *reader) {
    size_t len = reader->line_len;
    while (len > 0 && (reader->line[len - 1] == ' ' || reader->line[len - 1] == '\t' ||
                       reader->line[len - 1] == '\r')) {
        len--;
    }
    return len;
}

// Whether the line is the armour line text and nothing else.
static int line_is(const text_reader *reader, const char *text) {
    size_t len = line_trimmed_len(reader);
    return !reader->line_long && len == strlen(text) && memcmp(reader->line, text, len) == 0;
}

// Reads lines up to the block's begin line. Each line takes one byte or
// more, so DH_TEXT_LEN_MAX bounds the lines. Lines of other blocks are
// read and dropped, as OpenSSL drops them.
static int find_begin(text_reader *reader) {
    for (size_t lines = 0; lines < DH_TEXT_LEN_MAX && read_line(reader); lines++) {
        if (line_is(reader, DH_BEGIN_LINE)) {
            return 1;
        }
    }
    ERRQ_PUT(ERR_LIB_PEM, PEM_R_NO_START_LINE, "the text holds no block of DH PARAMETERS");
    return 0;
}

// Appends one line of the block to the base64 text. Returns 1, or 0
// with an error queued.
static int take_body_line(const text_reader *reader, uint8_t *text, size_t *text_len) {
    size_t len = line_trimmed_len(reader);
    if (reader->line_long) {
        ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE, "a line of the block is too long");
        return 0;
    }
    if (len > DH_BASE64_LEN_MAX - *text_len) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED, "the block holds too many base64 characters");
        return 0;
    }
    // RFC 7468 §2: a header line, such as an encrypted block's, holds a
    // colon, which base64 does not.
    if (memchr(reader->line, ':', len) != NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED, "the block has a header line");
        return 0;
    }
    memcpy(text + *text_len, reader->line, len);
    *text_len += len;
    return 1;
}

// Reads the block's lines up to its end line into text. Returns 1, or 0
// with an error queued.
static int read_body(text_reader *reader, uint8_t *text, size_t *text_len) {
    *text_len = 0;
    for (size_t lines = 0; lines < DH_TEXT_LEN_MAX && read_line(reader); lines++) {
        if (line_is(reader, DH_END_LINE)) {
            return 1;
        }
        if (!take_body_line(reader, text, text_len)) {
            return 0;
        }
    }
    ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_END_LINE, "the block of DH PARAMETERS has no end line");
    return 0;
}

// Whether the base64 text is one DER SEQUENCE. Returns 1, or 0 with an
// error queued.
static int body_is_sequence(const uint8_t *text, size_t text_len) {
    uint8_t der[DH_DER_LEN_MAX];
    size_t der_len = 0;
    if (ch_base64_decode(text, text_len, der, sizeof der, &der_len) != CH_OK) {
        ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE, NULL);
        return 0;
    }
    ch_x509_range tlv = {der, der_len};
    ch_x509_range content = {NULL, 0};
    if (ch_x509_sequence_open(&tlv, &content) != CH_OK) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_ASN1_LIB, "the block's bytes are not one DER SEQUENCE");
        return 0;
    }
    return 1;
}

static void dh_release(DH *dh) {
    if (dh != NULL && --dh->references == 0) {
        OPENSSL_free(dh);
    }
}

// The read both PEM calls make.
static DH *read_params(text_reader *reader, DH **x) {
    uint8_t text[DH_BASE64_LEN_MAX];
    size_t text_len = 0;
    if (!find_begin(reader) || !read_body(reader, text, &text_len) ||
        !body_is_sequence(text, text_len)) {
        return NULL;
    }
    DH *dh = OPENSSL_zalloc(sizeof *dh);
    if (dh == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    dh->references = 1;
    if (x != NULL) {
        dh_release(*x);
        *x = dh;
    }
    return dh;
}

DH *PEM_read_bio_DHparams(BIO *out, DH **x, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    if (out == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    text_reader reader = {.next = bio_next, .source = out};
    return read_params(&reader, x);
}

DH *PEM_read_DHparams(FILE *out, DH **x, pem_password_cb *cb, void *u) {
    (void)cb;
    (void)u;
    if (out == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    text_reader reader = {.next = file_next, .source = out};
    return read_params(&reader, x);
}

void DH_free(DH *dh) {
    dh_release(dh);
}

int DH_check(const DH *dh, int *codes) {
    if (codes != NULL) {
        *codes = 0;
    }
    ERRQ_PUT(ERR_LIB_DH, dh == NULL ? ERR_R_PASSED_NULL_PARAMETER : ERR_R_UNSUPPORTED,
             "TLS 1.3 uses no DH parameters, so the layer calls none good");
    return 0;
}
