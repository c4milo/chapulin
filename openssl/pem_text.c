// The PEM text a read takes. Contract in pem_text.h.
//
// Each rule below is OpenSSL 3's, in PEM_read_bio_ex and the calls it
// makes under PEM_FLAG_EAY_COMPATIBLE, the flag of PEM_bytes_read_bio:
// get_name finds a begin line, get_header_and_data reads the lines up to
// the end line, and EVP_DecodeUpdate decodes the data. A block may hold
// a key, so the reader wipes each block's text and bytes that it does
// not hand to its caller.
#include "pem_text.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "chapulin_object.h"
#include "error_queue.h"

// The bytes a block's text takes first. A piece adds at most
// PEM_PIECE_LEN_MAX bytes, so one doubling of a full text makes space.
#define BLOCK_TEXT_CAP_MIN 4096
// The characters of a data line after a header, which OpenSSL counts as
// 65 bytes with the line break. A shorter line must be the last.
#define HEADER_DATA_LINE_LEN 64

#define TEXT_LEN(literal) (sizeof(literal) - 1)
#define BEGIN_PREFIX "-----BEGIN "
#define END_PREFIX "-----END "
#define ARMOUR_TAIL "-----"

_Static_assert(PEM_TEXT_LEN_MAX == (size_t)16 << 20, "text_ended names the bound as 16 MiB");
_Static_assert(BLOCK_TEXT_CAP_MIN > PEM_PIECE_LEN_MAX, "one doubling makes space for a piece");
_Static_assert(PEM_LABEL_LEN_MAX ==
                   PEM_PIECE_LEN_MAX - TEXT_LEN(BEGIN_PREFIX) - TEXT_LEN(ARMOUR_TAIL),
               "a label fills a begin line of one piece");

static int bio_next(void *source) {
    unsigned char byte = 0;
    return BIO_read((BIO *)source, &byte, 1) == 1 ? byte : -1;
}

static int file_next(void *source) {
    int c = getc((FILE *)source);
    return c == EOF ? -1 : c;
}

void pem_text_from_bio(pem_text *text, BIO *bio) {
    *text = (pem_text){.next = bio_next, .source = bio};
}

void pem_text_from_file(pem_text *text, FILE *file) {
    *text = (pem_text){.next = file_next, .source = file};
}

// One piece of a line: what one BIO_gets call of OpenSSL's reads.
typedef struct {
    char bytes[PEM_PIECE_LEN_MAX];
    size_t len;     // the bytes read, a line break among them
    size_t trimmed; // the bytes left after the trim below
} piece;

// OpenSSL's sanitize_line drops the bytes at a piece's end that compare
// at most ' ' as a plain char: the line break, white space, the other
// control bytes, and every byte from 0x80 where char is signed. This
// comparison is the same one, so the layer and an OpenSSL built for one
// target drop the same bytes.
static size_t trimmed_len(const piece *p) {
    size_t len = p->len;
    while (len > 0 && p->bytes[len - 1] <= ' ') {
        len--;
    }
    return len;
}

// Reads one piece: bytes up to a line break, which the piece keeps, or
// PEM_PIECE_LEN_MAX bytes. Returns its length, 0 where the text ended or
// the read took PEM_TEXT_LEN_MAX bytes.
static size_t read_piece(pem_text *text, piece *p) {
    p->len = 0;
    while (p->len < PEM_PIECE_LEN_MAX && text->taken < PEM_TEXT_LEN_MAX) {
        int c = text->next(text->source);
        if (c < 0) {
            break;
        }
        text->taken++;
        p->bytes[p->len++] = (char)c;
        if (c == '\n') {
            break;
        }
    }
    p->trimmed = trimmed_len(p);
    return p->len;
}

// OpenSSL drops a UTF-8 byte order mark from the first piece that a
// search for a begin line reads, where more bytes follow it.
static void drop_byte_order_mark(piece *p) {
    static const char mark[] = "\xef\xbb\xbf";
    if (p->len > TEXT_LEN(mark) && memcmp(p->bytes, mark, TEXT_LEN(mark)) == 0) {
        memmove(p->bytes, p->bytes + TEXT_LEN(mark), p->len - TEXT_LEN(mark));
        p->len -= TEXT_LEN(mark);
        p->trimmed = trimmed_len(p);
    }
}

// Whether a piece is a begin line: BEGIN_PREFIX, a label and ARMOUR_TAIL.
// Writes the label, which OpenSSL then reads as a string.
static int begin_label(const piece *p, char label[PEM_LABEL_LEN_MAX + 1]) {
    size_t len = p->trimmed;
    if (len < TEXT_LEN(BEGIN_PREFIX) + TEXT_LEN(ARMOUR_TAIL) ||
        memcmp(p->bytes, BEGIN_PREFIX, TEXT_LEN(BEGIN_PREFIX)) != 0 ||
        memcmp(p->bytes + len - TEXT_LEN(ARMOUR_TAIL), ARMOUR_TAIL, TEXT_LEN(ARMOUR_TAIL)) != 0) {
        return 0;
    }
    size_t label_len = len - TEXT_LEN(BEGIN_PREFIX) - TEXT_LEN(ARMOUR_TAIL);
    memcpy(label, p->bytes + TEXT_LEN(BEGIN_PREFIX), label_len);
    label[label_len] = '\0';
    return 1;
}

// Queues why a read found no line it needed: reason, or ERR_R_UNSUPPORTED
// where the read stopped at PEM_TEXT_LEN_MAX bytes. Returns 0.
static int text_ended(const pem_text *text, int reason, const char *detail) {
    if (text->taken >= PEM_TEXT_LEN_MAX) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED, "the text passes 16 MiB before the block's end");
    } else {
        ERRQ_PUT_TEXT(ERR_LIB_PEM, reason, detail);
    }
    return 0;
}

// Reads pieces up to a begin line, and writes its label. Every other
// line is read and dropped, as OpenSSL drops it. With expecting NULL, the
// call of pem_text_next, the end of the text sets text->ended and queues
// nothing.
static int find_begin(pem_text *text, char label[PEM_LABEL_LEN_MAX + 1], const char *expecting) {
    piece p;
    for (size_t pieces = 0; pieces < PEM_TEXT_LEN_MAX && read_piece(text, &p) > 0; pieces++) {
        if (pieces == 0) {
            drop_byte_order_mark(&p);
        }
        if (begin_label(&p, label)) {
            return 1;
        }
    }
    if (expecting == NULL && text->taken < PEM_TEXT_LEN_MAX) {
        text->ended = 1;
        return 0;
    }
    return text_ended(text, PEM_R_NO_START_LINE, expecting);
}

// A block's text: its header lines, then its data lines, each trimmed,
// with no line break. OpenSSL takes the lines before the block's first
// blank line as its header, and every line as data where the block has
// no blank line. It also starts a header at a line that holds a colon.
// A block with such a line and no blank line fails either way: its data
// is empty, or holds the colon, which is no base64. So this reader keeps
// no state for it.
typedef struct {
    uint8_t *text;
    size_t len;
    size_t cap;
    size_t data_start; // where the data begins: the header's length
    int header_done;   // a blank line ended the header
    int partial;       // the last piece filled PEM_PIECE_LEN_MAX bytes and held no line break
    int short_seen;    // a data line after a header held fewer than HEADER_DATA_LINE_LEN characters
} block_text;

static int append(block_text *body, const char *bytes, size_t n) {
    if (n > body->cap - body->len) {
        size_t cap = body->cap == 0 ? BLOCK_TEXT_CAP_MIN : body->cap * 2;
        uint8_t *grown = OPENSSL_malloc(cap);
        if (grown == NULL) {
            ERRQ_PUT(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE, NULL);
            return 0;
        }
        if (body->len != 0) {
            memcpy(grown, body->text, body->len);
        }
        OPENSSL_clear_free(body->text, body->cap);
        body->text = grown;
        body->cap = cap;
    }
    memcpy(body->text + body->len, bytes, n);
    body->len += n;
    return 1;
}

// A blank line ends the header, after the line break of a long line,
// which OpenSSL reads as a piece of its own and skips. A second one ends
// the read. Returns 1 to read on, or 0 with an error queued.
static int blank_piece(block_text *body, int after_partial) {
    if (after_partial) {
        return 1;
    }
    if (body->header_done) {
        ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_END_LINE, "a second blank line in the block");
        return 0;
    }
    body->header_done = 1;
    body->data_start = body->len;
    return 1;
}

// The end line must name the begin line's label. Returns 2 for the end of
// the block, or 0 with an error queued. An end line that the text bound
// cut is no end line the text holds, so text_ended names the bound.
static int end_piece(const pem_text *text, const piece *p, const char *label) {
    size_t label_len = strlen(label);
    size_t at = TEXT_LEN(END_PREFIX) + label_len;
    if (p->trimmed != at + TEXT_LEN(ARMOUR_TAIL) ||
        memcmp(p->bytes + TEXT_LEN(END_PREFIX), label, label_len) != 0 ||
        memcmp(p->bytes + at, ARMOUR_TAIL, TEXT_LEN(ARMOUR_TAIL)) != 0) {
        return text_ended(text, PEM_R_BAD_END_LINE, "the end line differs from the begin line");
    }
    return 2;
}

// After a header, each data line holds HEADER_DATA_LINE_LEN characters
// but the last. Returns 1 to read on, or 0 with an error queued.
static int data_line_length(block_text *body, size_t len) {
    if (!body->header_done) {
        return 1;
    }
    if (len > HEADER_DATA_LINE_LEN) {
        ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE, "a data line after a header is too long");
        return 0;
    }
    if (len < HEADER_DATA_LINE_LEN) {
        body->short_seen = 1;
    }
    return 1;
}

// One piece after the begin line. Returns 1 to read on, 2 at the end
// line, or 0 with an error queued.
static int body_piece(const pem_text *text, block_text *body, const piece *p, const char *label) {
    int after_partial = body->partial;
    body->partial = p->len == PEM_PIECE_LEN_MAX && p->bytes[PEM_PIECE_LEN_MAX - 1] != '\n';
    if (p->trimmed == 0) {
        return blank_piece(body, after_partial);
    }
    if (p->trimmed >= TEXT_LEN(END_PREFIX) &&
        memcmp(p->bytes, END_PREFIX, TEXT_LEN(END_PREFIX)) == 0) {
        return end_piece(text, p, label);
    }
    if (body->short_seen) {
        ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_END_LINE, "a data line after a short one");
        return 0;
    }
    return append(body, p->bytes, p->trimmed) && data_line_length(body, p->trimmed);
}

// Reads a block's lines up to its end line. Returns 1, or 0 with an
// error queued.
static int read_body(pem_text *text, const char *label, block_text *body) {
    piece p;
    int read = -1; // no end line yet
    for (size_t pieces = 0; pieces < PEM_TEXT_LEN_MAX && read < 0 && read_piece(text, &p) > 0;
         pieces++) {
        int rc = body_piece(text, body, &p, label);
        if (rc != 1) {
            read = rc == 2;
        }
    }
    // The piece holds a line of the block's base64, which spells a key's
    // bytes where the block is a key.
    OPENSSL_cleanse(&p, sizeof p);
    return read >= 0 ? read : text_ended(text, PEM_R_BAD_END_LINE, "the block has no end line");
}

// Decodes a block's data into block->der. Returns 1, or 0 with an error
// queued.
static int decode_data(const block_text *body, pem_block *block) {
    size_t data_len = body->len - body->data_start;
    if (data_len == 0) {
        ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE, "the block holds no data");
        return 0;
    }
    size_t cap = CH_BASE64_DECODED_LEN_MAX(data_len);
    uint8_t *der = OPENSSL_malloc(cap > 0 ? cap : 1);
    if (der == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    if (ch_base64_decode(body->text + body->data_start, data_len, der, cap, &block->der_len) !=
        CH_OK) {
        OPENSSL_clear_free(der, cap);
        ERRQ_PUT(ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE, NULL);
        return 0;
    }
    block->der = der;
    return 1;
}

// Reads the next block of any label. Writes its header's length to
// *header_len. Returns 1, or 0 with an error queued.
static int read_block(pem_text *text, const char *expecting, pem_block *block, size_t *header_len) {
    block_text body = {0};
    block->der = NULL;
    block->der_len = 0;
    int read = find_begin(text, block->label, expecting) && read_body(text, block->label, &body) &&
               decode_data(&body, block);
    *header_len = body.data_start;
    OPENSSL_clear_free(body.text, body.cap);
    return read;
}

int pem_text_read(pem_text *text, int (*wanted)(const char *label), const char *expecting,
                  pem_block *block) {
    // Each block takes two pieces or more, so the text bound ends the
    // loop first.
    for (size_t blocks = 0; blocks < PEM_TEXT_LEN_MAX; blocks++) {
        size_t header_len = 0;
        if (!read_block(text, expecting, block, &header_len)) {
            return 0;
        }
        if (wanted(block->label) && header_len == 0) {
            return 1;
        }
        OPENSSL_clear_free(block->der, block->der_len);
        block->der = NULL;
        if (wanted(block->label)) {
            ERRQ_PUT(ERR_LIB_PEM, ERR_R_UNSUPPORTED,
                     "the block has a header: the layer reads no block under a password");
            return 0;
        }
    }
    return text_ended(text, PEM_R_NO_START_LINE, expecting);
}

int pem_text_next(pem_text *text, pem_block *block, size_t *header_len) {
    text->ended = 0;
    if (read_block(text, NULL, block, header_len)) {
        return 1;
    }
    return text->ended ? 0 : -1;
}
