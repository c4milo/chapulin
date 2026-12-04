// The PEM text that OpenSSL's PEM reads take (RFC 7468): one block a
// call, from a BIO or from a FILE. The layer's PEM reads include this
// header, and a program sees none of it.
//
// OpenSSL's PEM_bytes_read_bio reads each block it passes whole, decodes
// its base64, and fails the read where one does not decode. This reader
// does the same, by the line rules of OpenSSL 3's PEM_read_bio_ex, so the
// layer takes no text that OpenSSL refuses. Where the two differ, this
// reader refuses: its base64 decoder, chapulin's ch_base64_decode, takes
// no white space inside a line and no padding bit set (scram.h).
#ifndef CHAPULIN_OPENSSL_PEM_TEXT_H
#define CHAPULIN_OPENSSL_PEM_TEXT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <openssl/bio.h>

// The most bytes of text one read takes. A read that passes the bound
// before its block's end line fails, so the bound is the longest block
// too: far above any certificate, key or bundle a program loads.
#define PEM_TEXT_LEN_MAX ((size_t)1 << 24)
// The most bytes one piece of a line holds. OpenSSL reads a line with
// BIO_gets into 255 bytes, its terminator among them, so a longer line
// reaches it as two pieces or more.
#define PEM_PIECE_LEN_MAX 254
// The longest label a begin line of one piece carries: the piece less
// "-----BEGIN " and "-----".
#define PEM_LABEL_LEN_MAX (PEM_PIECE_LEN_MAX - 16)

// The text of one read: a byte at a time from its source.
typedef struct {
    int (*next)(void *source); // the next byte, or -1 at the end
    void *source;
    size_t taken; // the bytes this read took
    int ended;    // 1 once pem_text_next found the text's end before a begin line
} pem_text;

// A block that a read takes: its label, and its base64 decoded.
typedef struct {
    char label[PEM_LABEL_LEN_MAX + 1]; // with a terminator
    uint8_t *der;                      // from OPENSSL_malloc: the caller frees it
    size_t der_len;
} pem_block;

// Starts a read of bio, or of a file the program opened. Each read stops
// after its block's end line, so the next read of the same source finds
// the next block.
void pem_text_from_bio(pem_text *text, BIO *bio);
void pem_text_from_file(pem_text *text, FILE *file);

// Reads blocks until one whose label wanted takes, as OpenSSL's
// PEM_bytes_read_bio does, and writes it to *block. wanted takes the
// label as a string; OpenSSL cuts a label at a zero byte, and so does
// this reader. expecting is a constant string, such as OpenSSL's
// "Expecting: CERTIFICATE". The block's header must be empty: the layer reads no
// block under a password. Returns 1. Returns 0 with an error queued and
// nothing to free:
//  - PEM_R_NO_START_LINE, with expecting as the error's text, where the
//    text ends before such a block;
//  - PEM_R_BAD_END_LINE for a block with no end line or whose end line
//    differs from its begin line, a second blank line, and a data line
//    after a short one;
//  - PEM_R_BAD_BASE64_DECODE for a block, of any label, whose text does
//    not decode or holds no byte, and for a data line after a header that
//    holds more than 64 characters, where OpenSSL queues no error;
//  - ERR_R_UNSUPPORTED for a header line in the block taken, and for a
//    read that stops at PEM_TEXT_LEN_MAX bytes before its block's end;
//  - ERR_R_MALLOC_FAILURE where an allocation fails.
int pem_text_read(pem_text *text, int (*wanted)(const char *label), const char *expecting,
                  pem_block *block);

// Reads the next block of any label, as OpenSSL's PEM_read_bio does, and
// writes it to *block and the length of its header's text to
// *header_len: 0 for a block with no header line. Returns 1. Returns 0,
// with nothing queued and nothing to free, where the text ends before a
// begin line: the end that OpenSSL's PEM_X509_INFO_read_bio takes. Returns
// -1, with an error queued as pem_text_read queues it and nothing to
// free, for a block that does not read.
int pem_text_next(pem_text *text, pem_block *block, size_t *header_len);

#endif
