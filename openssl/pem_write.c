// Contract in pem_write.h.
#include "pem_write.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>

#include "chapulin_object.h"
#include "error_queue.h"

#define BEGIN_PREFIX "-----BEGIN "
#define END_PREFIX "\n-----END "
// The end line's prefix after a line break that the text holds already.
#define END_LINE_PREFIX "-----END "
#define ARMOUR_TAIL "-----\n"
#define TEXT_LEN(literal) (sizeof(literal) - 1)

// The bytes that one whole line of a block's base64 holds, 16 groups of
// 3, which make its 64 characters (RFC 7468 section 2).
#define LINE_DER_LEN 48

// Writes the begin or the end line of label at *at, and moves *at past it.
static void put_line(uint8_t *text, size_t *at, const char *prefix, size_t prefix_len,
                     const char *label, size_t label_len) {
    memcpy(text + *at, prefix, prefix_len);
    memcpy(text + *at + prefix_len, label, label_len);
    memcpy(text + *at + prefix_len + label_len, ARMOUR_TAIL, TEXT_LEN(ARMOUR_TAIL));
    *at += prefix_len + label_len + TEXT_LEN(ARMOUR_TAIL);
}

uint8_t *pem_write_block(const char *label, const uint8_t *der, size_t der_len, size_t *pem_len) {
    size_t label_len = strlen(label);
    size_t body_at = TEXT_LEN(BEGIN_PREFIX) + label_len + TEXT_LEN(ARMOUR_TAIL);
    size_t base64_len = CH_BASE64_LEN(der_len);
    size_t len = body_at + base64_len + TEXT_LEN(END_PREFIX) + label_len + TEXT_LEN(ARMOUR_TAIL);
    uint8_t *text = OPENSSL_malloc(len);
    size_t written = 0;
    // The buffer after the begin line holds CH_BASE64_LEN(der_len) bytes,
    // all that the encoder needs, so it fails only with no text.
    if (text == NULL ||
        ch_base64_encode(der, der_len, text + body_at, base64_len, &written) != CH_OK) {
        OPENSSL_free(text);
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    size_t at = 0;
    put_line(text, &at, BEGIN_PREFIX, TEXT_LEN(BEGIN_PREFIX), label, label_len);
    at += written;
    put_line(text, &at, END_PREFIX, TEXT_LEN(END_PREFIX), label, label_len);
    *pem_len = at;
    return text;
}

uint8_t *pem_write_lines(const char *label, const uint8_t *der, size_t der_len, size_t *pem_len) {
    size_t label_len = strlen(label);
    size_t lines = (der_len + LINE_DER_LEN - 1) / LINE_DER_LEN;
    // Each line but the last holds LINE_DER_LEN bytes, whole groups of
    // 3, so the lines hold CH_BASE64_LEN(der_len) characters in all, and
    // one line break each.
    size_t len = TEXT_LEN(BEGIN_PREFIX) + label_len + TEXT_LEN(ARMOUR_TAIL) +
                 CH_BASE64_LEN(der_len) + lines + TEXT_LEN(END_LINE_PREFIX) + label_len +
                 TEXT_LEN(ARMOUR_TAIL);
    uint8_t *text = OPENSSL_malloc(len);
    if (text == NULL) {
        ERRQ_PUT(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE, NULL);
        return NULL;
    }
    size_t at = 0;
    put_line(text, &at, BEGIN_PREFIX, TEXT_LEN(BEGIN_PREFIX), label, label_len);
    for (size_t done = 0; done < der_len; done += LINE_DER_LEN) {
        size_t take = der_len - done < LINE_DER_LEN ? der_len - done : LINE_DER_LEN;
        size_t written = 0;
        // The buffer after at holds this line and each line after it, so
        // the encoder does not fail.
        if (ch_base64_encode(der + done, take, text + at, len - at, &written) != CH_OK) {
            OPENSSL_free(text);
            ERRQ_PUT(ERR_LIB_PEM, ERR_R_INTERNAL_ERROR, NULL);
            return NULL;
        }
        at += written;
        text[at] = '\n';
        at++;
    }
    put_line(text, &at, END_LINE_PREFIX, TEXT_LEN(END_LINE_PREFIX), label, label_len);
    *pem_len = at;
    return text;
}
