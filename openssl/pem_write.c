// Contract in pem_write.h.
#include "pem_write.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>

#include "chapulin_object.h"
#include "error_queue.h"

#define BEGIN_PREFIX "-----BEGIN "
#define END_PREFIX "\n-----END "
#define ARMOUR_TAIL "-----\n"
#define TEXT_LEN(literal) (sizeof(literal) - 1)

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
    // The room after the begin line holds CH_BASE64_LEN(der_len) bytes,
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
