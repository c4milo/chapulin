// What a program reads of a BIGNUM beside its decimal text: its length
// in bits and its hexadecimal text, and the call that wipes it. Contracts
// in openssl/bn.h and bignum.h.
//
// A BIGNUM holds a number that chapulin's readers gave (bignum.h). This
// file counts and writes the bits of that number, and reads no encoding.
#include "bignum.h"

#include <limits.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#include "error_queue.h"

#define BITS_PER_BYTE 8
#define BITS_PER_DIGIT 4
#define DIGITS_PER_BYTE 2
#define DIGIT_MASK 0x0f

static const char hex_digits[] = "0123456789ABCDEF";

size_t bignum_value_bits(const uint8_t *value, size_t len) {
    size_t at = 0;
    while (at < len && value[at] == 0) {
        at++;
    }
    if (at == len) {
        return 0;
    }
    size_t bits = (len - at - 1) * BITS_PER_BYTE;
    for (uint8_t first = value[at]; first != 0; first >>= 1) {
        bits++;
    }
    return bits;
}

int BN_num_bits(const BIGNUM *a) {
    if (a == NULL) {
        return 0;
    }
    // A number that the layer's calls make holds 65,535 bytes at most
    // (x509_fields.h). A longer one of a program's own counts as INT_MAX.
    size_t bits = bignum_value_bits(a->bytes, a->len);
    return bits > INT_MAX ? INT_MAX : (int)bits;
}

void BN_clear_free(BIGNUM *a) {
    if (a == NULL) {
        return;
    }
    OPENSSL_clear_free(a->bytes, a->len);
    OPENSSL_clear_free(a, sizeof *a);
}

// Writes the number's sign and digits to text, which has space for two
// digits a byte and a sign. Returns the characters written.
static size_t hex_text(const BIGNUM *a, char *text) {
    size_t at = 0;
    int started = 0;
    if (a->negative != 0) {
        text[at] = '-';
        at++;
    }
    for (size_t digit = 0; digit < a->len * DIGITS_PER_BYTE; digit++) {
        // The upper half of each byte is its first digit.
        unsigned shift = digit % DIGITS_PER_BYTE == 0 ? BITS_PER_DIGIT : 0;
        unsigned value = (a->bytes[digit / DIGITS_PER_BYTE] >> shift) & DIGIT_MASK;
        if (value != 0 || started) {
            text[at] = hex_digits[value];
            at++;
            started = 1;
        }
    }
    if (!started) {
        text[at] = '0';
        at++;
    }
    return at;
}

int BN_print(BIO *bio, const BIGNUM *a) {
    if (bio == NULL || a == NULL || a->len > (INT_MAX - 1) / DIGITS_PER_BYTE) {
        return 0;
    }
    char *text = OPENSSL_malloc(a->len * DIGITS_PER_BYTE + 1);
    if (text == NULL) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    size_t len = hex_text(a, text);
    // One write, so a BIO takes the whole text or none of it.
    int written = BIO_write(bio, text, (int)len);
    OPENSSL_free(text);
    return written == (int)len;
}
