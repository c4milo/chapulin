// A certificate's serial number, and the BIGNUM a program prints it
// through. Contracts in openssl/x509.h, asn1.h, bn.h and x509_object.h.
//
// chapulin's reader gives the INTEGER as its sign and its absolute value
// (x509_fields.h, ch_x509_integer_read), which is how OpenSSL holds one.
// This file allocates the room for them and reads no byte of the
// certificate. BN_bn2dec divides the absolute value by ten, which is
// arithmetic on a number and reads no encoding.
#include "x509_object.h"

#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#include "error_queue.h"

// The decimal digits one byte of a number adds, at most: 8 bits are
// under 2.41 digits.
#define DIGITS_PER_BYTE 3

struct bignum_st {
    int negative;   // 1 for a number below zero
    size_t len;     // 1 or more
    uint8_t *bytes; // the absolute value, most significant byte first
};

int x509_serial_read(X509 *x) {
    const ch_x509_range *content = &x->fields.serial;
    size_t len = 0;
    uint8_t negative = 0;
    uint8_t *abs = OPENSSL_malloc(content->len);
    if (abs == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        return 0;
    }
    // ch_x509_fields_read gave a content of one byte or more in its
    // shortest form, which this call takes.
    if (ch_x509_integer_read(content, abs, content->len, &len, &negative) != CH_OK) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_UNSUPPORTED,
                 "chapulin's reader does not take the certificate's serial number");
        OPENSSL_free(abs);
        return 0;
    }
    // A length the readers give is 65,535 at most (x509_fields.h).
    x->serial.length = (int)len;
    x->serial.type = negative != 0 ? V_ASN1_NEG_INTEGER : V_ASN1_INTEGER;
    x->serial.data = abs;
    x->serial.flags = 0;
    return 1;
}

ASN1_INTEGER *X509_get_serialNumber(X509 *x) {
    return &x->serial;
}

BIGNUM *ASN1_INTEGER_to_BN(const ASN1_INTEGER *ai, BIGNUM *bn) {
    if (ai == NULL || (ai->type & ~V_ASN1_NEG) != V_ASN1_INTEGER || ai->length < 1) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_PASSED_INVALID_ARGUMENT, "the string is no INTEGER");
        return NULL;
    }
    uint8_t *bytes = OPENSSL_memdup(ai->data, (size_t)ai->length);
    BIGNUM *number = bn != NULL ? bn : OPENSSL_zalloc(sizeof *number);
    if (bytes == NULL || number == NULL) {
        ERRQ_PUT(ERR_LIB_X509, ERR_R_MALLOC_FAILURE, NULL);
        OPENSSL_free(bytes);
        // A BIGNUM this call made is freed, and the caller's is kept.
        OPENSSL_free(bn == NULL ? number : NULL);
        return NULL;
    }
    OPENSSL_free(number->bytes);
    number->bytes = bytes;
    number->len = (size_t)ai->length;
    number->negative = (ai->type & V_ASN1_NEG) != 0;
    return number;
}

void BN_free(BIGNUM *a) {
    if (a == NULL) {
        return;
    }
    OPENSSL_free(a->bytes);
    OPENSSL_free(a);
}

// Divides the len bytes at number, a number with its most significant
// byte first, by ten, in place. Returns the remainder.
static unsigned divide_by_ten(uint8_t *number, size_t len) {
    unsigned remainder = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned part = (remainder << 8) | number[i];
        number[i] = (uint8_t)(part / 10);
        remainder = part % 10;
    }
    return remainder;
}

char *BN_bn2dec(const BIGNUM *a) {
    if (a == NULL) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return NULL;
    }
    // The digits, behind a sign and before the terminator.
    size_t cap = a->len * DIGITS_PER_BYTE + 2;
    char *text = OPENSSL_malloc(cap);
    uint8_t *rest = OPENSSL_memdup(a->bytes, a->len);
    if (text == NULL || rest == NULL) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE, NULL);
        OPENSSL_free(text);
        OPENSSL_free(rest);
        return NULL;
    }
    // Each pass divides what is left of the number by ten and writes the
    // remainder, the next digit, to the left of the digits before it.
    // The bytes rest[0 .. top) are 0, so the number is 0 once top is
    // a->len. A number has a->len * DIGITS_PER_BYTE digits at most.
    size_t at = cap - 1;
    size_t top = 0;
    text[at] = '\0';
    for (size_t pass = 0; pass < a->len * DIGITS_PER_BYTE && top < a->len; pass++) {
        at--;
        text[at] = (char)('0' + divide_by_ten(rest + top, a->len - top));
        while (top < a->len && rest[top] == 0) {
            top++;
        }
    }
    if (a->negative != 0) {
        at--;
        text[at] = '-';
    }
    memmove(text, text + at, cap - at);
    OPENSSL_free(rest);
    return text;
}
