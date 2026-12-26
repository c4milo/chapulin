// EVP_EncodeBlock: a block of bytes as base64 text, over chapulin's
// encoder (scram.h). Contract in openssl/evp.h.
#include <limits.h>

#include <openssl/err.h>
#include <openssl/evp.h>

#include "chapulin_object.h"
#include "error_queue.h"

int EVP_EncodeBlock(unsigned char *t, const unsigned char *f, int n) {
    if (t == NULL || (f == NULL && n > 0)) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER, NULL);
        return -1;
    }
    if (n <= 0) {
        t[0] = '\0';
        return 0;
    }
    size_t len = CH_BASE64_LEN((size_t)n);
    // The length is an int, so a text longer than INT_MAX has no length
    // to return.
    if (len > INT_MAX) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_PASSED_INVALID_ARGUMENT,
                 "the base64 text of n bytes is longer than INT_MAX");
        return -1;
    }
    size_t written = 0;
    // t holds len bytes and the NUL, so the encoder has all the buffer it
    // needs and returns CH_OK.
    if (ch_base64_encode(f, (size_t)n, t, len, &written) != CH_OK) {
        ERRQ_PUT(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR, "chapulin refused the base64 buffer");
        return -1;
    }
    t[written] = '\0';
    return (int)written;
}
