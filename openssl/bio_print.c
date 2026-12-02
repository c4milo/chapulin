// BIO_printf: text that printf formats, written to a BIO. Contract in
// openssl/bio.h.
#include "bio_types.h"

#include <stdarg.h>
#include <stdio.h>

#include "error_queue.h"

// The longest text BIO_printf formats on its own frame, with its
// terminator. A longer text takes an allocation.
#define PRINT_FRAME_LEN 256

int BIO_printf(BIO *bio, const char *format, ...) {
    char frame[PRINT_FRAME_LEN];
    va_list args;
    va_start(args, format);
    int len = vsnprintf(frame, sizeof frame, format, args);
    va_end(args);
    if (len < 0) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_PASSED_INVALID_ARGUMENT, "printf formats no text of this");
        return -1;
    }
    if ((size_t)len < sizeof frame) {
        return BIO_write(bio, frame, len);
    }
    char *text = OPENSSL_malloc((size_t)len + 1);
    if (text == NULL) {
        ERRQ_PUT(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE, NULL);
        return -1;
    }
    va_start(args, format);
    (void)vsnprintf(text, (size_t)len + 1, format, args);
    va_end(args);
    int written = BIO_write(bio, text, len);
    OPENSSL_free(text);
    return written;
}
