// The write side of the error queue (openssl/err.h). Every call of the
// layer that fails puts one code on the calling thread's queue through
// ERRQ_PUT, with a text that says what the layer refused in this case.
#ifndef CHAPULIN_OPENSSL_ERROR_QUEUE_H
#define CHAPULIN_OPENSSL_ERROR_QUEUE_H

#include <openssl/err.h>

// How many codes one thread's queue holds: OpenSSL 3's ERR_NUM_ERRORS.
#define ERRQ_ENTRIES 16

// Puts ERR_PACK(lib, 0, reason) on this thread's queue. detail is a
// constant string that ERR_print_errors_fp writes after the reason, or
// NULL. A full queue drops its oldest code.
void errq_put(int lib, int reason, const char *file, int line, const char *detail);
// Puts the system error errno_value on the queue, as ERR_SYSTEM_FLAG
// with the value below it.
void errq_put_system(int errno_value, const char *file, int line, const char *detail);

#define ERRQ_PUT(lib, reason, detail) errq_put((lib), (reason), __FILE__, __LINE__, (detail))
#define ERRQ_PUT_SYSTEM(errno_value, detail)                                                       \
    errq_put_system((errno_value), __FILE__, __LINE__, (detail))

// The text of a reason of library lib, or NULL where the layer has none
// (error_text.c).
const char *errq_reason_text(int lib, int reason);

#endif
