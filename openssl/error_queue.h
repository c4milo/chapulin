// The write side of the error queue (openssl/err.h). Every call of the
// layer that fails puts one code on the calling thread's queue through
// ERRQ_PUT, with a text that says what the layer refused in this case.
//
// An entry holds its own copy of that text and no address of it. A program
// may free or reuse a file's path before it prints the queue, as it may
// with OpenSSL, which copies its error data (INV-96).
#ifndef CHAPULIN_OPENSSL_ERROR_QUEUE_H
#define CHAPULIN_OPENSSL_ERROR_QUEUE_H

#include <openssl/err.h>

// How many codes one thread's queue holds: OpenSSL 3's ERR_NUM_ERRORS.
#define ERRQ_ENTRIES 16

// The buffer of an entry's text, with the terminator. It holds each text
// that the layer writes out. The queue cuts a longer text, as a path can
// be, to the bytes that fit.
#define ERRQ_DETAIL_CAP 256

// Puts ERR_PACK(lib, 0, reason) on this thread's queue. detail is the
// text that ERR_print_errors_fp writes after the reason, or NULL. The
// queue copies it. A full queue drops its oldest code. file is __FILE__,
// which the macros below pass: the queue keeps that address, because
// ERR_get_error_line gives it to the program.
void errq_put(int lib, int reason, const char *file, int line, const char *detail);
// Puts the system error errno_value on the queue, as ERR_SYSTEM_FLAG
// with the value below it.
void errq_put_system(int errno_value, const char *file, int line, const char *detail);

// detail, where it is a string literal that the buffer holds, or NULL. Any
// other text is a compile error, so no call queues a program's bytes by
// accident. gcc and clang answer 1 for __builtin_constant_p of a pointer
// only where it is NULL or a literal's address.
#define ERRQ_CONSTANT(detail)                                                                      \
    ((void)sizeof(struct {                                                                         \
         _Static_assert(__builtin_constant_p(detail),                                              \
                        "the text is no string literal: ERRQ_PUT_TEXT takes it");                  \
         _Static_assert(sizeof(detail) <= ERRQ_DETAIL_CAP, "the text passes ERRQ_DETAIL_CAP");     \
         int unused;                                                                               \
     }),                                                                                           \
     (detail))

#define ERRQ_PUT(lib, reason, detail)                                                              \
    errq_put((lib), (reason), __FILE__, __LINE__, ERRQ_CONSTANT(detail))
#define ERRQ_PUT_SYSTEM(errno_value, detail)                                                       \
    errq_put_system((errno_value), __FILE__, __LINE__, ERRQ_CONSTANT(detail))
// The same two for a text that the call does not write out: a parameter,
// one of two literals, or a path that the program passed.
#define ERRQ_PUT_TEXT(lib, reason, detail) errq_put((lib), (reason), __FILE__, __LINE__, (detail))
#define ERRQ_PUT_SYSTEM_TEXT(errno_value, detail)                                                  \
    errq_put_system((errno_value), __FILE__, __LINE__, (detail))

// The text of a reason of library lib, or NULL where the layer has none
// (error_text.c).
const char *errq_reason_text(int lib, int reason);

#endif
