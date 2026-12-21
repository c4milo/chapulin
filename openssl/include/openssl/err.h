// The error queue. Each thread has one: a call that fails writes one or
// more error codes to the queue of the thread it ran on, and the program
// reads them with ERR_get_error. The queue holds ERR_NUM_ERRORS codes and
// drops the oldest for a newer one. It allocates nothing. It copies the
// text that ERR_print_errors_fp writes after a code, a file's path among
// them, up to 255 bytes. So a program may free or reuse the path first.
//
// A code packs a library number and a reason, as OpenSSL 3 packs them: a
// system error is ERR_SYSTEM_FLAG with errno below it, and any other code
// is the library in bits 23 to 30 and the reason in the 23 bits below.
#ifndef OPENSSL_ERR_H
#define OPENSSL_ERR_H

#include <limits.h>
#include <stdio.h>

#include <openssl/crypto.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ERR_TXT_MALLOCED 0x01
#define ERR_TXT_STRING 0x02

#define ERR_LIB_NONE 1
#define ERR_LIB_SYS 2
#define ERR_LIB_DH 5
#define ERR_LIB_EVP 6
#define ERR_LIB_PEM 9
#define ERR_LIB_X509 11
#define ERR_LIB_ASN1 13
#define ERR_LIB_CRYPTO 15
#define ERR_LIB_SSL 20
#define ERR_LIB_BIO 32
#define ERR_LIB_PKCS12 35
#define ERR_LIB_RAND 36
#define ERR_LIB_USER 128

#define ERR_SYSTEM_FLAG ((unsigned int)INT_MAX + 1)
#define ERR_SYSTEM_MASK ((unsigned int)INT_MAX)
#define ERR_LIB_OFFSET 23L
#define ERR_LIB_MASK 0xFF
#define ERR_RFLAGS_OFFSET 18L
#define ERR_RFLAGS_MASK 0x1F
#define ERR_REASON_MASK 0X7FFFFF
#define ERR_RFLAG_FATAL (0x1 << ERR_RFLAGS_OFFSET)
#define ERR_RFLAG_COMMON (0x2 << ERR_RFLAGS_OFFSET)

#define ERR_SYSTEM_ERROR(errcode) (((errcode) & ERR_SYSTEM_FLAG) != 0)

static inline int ERR_GET_LIB(unsigned long errcode) {
    if (ERR_SYSTEM_ERROR(errcode)) {
        return ERR_LIB_SYS;
    }
    return (int)((errcode >> ERR_LIB_OFFSET) & ERR_LIB_MASK);
}

static inline int ERR_GET_REASON(unsigned long errcode) {
    if (ERR_SYSTEM_ERROR(errcode)) {
        return (int)(errcode & ERR_SYSTEM_MASK);
    }
    return (int)(errcode & ERR_REASON_MASK);
}

static inline int ERR_FATAL_ERROR(unsigned long errcode) {
    return (int)(errcode & ERR_RFLAG_FATAL);
}

#define ERR_PACK(lib, func, reason)                                                                \
    ((((unsigned long)(lib) & ERR_LIB_MASK) << ERR_LIB_OFFSET) |                                   \
     (((unsigned long)(reason) & ERR_REASON_MASK)))

// The reasons every library shares.
#define ERR_R_SYS_LIB (ERR_LIB_SYS | ERR_RFLAG_COMMON)
#define ERR_R_PEM_LIB (ERR_LIB_PEM | ERR_RFLAG_COMMON)
#define ERR_R_X509_LIB (ERR_LIB_X509 | ERR_RFLAG_COMMON)
#define ERR_R_ASN1_LIB (ERR_LIB_ASN1 | ERR_RFLAG_COMMON)
#define ERR_R_BIO_LIB (ERR_LIB_BIO | ERR_RFLAG_COMMON)
#define ERR_R_FATAL (ERR_RFLAG_FATAL | ERR_RFLAG_COMMON)
#define ERR_R_MALLOC_FAILURE (256 | ERR_R_FATAL)
#define ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED (257 | ERR_R_FATAL)
#define ERR_R_PASSED_NULL_PARAMETER (258 | ERR_R_FATAL)
#define ERR_R_INTERNAL_ERROR (259 | ERR_R_FATAL)
#define ERR_R_DISABLED (260 | ERR_R_FATAL)
#define ERR_R_INIT_FAIL (261 | ERR_R_FATAL)
#define ERR_R_PASSED_INVALID_ARGUMENT (262 | ERR_RFLAG_COMMON)
#define ERR_R_OPERATION_FAIL (263 | ERR_R_FATAL)
#define ERR_R_UNSUPPORTED (268 | ERR_RFLAG_COMMON)

#if CH_OPENSSL_API == 3
// How many codes one thread's queue holds. The 4.x line names no count.
#define ERR_NUM_ERRORS 16
#endif

// The oldest code of this thread's queue, and 0 for an empty queue.
// ERR_get_error removes it, and ERR_peek_error leaves it.
unsigned long ERR_get_error(void);
unsigned long ERR_peek_error(void);
// The newest code, which stays in the queue.
unsigned long ERR_peek_last_error(void);
// The same three, with the source file and line that wrote the code.
unsigned long ERR_get_error_line(const char **file, int *line);
unsigned long ERR_peek_error_line(const char **file, int *line);
unsigned long ERR_peek_last_error_line(const char **file, int *line);
void ERR_clear_error(void);
// A mark on the newest code. ERR_set_mark marks it and returns 1, or
// returns 0 for an empty queue. ERR_pop_to_mark removes each code newer
// than the newest mark, and that mark. It returns 1, or 0 when it found
// no mark and emptied the queue. A program puts its own failures between
// the two calls and drops them, as OpenSSL's own calls do. A code the
// queue drops when it is full takes its mark with it.
int ERR_set_mark(void);
int ERR_pop_to_mark(void);

// Writes "error:<code in hex>:<library>::<reason>" for e into buf, at
// most len bytes with the terminator. ERR_error_string takes a buf of
// 256 bytes or more, or NULL for a buffer of the calling thread.
void ERR_error_string_n(unsigned long e, char *buf, size_t len);
char *ERR_error_string(unsigned long e, char *buf);
// The name of e's library and the text of its reason, or NULL where the
// layer has no text.
const char *ERR_lib_error_string(unsigned long e);
const char *ERR_reason_error_string(unsigned long e);

// Writes one line for each code of this thread's queue, oldest first,
// and empties the queue.
void ERR_print_errors_fp(FILE *fp);
void ERR_print_errors(BIO *bp);
void ERR_print_errors_cb(int (*cb)(const char *str, size_t len, void *u), void *u);

// OpenSSL 1.0's calls to load and to free the texts, as OpenSSL 3 keeps
// them. The layer's texts are constant data, so neither does anything.
#define ERR_load_crypto_strings() OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL)
#define ERR_free_strings()                                                                         \
    while (0)                                                                                      \
    continue

#ifdef __cplusplus
}
#endif
#endif
