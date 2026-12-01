// The types OpenSSL's headers name before any other: the fixed-width
// integers and ossl_ssize_t.
#ifndef OPENSSL_E_OS2_H
#define OPENSSL_E_OS2_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <openssl/macros.h>

#define OPENSSL_SYS_UNIX 1

typedef ssize_t ossl_ssize_t;
#define OSSL_SSIZE_MAX SSIZE_MAX

// The two marks of an inline function in OpenSSL's headers
// (openssl/safestack.h): the layer builds with gcc or clang, as C11.
#define ossl_inline inline
#define ossl_unused __attribute__((unused))

#endif
