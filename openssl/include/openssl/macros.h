// The macros OpenSSL's headers mark declarations with, as far as a
// program can see them.
#ifndef OPENSSL_MACROS_H
#define OPENSSL_MACROS_H

#include <openssl/configuration.h>
#include <openssl/opensslv.h>

#define OPENSSL_FILE __FILE__
#define OPENSSL_LINE __LINE__
#define OPENSSL_FUNC __func__

// The API level that a program asks for, as OpenSSL derives it. A
// program may define OPENSSL_API_COMPAT as a level, such as 30000, or as
// a version number, such as 0x10101000L for 1.1.1. A program that
// defines neither gets the level of the line, 30000 or 40000.
#ifdef OPENSSL_API_LEVEL
#error "OPENSSL_API_LEVEL must not be defined by application"
#endif
#ifdef OPENSSL_API_COMPAT
#if OPENSSL_API_COMPAT < 0x900000L
#define OPENSSL_API_LEVEL (OPENSSL_API_COMPAT)
#else
#define OPENSSL_API_LEVEL                                                                          \
    (((OPENSSL_API_COMPAT >> 28) & 0xF) * 10000 + ((OPENSSL_API_COMPAT >> 20) & 0xFF) * 100 +      \
     ((OPENSSL_API_COMPAT >> 12) & 0xFF))
#endif
#else
#define OPENSSL_API_LEVEL (OPENSSL_CONFIGURED_API)
#endif

#if OPENSSL_API_LEVEL > OPENSSL_CONFIGURED_API
#error "The requested API level higher than the configured API compatibility level"
#endif
#if OPENSSL_API_LEVEL < 30000 && OPENSSL_API_LEVEL >= 20000
#error "OPENSSL_API_COMPAT expresses an impossible API compatibility level"
#endif
#if OPENSSL_API_LEVEL < 908
#error "OPENSSL_API_COMPAT expresses an impossible API compatibility level"
#endif

// The mark of a deprecated declaration. OPENSSL_SUPPRESS_DEPRECATED
// leaves the declaration without one.
#if (defined(__GNUC__) || defined(__clang__)) && !defined(OPENSSL_SUPPRESS_DEPRECATED)
#define OSSL_DEPRECATED(since) __attribute__((deprecated("Since OpenSSL " #since)))
#else
#define OSSL_DEPRECATED(since) extern
#endif

// A declaration that a line deprecates carries the mark of that line
// when the program asks for its level or a later one. Where the program
// also defines OPENSSL_NO_DEPRECATED, OPENSSL_NO_DEPRECATED_<line> takes
// the mark's place and the headers leave the declaration out. A program
// does not define OPENSSL_NO_DEPRECATED_<line> itself: this header
// undefines it first, as OpenSSL's does.
#undef OPENSSL_NO_DEPRECATED_4_0
#undef OPENSSL_NO_DEPRECATED_3_0
#if CH_OPENSSL_API >= 4
#if OPENSSL_API_LEVEL >= 40000
#ifndef OPENSSL_NO_DEPRECATED
#define OSSL_DEPRECATEDIN_4_0 OSSL_DEPRECATED(4.0)
#else
#define OPENSSL_NO_DEPRECATED_4_0
#endif
#else
#define OSSL_DEPRECATEDIN_4_0
#endif
#endif
#if OPENSSL_API_LEVEL >= 30000
#ifndef OPENSSL_NO_DEPRECATED
#define OSSL_DEPRECATEDIN_3_0 OSSL_DEPRECATED(3.0)
#else
#define OPENSSL_NO_DEPRECATED_3_0
#endif
#else
#define OSSL_DEPRECATEDIN_3_0
#endif

#endif
