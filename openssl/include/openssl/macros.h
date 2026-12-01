// The macros OpenSSL's headers mark declarations with, as far as a
// program can see them.
#ifndef OPENSSL_MACROS_H
#define OPENSSL_MACROS_H

#include <openssl/opensslv.h>

#define OPENSSL_FILE __FILE__
#define OPENSSL_LINE __LINE__
#define OPENSSL_FUNC __func__

// The API line as OpenSSL counts it: 30000 or 40000.
#define OPENSSL_API_LEVEL (CH_OPENSSL_API * 10000)

// A declaration the 4.x line deprecates carries this mark. A program
// that defines OPENSSL_NO_DEPRECATED_4_0 gets no such declaration, as in
// OpenSSL.
#if CH_OPENSSL_API >= 4 && (defined(__GNUC__) || defined(__clang__)) &&                            \
    !defined(OPENSSL_SUPPRESS_DEPRECATED)
#define OSSL_DEPRECATEDIN_4_0 __attribute__((deprecated("Since OpenSSL 4.0")))
#else
#define OSSL_DEPRECATEDIN_4_0
#endif

#endif
