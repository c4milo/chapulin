// The version this layer reports to a program (docs/openssl.md). The
// layer serves two lines of OpenSSL's API from one tree, and
// CH_OPENSSL_API picks the line: 3, the default, or 4. Each line reports
// the first release of its line, x.0.0, so a program that tests the
// version for a later call does not ask for a call the layer may lack.
#ifndef OPENSSL_OPENSSLV_H
#define OPENSSL_OPENSSLV_H

#ifndef CH_OPENSSL_API
#define CH_OPENSSL_API 3
#endif
#if CH_OPENSSL_API != 3 && CH_OPENSSL_API != 4
#error "CH_OPENSSL_API is 3 or 4: the two lines of OpenSSL's API this layer serves"
#endif

// A program that must know it runs on this layer tests this name, as it
// tests OPENSSL_IS_BORINGSSL or LIBRESSL_VERSION_NUMBER for those.
#define OPENSSL_IS_CHAPULIN 1

#define OPENSSL_VERSION_MAJOR CH_OPENSSL_API
#define OPENSSL_VERSION_MINOR 0
#define OPENSSL_VERSION_PATCH 0
#define OPENSSL_VERSION_PRE_RELEASE ""
#define OPENSSL_VERSION_BUILD_METADATA "+chapulin"
#define OPENSSL_SHLIB_VERSION CH_OPENSSL_API

#define OPENSSL_VERSION_PREREQ(maj, min)                                                           \
    ((OPENSSL_VERSION_MAJOR << 16) + OPENSSL_VERSION_MINOR >= ((maj) << 16) + (min))

#if CH_OPENSSL_API == 3
#define OPENSSL_VERSION_STR "3.0.0"
#define OPENSSL_FULL_VERSION_STR "3.0.0+chapulin"
#define OPENSSL_VERSION_TEXT "OpenSSL 3.0.0+chapulin (the OpenSSL API of chapulin)"
#else
#define OPENSSL_VERSION_STR "4.0.0"
#define OPENSSL_FULL_VERSION_STR "4.0.0+chapulin"
#define OPENSSL_VERSION_TEXT "OpenSSL 4.0.0+chapulin (the OpenSSL API of chapulin)"
#endif
#define OPENSSL_RELEASE_DATE "1 Dec 2026"

// 0xMNN00PP0L: the major in the top 4 bits, then the minor and the patch.
#define OPENSSL_VERSION_NUMBER                                                                     \
    ((OPENSSL_VERSION_MAJOR << 28) | (OPENSSL_VERSION_MINOR << 20) | (OPENSSL_VERSION_PATCH << 4))

#endif
