// The one word of a declaration that differs between the two lines of
// OpenSSL's API the layer serves (docs/openssl.md, "Both lines of the
// API"). OpenSSL has no such header: it is the layer's own, and a
// program names nothing in it.
//
// OpenSSL 4 gives a program the parts of a certificate as const, and
// OpenSSL 3 gives them without: a name, an entry of a name, and the
// object and the string of an entry (openssl/x509.h).
// CH_OPENSSL_API_CONST is that word at line 4, and nothing at line 3.
#ifndef OPENSSL_CHAPULIN_LINE_H
#define OPENSSL_CHAPULIN_LINE_H

#include <openssl/opensslv.h>

#if CH_OPENSSL_API >= 4
#define CH_OPENSSL_API_CONST const
#else
#define CH_OPENSSL_API_CONST
#endif

#endif
