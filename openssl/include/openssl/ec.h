// libcrypto's elliptic curves. The layer declares no call of them:
// chapulin runs its curves inside the handshake, and a program names a
// server's groups with SSL_CTX_set1_groups_list (openssl/ssl_ctx.h). A
// program that includes this header and calls none of its calls builds
// unchanged.
#ifndef OPENSSL_EC_H
#define OPENSSL_EC_H

#include <stdio.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/macros.h>
#include <openssl/types.h>

#endif
