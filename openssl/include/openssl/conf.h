// OpenSSL's configuration files. The layer reads none and declares no
// call of them: a program that includes this header and calls none of
// its calls builds unchanged. OPENSSL_init_ssl takes
// OPENSSL_INIT_LOAD_CONFIG and loads nothing (openssl/crypto.h).
#ifndef OPENSSL_CONF_H
#define OPENSSL_CONF_H

#include <stdio.h>

#include <openssl/bio.h>
#include <openssl/e_os2.h>
#include <openssl/macros.h>
#include <openssl/safestack.h>
#include <openssl/types.h>

#endif
