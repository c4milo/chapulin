// The chapulin object the layer sits on, and the one place the layer
// names it. make writes chapulin.h beside each packaged object, with the
// object's defines and its public headers, and the layer's build passes
// that directory to the compiler.
//
// The layer needs one configuration (docs/openssl.md, "The object"):
//   - TRANSPORT=tcp-nonblocking: the caller moves the bytes, so a BIO
//     that would block gives SSL_ERROR_WANT_READ, and a record is opened
//     and sealed where the layer holds it.
//   - ROLE=both and TRUST=webpki: SSL_connect and SSL_accept in one
//     library, and a client that verifies a public chain.
//   - RAND=session: the layer names the source of each session's random
//     bytes, and the object imports no hook from the program.
//   - SUITE=aesgcm, a host object: the three cipher suites, and every
//     fast path under the CPU value the layer states.
//   - EXPORTER=on for SSL_export_keying_material, and TX_RECORD=16384 so
//     one record carries what an OpenSSL record carries.
//   - HASH=on for the digests and HMAC of openssl/evp.h and
//     openssl/hmac.h, and SCRAM=on for CRYPTO_memcmp's compare and the
//     base64 of a block of DH parameters.
//   - X509_FIELDS=on for the readers of a certificate's fields, which
//     the X509 calls of openssl/x509.h give a program.
#ifndef CHAPULIN_OPENSSL_CHAPULIN_OBJECT_H
#define CHAPULIN_OPENSSL_CHAPULIN_OBJECT_H

#include "chapulin.h"

#if !defined(CH_TRANSPORT_TCP_NONBLOCKING) || !defined(CH_ROLE_BOTH) || !defined(CH_TRUST_WEBPKI)
#error "the OpenSSL API needs a TRANSPORT=tcp-nonblocking ROLE=both TRUST=webpki object"
#endif
#if !defined(CH_RAND_SESSION) || !defined(CH_SUITE_AES_GCM) || !defined(CH_CPU_RUNTIME)
#error "the OpenSSL API needs a RAND=session SUITE=aesgcm host object"
#endif
#if !defined(CH_EXPORTER) || CH_TX_PT != 16384
#error "the OpenSSL API needs an EXPORTER=on TX_RECORD=16384 object"
#endif
#if !defined(CH_HASH) || !defined(CH_SCRAM) || !defined(CH_X509_FIELDS)
#error "the OpenSSL API needs a HASH=on SCRAM=on X509_FIELDS=on object"
#endif
#ifdef CH_KEYLOG
#error                                                                                             \
    "the OpenSSL API needs a KEYLOG=off object: the archive would import ch_keylog from the program"
#endif

#endif
