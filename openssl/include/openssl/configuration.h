// What this layer does not hold, in OpenSSL's own words: an OPENSSL_NO_
// macro for each family of calls that chapulin has no part of
// (docs/decisions.md 256). OpenSSL defines the same macro in a build
// that leaves the family out, so a program that already tests one builds
// here unchanged. The headers declare no call of these families, but one.
//
// MD5 is the one: chapulin has none, and OPENSSL_NO_MD5 says so. A
// program that tests the macro, as curl does, then takes MD5 from its own
// code. evp.h still declares EVP_md5, which PostgreSQL names under no
// test of the macro, and a digest under it fails (docs/decisions.md 290).
//
// TLS 1.3 is the one protocol version. No older version, no DTLS and no
// QUIC through this API. No compression, no renegotiation, no engine, no
// SRP, no PSK callback, no DSA, no OCSP stapling, no CT and no kernel
// TLS. Two families have no macro. DH parameters: a server takes them and
// keeps nothing of them, as OpenSSL's TLS 1.3 uses none (openssl/dh.h).
// Early data: OpenSSL has no macro for it, so the layer declares a
// client's three calls, and each says that no early data goes out
// (openssl/ssl.h).
#ifndef OPENSSL_CONFIGURATION_H
#define OPENSSL_CONFIGURATION_H

#define OPENSSL_CONFIGURED_API (CH_OPENSSL_API * 10000)

#define OPENSSL_NO_SSL2 1
#define OPENSSL_NO_SSL3 1
#define OPENSSL_NO_SSL3_METHOD 1
#define OPENSSL_NO_TLS1 1
#define OPENSSL_NO_TLS1_METHOD 1
#define OPENSSL_NO_TLS1_1 1
#define OPENSSL_NO_TLS1_1_METHOD 1
#define OPENSSL_NO_TLS1_2 1
#define OPENSSL_NO_TLS1_2_METHOD 1
#define OPENSSL_NO_DTLS 1
#define OPENSSL_NO_DTLS1 1
#define OPENSSL_NO_DTLS1_METHOD 1
#define OPENSSL_NO_DTLS1_2 1
#define OPENSSL_NO_DTLS1_2_METHOD 1
#define OPENSSL_NO_QUIC 1
#define OPENSSL_NO_COMP 1
#define OPENSSL_NO_ENGINE 1
#define OPENSSL_NO_DYNAMIC_ENGINE 1
#define OPENSSL_NO_SRP 1
#define OPENSSL_NO_PSK 1
#define OPENSSL_NO_DSA 1
#define OPENSSL_NO_MD5 1
#define OPENSSL_NO_OCSP 1
#define OPENSSL_NO_CT 1
#define OPENSSL_NO_SRTP 1
#define OPENSSL_NO_NEXTPROTONEG 1
#define OPENSSL_NO_KTLS 1
#define OPENSSL_NO_ECH 1
#define OPENSSL_NO_SCTP 1
#define OPENSSL_NO_HEARTBEATS 1
#define OPENSSL_NO_ASYNC 1
#define OPENSSL_NO_UI_CONSOLE 1

#endif
