// The verdicts SSL_get_verify_result reports, by OpenSSL's numbers, and
// the text for each.
//
// chapulin judges the server's chain itself and reports one result code
// and one alert for a chain it refuses, so the layer maps that alert to
// the nearest verdict here (docs/openssl.md, "Verification"). A program
// reads X509_V_OK or not. The other numbers serve its log line.
#ifndef OPENSSL_X509_VFY_H
#define OPENSSL_X509_VFY_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define X509_V_OK 0
#define X509_V_ERR_UNSPECIFIED 1
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT 2
#define X509_V_ERR_CERT_SIGNATURE_FAILURE 7
#define X509_V_ERR_CERT_NOT_YET_VALID 9
#define X509_V_ERR_CERT_HAS_EXPIRED 10
#define X509_V_ERR_OUT_OF_MEM 17
#define X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT 18
#define X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN 19
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY 20
#define X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE 21
#define X509_V_ERR_CERT_CHAIN_TOO_LONG 22
#define X509_V_ERR_INVALID_PURPOSE 26
#define X509_V_ERR_CERT_UNTRUSTED 27
#define X509_V_ERR_CERT_REJECTED 28
#define X509_V_ERR_APPLICATION_VERIFICATION 50
#define X509_V_ERR_HOSTNAME_MISMATCH 62
#define X509_V_ERR_INVALID_CALL 69
#define X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM 76
#define X509_V_ERR_INVALID_CA 79

// A short English text for a verdict: a constant string, never NULL.
const char *X509_verify_cert_error_string(long n);

// What a verify callback reads and writes (SSL_CTX_set_verify, ssl_ctx.h).
// The layer makes one X509_STORE_CTX for one call of the callback, and
// it holds the error alone: chapulin gives no certificate and no depth,
// so the layer declares no call that reads one.
//  - X509_STORE_CTX_get_error gives X509_V_OK for a server that chapulin
//    verified, and the verdict for one it refused.
//  - X509_STORE_CTX_set_error sets the verdict that
//    SSL_get_verify_result gives after the callback answers 0.
int X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx);
void X509_STORE_CTX_set_error(X509_STORE_CTX *ctx, int s);

#ifdef __cplusplus
}
#endif
#endif
