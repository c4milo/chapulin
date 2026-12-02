// The verdicts SSL_get_verify_result reports, by OpenSSL's numbers, and
// the text for each.
//
// chapulin judges the peer's chain itself and reports one result code
// and one alert for a chain it refuses, so the layer maps that alert to
// the nearest verdict here (docs/openssl.md, "Verification"). A program
// reads X509_V_OK or not. The other numbers serve its log line.
#ifndef OPENSSL_X509_VFY_H
#define OPENSSL_X509_VFY_H

#include <openssl/crypto.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define X509_V_OK 0
#define X509_V_ERR_UNSPECIFIED 1
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT 2
#define X509_V_ERR_UNABLE_TO_GET_CRL 3
#define X509_V_ERR_CERT_SIGNATURE_FAILURE 7
#define X509_V_ERR_CERT_NOT_YET_VALID 9
#define X509_V_ERR_CERT_HAS_EXPIRED 10
#define X509_V_ERR_OUT_OF_MEM 17
#define X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT 18
#define X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN 19
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY 20
#define X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE 21
#define X509_V_ERR_CERT_CHAIN_TOO_LONG 22
#define X509_V_ERR_CERT_REVOKED 23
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
// the callback hears one verdict for the whole chain, chapulin's.
//  - X509_STORE_CTX_get_error gives X509_V_OK for a peer that chapulin
//    verified, and the verdict for one it refused.
//  - X509_STORE_CTX_set_error sets the verdict that
//    SSL_get_verify_result gives after the callback answers 0.
//  - X509_STORE_CTX_get_error_depth gives 0. chapulin reports one
//    verdict and no place in the chain, so the layer names the leaf's.
//  - X509_STORE_CTX_get_current_cert gives the peer's own certificate
//    for a peer that chapulin verified. It belongs to the connection:
//    take a reference with X509_up_ref to keep it. For a peer that
//    chapulin refused it gives NULL, because chapulin hands its caller
//    no certificate of a chain it did not verify.
int X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx);
void X509_STORE_CTX_set_error(X509_STORE_CTX *ctx, int s);
int X509_STORE_CTX_get_error_depth(const X509_STORE_CTX *ctx);
X509 *X509_STORE_CTX_get_current_cert(const X509_STORE_CTX *ctx);

// A program's own pointers in a verify callback's context, by
// CRYPTO_set_ex_data's and CRYPTO_get_ex_data's rules (openssl/crypto.h).
// The context lives for one call of the callback. At the index
// SSL_get_ex_data_X509_STORE_CTX_idx gives, it holds the SSL that called
// the callback.
#define X509_STORE_CTX_get_ex_new_index(l, p, newf, dupf, freef)                                   \
    CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_X509_STORE_CTX, l, p, newf, dupf, freef)
int X509_STORE_CTX_set_ex_data(X509_STORE_CTX *ctx, int idx, void *data);
void *X509_STORE_CTX_get_ex_data(const X509_STORE_CTX *ctx, int idx);
#define X509_STORE_CTX_set_app_data(ctx, data) X509_STORE_CTX_set_ex_data(ctx, 0, data)
#define X509_STORE_CTX_get_app_data(ctx) X509_STORE_CTX_get_ex_data(ctx, 0)

// A context's store, which SSL_CTX_get_cert_store gives (ssl_ctx.h). In
// the layer it is a name for the context's roots and certificate
// revocation lists, and no object of its own.
//  - X509_STORE_load_locations adds roots as SSL_CTX_load_verify_locations
//    does, with its results. A file of X509 CRL blocks adds revocation
//    lists instead, which ch_crls_from_pem takes or refuses whole, as is a
//    file of a directory. A file that mixes the two kinds is refused.
//  - X509_STORE_set_flags takes X509_V_FLAG_CRL_CHECK and
//    X509_V_FLAG_CRL_CHECK_ALL and returns 1, and sets them beside the
//    ones set before. A server that asks for its client's certificate
//    then checks the client's leaf, or with both flags each certificate
//    of its path, against the lists (docs/decisions.md 259).
//    X509_V_FLAG_CRL_CHECK_ALL alone checks nothing, as in OpenSSL. A
//    client's connection refuses X509_V_FLAG_CRL_CHECK, because
//    chapulin's client checks no revocation list, and so does a server's
//    that holds no list. For any other flag it returns 0 with an error
//    queued: chapulin takes no other verification flag. A program may not
//    read that result, so from then on each connection of the context
//    fails before it sends a byte, with SSL_R_INVALID_CONFIG.
#define X509_V_FLAG_CRL_CHECK 0x4
#define X509_V_FLAG_CRL_CHECK_ALL 0x8
int X509_STORE_set_flags(X509_STORE *xs, unsigned long flags);
int X509_STORE_load_locations(X509_STORE *s, const char *file, const char *dir);

// A program's own pointers in a context's store, by CRYPTO_set_ex_data's
// and CRYPTO_get_ex_data's rules (openssl/crypto.h). They live as long as
// the context.
#define X509_STORE_get_ex_new_index(l, p, newf, dupf, freef)                                       \
    CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_X509_STORE, l, p, newf, dupf, freef)
int X509_STORE_set_ex_data(X509_STORE *xs, int idx, void *data);
void *X509_STORE_get_ex_data(const X509_STORE *xs, int idx);

#ifdef __cplusplus
}
#endif
#endif
