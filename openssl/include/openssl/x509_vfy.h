// The verdicts SSL_get_verify_result reports, by OpenSSL's numbers, and
// the text for each.
//
// chapulin judges the peer's chain itself and reports one result code
// and one alert for a chain it refuses, so the layer maps that alert to
// the nearest verdict here (docs/openssl.md, "Verification"). A program
// reads X509_V_OK or not. The other numbers serve its log line.
#ifndef OPENSSL_X509_VFY_H
#define OPENSSL_X509_VFY_H

#include <openssl/chapulin_line.h>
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
#define X509_V_ERR_NO_ISSUER_PUBLIC_KEY 24
#define X509_V_ERR_INVALID_PURPOSE 26
#define X509_V_ERR_CERT_UNTRUSTED 27
#define X509_V_ERR_CERT_REJECTED 28
#define X509_V_ERR_SUBJECT_ISSUER_MISMATCH 29
#define X509_V_ERR_AKID_SKID_MISMATCH 30
#define X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH 31
#define X509_V_ERR_KEYUSAGE_NO_CERTSIGN 32
#define X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE 39
#define X509_V_ERR_APPLICATION_VERIFICATION 50
#define X509_V_ERR_HOSTNAME_MISMATCH 62
#define X509_V_ERR_INVALID_CALL 69
#define X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM 76
#define X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH 77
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

// A store: roots and certificate revocation lists, which a context holds
// and SSL_CTX_get_cert_store gives (ssl_ctx.h). Contexts may share one,
// as curl shares its store between connections.
//  - X509_STORE_new makes an empty store with one reference.
//    X509_STORE_up_ref adds one, and X509_STORE_free drops one and frees
//    the store with the last.
//  - X509_STORE_load_file reads one PEM bundle of certificates, or one
//    file of X509 CRL blocks, which ch_crls_from_pem takes or refuses
//    whole. A file that mixes the two kinds is refused.
//    X509_STORE_load_path reads each regular file of a directory the same
//    way, and needs no hashed names. X509_STORE_load_locations reads
//    file, then dir, as SSL_CTX_load_verify_locations does.
//    X509_STORE_set_default_paths reads what
//    SSL_CTX_set_default_verify_paths reads.
//  - X509_STORE_add_cert adds one certificate, and X509_STORE_add_crl one
//    list, each as X509_STORE_load_file adds it from a file that holds
//    it alone. Each returns 1 for an object that the store holds already,
//    as in OpenSSL: a certificate then adds no root, and a list adds a
//    second copy, which changes no verdict. Each returns 0 with an error
//    queued for NULL.
//  - X509_STORE_add_lookup takes X509_LOOKUP_file alone, and gives the
//    store's file lookup, which lives as long as the store.
//    X509_load_crl_file reads a file of X509 CRL blocks into the lookup's
//    store and returns the count of lists. It takes X509_FILETYPE_PEM
//    alone, and adds every list of the file or none.
//  - Each call that adds returns 1, or 0 with an error queued and the
//    store as it was. Once a session started on the store, it points
//    into the roots and the lists, so each such call then refuses.
//  - X509_STORE_set_flags sets flags beside the ones set before and
//    returns 1. It takes four:
//    - X509_V_FLAG_CRL_CHECK and X509_V_FLAG_CRL_CHECK_ALL. A server
//      that asks for its client's certificate then checks the client's
//      leaf, or with both flags each certificate of its path, against the
//      lists (docs/decisions.md 262). X509_V_FLAG_CRL_CHECK_ALL alone
//      checks nothing, as in OpenSSL. A client's connection refuses
//      X509_V_FLAG_CRL_CHECK, because chapulin's client checks no
//      revocation list, and so does a server's that holds no list.
//    - X509_V_FLAG_PARTIAL_CHAIN. Each root of the store then ends a
//      path. Without it a root ends one only when OpenSSL calls it
//      self-signed: its names are equal, and its key identifiers and its
//      signature algorithm name its own key (docs/decisions.md 263).
//      OpenSSL then also takes a root that is not self-signed as an
//      issuer on the way to one that is, and chapulin's walk takes
//      issuers from the peer's chain alone.
//    - X509_V_FLAG_TRUSTED_FIRST, which chapulin's walk does in every
//      case: at each step it tries the roots before the next certificate
//      of the chain.
//    For any other flag it returns 0 with an error queued: chapulin takes
//    no other verification flag. A program may not read that result, so
//    from then on each connection that starts on the store fails before
//    it sends a byte, with SSL_R_INVALID_CONFIG.
#define X509_V_FLAG_CRL_CHECK 0x4
#define X509_V_FLAG_CRL_CHECK_ALL 0x8
#define X509_V_FLAG_TRUSTED_FIRST 0x8000
#define X509_V_FLAG_PARTIAL_CHAIN 0x80000
X509_STORE *X509_STORE_new(void);
void X509_STORE_free(X509_STORE *xs);
int X509_STORE_up_ref(X509_STORE *xs);
int X509_STORE_set_flags(X509_STORE *xs, unsigned long flags);
int X509_STORE_load_file(X509_STORE *xs, const char *file);
int X509_STORE_load_path(X509_STORE *xs, const char *path);
int X509_STORE_load_locations(X509_STORE *s, const char *file, const char *dir);
int X509_STORE_set_default_paths(X509_STORE *xs);
int X509_STORE_add_cert(X509_STORE *xs, CH_OPENSSL_API_CONST X509 *x);
int X509_STORE_add_crl(X509_STORE *xs, X509_CRL *x);
X509_LOOKUP *X509_STORE_add_lookup(X509_STORE *xs, X509_LOOKUP_METHOD *m);
X509_LOOKUP_METHOD *X509_LOOKUP_file(void);
int X509_load_crl_file(X509_LOOKUP *ctx, const char *file, int type);

// A program's own pointers in a store, by CRYPTO_set_ex_data's and
// CRYPTO_get_ex_data's rules (openssl/crypto.h). They live as long as the
// store.
#define X509_STORE_get_ex_new_index(l, p, newf, dupf, freef)                                       \
    CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_X509_STORE, l, p, newf, dupf, freef)
int X509_STORE_set_ex_data(X509_STORE *xs, int idx, void *data);
void *X509_STORE_get_ex_data(const X509_STORE *xs, int idx);

#ifdef __cplusplus
}
#endif
#endif
