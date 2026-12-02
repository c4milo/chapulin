// A certificate's serial number and a connection's own certificate
// (openssl/x509.h, X509_get_serialNumber; openssl/asn1.h,
// ASN1_INTEGER_to_BN; openssl/bn.h; openssl/ssl.h, SSL_get_certificate):
// the calls PostgreSQL's server makes for a client's serial number and
// for its own certificate's hash. test/openssl-api-fixtures.sh chose the
// serial numbers of the three serial_ leaves, and the decimal texts here
// are those numbers. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_SERIAL_TESTS_H
#define OPENSSL_API_SERIAL_TESTS_H

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/x509.h>

#include "openssl_api_peer_tests.h"
#include "openssl_api_test.h"

// serial_chain.pem: 20 bytes with the top bit set, and the same number
// in decimal.
static const unsigned char serial_longest[] = {0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99,
                                               0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                                               0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc};
#define SERIAL_LONGEST_DECIMAL "1461119545399574577571474719034527128674982878668"
// serial_negative_chain.pem: -129, whose absolute value is one byte.
static const unsigned char serial_negative[] = {0x81};
// serial_zero_chain.pem.
static const unsigned char serial_zero[] = {0x00};

// The decimal text of an INTEGER through the calls PostgreSQL's server
// makes. The caller frees it with OPENSSL_free.
static char *decimal_of(const ASN1_INTEGER *serial) {
    BIGNUM *number = ASN1_INTEGER_to_BN(serial, NULL);
    REQUIRE(number != NULL);
    char *text = BN_bn2dec(number);
    BN_free(number);
    REQUIRE(text != NULL);
    return text;
}

// Whether x's serial number has type, the abs_len bytes at abs as its
// absolute value, and decimal as its text.
static void check_serial(X509 *x, int type, const unsigned char *abs, size_t abs_len,
                         const char *decimal) {
    const ASN1_INTEGER *serial = X509_get_serialNumber(x);
    REQUIRE(serial != NULL);
    CHECK(ASN1_STRING_type(serial) == type);
    CHECK(ASN1_STRING_length(serial) == (int)abs_len);
    CHECK(memcmp(ASN1_STRING_get0_data(serial), abs, abs_len) == 0);
    char *text = decimal_of(serial);
    CHECK(strcmp(text, decimal) == 0);
    OPENSSL_free(text);
}

// A server's SSL under the identity of chain and serial_key.pem, whose
// own certificate the caller reads. The caller frees both.
static SSL *serial_server(const char *chain, SSL_CTX **ctx) {
    *ctx = new_server_ctx(chain, "serial_key.pem");
    SSL *ssl = SSL_new(*ctx);
    REQUIRE(ssl != NULL);
    return ssl;
}

// The serial number of a server's own certificate, the first of chain,
// which no walk judged.
static void check_own_serial(const char *chain, int type, const unsigned char *abs, size_t abs_len,
                             const char *decimal) {
    SSL_CTX *ctx = NULL;
    SSL *ssl = serial_server(chain, &ctx);
    X509 *own = SSL_get_certificate(ssl);
    REQUIRE(own != NULL);
    check_serial(own, type, abs, abs_len, decimal);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// The longest serial number, one below zero, and zero.
static void test_own_serial_numbers(void) {
    check_own_serial("serial_chain.pem", V_ASN1_INTEGER, serial_longest, sizeof serial_longest,
                     SERIAL_LONGEST_DECIMAL);
    check_own_serial("serial_negative_chain.pem", V_ASN1_NEG_INTEGER, serial_negative,
                     sizeof serial_negative, "-129");
    check_own_serial("serial_zero_chain.pem", V_ASN1_INTEGER, serial_zero, sizeof serial_zero, "0");
}

// A client reads the serial number of the server it verified.
static void test_peer_serial_number(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("serial_root.pem");
    pair.server_ctx = new_server_ctx("serial_chain.pem", "serial_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    X509 *peer = SSL_get0_peer_certificate(pair.client);
    REQUIRE(peer != NULL);
    check_serial(peer, V_ASN1_INTEGER, serial_longest, sizeof serial_longest,
                 SERIAL_LONGEST_DECIMAL);
    free_pair(&pair);
}

// SSL_get_certificate gives the first certificate of the chain that has
// its key, which outlives the context under a reference. It gives none
// before the key, for a context with no chain, and for one with chains
// of two kinds of key.
static void test_own_certificate(void) {
    static unsigned char der[FIXTURE_DER_MAX];
    size_t der_len = fixture_der("chain.pem", der, sizeof der);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    SSL *ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_get_certificate(ssl) == NULL);
    CHECK(SSL_get_certificate(NULL) == NULL);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("chain.pem")) == 1);
    ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_get_certificate(ssl) == NULL);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    ctx = new_server_ctx("chain.pem", "key.pem");
    ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    X509 *own = SSL_get_certificate(ssl);
    REQUIRE(own != NULL);
    check_der(own, der, der_len);
    CHECK(X509_up_ref(own) == 1);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    check_der(own, der, der_len);
    X509_free(own);

    ctx = new_server_ctx("chain.pem", "key.pem");
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, fixture("rsa_chain.pem")) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, fixture("rsa_key.pem"), SSL_FILETYPE_PEM) == 1);
    ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_get_certificate(ssl) == NULL);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    // A client's context holds no chain.
    ctx = new_client_ctx("root.pem");
    ssl = SSL_new(ctx);
    REQUIRE(ssl != NULL);
    CHECK(SSL_get_certificate(ssl) == NULL);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// ASN1_INTEGER_to_BN writes into a BIGNUM the caller holds, and refuses
// a string that is no INTEGER. BN_bn2dec and BN_free take NULL.
static void test_bignum(void) {
    SSL_CTX *long_ctx = NULL;
    SSL_CTX *negative_ctx = NULL;
    SSL *long_ssl = serial_server("serial_chain.pem", &long_ctx);
    SSL *negative_ssl = serial_server("serial_negative_chain.pem", &negative_ctx);
    X509 *long_own = SSL_get_certificate(long_ssl);
    X509 *negative_own = SSL_get_certificate(negative_ssl);
    REQUIRE(long_own != NULL && negative_own != NULL);

    BIGNUM *number = ASN1_INTEGER_to_BN(X509_get_serialNumber(negative_own), NULL);
    REQUIRE(number != NULL);
    CHECK(ASN1_INTEGER_to_BN(X509_get_serialNumber(long_own), number) == number);
    char *text = BN_bn2dec(number);
    REQUIRE(text != NULL);
    CHECK(strcmp(text, SERIAL_LONGEST_DECIMAL) == 0);
    OPENSSL_free(text);

    // A name's string is no INTEGER, and the BIGNUM stays as it was.
    const X509_NAME *subject = X509_get_subject_name(long_own);
    const ASN1_STRING *name = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, 0));
    REQUIRE(name != NULL);
    CHECK(ASN1_INTEGER_to_BN(name, number) == NULL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_INVALID_ARGUMENT);
    ERR_clear_error();
    CHECK(ASN1_INTEGER_to_BN(name, NULL) == NULL);
    CHECK(ASN1_INTEGER_to_BN(NULL, NULL) == NULL);
    ERR_clear_error();
    text = BN_bn2dec(number);
    REQUIRE(text != NULL);
    CHECK(strcmp(text, SERIAL_LONGEST_DECIMAL) == 0);
    OPENSSL_free(text);
    BN_free(number);

#if CH_OPENSSL_API == 3
    // An INTEGER of no byte, which the layer makes none of.
    const ASN1_INTEGER no_byte = {0, V_ASN1_INTEGER, NULL, 0};
    CHECK(ASN1_INTEGER_to_BN(&no_byte, NULL) == NULL);
    ERR_clear_error();
#endif
    CHECK(BN_bn2dec(NULL) == NULL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_NULL_PARAMETER);
    ERR_clear_error();
    BN_free(NULL);
    SSL_free(long_ssl);
    SSL_free(negative_ssl);
    SSL_CTX_free(long_ctx);
    SSL_CTX_free(negative_ctx);
}

// The most allocations the calls below make, by far.
#define SERIAL_ALLOCATIONS_MAX 32

// One allocation fails at each place in turn: of the load of a chain
// with its key, and of the three calls that print a serial number. Each
// call then fails or completes, and a number it printed is whole.
static void test_serial_allocation_failures(void) {
    long completed = 0;
    for (long at = 0; at < SERIAL_ALLOCATIONS_MAX; at++) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        REQUIRE(ctx != NULL);
        allocations_before_failure = at;
        int loaded =
            SSL_CTX_use_certificate_chain_file(ctx, fixture("serial_chain.pem")) == 1 &&
            SSL_CTX_use_PrivateKey_file(ctx, fixture("serial_key.pem"), SSL_FILETYPE_PEM) == 1;
        SSL *ssl = loaded ? SSL_new(ctx) : NULL;
        X509 *own = ssl != NULL ? SSL_get_certificate(ssl) : NULL;
        BIGNUM *number = own != NULL ? ASN1_INTEGER_to_BN(X509_get_serialNumber(own), NULL) : NULL;
        char *text = number != NULL ? BN_bn2dec(number) : NULL;
        if (text != NULL) {
            CHECK(strcmp(text, SERIAL_LONGEST_DECIMAL) == 0);
            completed += allocations_before_failure >= 0;
        }
        allocations_before_failure = -1;
        OPENSSL_free(text);
        BN_free(number);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        ERR_clear_error();
    }
    // The last turns failed no allocation: the calls make fewer.
    CHECK(completed > 0);
}

static void run_serial_tests(void) {
    test_own_serial_numbers();
    test_peer_serial_number();
    test_own_certificate();
    test_bignum();
    test_serial_allocation_failures();
}

#endif
