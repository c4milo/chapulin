// A key's length, its strength and an RSA key's two numbers
// (openssl/evp.h, EVP_PKEY_get_bits, EVP_PKEY_get_security_bits and
// EVP_PKEY_get_bn_param; openssl/bn.h, BN_num_bits and BN_print), as
// curl prints them for a certificate (docs/openssl.md, "A key's names
// and numbers").
//
// The tests write certificates of their own, each with an RSA modulus of
// a chosen length, and d2i_X509 reads them: no signature is checked on
// that path, in the layer as in OpenSSL. OpenSSL 3.6.5 and 4.0.3 give
// each answer here but those marked as the layer's own. Included by
// test/openssl_api_test.c.
#ifndef OPENSSL_API_KEY_NUMBERS_TESTS_H
#define OPENSSL_API_KEY_NUMBERS_TESTS_H

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "openssl_api_key_info_tests.h"
#include "openssl_api_text_tests.h"

// The longest modulus a test writes, in bits and in the bytes of its
// INTEGER, and the buffer of a certificate that holds it.
#define RSA_CASE_BITS_MAX 32768
#define RSA_CASE_MODULUS_MAX (RSA_CASE_BITS_MAX / 8 + 1)
#define RSA_CASE_DER_MAX (RSA_CASE_MODULUS_MAX + 512)
// DER's tags and the first length that takes a byte of its own.
#define RSA_CASE_INTEGER 0x02
#define RSA_CASE_BIT_STRING 0x03
#define RSA_CASE_SEQUENCE 0x30
#define RSA_CASE_LONG_FORM 0x80

// The fields of a certificate around its key, each a whole TLV: version
// 3, the serial number 1, sha256WithRSAEncryption, the name CN=made, ten
// years from 2026, rsaEncryption with NULL parameters, the exponent
// 65537, and a signature of two bytes that no call verifies.
static const unsigned char rsa_case_version[] = {0xa0, 0x03, 0x02, 0x01, 0x02};
static const unsigned char rsa_case_serial[] = {0x02, 0x01, 0x01};
static const unsigned char rsa_case_signature_algorithm[] = {
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00};
static const unsigned char rsa_case_name[] = {0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55,
                                              0x04, 0x03, 0x0c, 0x04, 'm',  'a',  'd',  'e'};
static const unsigned char rsa_case_validity[] = {
    0x30, 0x1e, 0x17, 0x0d, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0',
    'Z',  0x17, 0x0d, '3',  '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'};
static const unsigned char rsa_case_key_algorithm[] = {
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
static const unsigned char rsa_case_exponent[] = {0x02, 0x03, 0x01, 0x00, 0x01};
static const unsigned char rsa_case_signature[] = {0x03, 0x03, 0x00, 0xab, 0xcd};

// A certificate is written from its last byte to its first, so that
// each header follows the bytes it counts. at is the first byte written.
typedef struct {
    unsigned char bytes[RSA_CASE_DER_MAX];
    size_t at;
} rsa_case_writer;

static rsa_case_writer rsa_case_der;
// The content of the modulus INTEGER of the certificate written last.
static unsigned char rsa_case_modulus[RSA_CASE_MODULUS_MAX];
static size_t rsa_case_modulus_len;

static void rsa_case_put(rsa_case_writer *w, const unsigned char *bytes, size_t len) {
    REQUIRE(len <= w->at);
    w->at -= len;
    memcpy(w->bytes + w->at, bytes, len);
}

// Writes the header of tag before the bytes written since w->at was end.
static void rsa_case_wrap(rsa_case_writer *w, unsigned char tag, size_t end) {
    size_t len = end - w->at;
    unsigned char header[4] = {tag, (unsigned char)len, 0, 0};
    size_t header_len = 2;
    if (len >= 0x100) {
        header[1] = RSA_CASE_LONG_FORM | 2;
        header[2] = (unsigned char)(len >> 8);
        header[3] = (unsigned char)len;
        header_len = 4;
    } else if (len >= RSA_CASE_LONG_FORM) {
        header[1] = RSA_CASE_LONG_FORM | 1;
        header[2] = (unsigned char)len;
        header_len = 3;
    }
    rsa_case_put(w, header, header_len);
}

// The content of an INTEGER above 0 whose first bit set is bit
// bits - 1: a first byte of 0 where that bit is the top bit of a byte,
// as DER requires, and bytes that differ after it.
static void rsa_case_modulus_fill(size_t bits) {
    REQUIRE(bits >= 1 && bits <= RSA_CASE_BITS_MAX);
    rsa_case_modulus_len = bits / 8 + 1;
    for (size_t i = 0; i < rsa_case_modulus_len; i++) {
        rsa_case_modulus[i] = (unsigned char)(0xa5 ^ i);
    }
    if (bits % 8 == 0) {
        rsa_case_modulus[0] = 0;
        rsa_case_modulus[1] |= 0x80;
    } else {
        rsa_case_modulus[0] = (unsigned char)(1U << (bits % 8 - 1));
    }
}

// A certificate with an RSA key whose modulus has bits bits, which the
// caller frees.
static X509 *rsa_case_certificate(size_t bits) {
    rsa_case_writer *w = &rsa_case_der;
    w->at = sizeof w->bytes;
    rsa_case_modulus_fill(bits);
    rsa_case_put(w, rsa_case_signature, sizeof rsa_case_signature);
    rsa_case_put(w, rsa_case_signature_algorithm, sizeof rsa_case_signature_algorithm);
    size_t fields_end = w->at;
    rsa_case_put(w, rsa_case_exponent, sizeof rsa_case_exponent);
    size_t modulus_end = w->at;
    rsa_case_put(w, rsa_case_modulus, rsa_case_modulus_len);
    rsa_case_wrap(w, RSA_CASE_INTEGER, modulus_end);
    rsa_case_wrap(w, RSA_CASE_SEQUENCE, fields_end);
    rsa_case_put(w, (const unsigned char[]){0}, 1); // the BIT STRING's unused bits
    rsa_case_wrap(w, RSA_CASE_BIT_STRING, fields_end);
    rsa_case_put(w, rsa_case_key_algorithm, sizeof rsa_case_key_algorithm);
    rsa_case_wrap(w, RSA_CASE_SEQUENCE, fields_end);
    rsa_case_put(w, rsa_case_name, sizeof rsa_case_name);
    rsa_case_put(w, rsa_case_validity, sizeof rsa_case_validity);
    rsa_case_put(w, rsa_case_name, sizeof rsa_case_name);
    rsa_case_put(w, rsa_case_signature_algorithm, sizeof rsa_case_signature_algorithm);
    rsa_case_put(w, rsa_case_serial, sizeof rsa_case_serial);
    rsa_case_put(w, rsa_case_version, sizeof rsa_case_version);
    rsa_case_wrap(w, RSA_CASE_SEQUENCE, fields_end);
    rsa_case_wrap(w, RSA_CASE_SEQUENCE, sizeof w->bytes);
    const unsigned char *in = w->bytes + w->at;
    X509 *x = d2i_X509(NULL, &in, (long)(sizeof w->bytes - w->at));
    REQUIRE(x != NULL && in == w->bytes + sizeof w->bytes);
    return x;
}

// The length and the strength of an RSA key whose modulus has bits bits.
static void check_rsa_size(size_t bits, int strength) {
    X509 *x = rsa_case_certificate(bits);
    const EVP_PKEY *key = X509_get0_pubkey(x);
    REQUIRE(key != NULL);
    CHECK(EVP_PKEY_get_bits(key) == (int)bits);
    CHECK(EVP_PKEY_get_security_bits(key) == strength);
    CHECK(ERR_peek_error() == 0);
    X509_free(x);
}

typedef struct {
    // The fewest bits of a modulus that OpenSSL gives the strength.
    size_t bits_min;
    int strength;
} rsa_strength_row;

// What OpenSSL 3.6.5 and 4.0.3 give each modulus length from 1 to 17,320
// bits: a probe of each length printed the lengths where the strength
// changes.
static const rsa_strength_row rsa_strength_rows[] = {
    {16,    8  },
    {41,    16 },
    {81,    24 },
    {138,   32 },
    {213,   40 },
    {308,   48 },
    {425,   56 },
    {566,   64 },
    {729,   72 },
    {920,   80 },
    {1137,  88 },
    {1383,  96 },
    {1657,  104},
    {1963,  112},
    {2301,  120},
    {2671,  128},
    {3076,  136},
    {3514,  144},
    {3991,  152},
    {4502,  160},
    {5054,  168},
    {5642,  176},
    {6274,  184},
    {6947,  192},
    {7681,  200},
    {8418,  208},
    {9216,  216},
    {10064, 224},
    {10953, 232},
    {11893, 240},
    {12877, 248},
    {13914, 256},
    {15361, 264},
    {16132, 272},
};

// Each length where the strength changes, and the length before it.
static void test_key_numbers_rsa_strength(void) {
    int below = 0;
    check_rsa_size(1, 0);
    for (size_t i = 0; i < sizeof rsa_strength_rows / sizeof rsa_strength_rows[0]; i++) {
        check_rsa_size(rsa_strength_rows[i].bits_min - 1, below);
        check_rsa_size(rsa_strength_rows[i].bits_min, rsa_strength_rows[i].strength);
        below = rsa_strength_rows[i].strength;
    }
    // The lengths NIST SP 800-57 names, and the longest modulus OpenSSL
    // verifies a signature under.
    check_rsa_size(2048, 112);
    check_rsa_size(3072, 128);
    check_rsa_size(4096, 152);
    check_rsa_size(7680, 192);
    check_rsa_size(8192, 200);
    check_rsa_size(15360, 256);
    check_rsa_size(16384, 272);
    check_rsa_size(17320, 272);
    // The layer's own: OpenSSL gives 280 bits from 17,321 bits, and more
    // for a longer modulus.
    check_rsa_size(17321, 272);
    check_rsa_size(RSA_CASE_BITS_MAX, 272);
}

// The text BN_print writes for the len bytes at value, a number above 0
// with its first byte first: its digits in upper case, from the first
// that is not 0.
static void rsa_case_hex(const unsigned char *value, size_t len, char *text) {
    size_t at = 0;
    for (size_t i = 0; i < len; i++) {
        at += (size_t)snprintf(text + at, 3, "%02X", value[i]);
    }
    size_t zeros = strspn(text, "0");
    memmove(text, text + zeros, at - zeros + 1);
}

// Whether BN_print writes wanted for number.
static int bn_prints(const BIGNUM *number, const char *wanted) {
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    int printed = BN_print(bio, number) == 1 && bio_holds(bio, wanted);
    BIO_free(bio);
    return printed;
}

// The modulus and the exponent of a key whose modulus has bits bits:
// the numbers the test wrote, in new BIGNUMs.
static void check_rsa_numbers(size_t bits) {
    static char wanted[RSA_CASE_MODULUS_MAX * 2 + 1];
    X509 *x = rsa_case_certificate(bits);
    const EVP_PKEY *key = X509_get0_pubkey(x);
    BIGNUM *n = NULL;
    BIGNUM *e = NULL;
    REQUIRE(key != NULL);
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n) == 1);
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e) == 1);
    REQUIRE(n != NULL && e != NULL);
    rsa_case_hex(rsa_case_modulus, rsa_case_modulus_len, wanted);
    CHECK(strlen(wanted) == (bits + 3) / 4);
    CHECK(bn_prints(n, wanted));
    CHECK(BN_num_bits(n) == (int)bits && BN_num_bytes(n) == (int)(bits + 7) / 8);
    CHECK(bn_prints(e, "10001"));
    CHECK(BN_num_bits(e) == 17 && BN_num_bytes(e) == 3);
    CHECK(ERR_peek_error() == 0);
    BN_clear_free(n);
    BN_clear_free(e);
    X509_free(x);
}

// A modulus whose first byte is 0, one whose first digit is 0, and one
// of one byte.
static void test_key_numbers_rsa_numbers(void) {
    check_rsa_numbers(2048);
    check_rsa_numbers(2047);
    check_rsa_numbers(2045);
    check_rsa_numbers(2044);
    check_rsa_numbers(7);
    check_rsa_numbers(1);
    // A fixture's key, through a key that outlives its certificate.
    EVP_PKEY *key = certificate_key("rsa_chain.pem");
    BIGNUM *n = NULL;
    REQUIRE(key != NULL);
    CHECK(EVP_PKEY_get_bn_param(key, "n", &n) == 1);
    CHECK(BN_num_bits(n) == 2048);
    BN_clear_free(n);
    EVP_PKEY_free(key);
}

// A BIGNUM of the caller's takes the number and keeps its place.
static void test_key_numbers_caller_bignum(void) {
    X509 *x = rsa_case_certificate(1024);
    const EVP_PKEY *key = X509_get0_pubkey(x);
    BIGNUM *number = NULL;
    CHECK(EVP_PKEY_get_bn_param(key, "n", &number) == 1);
    REQUIRE(number != NULL);
    BIGNUM *held = number;
    CHECK(BN_num_bits(number) == 1024);
    CHECK(EVP_PKEY_get_bn_param(key, "e", &number) == 1);
    CHECK(number == held && bn_prints(number, "10001"));
    CHECK(EVP_PKEY_get_bn_param(key, "n", &number) == 1);
    CHECK(number == held && BN_num_bits(number) == 1024);
    CHECK(ERR_peek_error() == 0);
    BN_clear_free(number);
    X509_free(x);
}

// The names an RSA key of the layer has no number under, which are
// OpenSSL's names of another key's numbers or no names: each returns 0,
// queues nothing and leaves *bn. So does a key that is no RSA key.
static void test_key_numbers_refusals(void) {
    const char *names[] = {"N", "E", "nn", "", "p", "q", "g", "pub", "d", "rsa-factor1"};
    X509 *x = rsa_case_certificate(1024);
    const EVP_PKEY *rsa = X509_get0_pubkey(x);
    EVP_PKEY *ecdsa = certificate_key("chain.pem");
    BIGNUM *number = NULL;
    REQUIRE(rsa != NULL && ecdsa != NULL);
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        CHECK(EVP_PKEY_get_bn_param(rsa, names[i], &number) == 0 && number == NULL);
    }
    CHECK(EVP_PKEY_get_bn_param(rsa, NULL, &number) == 0 && number == NULL);
    CHECK(EVP_PKEY_get_bn_param(rsa, "n", NULL) == 0);
    // The layer's own: OpenSSL gives the numbers of a curve under "p",
    // "qx" and "qy", and queues an error for "pub".
    CHECK(EVP_PKEY_get_bn_param(ecdsa, "n", &number) == 0 && number == NULL);
    CHECK(EVP_PKEY_get_bn_param(ecdsa, "p", &number) == 0 && number == NULL);
    CHECK(EVP_PKEY_get_bn_param(ecdsa, "pub", &number) == 0 && number == NULL);
    CHECK(ERR_peek_error() == 0);
    CHECK(EVP_PKEY_get_bn_param(NULL, "n", &number) == 0 && number == NULL);
    CHECK(evp_errors_are(EVP_R_INVALID_KEY, "invalid key", 0));
    // The layer's own: OpenSSL gives the numbers of an RSA private key.
    EVP_PKEY *private_key = key_pem_read("rsa_key.pem");
    REQUIRE(private_key != NULL);
    CHECK(EVP_PKEY_get_bn_param(private_key, "n", &number) == 0 && number == NULL);
    CHECK(pem_error_is(ERR_LIB_EVP, ERR_R_UNSUPPORTED));
    EVP_PKEY_free(private_key);
    EVP_PKEY_free(ecdsa);
    X509_free(x);
}

// The most allocations one read of a number makes, by far.
#define KEY_NUMBERS_ALLOCATIONS_MAX 8

// One allocation fails at each place in turn. A read that fails leaves
// *bn, and a BIGNUM of the caller's keeps its number.
static void test_key_numbers_allocation_failures(void) {
    X509 *x = rsa_case_certificate(1024);
    const EVP_PKEY *key = X509_get0_pubkey(x);
    BIGNUM *held = NULL;
    long completed = 0;
    long failed = 0;
    CHECK(EVP_PKEY_get_bn_param(key, "e", &held) == 1);
    REQUIRE(held != NULL);
    for (long at = 0; at < KEY_NUMBERS_ALLOCATIONS_MAX; at++) {
        BIGNUM *number = NULL;
        BIGNUM *kept = held;
        allocations_before_failure = at;
        int read = EVP_PKEY_get_bn_param(key, "n", &number);
        int read_kept = EVP_PKEY_get_bn_param(key, "n", &kept);
        int bits = EVP_PKEY_get_bits(key);
        allocations_before_failure = -1;
        CHECK(read == (number != NULL) && kept == held);
        CHECK(!read || BN_num_bits(number) == 1024);
        CHECK(read_kept ? BN_num_bits(held) == 1024 : bn_prints(held, "10001"));
        CHECK(bits == 1024 || bits == 0);
        completed += read && read_kept && bits == 1024;
        failed += !read;
        BN_clear_free(number);
        ERR_clear_error();
        CHECK(EVP_PKEY_get_bn_param(key, "e", &held) == 1);
    }
    CHECK(completed > 0 && failed > 0);
    BN_clear_free(held);
    X509_free(x);
}

// The serial number of a fixture's first certificate as a BIGNUM, which
// the caller frees.
static BIGNUM *serial_bignum(const char *name) {
    X509 *x = pem_fixture_certificate(name);
    BIGNUM *number = ASN1_INTEGER_to_BN(X509_get_serialNumber(x), NULL);
    REQUIRE(number != NULL);
    X509_free(x);
    return number;
}

// BN_print and BN_num_bits for a number of 20 bytes, one below 0, and 0.
static void test_bignum_forms(void) {
    BIGNUM *longest = serial_bignum("serial_chain.pem");
    BIGNUM *negative = serial_bignum("serial_negative_chain.pem");
    BIGNUM *zero = serial_bignum("serial_zero_chain.pem");
    CHECK(bn_prints(longest, "FFEEDDCCBBAA99887766554433221100FFEEDDCC"));
    CHECK(BN_num_bits(longest) == 160 && BN_num_bytes(longest) == 20);
    CHECK(bn_prints(negative, "-81"));
    CHECK(BN_num_bits(negative) == 8);
    CHECK(bn_prints(zero, "0"));
    CHECK(BN_num_bits(zero) == 0 && BN_num_bytes(zero) == 0);
    // No BIO, as in OpenSSL, and a BIO that takes no write.
    BIO *fixed = BIO_new_mem_buf("abc", 3);
    REQUIRE(fixed != NULL);
    CHECK(BN_print(NULL, longest) == 0);
    CHECK(ERR_peek_error() == 0);
    CHECK(BN_print(fixed, longest) == 0);
    ERR_clear_error();
    // The layer's own: no number stops OpenSSL's program.
    CHECK(BN_print(fixed, NULL) == 0);
    CHECK(BN_num_bits(NULL) == 0);
    CHECK(ERR_peek_error() == 0);
    // An allocation that fails writes nothing.
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    allocations_before_failure = 0;
    CHECK(BN_print(bio, longest) == 0);
    allocations_before_failure = -1;
    CHECK(pem_error_is(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE));
    CHECK(bio_holds(bio, ""));
    BN_clear_free(NULL);
    BIO_free(bio);
    BIO_free(fixed);
    BN_clear_free(longest);
    BN_free(negative);
    BN_free(zero);
}

#if CH_OPENSSL_API == 3
// The INTEGERs a program of line 3 can make: bytes of 0 before a number
// count for nothing, and 0 has no sign.
static void test_bignum_program_integers(void) {
    unsigned char padded[] = {0x00, 0x00, 0x0a, 0xbc};
    unsigned char none[] = {0x00, 0x00};
    const ASN1_INTEGER padded_integer = {(int)sizeof padded, V_ASN1_NEG_INTEGER, padded, 0};
    const ASN1_INTEGER zero_integer = {(int)sizeof none, V_ASN1_NEG_INTEGER, none, 0};
    BIGNUM *number = ASN1_INTEGER_to_BN(&padded_integer, NULL);
    REQUIRE(number != NULL);
    CHECK(bn_prints(number, "-ABC"));
    CHECK(BN_num_bits(number) == 12 && BN_num_bytes(number) == 2);
    CHECK(ASN1_INTEGER_to_BN(&zero_integer, number) == number);
    CHECK(bn_prints(number, "0"));
    CHECK(BN_num_bits(number) == 0);
    char *decimal = BN_bn2dec(number);
    REQUIRE(decimal != NULL);
    CHECK(strcmp(decimal, "0") == 0);
    OPENSSL_free(decimal);
    BN_free(number);
}
#endif

static void run_key_numbers_tests(void) {
    test_key_numbers_rsa_strength();
    test_key_numbers_rsa_numbers();
    test_key_numbers_caller_bignum();
    test_key_numbers_refusals();
    test_key_numbers_allocation_failures();
    test_bignum_forms();
#if CH_OPENSSL_API == 3
    test_bignum_program_integers();
#endif
}

#endif
