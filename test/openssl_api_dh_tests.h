// DH parameters (openssl/dh.h, openssl/pem.h, and SSL_CTX_set_tmp_dh in
// openssl/ssl_ctx.h): the calls PostgreSQL's server makes as it starts.
// The layer reads a block of DH parameters and keeps nothing of it,
// because TLS 1.3 uses none, and DH_check calls no parameters good. Each
// fixture is a block that OpenSSL wrote (test/openssl-api-fixtures.sh).
// Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_DH_TESTS_H
#define OPENSSL_API_DH_TESTS_H

#include <openssl/dh.h>
#include <openssl/pem.h>

#include "openssl_api_test.h"

// OpenSSL 3.0 deprecated each call here. PostgreSQL asks for the level of
// 1.1.1 and reads them with no mark. This file reads them with the mark
// and turns the warning off, and the Makefile's openssl-api-check holds
// the marks themselves.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

// The most bytes a read takes before a block's end: DH_TEXT_LEN_MAX in
// openssl/dh_params.c.
#define DH_TEXT_LEN_MAX ((size_t)1 << 20)
// The bytes of a fixture this file reads, at most.
#define DH_FIXTURE_LEN_MAX 4096

#define DH_BEGIN "-----BEGIN DH PARAMETERS-----\n"
#define DH_END "-----END DH PARAMETERS-----\n"

// The text of a fixture, with a terminator. Returns its length.
static size_t dh_fixture_text(const char *name, char *text, size_t cap) {
    FILE *file = fopen(fixture(name), "rb");
    REQUIRE(file != NULL);
    size_t len = fread(text, 1, cap - 1, file);
    (void)fclose(file);
    REQUIRE(len > 0 && len < cap - 1);
    text[len] = '\0';
    return len;
}

// A memory BIO of a fixture's text, which the caller frees.
static BIO *dh_fixture_bio(const char *name) {
    static char text[DH_FIXTURE_LEN_MAX];
    size_t len = dh_fixture_text(name, text, sizeof text);
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL && BIO_write(bio, text, (int)len) == (int)len);
    return bio;
}

// Whether the first queued error is lib's reason, which the queue then
// drops.
static int dh_error_is(int lib, int reason) {
    unsigned long code = ERR_peek_error();
    ERR_clear_error();
    return ERR_GET_LIB(code) == lib && ERR_GET_REASON(code) == reason;
}

// Whether a text the layer gave is the text wanted.
static int dh_text_is(const char *got, const char *wanted) {
    return got != NULL && strcmp(got, wanted) == 0;
}

// A read of the text refuses it with lib's reason.
static void check_dh_refused(const char *text, int lib, int reason) {
    BIO *bio = BIO_new_mem_buf(text, -1);
    REQUIRE(bio != NULL);
    ERR_clear_error();
    CHECK(PEM_read_bio_DHparams(bio, NULL, NULL, NULL) == NULL);
    CHECK(dh_error_is(lib, reason));
    BIO_free(bio);
}

// A read of the text takes a block.
static void check_dh_taken(const char *text) {
    BIO *bio = BIO_new_mem_buf(text, -1);
    REQUIRE(bio != NULL);
    DH *dh = PEM_read_bio_DHparams(bio, NULL, NULL, NULL);
    CHECK(dh != NULL);
    DH_free(dh);
    BIO_free(bio);
}

// PostgreSQL's server with its own settings: it reads its built-in block,
// sets it, frees it and serves a client.
static void test_dh_as_a_server_starts(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("root.pem");
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    BIO *bio = dh_fixture_bio("dh_params.pem");
    DH *dh = PEM_read_bio_DHparams(bio, NULL, NULL, NULL);
    REQUIRE(dh != NULL);
    CHECK(SSL_CTX_set_tmp_dh(pair.server_ctx, dh) == 1);
    DH_free(dh);
    BIO_free(bio);
    join_pair(&pair, 0);
    connect_pair(&pair);
    free_pair(&pair);

    // A NULL dh is refused.
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(ctx != NULL);
    CHECK(SSL_CTX_set_tmp_dh(ctx, NULL) == 0);
    CHECK(dh_error_is(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER));
    SSL_CTX_free(ctx);
}

// An operator's file: DH_check calls no parameters good, writes no bit
// to codes, and names its library.
static void test_dh_check(void) {
    FILE *file = fopen(fixture("dh_params.pem"), "rb");
    REQUIRE(file != NULL);
    DH *dh = PEM_read_DHparams(file, NULL, NULL, NULL);
    (void)fclose(file);
    REQUIRE(dh != NULL);
    int codes = -1;
    ERR_clear_error();
    CHECK(DH_check(dh, &codes) == 0 && codes == 0);
    CHECK(dh_text_is(ERR_lib_error_string(ERR_peek_error()), "Diffie-Hellman routines"));
    CHECK(dh_error_is(ERR_LIB_DH, ERR_R_UNSUPPORTED));
    CHECK(DH_check(NULL, NULL) == 0);
    CHECK(dh_error_is(ERR_LIB_DH, ERR_R_PASSED_NULL_PARAMETER));
    DH_free(dh);
    DH_free(NULL);
}

// Three reads of dh_mixed.pem through a BIO: each read stops after its
// block's end line, so the second read finds the second block and the
// third finds none. Each read with x frees the object x held.
static void test_dh_blocks_in_turn_from_a_bio(void) {
    BIO *bio = dh_fixture_bio("dh_mixed.pem");
    DH *held = NULL;
    DH *first = PEM_read_bio_DHparams(bio, &held, NULL, NULL);
    CHECK(first != NULL && held == first);
    DH *second = PEM_read_bio_DHparams(bio, &held, NULL, NULL);
    CHECK(second != NULL && held == second);
    CHECK(PEM_read_bio_DHparams(bio, &held, NULL, NULL) == NULL && held == second);
    CHECK(dh_error_is(ERR_LIB_PEM, PEM_R_NO_START_LINE));
    DH_free(held);
    BIO_free(bio);
}

// The same three reads from a file.
static void test_dh_blocks_in_turn_from_a_file(void) {
    FILE *file = fopen(fixture("dh_mixed.pem"), "rb");
    REQUIRE(file != NULL);
    DH *first = PEM_read_DHparams(file, NULL, NULL, NULL);
    DH *second = PEM_read_DHparams(file, NULL, NULL, NULL);
    CHECK(first != NULL && second != NULL && first != second);
    CHECK(PEM_read_DHparams(file, NULL, NULL, NULL) == NULL);
    CHECK(dh_error_is(ERR_LIB_PEM, PEM_R_NO_START_LINE));
    (void)fclose(file);
    DH_free(first);
    DH_free(second);
}

// What the reads take: line breaks of two bytes, spaces after the armour
// lines, a byte above 0x7f, and a line too long to keep before the block.
static void test_dh_text_forms(void) {
    static char text[DH_FIXTURE_LEN_MAX];
    (void)dh_fixture_text("dh_crlf_params.pem", text, sizeof text);
    check_dh_taken(text);
    check_dh_taken("-----BEGIN DH PARAMETERS----- \t\n"
                   "MAYCAQcCAQI=\n"
                   "-----END DH PARAMETERS-----  \n");
    // A byte above 0x7f is text like any other.
    check_dh_taken("caf\xc3\xa9\n" DH_BEGIN "MAYCAQcCAQI=\n" DH_END);
    char long_line[DH_FIXTURE_LEN_MAX];
    memset(long_line, 'x', 200);
    (void)snprintf(long_line + 200, sizeof long_line - 200, "\n" DH_BEGIN "MAYCAQcCAQI=\n" DH_END);
    check_dh_taken(long_line);
}

// A BEGIN line, lines of 64 base64 characters of zero bytes, and an END
// line.
static void dh_zero_block(char *text, size_t cap, size_t lines) {
    size_t at = (size_t)snprintf(text, cap, DH_BEGIN);
    for (size_t i = 0; i < lines; i++) {
        memset(text + at, 'A', 64);
        text[at + 64] = '\n';
        at += 65;
    }
    (void)snprintf(text + at, cap - at, DH_END);
}

// What the reads refuse, and the reason each one queues.
static void test_dh_refusals(void) {
    check_dh_refused("", ERR_LIB_PEM, PEM_R_NO_START_LINE);
    check_dh_refused("no block here\n", ERR_LIB_PEM, PEM_R_NO_START_LINE);
    check_dh_refused(DH_BEGIN "MAYCAQcCAQI=\n", ERR_LIB_PEM, PEM_R_BAD_END_LINE);
    check_dh_refused(DH_BEGIN "MAYCAQcCAQI\n" DH_END, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    check_dh_refused(DH_BEGIN "MAYC AQcCAQI=\n" DH_END, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    check_dh_refused(DH_BEGIN "Proc-Type: 4,ENCRYPTED\n\nMAYCAQcCAQI=\n" DH_END, ERR_LIB_PEM,
                     ERR_R_UNSUPPORTED);
    // An INTEGER, and an empty text: neither is one SEQUENCE.
    check_dh_refused(DH_BEGIN "AgEB\n" DH_END, ERR_LIB_PEM, ERR_R_ASN1_LIB);
    check_dh_refused(DH_BEGIN DH_END, ERR_LIB_PEM, ERR_R_ASN1_LIB);
    // The reads take no INTEGER out of the SEQUENCE, so an empty one
    // passes: no call uses the parameters.
    check_dh_taken(DH_BEGIN "MAA=\n" DH_END);

    // 64 lines of 64 characters fill the text, and its zero bytes are no
    // SEQUENCE. One line more is refused. So is a line of 81 bytes, where
    // one of 80 is read.
    static char text[DH_FIXTURE_LEN_MAX * 2];
    dh_zero_block(text, sizeof text, 64);
    check_dh_refused(text, ERR_LIB_PEM, ERR_R_ASN1_LIB);
    dh_zero_block(text, sizeof text, 65);
    check_dh_refused(text, ERR_LIB_PEM, ERR_R_UNSUPPORTED);
    char line[82] = {0};
    memset(line, 'A', 80);
    (void)snprintf(text, sizeof text, DH_BEGIN "%s\n" DH_END, line);
    check_dh_refused(text, ERR_LIB_PEM, ERR_R_ASN1_LIB);
    line[80] = 'A';
    (void)snprintf(text, sizeof text, DH_BEGIN "%s\n" DH_END, line);
    check_dh_refused(text, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);

    // X9.42 parameters carry another label, which the layer does not read.
    BIO *bio = dh_fixture_bio("dh_x942_params.pem");
    CHECK(PEM_read_bio_DHparams(bio, NULL, NULL, NULL) == NULL);
    CHECK(dh_error_is(ERR_LIB_PEM, PEM_R_NO_START_LINE));
    BIO_free(bio);

    CHECK(PEM_read_bio_DHparams(NULL, NULL, NULL, NULL) == NULL);
    CHECK(dh_error_is(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER));
    CHECK(PEM_read_DHparams(NULL, NULL, NULL, NULL) == NULL);
    CHECK(dh_error_is(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER));
}

// The texts of the reasons the reads queue, as OpenSSL writes them.
static void test_dh_error_texts(void) {
    CHECK(dh_text_is(ERR_reason_error_string(ERR_PACK(ERR_LIB_PEM, 0, PEM_R_NO_START_LINE)),
                     "no start line"));
    CHECK(dh_text_is(ERR_reason_error_string(ERR_PACK(ERR_LIB_PEM, 0, PEM_R_BAD_END_LINE)),
                     "bad end line"));
    CHECK(dh_text_is(ERR_reason_error_string(ERR_PACK(ERR_LIB_PEM, 0, PEM_R_BAD_BASE64_DECODE)),
                     "bad base64 decode"));
    CHECK(
        dh_text_is(ERR_reason_error_string(ERR_PACK(ERR_LIB_PEM, 0, ERR_R_ASN1_LIB)), "ASN1 lib"));
    CHECK(dh_text_is(ERR_lib_error_string(ERR_PACK(ERR_LIB_ASN1, 0, 0)), "asn1 encoding routines"));
}

// The reads take DH_TEXT_LEN_MAX bytes and stop: a block that ends on
// the last of them is read, and one that ends a byte later is not.
static void test_dh_text_bound(void) {
    static const char block[] = DH_BEGIN "MAYCAQcCAQI=\n"
                                         "-----END DH PARAMETERS-----";
    char *text = malloc(DH_TEXT_LEN_MAX + 2);
    REQUIRE(text != NULL);
    size_t before = DH_TEXT_LEN_MAX - (sizeof block - 1);
    for (size_t extra = 0; extra < 2; extra++) {
        memset(text, '\n', before + extra);
        memcpy(text + before + extra, block, sizeof block);
        BIO *bio = BIO_new_mem_buf(text, -1);
        REQUIRE(bio != NULL);
        DH *dh = PEM_read_bio_DHparams(bio, NULL, NULL, NULL);
        CHECK((dh != NULL) == (extra == 0));
        CHECK(extra == 0 || dh_error_is(ERR_LIB_PEM, PEM_R_BAD_END_LINE));
        DH_free(dh);
        BIO_free(bio);
    }
    free(text);
}

// The one allocation of a read fails: the read returns NULL, frees
// nothing that x holds, and queues the failure.
static void test_dh_allocation_failure(void) {
    BIO *first = dh_fixture_bio("dh_params.pem");
    BIO *second = dh_fixture_bio("dh_params.pem");
    DH *held = PEM_read_bio_DHparams(first, NULL, NULL, NULL);
    REQUIRE(held != NULL);
    allocations_before_failure = 0;
    CHECK(PEM_read_bio_DHparams(second, &held, NULL, NULL) == NULL && held != NULL);
    allocations_before_failure = -1;
    CHECK(dh_error_is(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE));
    DH_free(held);
    BIO_free(first);
    BIO_free(second);
}

static void run_dh_tests(void) {
    test_dh_as_a_server_starts();
    test_dh_check();
    test_dh_blocks_in_turn_from_a_bio();
    test_dh_blocks_in_turn_from_a_file();
    test_dh_text_forms();
    test_dh_refusals();
    test_dh_error_texts();
    test_dh_text_bound();
    test_dh_allocation_failure();
}

#pragma GCC diagnostic pop

#endif
