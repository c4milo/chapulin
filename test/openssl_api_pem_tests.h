// The PEM reads of a certificate and the file BIO (openssl/pem.h,
// openssl/bio.h): the calls curl makes to read a certificate from a
// file or from memory. OpenSSL 3.6's PEM_read_bio_X509 judges each text
// here as the layer does, but the two marked as the layer's own
// refusals. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_PEM_TESTS_H
#define OPENSSL_API_PEM_TESTS_H

#include <openssl/pem.h>

#include "openssl_api_test.h"

// The bytes of a text a case builds, at most.
#define PEM_CASE_LEN_MAX 8192
// The base64 characters of root.pem's block, at most.
#define PEM_BODY_LEN_MAX 2048
// The bytes of one piece of a line, as OpenSSL reads it:
// PEM_PIECE_LEN_MAX in openssl/pem_text.h.
#define PEM_PIECE_LEN 254

#define CERT_BEGIN "-----BEGIN CERTIFICATE-----\n"
#define CERT_END "-----END CERTIFICATE-----\n"
#define TEXT_LEN_OF(literal) (sizeof(literal) - 1)

// root.pem's base64, with no line break and with a terminator. Returns
// its length.
static size_t pem_root_body(char *body, size_t cap) {
    FILE *file = fopen(fixture("root.pem"), "rb");
    REQUIRE(file != NULL);
    char line[128];
    size_t len = 0;
    while (fgets(line, sizeof line, file) != NULL) {
        if (strncmp(line, "-----", 5) != 0) {
            size_t n = strcspn(line, "\r\n");
            REQUIRE(len + n < cap);
            memcpy(body + len, line, n);
            len += n;
        }
    }
    (void)fclose(file);
    body[len] = '\0';
    return len;
}

// Writes prefix, root.pem's base64 in lines of line_len characters, and
// suffix to text. Returns the text's length.
static size_t pem_case(char *text, const char *prefix, size_t line_len, const char *suffix) {
    static char body[PEM_BODY_LEN_MAX];
    size_t body_len = pem_root_body(body, sizeof body);
    size_t at = (size_t)snprintf(text, PEM_CASE_LEN_MAX, "%s", prefix);
    for (size_t i = 0; i < body_len; i += line_len) {
        size_t n = body_len - i < line_len ? body_len - i : line_len;
        REQUIRE(at + n + 1 < PEM_CASE_LEN_MAX);
        memcpy(text + at, body + i, n);
        at += n;
        text[at++] = '\n';
    }
    at += (size_t)snprintf(text + at, PEM_CASE_LEN_MAX - at, "%s", suffix);
    REQUIRE(at < PEM_CASE_LEN_MAX);
    return at;
}

// Whether the first queued error is lib's reason, which the queue then
// drops.
static int pem_error_is(int lib, int reason) {
    unsigned long code = ERR_peek_error();
    ERR_clear_error();
    return ERR_GET_LIB(code) == lib && ERR_GET_REASON(code) == reason;
}

// A file BIO of a fixture, which the caller frees.
static BIO *pem_file_bio(const char *name) {
    BIO *bio = BIO_new(BIO_s_file());
    REQUIRE(bio != NULL);
    REQUIRE(BIO_read_filename(bio, fixture(name)) == 1);
    return bio;
}

// The first certificate of a fixture, which the caller frees.
static X509 *pem_fixture_certificate(const char *name) {
    BIO *bio = pem_file_bio(name);
    X509 *x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    REQUIRE(x != NULL);
    BIO_free(bio);
    return x;
}

// Whether two certificates hold the same bytes.
static int pem_same_bytes(const X509 *a, const X509 *b) {
    unsigned char *a_der = NULL;
    unsigned char *b_der = NULL;
    int a_len = i2d_X509(a, &a_der);
    int b_len = i2d_X509(b, &b_der);
    int same = a_len > 0 && a_len == b_len && memcmp(a_der, b_der, (size_t)a_len) == 0;
    OPENSSL_free(a_der);
    OPENSSL_free(b_der);
    return same;
}

static X509 *pem_read_text(const char *text, size_t len) {
    BIO *bio = BIO_new_mem_buf(text, (int)len);
    REQUIRE(bio != NULL);
    X509 *x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return x;
}

// A read of the text takes root.pem's certificate.
static void check_pem_taken(const char *text, size_t len) {
    X509 *root = pem_fixture_certificate("root.pem");
    X509 *x = pem_read_text(text, len);
    CHECK(x != NULL && pem_same_bytes(x, root));
    X509_free(x);
    X509_free(root);
}

// A read of the text refuses it with lib's reason.
static void check_pem_refused(const char *text, size_t len, int lib, int reason) {
    ERR_clear_error();
    X509 *x = pem_read_text(text, len);
    CHECK(x == NULL);
    CHECK(pem_error_is(lib, reason));
    X509_free(x);
}

// curl reads a file of blocks in turn through a file BIO: a key under a
// password, whose block has header lines, is read and dropped, and each
// read stops after its block's end line.
static void test_pem_file_in_turn(void) {
    X509 *root = pem_fixture_certificate("root.pem");
    X509 *leaf = pem_fixture_certificate("chain.pem");
    BIO *bio = pem_file_bio("pem_mixed.pem");
    CHECK(BIO_method_type(bio) == BIO_TYPE_FILE && BIO_get_close(bio) == BIO_CLOSE);
    X509 *first = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    X509 *held = NULL;
    X509 *second = PEM_read_bio_X509(bio, &held, NULL, NULL);
    CHECK(first != NULL && pem_same_bytes(first, root));
    CHECK(second != NULL && held == second && pem_same_bytes(second, leaf));
    // A read that fails leaves *x as it was.
    CHECK(PEM_read_bio_X509(bio, &held, NULL, NULL) == NULL && held == second);
    CHECK(pem_error_is(ERR_LIB_PEM, PEM_R_NO_START_LINE));
    CHECK(BIO_eof(bio) == 1);
    X509_free(first);
    X509_free(held);
    BIO_free(bio);
    X509_free(leaf);
    X509_free(root);
}

// A read with x frees the certificate *x held.
static void test_pem_replaces_x(void) {
    char text[PEM_CASE_LEN_MAX];
    size_t len = pem_case(text, CERT_BEGIN, 64, CERT_END);
    BIO *bio = BIO_new_mem_buf(text, (int)len);
    REQUIRE(bio != NULL);
    X509 *held = pem_fixture_certificate("chain.pem");
    X509 *read = PEM_read_bio_X509(bio, &held, NULL, NULL);
    CHECK(read != NULL && held == read);
    X509_free(held);
    BIO_free(bio);
    CHECK(PEM_read_bio_X509(NULL, NULL, NULL, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER));
}

// What the file BIO refuses: a file that does not exist, a mode that
// writes, no name, a read before a file, and a file that read() refuses.
static void test_pem_file_refusals(void) {
    BIO *bio = BIO_new(BIO_s_file());
    REQUIRE(bio != NULL);
    char out[8];
    CHECK(BIO_read(bio, out, sizeof out) < 0);
    ERR_clear_error();
    CHECK(BIO_read_filename(bio, fixture("no_such_file.pem")) == 0);
    CHECK(ERR_GET_LIB(ERR_peek_last_error()) == ERR_LIB_BIO &&
          ERR_GET_REASON(ERR_peek_last_error()) == BIO_R_NO_SUCH_FILE);
    CHECK(strcmp(ERR_reason_error_string(ERR_peek_last_error()), "no such file") == 0);
    ERR_clear_error();
    CHECK(BIO_ctrl(bio, BIO_C_SET_FILENAME, BIO_CLOSE | BIO_FP_READ | 0x04,
                   (char *)fixture("root.pem")) == 0);
    CHECK(pem_error_is(ERR_LIB_BIO, ERR_R_UNSUPPORTED));
    CHECK(BIO_read_filename(bio, NULL) == 0);
    CHECK(pem_error_is(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER));
    // A directory opens, and its read fails.
    CHECK(BIO_read_filename(bio, fixture_directory) == 1);
    CHECK(BIO_read(bio, out, sizeof out) == -1);
    CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_SYS_LIB);
    ERR_clear_error();
    // A second name closes the first file.
    CHECK(BIO_read_filename(bio, fixture("root.pem")) == 1);
    X509 *x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    CHECK(x != NULL);
    X509_free(x);
    BIO_free(bio);
}

// The labels: OpenSSL's older label of a certificate, and a trusted
// certificate's, which PEM_read_bio_X509 drops and the AUX read refuses.
static void test_pem_labels(void) {
    char text[PEM_CASE_LEN_MAX];
    size_t len = pem_case(text, "-----BEGIN X509 CERTIFICATE-----\n", 64,
                          "-----END X509 CERTIFICATE-----\n");
    check_pem_taken(text, len);
    BIO *bio = pem_file_bio("pem_trusted_root.pem");
    CHECK(PEM_read_bio_X509(bio, NULL, NULL, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_PEM, PEM_R_NO_START_LINE));
    BIO_free(bio);
    bio = pem_file_bio("pem_trusted_root.pem");
    CHECK(PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL) == NULL);
    CHECK(pem_error_is(ERR_LIB_PEM, ERR_R_UNSUPPORTED));
    BIO_free(bio);
    bio = pem_file_bio("root.pem");
    X509 *x = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL);
    CHECK(x != NULL);
    X509_free(x);
    BIO_free(bio);
    // OpenSSL reads a label as a string, which ends at a zero byte.
    static const char nul_begin[] = "-----BEGIN CERTIFICATE\0 ignored-----\n";
    char joined[PEM_CASE_LEN_MAX + sizeof nul_begin];
    memcpy(joined, nul_begin, sizeof nul_begin - 1);
    len = pem_case(joined + sizeof nul_begin - 1, "", 64, CERT_END);
    check_pem_taken(joined, sizeof nul_begin - 1 + len);
    len = pem_case(text, CERT_BEGIN, 64, "-----END X509 CERTIFICATE-----\n");
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_END_LINE);
}

// What OpenSSL's line rules take: a byte order mark, line breaks of two
// bytes, white space after the armour lines, a begin line that is the
// second piece of a long line, data lines of any length, and the line
// break of a line of 254 bytes, which is no blank line.
static void test_pem_lines_taken(void) {
    char text[PEM_CASE_LEN_MAX];
    size_t len = pem_case(text, "\xef\xbb\xbf" CERT_BEGIN, 64, CERT_END);
    check_pem_taken(text, len);
    len = pem_case(text, "-----BEGIN CERTIFICATE----- \t\r\n", 64, "-----END CERTIFICATE-----\r\n");
    check_pem_taken(text, len);
    char prefix[PEM_PIECE_LEN + sizeof CERT_BEGIN];
    memset(prefix, 'x', PEM_PIECE_LEN);
    memcpy(prefix + PEM_PIECE_LEN, CERT_BEGIN, sizeof CERT_BEGIN);
    len = pem_case(text, prefix, 64, CERT_END);
    check_pem_taken(text, len);
    len = pem_case(text, CERT_BEGIN, PEM_BODY_LEN_MAX, CERT_END);
    check_pem_taken(text, len);
    len = pem_case(text, CERT_BEGIN, PEM_PIECE_LEN, CERT_END);
    check_pem_taken(text, len);
    // A blank line after the begin line leaves an empty header.
    len = pem_case(text, CERT_BEGIN "\n", 64, CERT_END);
    check_pem_taken(text, len);
}

// What OpenSSL's line rules refuse.
static void test_pem_lines_refused(void) {
    char text[PEM_CASE_LEN_MAX];
    size_t len = pem_case(text, "text " CERT_BEGIN, 64, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_NO_START_LINE);
    // A begin line needs its five dashes at the end too.
    len = pem_case(text, "-----BEGIN CERTIFICATE\n", 64, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_NO_START_LINE);
    len = pem_case(text, CERT_BEGIN, 64, "");
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_END_LINE);
    // After a header, each data line holds 64 characters but the last.
    len = pem_case(text, CERT_BEGIN "\n", 65, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    len = pem_case(text, CERT_BEGIN "\n", 60, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_END_LINE);
    len = pem_case(text, CERT_BEGIN "\n\n", 64, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_END_LINE);
    len = pem_case(text, CERT_BEGIN "Proc-Type: 4,ENCRYPTED\n\n", 64, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, ERR_R_UNSUPPORTED);
    static const char empty[] = CERT_BEGIN CERT_END;
    check_pem_refused(empty, sizeof empty - 1, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    static const char padding_bit[] = CERT_BEGIN "MB==\n" CERT_END;
    check_pem_refused(padding_bit, sizeof padding_bit - 1, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    // The layer's own refusal: chapulin's decoder takes no white space
    // inside a line, where OpenSSL's skips it and takes the certificate.
    len = pem_case(text, CERT_BEGIN, 64, CERT_END);
    memmove(text + TEXT_LEN_OF(CERT_BEGIN) + 5, text + TEXT_LEN_OF(CERT_BEGIN) + 4,
            len - TEXT_LEN_OF(CERT_BEGIN) - 4);
    text[TEXT_LEN_OF(CERT_BEGIN) + 4] = ' ';
    check_pem_refused(text, len + 1, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
}

// A block of another label before the certificate is read whole, and a
// read fails where it does not decode, as OpenSSL's does.
static void test_pem_blocks_before(void) {
    char text[PEM_CASE_LEN_MAX];
    size_t len =
        pem_case(text, "-----BEGIN FOO-----\nAAAA*\n-----END FOO-----\n" CERT_BEGIN, 64, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    len = pem_case(text, "-----BEGIN FOO-----\n-----END FOO-----\n" CERT_BEGIN, 64, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    len = pem_case(text, "-----BEGIN FOO-----\nAAAA\n-----END BAR-----\n" CERT_BEGIN, 64, CERT_END);
    check_pem_refused(text, len, ERR_LIB_PEM, PEM_R_BAD_END_LINE);
    len = pem_case(text, "-----BEGIN FOO-----\nAAAA\n-----END FOO-----\n" CERT_BEGIN, 64, CERT_END);
    check_pem_taken(text, len);
}

// Two certificates that OpenSSL's d2i_X509 refuses, which the layer
// refuses too: a name that holds a VisibleString (x509_name.c), and a key
// whose BIT STRING counts 8 unused bits (x509_object.c). OpenSSL queues
// its decoder's reason, and the layer ERR_R_UNSUPPORTED.
static void test_pem_decode_refusals(void) {
    static const char *const refused[] = {"decode_chain.pem", "decode_key_bits_chain.pem"};
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        ERR_clear_error();
        BIO *bio = pem_file_bio(refused[i]);
        CHECK(PEM_read_bio_X509(bio, NULL, NULL, NULL) == NULL);
        CHECK(pem_error_is(ERR_LIB_X509, ERR_R_UNSUPPORTED));
        BIO_free(bio);
    }
}

// Each allocation of a read fails in turn: the read returns NULL with the
// failure queued, until every allocation succeeds.
static void test_pem_allocation_failures(void) {
    char text[PEM_CASE_LEN_MAX];
    size_t len = pem_case(text, CERT_BEGIN, 64, CERT_END);
    X509 *x = NULL;
    int refused = 0;
    for (; refused < 16 && x == NULL; refused++) {
        ERR_clear_error();
        BIO *bio = BIO_new_mem_buf(text, (int)len);
        REQUIRE(bio != NULL);
        allocations_before_failure = refused;
        x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        allocations_before_failure = -1;
        BIO_free(bio);
        CHECK(x != NULL || ERR_GET_REASON(ERR_peek_error()) == ERR_R_MALLOC_FAILURE);
    }
    CHECK(x != NULL && refused > 2);
    X509_free(x);
    ERR_clear_error();
}

static void run_pem_tests(void) {
    test_pem_file_in_turn();
    test_pem_replaces_x();
    test_pem_file_refusals();
    test_pem_labels();
    test_pem_lines_taken();
    test_pem_lines_refused();
    test_pem_blocks_before();
    test_pem_decode_refusals();
    test_pem_allocation_failures();
}

#endif
