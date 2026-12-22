// Tests of the text that the three ERR_print_errors calls write after a
// code (INV-96). A load of a file that is missing queues the file's path,
// and the program may write over the path, or free it, before it prints
// the queue. The sanitizer run of these tests stops at a read of a path
// that was freed. Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_ERROR_TEXT_TESTS_H
#define OPENSSL_API_ERROR_TEXT_TESTS_H

#include <openssl/pem.h>
#include <openssl/x509_vfy.h>

#include "openssl_api_test.h"

// A path that names no file, and no directory above one.
#define MISSING_PATH "/openssl_api_test.missing/roots.pem"
// How many bytes of a text the queue keeps (openssl/err.h).
#define ERROR_TEXT_LEN_MAX 255
// How many codes the queue holds, which the 4.x line gives no name.
#define ERROR_CODES_MAX 16
#define CERT_FILE_ASSIGNMENT "SSL_CERT_FILE="

// The objects the loads below run on. A load that fails changes none.
typedef struct {
    SSL_CTX *roots;    // takes roots
    SSL_CTX *identity; // holds a chain that waits for its key
    SSL_CTX *ssl_ctx;  // the same, and ssl's context
    SSL *ssl;
    X509_STORE *store;
} load_subjects;

static load_subjects new_load_subjects(void) {
    load_subjects on = {SSL_CTX_new(TLS_client_method()), SSL_CTX_new(TLS_server_method()),
                        SSL_CTX_new(TLS_server_method()), NULL, X509_STORE_new()};
    REQUIRE(on.roots != NULL && on.identity != NULL && on.ssl_ctx != NULL && on.store != NULL);
    REQUIRE(SSL_CTX_use_certificate_chain_file(on.identity, fixture("chain.pem")) == 1);
    REQUIRE(SSL_CTX_use_certificate_chain_file(on.ssl_ctx, fixture("chain.pem")) == 1);
    on.ssl = SSL_new(on.ssl_ctx);
    REQUIRE(on.ssl != NULL);
    return on;
}

static void free_load_subjects(load_subjects *on) {
    SSL_free(on->ssl);
    SSL_CTX_free(on->ssl_ctx);
    SSL_CTX_free(on->identity);
    SSL_CTX_free(on->roots);
    X509_STORE_free(on->store);
}

// Each of the next functions gives path to one public call that opens a
// file or a directory. It returns 1 where the call took it.
static int load_ctx_locations(const load_subjects *on, char *path) {
    return SSL_CTX_load_verify_locations(on->roots, path, NULL);
}

static int load_ctx_file(const load_subjects *on, char *path) {
    return SSL_CTX_load_verify_file(on->roots, path);
}

static int load_ctx_directory(const load_subjects *on, char *path) {
    return SSL_CTX_load_verify_dir(on->roots, path);
}

// The string that getenv gives lies in the assignment that putenv took,
// so the program owns those bytes too. new_path writes the assignment
// before the path.
static int load_ctx_defaults(const load_subjects *on, char *path) {
    REQUIRE(putenv(path - strlen(CERT_FILE_ASSIGNMENT)) == 0);
    int loaded = SSL_CTX_set_default_verify_paths(on->roots);
    REQUIRE(unsetenv("SSL_CERT_FILE") == 0);
    return loaded;
}

static int load_store_defaults(const load_subjects *on, char *path) {
    REQUIRE(putenv(path - strlen(CERT_FILE_ASSIGNMENT)) == 0);
    int loaded = X509_STORE_set_default_paths(on->store);
    REQUIRE(unsetenv("SSL_CERT_FILE") == 0);
    return loaded;
}

static int load_store_file(const load_subjects *on, char *path) {
    return X509_STORE_load_file(on->store, path);
}

static int load_store_locations(const load_subjects *on, char *path) {
    return X509_STORE_load_locations(on->store, path, NULL);
}

static int load_store_directory(const load_subjects *on, char *path) {
    return X509_STORE_load_path(on->store, path);
}

static int load_crl_file(const load_subjects *on, char *path) {
    X509_LOOKUP *lookup = X509_STORE_add_lookup(on->store, X509_LOOKUP_file());
    REQUIRE(lookup != NULL);
    return X509_load_crl_file(lookup, path, X509_FILETYPE_PEM);
}

static int load_ca_names(const load_subjects *on, char *path) {
    (void)on;
    STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(path);
    int loaded = names != NULL;
    sk_X509_NAME_pop_free(names, X509_NAME_free);
    return loaded;
}

static int load_chain(const load_subjects *on, char *path) {
    return SSL_CTX_use_certificate_chain_file(on->identity, path);
}

static int load_certificate(const load_subjects *on, char *path) {
    return SSL_CTX_use_certificate_file(on->identity, path, SSL_FILETYPE_PEM);
}

static int load_key(const load_subjects *on, char *path) {
    return SSL_CTX_use_PrivateKey_file(on->identity, path, SSL_FILETYPE_PEM);
}

static int load_der_key(const load_subjects *on, char *path) {
    return SSL_CTX_use_PrivateKey_file(on->identity, path, SSL_FILETYPE_ASN1);
}

static int load_ssl_key(const load_subjects *on, char *path) {
    return SSL_use_PrivateKey_file(on->ssl, path, SSL_FILETYPE_PEM);
}

static int load_file_bio(const load_subjects *on, char *path) {
    (void)on;
    BIO *bio = BIO_new(BIO_s_file());
    REQUIRE(bio != NULL);
    int opened = BIO_read_filename(bio, path) > 0;
    CHECK(BIO_free(bio) == 1);
    return opened;
}

typedef struct {
    const char *name;
    int (*load)(const load_subjects *on, char *path);
    int names_path; // 1 where the queued text is the path
} file_load;

static const file_load file_loads[] = {
    {"SSL_CTX_load_verify_locations",      load_ctx_locations,   1},
    {"SSL_CTX_load_verify_file",           load_ctx_file,        1},
    {"SSL_CTX_load_verify_dir",            load_ctx_directory,   0},
    {"SSL_CTX_set_default_verify_paths",   load_ctx_defaults,    1},
    {"X509_STORE_set_default_paths",       load_store_defaults,  1},
    {"X509_STORE_load_file",               load_store_file,      1},
    {"X509_STORE_load_locations",          load_store_locations, 1},
    {"X509_STORE_load_path",               load_store_directory, 0},
    {"X509_load_crl_file",                 load_crl_file,        1},
    {"SSL_load_client_CA_file",            load_ca_names,        1},
    {"SSL_CTX_use_certificate_chain_file", load_chain,           1},
    {"SSL_CTX_use_certificate_file",       load_certificate,     1},
    {"SSL_CTX_use_PrivateKey_file",        load_key,             1},
    {"SSL_CTX_use_PrivateKey_file of DER", load_der_key,         1},
    {"SSL_use_PrivateKey_file",            load_ssl_key,         1},
    {"BIO_read_filename",                  load_file_bio,        0},
};

// What a print call wrote, as a string.
typedef struct {
    char text[8192];
    size_t len;
} printed_text;

static int printed_take(const char *str, size_t len, void *u) {
    printed_text *out = u;
    REQUIRE(len < sizeof out->text - out->len);
    memcpy(out->text + out->len, str, len);
    out->len += len;
    return 1;
}

static void print_to_callback(printed_text *out) {
    ERR_print_errors_cb(printed_take, out);
}

static void print_to_bio(printed_text *out) {
    BIO *bio = BIO_new(BIO_s_mem());
    REQUIRE(bio != NULL);
    ERR_print_errors(bio);
    int got = BIO_read(bio, out->text, (int)sizeof out->text - 1);
    out->len = got > 0 ? (size_t)got : 0;
    CHECK(BIO_free(bio) == 1);
}

static void print_to_file(printed_text *out) {
    FILE *file = tmpfile();
    REQUIRE(file != NULL);
    ERR_print_errors_fp(file);
    REQUIRE(fseek(file, 0, SEEK_SET) == 0);
    out->len = fread(out->text, 1, sizeof out->text - 1, file);
    CHECK(fclose(file) == 0);
}

// A path of path_len bytes in a block of its own, behind the assignment
// that load_ctx_defaults gives putenv. free_path frees the block.
static char *new_path(const char *path, size_t path_len) {
    const size_t assignment_len = strlen(CERT_FILE_ASSIGNMENT);
    char *block = malloc(assignment_len + path_len + 1);
    REQUIRE(block != NULL);
    memcpy(block, CERT_FILE_ASSIGNMENT, assignment_len);
    memcpy(block + assignment_len, path, path_len);
    block[assignment_len + path_len] = '\0';
    return block + assignment_len;
}

static void free_path(char *path) {
    free(path - strlen(CERT_FILE_ASSIGNMENT));
}

// One load of a missing file, whose path the program then writes over,
// and frees before the print where freed is 1.
static void check_file_load(const load_subjects *on, const file_load *call,
                            void (*print)(printed_text *out), int freed) {
    static printed_text out;
    const int failures_before = failures;
    char *path = new_path(MISSING_PATH, strlen(MISSING_PATH));
    ERR_clear_error();
    CHECK(call->load(on, path) == 0);
    memset(path, 'Z', strlen(path));
    if (freed) {
        free_path(path);
    }
    memset(&out, 0, sizeof out);
    print(&out);
    CHECK(out.len > 0);
    CHECK(strstr(out.text, "ZZ") == NULL);
    CHECK((strstr(out.text, ":" MISSING_PATH "\n") != NULL) == call->names_path);
    CHECK(ERR_peek_error() == 0);
    if (!freed) {
        free_path(path);
    }
    if (failures != failures_before) {
        (void)fprintf(stderr, "  in %s, whose path was %s\n", call->name,
                      freed ? "freed" : "written over");
    }
}

static void test_error_text_of_each_load(void) {
    static void (*const prints[])(printed_text *out) = {print_to_callback, print_to_bio,
                                                        print_to_file};
    load_subjects on = new_load_subjects();
    for (size_t i = 0; i < sizeof file_loads / sizeof file_loads[0]; i++) {
        for (size_t p = 0; p < sizeof prints / sizeof prints[0]; p++) {
            check_file_load(&on, &file_loads[i], prints[p], 0);
            check_file_load(&on, &file_loads[i], prints[p], 1);
        }
    }
    free_load_subjects(&on);
}

// Loads the missing file of the number, from one buffer that each load
// writes again.
static void load_missing(X509_STORE *store, int number) {
    static char path[64];
    (void)snprintf(path, sizeof path, "/openssl_api_test.missing/%02d.pem", number);
    CHECK(X509_STORE_load_file(store, path) == 0);
    memset(path, 'Z', strlen(path));
}

// 1 where out holds one line for each of the count files from first, in
// order, and no other line.
static int printed_lines_are(const printed_text *out, int first, int count) {
    const char *at = out->text;
    for (int number = first; number < first + count; number++) {
        char ending[64];
        const char *end = strchr(at, '\n');
        (void)snprintf(ending, sizeof ending, ":/openssl_api_test.missing/%02d.pem\n", number);
        size_t ending_len = strlen(ending);
        if (end == NULL || (size_t)(end + 1 - at) < ending_len ||
            memcmp(end + 1 - ending_len, ending, ending_len) != 0) {
            return 0;
        }
        at = end + 1;
    }
    return *at == '\0';
}

// Each code keeps the text it was put with, where a full queue drops its
// oldest codes and where a program drops the newest ones.
static void test_error_text_stays_with_its_code(void) {
    static printed_text out;
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    ERR_clear_error();
    for (int number = 0; number < ERROR_CODES_MAX + 4; number++) {
        load_missing(store, number);
    }
    memset(&out, 0, sizeof out);
    print_to_callback(&out);
    CHECK(printed_lines_are(&out, 4, ERROR_CODES_MAX));
    load_missing(store, 1);
    CHECK(ERR_set_mark() == 1);
    load_missing(store, 8);
    CHECK(ERR_pop_to_mark() == 1);
    load_missing(store, 2);
    memset(&out, 0, sizeof out);
    print_to_callback(&out);
    CHECK(printed_lines_are(&out, 1, 2));
    // A code with no text takes the slot of one that had a path, and
    // prints none: ERR_clear_error starts the queue at its first slot.
    load_missing(store, 3);
    ERR_clear_error();
    CHECK(SSL_CTX_new(NULL) == NULL);
    memset(&out, 0, sizeof out);
    print_to_callback(&out);
    CHECK(out.len > 0 && strstr(out.text, "missing") == NULL);
    X509_STORE_free(store);
}

// The queue keeps the first ERROR_TEXT_LEN_MAX bytes of a text, and the
// line still ends: a path of that length prints whole, and one of a byte
// more prints without its last byte.
static void test_error_text_length(void) {
    static printed_text out;
    static char name[ERROR_TEXT_LEN_MAX + 2];
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    ERR_clear_error();
    for (size_t len = ERROR_TEXT_LEN_MAX; len <= ERROR_TEXT_LEN_MAX + 1; len++) {
        char kept[ERROR_TEXT_LEN_MAX + 3];
        memset(name, 'a', len);
        name[0] = '/';
        name[len - 1] = 'b';
        char *path = new_path(name, len);
        CHECK(X509_STORE_load_file(store, path) == 0);
        free_path(path);
        (void)snprintf(kept, sizeof kept, ":%.*s\n", ERROR_TEXT_LEN_MAX, name);
        memset(&out, 0, sizeof out);
        print_to_callback(&out);
        CHECK(out.len > strlen(kept));
        CHECK(strcmp(out.text + out.len - strlen(kept), kept) == 0);
    }
    X509_STORE_free(store);
}

static void run_error_text_tests(void) {
    test_error_text_of_each_load();
    test_error_text_stays_with_its_code();
    test_error_text_length();
}

#endif
