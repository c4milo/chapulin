// Tests of the store in the OpenSSL API: an X509_STORE that contexts
// share, the calls that load it, its file lookup, its flags, and which of
// its roots end a path (docs/decisions.md 263). Included by
// test/openssl_api_test.c.
//
// Each store_*_root.pem names the subject of the store root and holds its
// key, so the intermediate of store_chain.pem verifies under each one.
// test/openssl-api-fixtures.sh says which of them OpenSSL calls
// self-signed, and test/openssl-api.sh holds OpenSSL's verdict on each.
#ifndef OPENSSL_API_STORE_TESTS_H
#define OPENSSL_API_STORE_TESTS_H

#include <stdlib.h>

#include <openssl/x509_vfy.h>

#include "openssl_api_refusal_tests.h"
#include "openssl_api_test.h"

// OpenSSL's X509_FILETYPE_ASN1, which X509_load_crl_file refuses.
#define STORE_FILETYPE_ASN1 2

// A client context that holds a reference to store and verifies against
// its roots.
static SSL_CTX *new_store_client_ctx(X509_STORE *store) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(ctx != NULL);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set1_cert_store(ctx, store);
    return ctx;
}

// A store lives while a program or a context holds a reference to it.
// Two contexts that share one store read the roots loaded through either
// one, and a session of either one stops the loads through both.
static void test_store_shared(void) {
    test_pair first = {0};
    test_pair second = {0};
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    CHECK(X509_STORE_up_ref(store) == 1);
    X509_STORE_free(store); // the program held two references
    first.client_ctx = new_store_client_ctx(store);
    second.client_ctx = new_store_client_ctx(store);
    X509_STORE_free(store); // the two contexts hold the store now
    CHECK(SSL_CTX_get_cert_store(first.client_ctx) == store);
    CHECK(SSL_CTX_get_cert_store(second.client_ctx) == store);
    CHECK(SSL_CTX_load_verify_file(first.client_ctx, fixture("store_root.pem")) == 1);
    first.server_ctx = new_server_ctx("store_chain.pem", "store_key.pem");
    second.server_ctx = new_server_ctx("store_chain.pem", "store_key.pem");
    join_pair(&first, 0);
    join_pair(&second, 0);
    connect_pair(&first);
    CHECK(SSL_CTX_load_verify_file(second.client_ctx, fixture("root.pem")) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    ERR_clear_error();
    connect_pair(&second);
    free_pair(&first);
    free_pair(&second);
}

// A session keeps the store it started on. A context that takes a new
// store frees its reference to the old one, and the session goes on. The
// next client of the context reads the new store: it waits one call for
// roots, as curl's client does, and connects once they are loaded.
static void test_store_replaced(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("store_root.pem");
    pair.server_ctx = new_server_ctx("store_chain.pem", "store_key.pem");
    join_pair(&pair, 0);
    int rc = SSL_connect(pair.client);
    CHECK(rc == -1 && SSL_get_error(pair.client, rc) == SSL_ERROR_WANT_READ);
    SSL_CTX_set_cert_store(pair.client_ctx, X509_STORE_new());
    REQUIRE(SSL_CTX_get_cert_store(pair.client_ctx) != NULL);
    connect_pair(&pair);
    SSL_free(pair.client);
    SSL_free(pair.server);
    join_pair(&pair, 0);
    expect_client_waits(&pair);
    CHECK(SSL_CTX_load_verify_file(pair.client_ctx, fixture("store_root.pem")) == 1);
    connect_pair(&pair);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    free_pair(&pair);
}

// A context with no store holds no root. Its loads refuse, and its client
// waits one call and then refuses before it sends a byte.
static void test_store_none(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("store_root.pem");
    SSL_CTX_set_cert_store(pair.client_ctx, NULL);
    CHECK(SSL_CTX_get_cert_store(pair.client_ctx) == NULL);
    CHECK(SSL_CTX_load_verify_file(pair.client_ctx, fixture("store_root.pem")) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_NULL_PARAMETER);
    ERR_clear_error();
    CHECK(SSL_CTX_set_default_verify_paths(pair.client_ctx) == 0);
    ERR_clear_error();
    pair.server_ctx = new_server_ctx("store_chain.pem", "store_key.pem");
    join_pair(&pair, 0);
    expect_client_waits(&pair);
    expect_client_refusal(&pair, SSL_R_CERTIFICATE_VERIFY_FAILED);
    free_pair(&pair);
}

// The file lookup adds the revocation lists of a file and counts them, as
// curl loads CURLOPT_CRLFILE. It reads PEM alone, and a store has the one
// lookup, which no method but X509_LOOKUP_file gives.
static void test_store_lookup(void) {
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    CHECK(X509_STORE_add_lookup(store, NULL) == NULL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_NULL_PARAMETER);
    ERR_clear_error();
    X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    REQUIRE(lookup != NULL);
    CHECK(X509_STORE_add_lookup(store, X509_LOOKUP_file()) == lookup);
    CHECK(X509_load_crl_file(lookup, fixture("crl_list.pem"), X509_FILETYPE_PEM) == 1);
    CHECK(X509_load_crl_file(lookup, fixture("revocation_list.pem"), X509_FILETYPE_PEM) == 1);
    CHECK(ERR_peek_error() == 0);
    CHECK(X509_load_crl_file(lookup, fixture("crl_list.pem"), STORE_FILETYPE_ASN1) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED);
    ERR_clear_error();
    CHECK(X509_load_crl_file(lookup, fixture("crl_mixed.pem"), X509_FILETYPE_PEM) == 0);
    CHECK(X509_load_crl_file(lookup, fixture("missing.pem"), X509_FILETYPE_PEM) == 0);
    ERR_clear_error();
    X509_STORE_free(store);
}

// The three loads of a store's own: the default paths, which
// SSL_CERT_FILE names here, a directory, and no file and no directory,
// which OpenSSL refuses too.
static void test_store_loads(void) {
    test_pair pair = {0};
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    REQUIRE(setenv("SSL_CERT_FILE", fixture("store_root.pem"), 1) == 0);
    CHECK(X509_STORE_set_default_paths(store) == 1);
    REQUIRE(unsetenv("SSL_CERT_FILE") == 0);
    CHECK(X509_STORE_load_locations(store, NULL, NULL) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_NULL_PARAMETER);
    ERR_clear_error();
    pair.client_ctx = new_store_client_ctx(store);
    X509_STORE_free(store);
    pair.server_ctx = new_server_ctx("store_chain.pem", "store_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(X509_STORE_load_path(store, fixture_directory) == 0);
    ERR_clear_error();
    free_pair(&pair);
    store = X509_STORE_new();
    REQUIRE(store != NULL);
    CHECK(X509_STORE_load_path(store, fixture("roots_directory")) == 1);
    CHECK(X509_STORE_load_path(store, fixture("lists_directory")) == 1);
    CHECK(X509_STORE_load_path(store, fixture("missing")) == 0);
    ERR_clear_error();
    // No file of the fixtures themselves has a name of OpenSSL's form.
    CHECK(X509_STORE_load_path(store, fixture_directory) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PEM_LIB);
    ERR_clear_error();
    X509_STORE_free(store);
}

// A directory of roots gives the files that OpenSSL reads there alone:
// roots_directory holds root.pem as 8a60ad9f.0, the name of its subject's
// hash, and store_root.pem under seven names that OpenSSL never opens. A
// client that trusts the directory takes a server under root.pem, and
// waits for roots under store_root.pem.
static void test_store_directory_names(void) {
    static const char *const chains[] = {"chain.pem", "store_chain.pem"};
    static const char *const keys[] = {"key.pem", "store_key.pem"};
    for (int i = 0; i < 2; i++) {
        test_pair pair = {0};
        int client_result = 0;
        int server_result = 0;
        X509_STORE *store = X509_STORE_new();
        REQUIRE(store != NULL);
        CHECK(X509_STORE_load_path(store, fixture("roots_directory")) == 1);
        pair.client_ctx = new_store_client_ctx(store);
        X509_STORE_free(store);
        pair.server_ctx = new_server_ctx(chains[i], keys[i]);
        join_pair(&pair, 0);
        CHECK(handshake_pair(&pair, &client_result, &server_result) == (i == 0));
        ERR_clear_error();
        free_pair(&pair);
    }
}

// The layer's own refusal: default paths that add no root. OpenSSL 3.6.5
// returns 1 and clears the queue whatever the paths hold. A file that
// cannot be read beside a directory of roots adds the directory's.
static void test_store_default_paths_unread(void) {
    X509_STORE *store = X509_STORE_new();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(store != NULL && ctx != NULL);
    REQUIRE(setenv("SSL_CERT_FILE", fixture("missing.pem"), 1) == 0);
    CHECK(X509_STORE_set_default_paths(store) == 0);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    CHECK(SSL_CTX_set_default_verify_paths(ctx) == 0);
    CHECK(ERR_peek_error() != 0);
    ERR_clear_error();
    REQUIRE(setenv("SSL_CERT_DIR", fixture("roots_directory"), 1) == 0);
    CHECK(X509_STORE_set_default_paths(store) == 1);
    ERR_clear_error();
    REQUIRE(unsetenv("SSL_CERT_FILE") == 0 && unsetenv("SSL_CERT_DIR") == 0);
    SSL_CTX_free(ctx);
    X509_STORE_free(store);
}

// A root file that holds a certificate OpenSSL's d2i_X509 refuses:
// OpenSSL's loader takes none of the file, and neither does the layer's.
// decode_bundle.pem holds decode_root.pem first, so a client whose store
// refused it waits for roots, and one whose store took decode_root.pem
// alone connects.
static void test_store_undecodable(void) {
    static const char *const refused[] = {"decode_bundle.pem", "decode_chain.pem",
                                          "decode_key_bits_chain.pem", "text_bad_chain.pem"};
    test_pair pair = {0};
    X509_STORE *store = X509_STORE_new();
    REQUIRE(store != NULL);
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        CHECK(X509_STORE_load_file(store, fixture(refused[i])) == 0);
        CHECK(ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_PEM_LIB);
        ERR_clear_error();
    }
    pair.client_ctx = new_store_client_ctx(store);
    X509_STORE_free(store);
    pair.server_ctx = new_server_ctx("decode_good_chain.pem", "decode_key.pem");
    join_pair(&pair, 0);
    expect_client_waits(&pair);
    expect_client_refusal(&pair, SSL_R_CERTIFICATE_VERIFY_FAILED);
    free_pair(&pair);
    test_pair control = {0};
    store = X509_STORE_new();
    REQUIRE(store != NULL);
    CHECK(X509_STORE_load_file(store, fixture("decode_root.pem")) == 1);
    control.client_ctx = new_store_client_ctx(store);
    X509_STORE_free(store);
    control.server_ctx = new_server_ctx("decode_good_chain.pem", "decode_key.pem");
    join_pair(&control, 0);
    connect_pair(&control);
    free_pair(&control);
}

// What test_store_root's client does: it connects, it waits one call for
// roots and then refuses, or chapulin's walk refuses the root.
#define STORE_CONNECTS 0
#define STORE_WAITS 1
#define STORE_REJECTS 2

// A client whose store holds the one root file root, under flags: without
// X509_V_FLAG_PARTIAL_CHAIN a root ends a path only where OpenSSL calls
// it self-signed, and with the flag each root does. A client that has no
// such root waits one call for roots and then refuses. The walk refuses a
// root that carries an extension twice or a key identifier that does not
// decode (docs/webpki.md, "The chain walk").
static void test_store_root(const char *root, unsigned long flags, int outcome) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx(root);
    pair.server_ctx = new_server_ctx("store_chain.pem", "store_key.pem");
    CHECK(X509_STORE_set_flags(SSL_CTX_get_cert_store(pair.client_ctx), flags) == 1);
    join_pair(&pair, 0);
    if (outcome == STORE_CONNECTS) {
        connect_pair(&pair);
        CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    } else if (outcome == STORE_WAITS) {
        expect_client_waits(&pair);
        expect_client_refusal(&pair, SSL_R_CERTIFICATE_VERIFY_FAILED);
        CHECK(SSL_get_verify_result(pair.client) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    } else {
        expect_server_refused(&pair, X509_V_ERR_CERT_REJECTED);
    }
    free_pair(&pair);
}

// A store of two roots, the first of which OpenSSL does not call
// self-signed: the second one ends the path without
// X509_V_FLAG_PARTIAL_CHAIN.
static void test_store_mixed_roots(void) {
    test_pair pair = {0};
    pair.client_ctx = new_client_ctx("store_other_key_root.pem");
    CHECK(SSL_CTX_load_verify_file(pair.client_ctx, fixture("store_root.pem")) == 1);
    pair.server_ctx = new_server_ctx("store_chain.pem", "store_key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    free_pair(&pair);
}

// Each root, and how OpenSSL reads it: 2 for a self-signed root, 1 for
// one that ends a path under X509_V_FLAG_PARTIAL_CHAIN alone, and 0 for
// one that it takes as no issuer (openssl/self_signed.h).
// test/openssl-api.sh holds OpenSSL to this table.
static const struct {
    const char *root;
    int kind;
} store_roots[] = {
    {"store_root.pem",                2},
    {"store_no_authority_root.pem",   2},
    {"store_full_authority_root.pem", 2},
    {"store_other_serial_root.pem",   1},
    {"store_other_issuer_root.pem",   1},
    {"store_other_key_root.pem",      1},
    {"store_rsa_signed_root.pem",     1},
    {"store_intermediate.pem",        1},
    {"store_twice_root.pem",          0},
    {"store_bad_key_id_root.pem",     0},
    {"store_bad_authority_root.pem",  0},
};

// The four sets of flags each root runs under.
static const unsigned long store_flag_sets[] = {
    0,
    X509_V_FLAG_TRUSTED_FIRST,
    X509_V_FLAG_PARTIAL_CHAIN,
    X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_TRUSTED_FIRST,
};

// What a client does under flags whose store holds one root of kind.
static int store_outcome(int kind, unsigned long flags) {
    if ((flags & X509_V_FLAG_PARTIAL_CHAIN) != 0) {
        return kind == 0 ? STORE_REJECTS : STORE_CONNECTS;
    }
    return kind == 2 ? STORE_CONNECTS : STORE_WAITS;
}

static void run_store_tests(void) {
    test_store_shared();
    test_store_replaced();
    test_store_none();
    test_store_lookup();
    test_store_loads();
    test_store_directory_names();
    test_store_default_paths_unread();
    test_store_mixed_roots();
    test_store_undecodable();
    for (size_t i = 0; i < sizeof store_roots / sizeof store_roots[0]; i++) {
        for (size_t f = 0; f < sizeof store_flag_sets / sizeof store_flag_sets[0]; f++) {
            unsigned long flags = store_flag_sets[f];
            test_store_root(store_roots[i].root, flags, store_outcome(store_roots[i].kind, flags));
        }
    }
}

#endif
