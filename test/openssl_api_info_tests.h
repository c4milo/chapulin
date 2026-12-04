// Tests of roots from memory (docs/openssl.md, "Roots from memory"): the
// read of a bundle of certificates and revocation lists, and the two
// store calls that add what it gives, as curl's CURLOPT_CAINFO_BLOB
// loads them. OpenSSL 3.6.5's and 4.0.3's PEM_X509_INFO_read_bio give
// the entries of each row here, but where a row says otherwise
// (docs/decisions.md 271). Included by test/openssl_api_test.c.
#ifndef OPENSSL_API_INFO_TESTS_H
#define OPENSSL_API_INFO_TESTS_H

#include <stdlib.h>
#include <string.h>

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include "openssl_api_client_auth_tests.h"
#include "openssl_api_pem_tests.h"
#include "openssl_api_refusal_tests.h"
#include "openssl_api_test.h"

// The most bytes a read takes: PEM_TEXT_LEN_MAX in openssl/pem_text.h.
#define INFO_TEXT_LEN_MAX ((size_t)1 << 24)
// The characters info_fields writes, at most: three for each of the
// entries a case holds, and a terminator.
#define INFO_FIELDS_LEN_MAX 64

// One text and what the read gives: each entry's fields, "x" for a
// certificate and "c" for a list, the entries apart by a space, or NULL
// for a read that fails, whose last error is then lib's reason.
typedef struct {
    const char *text; // a fixture, or the text itself where in_memory is 1
    int in_memory;
    const char *entries;
    int lib;
    int reason;
} info_case;

static const info_case info_cases[] = {
    {"root.pem",                                         0, "x",     0,           0                      },
    {"store_chain.pem",                                  0, "x x",   0,           0                      },
    {"ca_names.pem",                                     0, "x x x", 0,           0                      },
    {"crl_list.pem",                                     0, "c",     0,           0                      },
    {"crl_mixed.pem",                                    0, "xc",    0,           0                      },
    {"info_bundle.pem",                                  0, "xc xc", 0,           0                      },
    {"info_lists.pem",                                   0, "c xc",  0,           0                      },
    {"info_skipped.pem",                                 0, "",      0,           0                      },
    {"dh_mixed.pem",                                     0, "x",     0,           0                      },
    {"",                                                 1, "",      0,           0                      },
    {"no block here\n",                                  1, "",      0,           0                      },
    // OpenSSL refuses a header line that names no encryption with
    // PEM_R_NOT_PROC_TYPE.
    {"info_header_root.pem",                             0, NULL,    ERR_LIB_PEM, ERR_R_UNSUPPORTED      },
    {"info_label_swap.pem",                              0, NULL,    ERR_LIB_PEM, ERR_R_ASN1_LIB         },
    {"decode_bundle.pem",                                0, NULL,    ERR_LIB_PEM, ERR_R_ASN1_LIB         },
    {"decode_key_bits_chain.pem",                        0, NULL,    ERR_LIB_PEM, ERR_R_ASN1_LIB         },
    {"-----BEGIN NOTE-----\nAB!D\n-----END NOTE-----\n", 1, NULL,    ERR_LIB_PEM,
     PEM_R_BAD_BASE64_DECODE                                                                             },
    {"-----BEGIN NOTE-----\nQUJD\n",                     1, NULL,    ERR_LIB_PEM, PEM_R_BAD_END_LINE     },
    // OpenSSL fails on a block with no data too, and queues no error.
    {"-----BEGIN NOTE-----\n-----END NOTE-----\n",       1, NULL,    ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE},
    // The layer refuses each of the rest, where OpenSSL gives the entries
    // that follow "OpenSSL:".
    {"info_unapplied_list.pem",                          0, NULL,    ERR_LIB_PEM, ERR_R_ASN1_LIB         }, // OpenSSL: "c"
    {"key.pem",                                          0, NULL,    ERR_LIB_PEM, ERR_R_UNSUPPORTED      }, // OpenSSL: a key
    {"password_key.pem",                                 0, NULL,    ERR_LIB_PEM, ERR_R_UNSUPPORTED      }, // OpenSSL: a key
    {"pem_mixed.pem",                                    0, NULL,    ERR_LIB_PEM, ERR_R_UNSUPPORTED      }, // OpenSSL: a key and "x", "x"
    {"pem_trusted_root.pem",                             0, NULL,    ERR_LIB_PEM, ERR_R_UNSUPPORTED      }, // OpenSSL: "x"
};

// A BIO of a case's text, which the caller frees.
static BIO *info_bio(const info_case *one) {
    if (!one->in_memory) {
        return pem_file_bio(one->text);
    }
    BIO *bio = BIO_new_mem_buf(one->text, (int)strlen(one->text));
    REQUIRE(bio != NULL);
    return bio;
}

// Writes the fields of each entry of sk to fields, as info_case names
// them.
static void info_fields(STACK_OF(X509_INFO) * sk, char fields[INFO_FIELDS_LEN_MAX]) {
    size_t at = 0;
    for (int i = 0; i < sk_X509_INFO_num(sk); i++) {
        const X509_INFO *entry = sk_X509_INFO_value(sk, i);
        REQUIRE(at + 3 < INFO_FIELDS_LEN_MAX);
        if (i > 0) {
            fields[at++] = ' ';
        }
        if (entry->x509 != NULL) {
            fields[at++] = 'x';
        }
        if (entry->crl != NULL) {
            fields[at++] = 'c';
        }
        CHECK(entry->x_pkey == NULL && entry->enc_data == NULL && entry->enc_len == 0);
        CHECK(entry->enc_cipher.cipher == NULL);
    }
    fields[at] = '\0';
}

// Each case of the table, read into a new stack.
static void test_info_reads(void) {
    for (size_t i = 0; i < sizeof info_cases / sizeof info_cases[0]; i++) {
        const info_case *one = &info_cases[i];
        BIO *bio = info_bio(one);
        ERR_clear_error();
        STACK_OF(X509_INFO) *sk = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);
        BIO_free(bio);
        if (one->entries == NULL) {
            unsigned long code = ERR_peek_last_error();
            CHECK(sk == NULL);
            CHECK(ERR_GET_LIB(code) == one->lib && ERR_GET_REASON(code) == one->reason);
            ERR_clear_error();
            continue;
        }
        char fields[INFO_FIELDS_LEN_MAX];
        REQUIRE(sk != NULL);
        info_fields(sk, fields);
        CHECK(strcmp(fields, one->entries) == 0);
        CHECK(ERR_peek_error() == 0);
        sk_X509_INFO_pop_free(sk, X509_INFO_free);
    }
}

// An entry holds what its blocks hold: info_bundle.pem's first entry is
// root.pem and crl_list.pem, and its second chain.pem and
// revocation_list.pem.
static void test_info_entries_hold_their_blocks(void) {
    BIO *bio = pem_file_bio("info_bundle.pem");
    STACK_OF(X509_INFO) *sk = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);
    BIO_free(bio);
    REQUIRE(sk != NULL && sk_X509_INFO_num(sk) == 2);
    X509 *root = pem_fixture_certificate("root.pem");
    X509 *chain = pem_fixture_certificate("chain.pem");
    CHECK(pem_same_bytes(sk_X509_INFO_value(sk, 0)->x509, root));
    CHECK(pem_same_bytes(sk_X509_INFO_value(sk, 1)->x509, chain));
    X509_free(root);
    X509_free(chain);
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    CHECK(PEM_X509_INFO_read_bio(NULL, NULL, NULL, NULL) == NULL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_PASSED_NULL_PARAMETER);
    ERR_clear_error();
    X509_INFO_free(NULL);
    X509_CRL_free(NULL);
}

// The read appends to the program's stack, made at either line, and
// returns it. A read that fails leaves the stack as it was, where
// OpenSSL frees its entries and leaves them in it.
static void test_info_reads_into_a_stack(void) {
    STACK_OF(X509_INFO) *sk = sk_X509_INFO_new_null();
    REQUIRE(sk != NULL);
    BIO *bio = pem_file_bio("root.pem");
    CHECK(PEM_X509_INFO_read_bio(bio, sk, NULL, NULL) == sk);
    BIO_free(bio);
    bio = pem_file_bio("decode_bundle.pem");
    CHECK(PEM_X509_INFO_read_bio(bio, sk, NULL, NULL) == NULL);
    BIO_free(bio);
    ERR_clear_error();
    CHECK(sk_X509_INFO_num(sk) == 1);
    CHECK(X509_get_subject_name(sk_X509_INFO_value(sk, 0)->x509) != NULL);
    bio = pem_file_bio("crl_mixed.pem");
    CHECK(PEM_X509_INFO_read_bio(bio, sk, NULL, NULL) == sk);
    BIO_free(bio);
    char fields[INFO_FIELDS_LEN_MAX];
    info_fields(sk, fields);
    CHECK(strcmp(fields, "x xc") == 0);
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
}

// curl's load_cacert_from_memory: each entry's certificate and list go
// into the store, and the client verifies against them.
static int info_add_entries(X509_STORE *store, const char *name) {
    BIO *bio = pem_file_bio(name);
    STACK_OF(X509_INFO) *sk = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);
    BIO_free(bio);
    REQUIRE(sk != NULL);
    int added = 0;
    for (int i = 0; i < sk_X509_INFO_num(sk); i++) {
        const X509_INFO *entry = sk_X509_INFO_value(sk, i);
        if (entry->x509 != NULL) {
            added += X509_STORE_add_cert(store, entry->x509);
        }
        if (entry->crl != NULL) {
            added += X509_STORE_add_crl(store, entry->crl);
        }
    }
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    return added;
}

// A client verifies against roots from memory. An object that the store
// holds is added again, and NULL is refused, as in OpenSSL. A store that
// a session started on takes no more.
static void test_store_adds_from_memory(void) {
    test_pair pair = {0};
    pair.client_ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(pair.client_ctx != NULL);
    SSL_CTX_set_verify(pair.client_ctx, SSL_VERIFY_PEER, NULL);
    X509_STORE *store = SSL_CTX_get_cert_store(pair.client_ctx);
    CHECK(info_add_entries(store, "info_bundle.pem") == 4);
    CHECK(info_add_entries(store, "info_bundle.pem") == 4);
    CHECK(ERR_peek_error() == 0);
    CHECK(X509_STORE_add_cert(store, NULL) == 0);
    CHECK(ERR_GET_LIB(ERR_peek_error()) == ERR_LIB_X509 &&
          ERR_GET_REASON(ERR_peek_error()) == ERR_R_X509_LIB);
    ERR_clear_error();
    CHECK(X509_STORE_add_crl(store, NULL) == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_X509_LIB);
    ERR_clear_error();
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    connect_pair(&pair);
    CHECK(SSL_get_verify_result(pair.client) == X509_V_OK);
    CHECK(info_add_entries(store, "root.pem") == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    ERR_clear_error();
    CHECK(info_add_entries(store, "crl_list.pem") == 0);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
    ERR_clear_error();
    free_pair(&pair);
}

// A client with no root from memory verifies nothing: the roots of
// another bundle do not stand in for them.
static void test_store_from_memory_other_roots(void) {
    test_pair pair = {0};
    pair.client_ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(pair.client_ctx != NULL);
    SSL_CTX_set_verify(pair.client_ctx, SSL_VERIFY_PEER, NULL);
    CHECK(info_add_entries(SSL_CTX_get_cert_store(pair.client_ctx), "crl_mixed.pem") == 2);
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    join_pair(&pair, 0);
    expect_server_refused(&pair, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    free_pair(&pair);
}

// A server whose root and list of its clients come from memory checks a
// client's leaf against the list: crl_chain.pem is listed and
// crl_current_chain.pem is not (docs/decisions.md 262).
static void test_server_list_from_memory(const char *chain, int revoked) {
    test_pair pair = {0};
    int client_result = 0;
    int server_result = 0;
    memset(&seen, 0, sizeof seen);
    pair.client_ctx = new_client_ctx("root.pem");
    CHECK(SSL_CTX_use_certificate_chain_file(pair.client_ctx, fixture(chain)) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(pair.client_ctx, fixture("crl_key.pem"), SSL_FILETYPE_PEM) ==
          1);
    pair.server_ctx = new_server_ctx("chain.pem", "key.pem");
    X509_STORE *store = SSL_CTX_get_cert_store(pair.server_ctx);
    CHECK(info_add_entries(store, "crl_mixed.pem") == 2);
    CHECK(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK) == 1);
    SSL_CTX_set_verify(pair.server_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       reading_callback);
    join_pair(&pair, 0);
    ERR_clear_error();
    CHECK(handshake_pair(&pair, &client_result, &server_result) == !revoked);
    CHECK(SSL_get_verify_result(pair.server) == (revoked ? X509_V_ERR_CERT_REVOKED : X509_V_OK));
    ERR_clear_error();
    free_pair(&pair);
}

// A read takes INFO_TEXT_LEN_MAX bytes and stops. A text of blank lines
// one byte shorter reads to no entry. A text that fills the bound fails,
// since the read cannot see its end.
static void test_info_text_bound(void) {
    char *text = malloc(INFO_TEXT_LEN_MAX + 1);
    REQUIRE(text != NULL);
    for (size_t extra = 0; extra < 2; extra++) {
        memset(text, '\n', INFO_TEXT_LEN_MAX - 1 + extra);
        text[INFO_TEXT_LEN_MAX - 1 + extra] = '\0';
        BIO *bio = BIO_new_mem_buf(text, -1);
        REQUIRE(bio != NULL);
        ERR_clear_error();
        STACK_OF(X509_INFO) *sk = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);
        CHECK((sk != NULL) == (extra == 0));
        CHECK(sk == NULL ? ERR_GET_REASON(ERR_peek_error()) == ERR_R_UNSUPPORTED
                         : sk_X509_INFO_num(sk) == 0);
        sk_X509_INFO_pop_free(sk, X509_INFO_free);
        BIO_free(bio);
    }
    ERR_clear_error();
    free(text);
}

static void run_info_tests(void) {
    test_info_reads();
    test_info_entries_hold_their_blocks();
    test_info_reads_into_a_stack();
    test_info_text_bound();
    test_store_adds_from_memory();
    test_store_from_memory_other_roots();
    test_server_list_from_memory("crl_chain.pem", 1);
    test_server_list_from_memory("crl_current_chain.pem", 0);
}

#endif
