// A server of the OpenSSL API that asks its clients for a certificate
// (docs/openssl.md, "Client certificates"). test/openssl-api.sh builds it
// against the layer at each line of the API and runs OpenSSL's s_client
// against it, with a certificate and without one.
//
//   openssl_api_client_auth_server <port> <chain> <key> <client roots>
//                                  <optional|required> <connections>
//                                  [<revocation lists> <leaf|chain>]
//
// It names <openssl/...> headers alone, and calls what PostgreSQL's server
// calls for its clients' certificates: the roots, the list of CA names,
// the verify mode with a callback, and the peer's certificate. With
// revocation lists it loads them into the context's store and sets
// X509_V_FLAG_CRL_CHECK, and with chain X509_V_FLAG_CRL_CHECK_ALL beside
// it, as PostgreSQL's server does for ssl_crl_file.
//
// It takes the connections one after another and prints one line for
// each, and one line for each call of its verify callback:
//
//   callback: ok <0|1> error <n> depth <n> certificate <yes|no>
//   client <common name>: verify <n>       the client presented a certificate
//   client none: verify <n>                the client presented none
//   refused: <reason>; verify <n>          SSL_accept failed
//
// After the line of a client it took, it prints the name of the group
// that the key exchange ran, and the type of key that
// signed the client's CertificateVerify, by OpenSSL's short name, or none
// for a client that presented no certificate. Then it prints the serial
// number of that client's certificate, where it presented one, and of
// its own, each in decimal and in the hexadecimal digits of its absolute
// value. Then it prints the subject of each in RFC 2253's form, as
// PostgreSQL's server reads a client's name:
//
//   group <name>
//   client signature type <id-ecPublicKey|RSASSA-PSS|none>
//   client serial <decimal> <hexadecimal>
//   own serial <decimal> <hexadecimal>
//   client subject <name>
//   own subject <name>
//
// Last it prints the parts of its own certificate that curl prints of
// each certificate of a chain: the name of its signature algorithm, the
// name of its key's algorithm with its SubjectPublicKeyInfo in
// hexadecimal, the key's length in bits, its curve where it has one, the
// two numbers of an RSA key in hexadecimal, and its PEM block:
//
//   own signature <name>
//   own key <name> <hexadecimal>
//   own key bits <bits>
//   own key group <name>
//   own key modulus <hexadecimal>
//   own key exponent <hexadecimal>
//   -----BEGIN CERTIFICATE-----
//   ...
//
// A client it took reads one line from it, "hello <common name>" or
// "hello nobody".
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/buffer.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#define NAME_LEN_MAX 128

static int callback(int preverify_ok, X509_STORE_CTX *x509_ctx) {
    (void)printf("callback: ok %d error %d depth %d certificate %s\n", preverify_ok,
                 X509_STORE_CTX_get_error(x509_ctx), X509_STORE_CTX_get_error_depth(x509_ctx),
                 X509_STORE_CTX_get_current_cert(x509_ctx) != NULL ? "yes" : "no");
    return preverify_ok;
}

// Writes the first common name of peer's subject to name, or "?" for a
// subject with none.
static void common_name(const X509 *peer, char name[NAME_LEN_MAX]) {
    const X509_NAME *subject = X509_get_subject_name(peer);
    int at = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
    const ASN1_STRING *value =
        at >= 0 ? X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, at)) : NULL;
    int len = value != NULL ? ASN1_STRING_length(value) : 0;
    if (len <= 0 || len >= NAME_LEN_MAX) {
        name[0] = '?';
        name[1] = '\0';
        return;
    }
    memcpy(name, ASN1_STRING_get0_data(value), (size_t)len);
    name[len] = '\0';
}

// Prints the serial number of certificate, which may be NULL, behind
// whose: through a BIGNUM in decimal, as PostgreSQL's server reads one,
// and from the INTEGER's bytes in hexadecimal.
static void print_serial(const char *whose, X509 *certificate) {
    if (certificate == NULL) {
        return;
    }
    const ASN1_INTEGER *serial = X509_get_serialNumber(certificate);
    BIGNUM *number = ASN1_INTEGER_to_BN(serial, NULL);
    char *decimal = number != NULL ? BN_bn2dec(number) : NULL;
    const unsigned char *bytes = ASN1_STRING_get0_data(serial);
    (void)printf("%s serial %s ", whose, decimal != NULL ? decimal : "?");
    for (int i = 0; i < ASN1_STRING_length(serial); i++) {
        (void)printf("%02X", bytes[i]);
    }
    (void)printf("\n");
    OPENSSL_free(decimal);
    BN_free(number);
}

// The flags curl prints a subject with: one line, "; " between two
// RelativeDistinguishedNames, no space around '=', and each byte above
// 0x7f as it is.
#define FORM_CURL                                                                                  \
    (XN_FLAG_SEP_SPLUS_SPC | (XN_FLAG_ONELINE & ~ASN1_STRFLGS_ESC_MSB & ~XN_FLAG_SPC_EQ))

// Prints the subject of certificate behind whose and form, under flags,
// through a memory BIO: a '?' for a name that the layer does not print.
static void print_subject_form(const char *whose, const char *form, const X509 *certificate,
                               unsigned long flags) {
    BUF_MEM *text = NULL;
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return;
    }
    if (X509_NAME_print_ex(bio, X509_get_subject_name(certificate), 0, flags) >= 0 &&
        BIO_get_mem_ptr(bio, &text) == 1) {
        (void)printf("%s %s %.*s\n", whose, form, (int)text->length, text->data);
    } else {
        (void)printf("%s %s ?\n", whose, form);
    }
    BIO_free(bio);
}

// Prints the subject of certificate, which may be NULL, behind whose: in
// RFC 2253's form, on one line, and as curl prints it.
static void print_subject(const char *whose, const X509 *certificate) {
    if (certificate == NULL) {
        return;
    }
    print_subject_form(whose, "subject", certificate, XN_FLAG_RFC2253);
    print_subject_form(whose, "oneline", certificate, XN_FLAG_ONELINE);
    print_subject_form(whose, "curl", certificate, FORM_CURL);
}

// Prints the name of the key's algorithm of certificate and its
// SubjectPublicKeyInfo, the bytes a program pins a key by.
static void print_key_info(const X509 *certificate) {
    const X509_PUBKEY *info = X509_get_X509_PUBKEY(certificate);
    ASN1_OBJECT *algorithm = NULL;
    char name[NAME_LEN_MAX];
    unsigned char *der = NULL;
    int der_len = i2d_X509_PUBKEY(info, &der);
    if (der_len > 0 && X509_PUBKEY_get0_param(&algorithm, NULL, NULL, NULL, info) == 1 &&
        i2t_ASN1_OBJECT(name, sizeof name, algorithm) > 0) {
        (void)printf("own key %s ", name);
        for (int i = 0; i < der_len; i++) {
            (void)printf("%02x", der[i]);
        }
        (void)printf("\n");
    }
    OPENSSL_free(der);
}

// Prints one number of the key behind label, as BN_print writes it.
static void print_key_number(const char *label, const BIGNUM *number) {
    BUF_MEM *text = NULL;
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio != NULL && BN_print(bio, number) == 1 && BIO_get_mem_ptr(bio, &text) == 1) {
        (void)printf("own key %s %.*s\n", label, (int)text->length, text->data);
    }
    BIO_free(bio);
}

// Prints the length of certificate's key, its curve where it has one,
// and the modulus and the exponent of an RSA key, as curl reads them.
static void print_key_numbers(const X509 *certificate) {
    const EVP_PKEY *key = X509_get0_pubkey(certificate);
    char group[NAME_LEN_MAX];
    BIGNUM *modulus = NULL;
    BIGNUM *exponent = NULL;
    if (key == NULL) {
        return;
    }
    (void)printf("own key bits %d\n", EVP_PKEY_get_bits(key));
    if (EVP_PKEY_get_group_name(key, group, sizeof group, NULL) == 1) {
        (void)printf("own key group %s\n", group);
    }
    if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &modulus) == 1 &&
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &exponent) == 1) {
        print_key_number("modulus", modulus);
        print_key_number("exponent", exponent);
    }
    BN_clear_free(modulus);
    BN_clear_free(exponent);
}

// Prints the parts of the server's own certificate.
static void print_parts(const X509 *certificate) {
    const X509_ALGOR *algorithm = NULL;
    const ASN1_OBJECT *signature = NULL;
    char name[NAME_LEN_MAX];
    BUF_MEM *text = NULL;
    BIO *bio = BIO_new(BIO_s_mem());
    if (certificate == NULL || bio == NULL) {
        BIO_free(bio);
        return;
    }
    X509_get0_signature(NULL, &algorithm, certificate);
    X509_ALGOR_get0(&signature, NULL, NULL, algorithm);
    if (i2t_ASN1_OBJECT(name, sizeof name, signature) > 0) {
        (void)printf("own signature %s\n", name);
    }
    print_key_info(certificate);
    print_key_numbers(certificate);
    if (PEM_write_bio_X509(bio, certificate) == 1 && BIO_get_mem_ptr(bio, &text) == 1) {
        (void)printf("%.*s", (int)text->length, text->data);
    }
    BIO_free(bio);
}

// The type of key that signed the client's CertificateVerify, by its
// short name, or none for a client that signed nothing.
static void print_signature_type(const SSL *ssl) {
    int type = NID_undef;
    const char *name = SSL_get_peer_signature_type_nid(ssl, &type) == 1 ? OBJ_nid2sn(type) : NULL;
    (void)printf("client signature type %s\n", name != NULL ? name : "none");
}

// The name of the group that the connection's key exchange ran.
static void print_group(SSL *ssl) {
    const char *name = SSL_get0_group_name(ssl);
    (void)printf("group %s\n", name != NULL ? name : "none");
}

// One connection: the handshake, its line, and the greeting.
static void serve(SSL_CTX *ctx, BIO *client_bio) {
    char name[NAME_LEN_MAX] = "nobody";
    char line[NAME_LEN_MAX + 16];
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        BIO_free_all(client_bio);
        return;
    }
    SSL_set_bio(ssl, client_bio, client_bio);
    if (SSL_accept(ssl) <= 0) {
        const char *reason = ERR_reason_error_string(ERR_peek_error());
        (void)printf("refused: %s; verify %ld\n", reason != NULL ? reason : "?",
                     SSL_get_verify_result(ssl));
        ERR_clear_error();
        SSL_free(ssl);
        return;
    }
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (peer != NULL) {
        common_name(peer, name);
        (void)printf("client %s: verify %ld\n", name, SSL_get_verify_result(ssl));
    } else {
        (void)printf("client none: verify %ld\n", SSL_get_verify_result(ssl));
    }
    print_group(ssl);
    print_signature_type(ssl);
    print_serial("client", peer);
    print_serial("own", SSL_get_certificate(ssl));
    print_subject("client", peer);
    print_subject("own", SSL_get_certificate(ssl));
    print_parts(SSL_get_certificate(ssl));
    X509_free(peer);
    int len = snprintf(line, sizeof line, "hello %s\n", name);
    (void)SSL_write(ssl, line, len);
    (void)SSL_shutdown(ssl);
    SSL_free(ssl);
}

// A context under the identity of chain and key, which verifies its
// clients against roots under mode.
static SSL_CTX *new_context(const char *chain, const char *key, const char *roots, int mode) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) {
        return NULL;
    }
    STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(roots);
    if (names == NULL || SSL_CTX_use_certificate_chain_file(ctx, chain) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_load_verify_locations(ctx, roots, NULL) != 1) {
        sk_X509_NAME_pop_free(names, X509_NAME_free);
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_client_CA_list(ctx, names);
    SSL_CTX_set_verify(ctx, mode, callback);
    return ctx;
}

// Loads the revocation lists of file into the store of ctx and asks for
// the check of the client's leaf, or of its whole chain. Returns 1, or 0
// when the layer refuses either call.
static int check_revocation(SSL_CTX *ctx, const char *file, const char *scope) {
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    unsigned long flags = X509_V_FLAG_CRL_CHECK;
    if (strcmp(scope, "chain") == 0) {
        flags |= X509_V_FLAG_CRL_CHECK_ALL;
    }
    return X509_STORE_load_locations(store, file, NULL) == 1 &&
           X509_STORE_set_flags(store, flags) == 1;
}

int main(int argc, char **argv) {
    if (argc != 7 && argc != 9) {
        (void)fprintf(stderr,
                      "usage: %s <port> <chain> <key> <client roots> "
                      "<optional|required> <connections> [<revocation lists> <leaf|chain>]\n",
                      argv[0]);
        return 2;
    }
    int mode = SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE;
    if (strcmp(argv[5], "required") == 0) {
        mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    }
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    SSL_CTX *ctx = new_context(argv[2], argv[3], argv[4], mode);
    if (ctx != NULL && argc == 9 && !check_revocation(ctx, argv[7], argv[8])) {
        SSL_CTX_free(ctx);
        ctx = NULL;
    }
    BIO *acceptor = BIO_new_accept(argv[1]);
    if (ctx == NULL || acceptor == NULL) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    (void)BIO_set_bind_mode(acceptor, BIO_BIND_REUSEADDR);
    if (BIO_do_accept(acceptor) <= 0) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    for (long left = strtol(argv[6], NULL, 10); left > 0; left--) {
        if (BIO_do_accept(acceptor) <= 0) {
            ERR_print_errors_fp(stderr);
            return 1;
        }
        serve(ctx, BIO_pop(acceptor));
    }
    BIO_free_all(acceptor);
    SSL_CTX_free(ctx);
    return 0;
}
