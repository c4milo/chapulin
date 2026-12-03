// A client of the OpenSSL API that presents a certificate (docs/openssl.md,
// "Client certificates"). test/openssl-api.sh builds it against the layer
// at each line of the API and runs it against OpenSSL's s_server, which
// requires a certificate of its clients.
//
//   openssl_api_client_certificate_client <port> <roots> <chain> <key>
//                                         <context|connection|chain>
//
// It names <openssl/...> headers alone. With context it loads the chain
// and the key into its context, as curl does. With connection it loads
// the chain into the context, and the key into the connection after
// SSL_new, as libpq does. With chain it loads the chain alone, which is
// no identity, so it presents no certificate. It connects to 127.0.0.1 under the name
// localhost, asks for the page of s_server -www, and writes the page to
// its standard output. It exits with 0 when the server ended the page
// with close_notify, and with 1 otherwise.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

#define HOST "localhost"
#define PORT_MAX 65535
// The bytes of one read, and the reads of a page: s_server's page holds
// the session, its statistics and the client's certificate, a few KiB.
#define READ_LEN 4096
#define READS_MAX 64

// Where the client loads its key: the third argument it takes.
enum key_place { KEY_ON_CONTEXT, KEY_ON_CONNECTION, KEY_NONE };

static const char request[] = "GET / HTTP/1.0\r\n\r\n";

// A socket connected to 127.0.0.1 at the port port_text names, or -1.
static int connect_loopback(const char *port_text) {
    char *end = NULL;
    long port = strtol(port_text, &end, 10);
    if (end == port_text || *end != '\0' || port <= 0 || port > PORT_MAX) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (const struct sockaddr *)&address, sizeof address) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

// A context that trusts roots and holds chain, and key where place is
// KEY_ON_CONTEXT.
static SSL_CTX *new_context(const char *roots, const char *chain, const char *key,
                            enum key_place place) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    int ok = SSL_CTX_load_verify_locations(ctx, roots, NULL) == 1 &&
             SSL_CTX_use_certificate_chain_file(ctx, chain) == 1;
    if (ok && place == KEY_ON_CONTEXT) {
        ok = SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) == 1 &&
             SSL_CTX_check_private_key(ctx) == 1;
    }
    if (!ok) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

// 1 when ssl verifies the server under the name HOST and sends it.
static int name_server(SSL *ssl) {
#if OPENSSL_VERSION_MAJOR >= 4
    int named = SSL_set1_dnsname(ssl, HOST);
#else
    int named = SSL_set1_host(ssl, HOST);
#endif
    return named == 1 && SSL_set_tlsext_host_name(ssl, HOST) == 1;
}

// A connection of ctx over fd. It takes key itself where place is
// KEY_ON_CONNECTION.
static SSL *new_connection(SSL_CTX *ctx, int fd, const char *key, enum key_place place) {
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        return NULL;
    }
    int ok = name_server(ssl) && SSL_set_fd(ssl, fd) == 1;
    if (ok && place == KEY_ON_CONNECTION) {
        ok = SSL_use_PrivateKey_file(ssl, key, SSL_FILETYPE_PEM) == 1 &&
             SSL_check_private_key(ssl) == 1;
    }
    if (!ok) {
        SSL_free(ssl);
        return NULL;
    }
    return ssl;
}

// Sends the request and writes the page to standard output. Returns 1
// when the server ended the page with close_notify.
static int fetch_page(SSL *ssl) {
    size_t written = 0;
    if (SSL_write_ex(ssl, request, sizeof request - 1, &written) != 1) {
        return 0;
    }
    char buffer[READ_LEN];
    for (int i = 0; i < READS_MAX; i++) {
        size_t len = 0;
        if (SSL_read_ex(ssl, buffer, sizeof buffer, &len) != 1) {
            return SSL_get_error(ssl, 0) == SSL_ERROR_ZERO_RETURN;
        }
        (void)fwrite(buffer, 1, len, stdout);
    }
    return 0;
}

// The place the word names, or -1 for a word that names none.
static int key_place_of(const char *word) {
    static const char *const words[] = {"context", "connection", "chain"};
    for (int i = 0; i < (int)(sizeof words / sizeof words[0]); i++) {
        if (strcmp(word, words[i]) == 0) {
            return i;
        }
    }
    return -1;
}

int main(int argc, char **argv) {
    int place = argc == 6 ? key_place_of(argv[5]) : -1;
    if (place < 0) {
        (void)fprintf(stderr, "usage: %s <port> <roots> <chain> <key> <context|connection|chain>\n",
                      argv[0]);
        return 2;
    }
    int fd = connect_loopback(argv[1]);
    SSL_CTX *ctx = fd >= 0 ? new_context(argv[2], argv[3], argv[4], (enum key_place)place) : NULL;
    SSL *ssl = ctx != NULL ? new_connection(ctx, fd, argv[4], (enum key_place)place) : NULL;
    int fetched = ssl != NULL && SSL_connect(ssl) == 1 && fetch_page(ssl);
    if (!fetched) {
        (void)fprintf(stderr, "fd %d context %s connection %s\n", fd, ctx != NULL ? "yes" : "no",
                      ssl != NULL ? "yes" : "no");
        ERR_print_errors_fp(stderr);
    }
    if (fetched) {
        (void)SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (fd >= 0) {
        (void)close(fd);
    }
    return fetched ? 0 : 1;
}
