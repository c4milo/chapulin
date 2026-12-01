// Times a TLS 1.3 client and server through OpenSSL's API, for the table
// of docs/openssl.md, "What the layer costs". bench/openssl_api.sh
// builds this one file twice: against the OpenSSL API of chapulin
// (docs/decisions.md 253), and against OpenSSL's own libssl. The two
// programs make the same calls, so a row's two figures differ by the
// library alone.
//
// The client and the server run in one process, joined by a BIO pair
// whose halves hold PAIR_RING bytes, so no socket and no kernel is in a
// figure. A row is one of:
//
//   - handshake: SSL_new on both sides, the whole handshake, SSL_free.
//     The client verifies the server's chain and name. The figure is one
//     connection, both sides together.
//   - write+read N: SSL_write of N bytes on the client and SSL_read of
//     them on the server, on a connection that is up. The figure is one
//     message, both sides together: one record sealed and one opened.
//
// Method, after pepegrillo's docs/performance.md: a warm-up pass runs
// every row unmeasured. SAMPLES passes follow, each timing one sample of
// every row in turn, so the rows interleave, and a row's figure is the
// median of its samples. bench/openssl_api.sh runs the two programs in
// turns and takes the median of their figures.
//
//   openssl_api <root.pem> <chain.pem> <key.pem> <host> <suite> [samples]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define SAMPLES_MAX 101
#define HANDSHAKES_A_SAMPLE 20
#define MESSAGES_A_SAMPLE 200
#define PAIR_RING (64 * 1024)
#define MESSAGE_LEN_MAX 16384

static const size_t message_lens[] = {100, 1024, 4096, 16384};
#define MESSAGE_ROWS (sizeof message_lens / sizeof message_lens[0])
#define ROWS (1 + MESSAGE_ROWS)

static SSL_CTX *client_ctx;
static SSL_CTX *server_ctx;
static const char *host;

static void die(const char *what) {
    (void)fprintf(stderr, "openssl_api: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static double now_ns(void) {
    struct timespec t;
#ifdef CLOCK_MONOTONIC_RAW
    (void)clock_gettime(CLOCK_MONOTONIC_RAW, &t);
#else
    (void)clock_gettime(CLOCK_MONOTONIC, &t);
#endif
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

// Makes a client and a server over one BIO pair and runs their handshake.
static void connect_pair(SSL **client, SSL **server) {
    BIO *client_bio = NULL;
    BIO *server_bio = NULL;
    *client = SSL_new(client_ctx);
    *server = SSL_new(server_ctx);
    if (*client == NULL || *server == NULL ||
        BIO_new_bio_pair(&client_bio, PAIR_RING, &server_bio, PAIR_RING) != 1) {
        die("cannot make a connection");
    }
    SSL_set_bio(*client, client_bio, client_bio);
    SSL_set_bio(*server, server_bio, server_bio);
    if (SSL_set1_host(*client, host) != 1 || SSL_set_tlsext_host_name(*client, host) != 1) {
        die("cannot set the host name");
    }
    int client_done = 0;
    int server_done = 0;
    for (int turn = 0; turn < 32 && !(client_done == 1 && server_done == 1); turn++) {
        if (client_done != 1) {
            client_done = SSL_connect(*client);
        }
        if (server_done != 1) {
            server_done = SSL_accept(*server);
        }
    }
    if (client_done != 1 || server_done != 1) {
        die("the handshake did not complete");
    }
}

static double time_handshakes(void) {
    double start = now_ns();
    for (int i = 0; i < HANDSHAKES_A_SAMPLE; i++) {
        SSL *client = NULL;
        SSL *server = NULL;
        connect_pair(&client, &server);
        SSL_free(client);
        SSL_free(server);
    }
    return (now_ns() - start) / HANDSHAKES_A_SAMPLE;
}

static double time_messages(SSL *client, SSL *server, size_t len) {
    static unsigned char out[MESSAGE_LEN_MAX];
    static unsigned char in[MESSAGE_LEN_MAX];
    double start = now_ns();
    for (int i = 0; i < MESSAGES_A_SAMPLE; i++) {
        size_t got = 0;
        if (SSL_write(client, out, (int)len) != (int)len) {
            die("a write failed");
        }
        while (got < len) {
            int n = SSL_read(server, in + got, (int)(len - got));
            if (n <= 0) {
                die("a read failed");
            }
            got += (size_t)n;
        }
    }
    return (now_ns() - start) / MESSAGES_A_SAMPLE;
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static SSL_CTX *new_ctx(const SSL_METHOD *method, const char *suite) {
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (ctx == NULL || SSL_CTX_set_ciphersuites(ctx, suite) != 1 ||
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
        die("cannot make a context");
    }
    // One connection after another resumes nothing: each handshake is a full one.
    (void)SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    return ctx;
}

int main(int argc, char **argv) {
    static double samples[ROWS][SAMPLES_MAX];
    if (argc < 6) {
        (void)fprintf(stderr, "usage: openssl_api root chain key host suite [samples]\n");
        return 2;
    }
    int sample_count = argc > 6 ? atoi(argv[6]) : 31;
    sample_count = sample_count < 1 || sample_count > SAMPLES_MAX ? 31 : sample_count;
    host = argv[4];
    client_ctx = new_ctx(TLS_client_method(), argv[5]);
    server_ctx = new_ctx(TLS_server_method(), argv[5]);
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_load_verify_locations(client_ctx, argv[1], NULL) != 1 ||
        SSL_CTX_use_certificate_chain_file(server_ctx, argv[2]) != 1 ||
        SSL_CTX_use_PrivateKey_file(server_ctx, argv[3], SSL_FILETYPE_PEM) != 1) {
        die("cannot load the test identity");
    }
    SSL *client = NULL;
    SSL *server = NULL;
    connect_pair(&client, &server);
    for (int pass = -1; pass < sample_count; pass++) {
        double handshake = time_handshakes();
        for (size_t row = 0; row < MESSAGE_ROWS; row++) {
            double message = time_messages(client, server, message_lens[row]);
            if (pass >= 0) {
                samples[1 + row][pass] = message;
            }
        }
        if (pass >= 0) {
            samples[0][pass] = handshake;
        }
    }
    (void)printf("suite,%s\n", SSL_get_cipher_name(client));
    qsort(samples[0], (size_t)sample_count, sizeof(double), compare);
    (void)printf("handshake,%.0f\n", samples[0][sample_count / 2]);
    for (size_t row = 0; row < MESSAGE_ROWS; row++) {
        qsort(samples[1 + row], (size_t)sample_count, sizeof(double), compare);
        (void)printf("write+read %zu,%.0f\n", message_lens[row],
                     samples[1 + row][sample_count / 2]);
    }
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);
    return 0;
}
