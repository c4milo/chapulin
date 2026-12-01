// The rows of bench/openssl_api.c through chapulin's own calls, with no
// layer: what the OpenSSL API's figures are held against in
// docs/openssl.md, "What the layer costs". bench/openssl_api.sh builds it
// over the object the layer sits on, and passes that object's header.
//
// It runs a client and a server session in one process, as that file
// does, and gives the same rows:
//
//   - handshake: ch_tcp_init and ch_srv_tcp_init, the whole handshake,
//     ch_tcp_close on both. The server's records and the client's go
//     from one side's memory to the other's with one copy.
//   - write+read N: ch_seal_in_place of N bytes where they lie, one copy
//     of the sealed record to the reader's memory, which stands for the
//     transport, and ch_read_in_place where it lies. No copy of the
//     plaintext on either side.
//
// The layer's figure for a row holds this work and the copies its API
// asks for: the plaintext into the layer's buffer and out of it, and the
// BIO pair's two copies of the record in place of this file's one.
//
//   openssl_api_native <root.pem> <chain.pem> <key.pem> <host> <cpu> [samples]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#define SAMPLES_MAX 101
#define HANDSHAKES_A_SAMPLE 20
#define MESSAGES_A_SAMPLE 200
#define MESSAGE_LEN_MAX 16384
#define FILE_LEN_MAX (64 * 1024)
#define WIRE_CAP (64 * 1024)
// Room for one record of 2^14 bytes with its header and tag, and for the
// handshake buffer, which is one record long.
#define RECORD_ROOM (16384 + 512)

static const size_t message_lens[] = {100, 1024, 4096, 16384};
#define MESSAGE_ROWS (sizeof message_lens / sizeof message_lens[0])
#define ROWS (1 + MESSAGE_ROWS)

static ch_trust_anchor anchors[8];
static size_t anchor_count;
static ch_cert chain[8];
static uint8_t chain_count;
static uint8_t private_key[32];
static uint8_t public_key[64];
static uint8_t cookie_key[CH_SRV_COOKIE_KEY_LEN];
static const char *host;
static uint32_t cpu;

// The server's flight, as its sink takes it: the bytes the client reads.
static uint8_t to_client[WIRE_CAP];
static size_t to_client_len;

void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "assertion failed: %s (%s:%d)\n", cond, file, line);
    abort();
}

static void die(const char *what) {
    (void)fprintf(stderr, "openssl_api_native: %s\n", what);
    exit(1);
}

static void random_bytes(void *io, uint8_t *p, size_t n) {
    (void)io;
    if (getentropy(p, n) != 0) {
        abort();
    }
}

static uint64_t now_seconds(void *io) {
    (void)io;
    return (uint64_t)time(NULL);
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

static int take_record(void *io, const uint8_t *p, size_t n) {
    (void)io;
    if (n > sizeof to_client - to_client_len) {
        return -1;
    }
    memcpy(to_client + to_client_len, p, n);
    to_client_len += n;
    return 0;
}

static size_t read_file(const char *path, uint8_t *out) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        die("cannot open a file of the test identity");
    }
    size_t n = fread(out, 1, FILE_LEN_MAX, f);
    (void)fclose(f);
    return n;
}

static void load_identity(const char *root, const char *chain_file, const char *key_file) {
    static uint8_t pem[FILE_LEN_MAX];
    static uint8_t root_der[FILE_LEN_MAX];
    static uint8_t chain_der[FILE_LEN_MAX];
    size_t n = read_file(root, pem);
    if (ch_anchors_from_pem(pem, n, root_der, sizeof root_der, anchors, 8, &anchor_count) !=
        CH_OK) {
        die("cannot read the root");
    }
    n = read_file(chain_file, pem);
    if (ch_chain_from_pem(pem, n, chain_der, sizeof chain_der, chain, 8, &chain_count) != CH_OK) {
        die("cannot read the chain");
    }
    n = read_file(key_file, pem);
    if (ch_p256_key_from_pem(cpu, pem, n, chain[0].der, chain[0].len, private_key, public_key) !=
        CH_OK) {
        die("cannot read the key");
    }
    random_bytes(NULL, cookie_key, sizeof cookie_key);
}

// Runs one handshake between client and server, each with its own
// handshake buffer, and leaves both connected.
static void connect_pair(ch_tcp *client, ch_tcp *server) {
    static uint8_t client_buf[RECORD_ROOM], server_buf[RECORD_ROOM];
    static uint8_t to_server[WIRE_CAP];
    ch_cfg client_cfg = {0};
    ch_cfg server_cfg = {0};
    client_cfg.anchors = anchors;
    client_cfg.anchor_count = anchor_count;
    client_cfg.hostname = (const uint8_t *)host;
    client_cfg.hostname_len = strlen(host);
    client_cfg.now_seconds = now_seconds;
    client_cfg.rand_bytes = random_bytes;
    client_cfg.buf = client_buf;
    client_cfg.buf_len = sizeof client_buf;
    client_cfg.cpu = cpu;
    server_cfg.srv.ecdsa_p256.chain = chain;
    server_cfg.srv.ecdsa_p256.chain_count = chain_count;
    server_cfg.srv.ecdsa_p256.priv = private_key;
    server_cfg.srv.ecdsa_p256.priv_len = sizeof private_key;
    server_cfg.srv.ecdsa_p256.pub = public_key;
    server_cfg.srv.ecdsa_p256.pub_len = sizeof public_key;
    server_cfg.srv.cookie_key = cookie_key;
    server_cfg.srv.on_record_out = take_record;
    server_cfg.now_seconds = now_seconds;
    server_cfg.rand_bytes = random_bytes;
    server_cfg.buf = server_buf;
    server_cfg.buf_len = sizeof server_buf;
    server_cfg.cpu = cpu;
    if (ch_tcp_init(client, &client_cfg) != CH_OK ||
        ch_srv_tcp_init(server, &server_cfg) != CH_OK) {
        die("chapulin refused a configuration");
    }
    to_client_len = 0;
    for (int turn = 0; turn < 8 && ch_tcp_state(server) != CH_ST_CONNECTED; turn++) {
        size_t staged = 0;
        size_t consumed = 0;
        size_t to_server_len = 0;
        while (ch_tcp_out(client, to_server + to_server_len, sizeof to_server - to_server_len,
                          &staged) == CH_OK &&
               staged != 0) {
            to_server_len += staged;
        }
        if (ch_srv_tcp_in(server, to_server, to_server_len, &consumed) != CH_OK) {
            die("the server's handshake failed");
        }
        if (ch_tcp_state(client) == CH_ST_START &&
            ch_tcp_in(client, to_client, to_client_len, &consumed) != CH_OK) {
            die("the client's handshake failed");
        }
        to_client_len = 0;
    }
    if (ch_tcp_state(client) != CH_ST_CONNECTED || ch_tcp_state(server) != CH_ST_CONNECTED) {
        die("the handshake did not complete");
    }
}

static double time_handshakes(void) {
    static ch_tcp client, server;
    double start = now_ns();
    for (int i = 0; i < HANDSHAKES_A_SAMPLE; i++) {
        connect_pair(&client, &server);
        ch_tcp_close(&client);
        ch_tcp_close(&server);
    }
    return (now_ns() - start) / HANDSHAKES_A_SAMPLE;
}

static double time_messages(ch_tcp *client, ch_tcp *server, size_t len) {
    static uint8_t sealed[RECORD_ROOM], arrived[RECORD_ROOM];
    uint8_t side[64];
    double start = now_ns();
    for (int i = 0; i < MESSAGES_A_SAMPLE; i++) {
        ch_seal_result seal;
        ch_read_result read;
        if (ch_seal_in_place(ch_tcp_tls(client), sealed, sizeof sealed, len, side, sizeof side,
                             &seal) != CH_OK) {
            die("a seal failed");
        }
        memcpy(arrived, sealed, seal.records_len);
        if (ch_read_in_place(ch_tcp_tls(server), arrived, seal.records_len, side, sizeof side,
                             &read) != CH_OK ||
            read.pt_len != len) {
            die("a read failed");
        }
    }
    return (now_ns() - start) / MESSAGES_A_SAMPLE;
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    static double samples[ROWS][SAMPLES_MAX];
    static ch_tcp client, server;
    if (argc < 6) {
        (void)fprintf(stderr, "usage: openssl_api_native root chain key host cpu [samples]\n");
        return 2;
    }
    int sample_count = argc > 6 ? atoi(argv[6]) : 31;
    sample_count = sample_count < 1 || sample_count > SAMPLES_MAX ? 31 : sample_count;
    host = argv[4];
    cpu = (uint32_t)strtoul(argv[5], NULL, 0);
    load_identity(argv[1], argv[2], argv[3]);
    connect_pair(&client, &server);
    for (int pass = -1; pass < sample_count; pass++) {
        double handshake = time_handshakes();
        for (size_t row = 0; row < MESSAGE_ROWS; row++) {
            double message = time_messages(&client, &server, message_lens[row]);
            if (pass >= 0) {
                samples[1 + row][pass] = message;
            }
        }
        if (pass >= 0) {
            samples[0][pass] = handshake;
        }
    }
    (void)printf("suite,0x%04x\n", ch_suite(ch_tcp_tls(&client)));
    qsort(samples[0], (size_t)sample_count, sizeof(double), compare);
    (void)printf("handshake,%.0f\n", samples[0][sample_count / 2]);
    for (size_t row = 0; row < MESSAGE_ROWS; row++) {
        qsort(samples[1 + row], (size_t)sample_count, sizeof(double), compare);
        (void)printf("write+read %zu,%.0f\n", message_lens[row],
                     samples[1 + row][sample_count / 2]);
    }
    return 0;
}
