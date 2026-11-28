// The key log of test/tcp_nonblocking_loop_test.c: what ch_keylog was
// handed by each end, and the check that both ends logged the same four
// secrets (keylog.h). Included by that file after CHECK and before the
// configurations, whose cfg.io point at the two counters here.
#ifndef CH_TEST_TCP_NONBLOCKING_LOOP_KEYLOG_H
#define CH_TEST_TCP_NONBLOCKING_LOOP_KEYLOG_H

#include <string.h>

#include "keylog.h"

// What ch_keylog was handed, one row per call. The two sessions' cfg.io
// point at these two counters, so a row says which end logged it, and
// the hook writes through io the way a caller's file handle would: each
// counter ends at the number of lines its end logged.
static int client_io;
static int server_io;
#define LOG_MAX 16
static struct {
    int from_server;
    const char *label;
    uint8_t random[CH_KEYLOG_RANDOM_LEN];
    uint8_t secret[SHA256_LEN];
    size_t secret_len;
} logged[LOG_MAX];
static size_t logged_count;

void ch_keylog(void *io, const char *label, const uint8_t client_random[CH_KEYLOG_RANDOM_LEN],
               const uint8_t *secret, size_t secret_len) {
    CHECK(io == &client_io || io == &server_io);
    (*(int *)io)++;
    CHECK(logged_count < LOG_MAX);
    if (logged_count >= LOG_MAX) {
        return;
    }
    logged[logged_count].from_server = io == &server_io;
    logged[logged_count].label = label;
    memcpy(logged[logged_count].random, client_random, CH_KEYLOG_RANDOM_LEN);
    // Every suite this loop runs hashes with SHA-256.
    CHECK(secret_len == SHA256_LEN);
    memcpy(logged[logged_count].secret, secret, SHA256_LEN);
    logged[logged_count].secret_len = secret_len;
    logged_count++;
}

// The row one end logged under label, or NULL when it logged none. A
// second row under one label from one end is a failure of its own.
static const uint8_t *logged_secret(int from_server, const char *label, const uint8_t **random) {
    const uint8_t *found = NULL;
    for (size_t i = 0; i < logged_count; i++) {
        if (logged[i].from_server == from_server && strcmp(logged[i].label, label) == 0) {
            CHECK(found == NULL);
            found = logged[i].secret;
            *random = logged[i].random;
        }
    }
    return found;
}

// Every label logged once by each end, with one client random and one
// secret across the two ends, and no secret that is all zero.
static void check_logs_agree(void) {
    static const char *const labels[4] = {CH_KEYLOG_CLIENT_HANDSHAKE, CH_KEYLOG_SERVER_HANDSHAKE,
                                          CH_KEYLOG_CLIENT_TRAFFIC, CH_KEYLOG_SERVER_TRAFFIC};
    static const uint8_t zero[SHA256_LEN] = {0};
    CHECK(logged_count == 8);
    CHECK(client_io == 4 && server_io == 4);
    for (size_t i = 0; i < 4; i++) {
        const uint8_t *client_random = NULL;
        const uint8_t *server_random = NULL;
        const uint8_t *from_client = logged_secret(0, labels[i], &client_random);
        const uint8_t *from_server = logged_secret(1, labels[i], &server_random);
        CHECK(from_client != NULL && from_server != NULL);
        if (from_client == NULL || from_server == NULL) {
            continue;
        }
        CHECK(memcmp(from_client, from_server, SHA256_LEN) == 0);
        CHECK(memcmp(client_random, server_random, CH_KEYLOG_RANDOM_LEN) == 0);
        CHECK(memcmp(from_client, zero, SHA256_LEN) != 0);
    }
}

#endif
