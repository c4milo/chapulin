// The memory table of docs/openssl.md, "Memory". The test makes each call
// that the table names, over one connection under the test identity. It
// counts the blocks that each call allocated, and holds each row of the
// table to the count. A change of the layer that moves a number fails here
// until the table moves with it.
//
// A block counts once, at its last size, as the table states. The blocks
// that a call freed count beside the blocks that it kept.
#ifndef OPENSSL_API_MEMORY_TESTS_H
#define OPENSSL_API_MEMORY_TESTS_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "openssl_api_test.h"

// The most blocks that one measured call allocates. A root file takes 13.
#define STEP_BLOCKS_MAX 32
// The rows of the table, 15, and space for one more, which the test refuses.
#define MEMORY_ROWS_MAX 16
// The longest docs/openssl.md that the test reads. The file holds about
// 134 kB.
#define DOCUMENT_LEN_MAX (512 * 1024)
// The bytes that each side writes after the tickets.
#define TRANSFER_LEN 1000
// The base of the numbers in the table.
#define DECIMAL 10

// The head of the table: its header line and the line of dashes under it.
#define MEMORY_TABLE_HEAD "\n| Object | Allocations | Bytes |\n| --- | --- | --- |\n"
// What separates two cells of a row.
#define CELL_SEPARATOR " | "

// A block that the layer allocated while a step was open: its address,
// its last size, and 1 once the step freed it.
typedef struct {
    uintptr_t address;
    size_t size;
    int freed;
} step_block;

// The blocks of one measured call, or of a run of calls. overflowed is 1
// when a block did not fit, or when the step resized a block that it did
// not make. The step then holds no size for the block, and its count is
// not the call's.
typedef struct {
    step_block blocks[STEP_BLOCKS_MAX];
    size_t count;
    int overflowed;
} memory_step;

// The step that test/openssl_api_test.c's counting allocator writes to, or
// NULL outside a step.
static memory_step *step_open;

// The block of the open step at address that the step has not freed.
static step_block *step_find(uintptr_t address) {
    if (step_open == NULL) {
        return NULL;
    }
    for (size_t i = step_open->count; i > 0; i--) {
        step_block *block = &step_open->blocks[i - 1];
        if (block->address == address && !block->freed) {
            return block;
        }
    }
    return NULL;
}

// The hooks take each block's address as a number and read no block. gcc at
// -O0 warns when a const pointer argument points at memory that holds no value
// yet, and malloc returns such memory.
static void step_note_malloc(uintptr_t address, size_t size) {
    if (step_open == NULL || address == 0) {
        return;
    }
    if (step_open->count == STEP_BLOCKS_MAX) {
        step_open->overflowed = 1;
        return;
    }
    step_open->blocks[step_open->count++] = (step_block){address, size, 0};
}

// old is the block's address before realloc moved it.
static void step_note_realloc(uintptr_t old, uintptr_t grown, size_t size) {
    if (step_open == NULL || grown == 0) {
        return;
    }
    step_block *block = step_find(old);
    if (block == NULL) {
        step_open->overflowed = 1;
        return;
    }
    block->address = grown;
    block->size = size;
}

static void step_note_free(uintptr_t address) {
    step_block *block = step_find(address);
    if (block != NULL) {
        block->freed = 1;
    }
}

static void step_begin(memory_step *step) {
    memset(step, 0, sizeof *step);
    step_open = step;
}

// A row of the table: the text of its first cell, its allocations and its
// bytes.
typedef struct {
    const char *object;
    size_t object_len;
    long allocations;
    size_t bytes;
} memory_row;

// The rows that the test measured.
static memory_row measured[MEMORY_ROWS_MAX];
static int measured_count;

// Which blocks of a step a row counts.
enum step_part { STEP_ALL, STEP_FREED, STEP_KEPT };

static memory_row step_sum(const memory_step *step, enum step_part part) {
    memory_row row = {NULL, 0, 0, 0};
    CHECK(!step->overflowed);
    for (size_t i = 0; i < step->count; i++) {
        const step_block *block = &step->blocks[i];
        if (part == STEP_ALL || (part == STEP_FREED) == (block->freed != 0)) {
            row.allocations++;
            row.bytes += block->size;
        }
    }
    return row;
}

static void add_row(const char *object, memory_row row) {
    REQUIRE(measured_count < MEMORY_ROWS_MAX);
    row.object = object;
    row.object_len = strlen(object);
    measured[measured_count++] = row;
}

// Closes the open step, and records each of its blocks as the row of
// object.
static void step_end(const char *object, const memory_step *step) {
    step_open = NULL;
    add_row(object, step_sum(step, STEP_ALL));
}

// The two contexts of the pair, with the server's identity and the root
// that the client trusts. The client keeps the tickets that it receives,
// so a read makes a session.
static void measure_contexts(test_pair *pair) {
    memory_step step;
    step_begin(&step);
    pair->client_ctx = SSL_CTX_new(TLS_client_method());
    step_end("`SSL_CTX_new`", &step);
    REQUIRE(pair->client_ctx != NULL);
    SSL_CTX_set_verify(pair->client_ctx, SSL_VERIFY_PEER, NULL);
    (void)SSL_CTX_set_session_cache_mode(pair->client_ctx, SSL_SESS_CACHE_CLIENT);
    step_begin(&step);
    int rooted = SSL_CTX_load_verify_file(pair->client_ctx, fixture("root.pem"));
    step_end("A root file", &step);
    pair->server_ctx = SSL_CTX_new(TLS_server_method());
    REQUIRE(pair->server_ctx != NULL);
    step_begin(&step);
    int chained = SSL_CTX_use_certificate_chain_file(pair->server_ctx, fixture("chain.pem"));
    step_end("A chain file of one P-256 certificate", &step);
    step_begin(&step);
    int keyed = SSL_CTX_use_PrivateKey_file(pair->server_ctx, fixture("key.pem"), SSL_FILETYPE_PEM);
    step_end("Its key file", &step);
    CHECK(rooted == 1 && chained == 1 && keyed == 1);
}

static void measure_ssls(test_pair *pair) {
    memory_step step;
    BIO *client_bio = NULL;
    BIO *server_bio = NULL;
    step_begin(&step);
    pair->client = SSL_new(pair->client_ctx);
    step_end("`SSL_new`", &step);
    pair->server = SSL_new(pair->server_ctx);
    REQUIRE(pair->client != NULL && pair->server != NULL);
    CHECK(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1);
    SSL_set_bio(pair->client, client_bio, client_bio);
    SSL_set_bio(pair->server, server_bio, server_bio);
    CHECK(set_host(pair->client, TEST_HOST) == 1);
}

// Runs both handshakes turn by turn, each side's calls in a step of its
// own. The server's handshake is the table's handshake, and frees each
// block that it makes. The client's handshake frees two blocks when it
// ends: a handshake buffer as long as the server's, and its buffer for the
// server's certificates. It keeps the server's certificates.
static void measure_handshake(test_pair *pair) {
    memory_step client_step;
    memory_step server_step;
    int client_done = 0;
    int server_done = 0;
    memset(&client_step, 0, sizeof client_step);
    memset(&server_step, 0, sizeof server_step);
    for (int turn = 0; turn < PAIR_TURNS_MAX && !(client_done == 1 && server_done == 1); turn++) {
        step_open = &client_step;
        client_done = client_done == 1 ? 1 : SSL_connect(pair->client);
        step_open = &server_step;
        server_done = server_done == 1 ? 1 : SSL_accept(pair->server);
        step_open = NULL;
        if ((client_done != 1 && !would_block(pair->client, client_done)) ||
            (server_done != 1 && !would_block(pair->server, server_done))) {
            break;
        }
    }
    REQUIRE(client_done == 1 && server_done == 1);
    memory_row handshake = step_sum(&server_step, STEP_ALL);
    memory_row buffer = step_sum(&client_step, STEP_FREED);
    CHECK(step_sum(&server_step, STEP_KEPT).allocations == 0);
    REQUIRE(buffer.allocations >= handshake.allocations && buffer.bytes >= handshake.bytes);
    buffer.allocations -= handshake.allocations;
    buffer.bytes -= handshake.bytes;
    add_row("The handshake", handshake);
    add_row("A client's buffer for the server's certificates", buffer);
    add_row("The server's certificates, for one of 510 bytes", step_sum(&client_step, STEP_KEPT));
}

// The client's first read after the handshake receives the server's
// tickets ahead of the server's byte.
static void measure_peer_and_ticket(test_pair *pair) {
    memory_step step;
    unsigned char byte = 0;
    step_begin(&step);
    X509 *leaf = SSL_get1_peer_certificate(pair->client);
    step_end("`SSL_get1_peer_certificate`", &step);
    CHECK(leaf != NULL);
    X509_free(leaf);
    CHECK(SSL_write(pair->server, "t", 1) == 1);
    step_begin(&step);
    int got = SSL_read(pair->client, &byte, 1);
    step_end("A read that receives a ticket", &step);
    CHECK(got == 1 && byte == 't');
}

static void measure_sessions(test_pair *pair) {
    memory_step step;
    unsigned char *bytes = NULL;
    step_begin(&step);
    SSL_SESSION *session = SSL_get1_session(pair->client);
    step_end("`SSL_get1_session`", &step);
    REQUIRE(session != NULL);
    step_begin(&step);
    int len = i2d_SSL_SESSION(session, &bytes);
    step_end("`i2d_SSL_SESSION` into a buffer it allocates", &step);
    REQUIRE(len > 0 && bytes != NULL);
    const unsigned char *at = bytes;
    step_begin(&step);
    SSL_SESSION *imported = d2i_SSL_SESSION(NULL, &at, len);
    step_end("`d2i_SSL_SESSION`", &step);
    CHECK(imported != NULL);
    SSL_SESSION_free(imported);
    OPENSSL_free(bytes);
    SSL_SESSION_free(session);
}

// Index 0 takes no registration (openssl_api_ex_data_tests.h), so the
// test takes no index of the class that the ex_data tests count.
static void measure_ex_data(test_pair *pair) {
    memory_step step;
    int marker = 0;
    step_begin(&step);
    int set = SSL_set_app_data(pair->client, &marker);
    step_end("The first `CRYPTO_set_ex_data` of an object", &step);
    CHECK(set == 1);
}

// A write of each side, and the close of test_shutdown in
// openssl_api_connect_tests.h: the client closes first, the server reads
// the end, and the server closes.
static void measure_transfer(test_pair *pair) {
    static unsigned char sent[TRANSFER_LEN];
    static unsigned char got[TRANSFER_LEN];
    memory_step step;
    memset(sent, 'x', sizeof sent);
    step_begin(&step);
    int moved = SSL_write(pair->client, sent, (int)sizeof sent) == (int)sizeof sent &&
                SSL_read(pair->server, got, (int)sizeof got) == (int)sizeof sent &&
                SSL_write(pair->server, sent, (int)sizeof sent) == (int)sizeof sent &&
                SSL_read(pair->client, got, (int)sizeof got) == (int)sizeof sent;
    int client_closed = SSL_shutdown(pair->client);
    int end = SSL_read(pair->server, got, (int)sizeof got);
    int server_error = SSL_get_error(pair->server, end);
    int server_closed = SSL_shutdown(pair->server);
    step_end("`SSL_read`, `SSL_write`, `SSL_shutdown`", &step);
    CHECK(moved);
    CHECK(client_closed == 0 && end == 0 && server_error == SSL_ERROR_ZERO_RETURN);
    CHECK(server_closed == 1);
}

// docs/openssl.md, which sits two folders above the fixtures.
static char document[DOCUMENT_LEN_MAX];

static void read_document(void) {
    char path[sizeof fixture_path];
    (void)snprintf(path, sizeof path, "%s/../../docs/openssl.md", fixture_directory);
    FILE *file = fopen(path, "rb");
    REQUIRE(file != NULL);
    size_t len = fread(document, 1, sizeof document - 1, file);
    CHECK(fclose(file) == 0);
    REQUIRE(len < sizeof document - 1);
    document[len] = '\0';
}

// The first row of the table in the section "Memory", or NULL when the
// section holds no such table.
static const char *table_rows(void) {
    const char *section = strstr(document, "\n## Memory\n");
    if (section == NULL) {
        return NULL;
    }
    const char *head = strstr(section, MEMORY_TABLE_HEAD);
    const char *next_section = strstr(section + 1, "\n## ");
    if (head == NULL || (next_section != NULL && next_section < head)) {
        return NULL;
    }
    return head + strlen(MEMORY_TABLE_HEAD);
}

// The number that a cell starts with, whose digits commas may group.
// Returns 0 with *end at cell when the cell starts with no digit.
static size_t cell_number(const char *cell, const char **end) {
    size_t value = 0;
    const char *at = cell;
    while (isdigit((unsigned char)at[0]) ||
           (at[0] == ',' && at != cell && isdigit((unsigned char)at[1]))) {
        if (at[0] != ',') {
            value = value * DECIMAL + (size_t)(at[0] - '0');
        }
        at++;
    }
    *end = at;
    return value;
}

// Reads the row of the table at line. Returns the line after it, or NULL
// when line holds no row whose two numbers read.
static const char *read_row(const char *line, memory_row *row) {
    const char *line_end = strchr(line, '\n');
    if (strncmp(line, "| ", 2) != 0 || line_end == NULL) {
        return NULL;
    }
    const char *object_end = strstr(line + 2, CELL_SEPARATOR);
    if (object_end == NULL || object_end > line_end) {
        return NULL;
    }
    const char *allocations = object_end + strlen(CELL_SEPARATOR);
    const char *after = NULL;
    row->object = line + 2;
    row->object_len = (size_t)(object_end - row->object);
    row->allocations = (long)cell_number(allocations, &after);
    const char *bytes = after != allocations ? strstr(after, CELL_SEPARATOR) : NULL;
    if (bytes == NULL || bytes > line_end) {
        return NULL;
    }
    bytes += strlen(CELL_SEPARATOR);
    row->bytes = cell_number(bytes, &after);
    return after != bytes ? line_end + 1 : NULL;
}

static const memory_row *find_measured(const memory_row *row) {
    for (int i = 0; i < measured_count; i++) {
        if (measured[i].object_len == row->object_len &&
            memcmp(measured[i].object, row->object, row->object_len) == 0) {
            return &measured[i];
        }
    }
    return NULL;
}

// Holds each row of the table to the row that the test measured, and
// requires a row of the table for each measured row.
static void compare_table(void) {
    memory_row row;
    int rows = 0;
    read_document();
    const char *line = table_rows();
    REQUIRE(line != NULL);
    while (rows < MEMORY_ROWS_MAX && (line = read_row(line, &row)) != NULL) {
        const memory_row *made = find_measured(&row);
        rows++;
        if (made == NULL) {
            (void)fprintf(stderr, "docs/openssl.md, \"Memory\": the test measures no row %.*s\n",
                          (int)row.object_len, row.object);
        } else if (made->allocations != row.allocations || made->bytes != row.bytes) {
            (void)fprintf(stderr,
                          "docs/openssl.md, \"Memory\": %.*s reads %ld | %zu, and the layer "
                          "made %ld | %zu\n",
                          (int)row.object_len, row.object, row.allocations, row.bytes,
                          made->allocations, made->bytes);
        }
        CHECK(made != NULL && made->allocations == row.allocations && made->bytes == row.bytes);
    }
    CHECK(rows == measured_count);
}

static void run_memory_tests(void) {
    test_pair pair = {0};
    measured_count = 0;
    measure_contexts(&pair);
    measure_ssls(&pair);
    measure_handshake(&pair);
    measure_peer_and_ticket(&pair);
    measure_sessions(&pair);
    measure_ex_data(&pair);
    measure_transfer(&pair);
    free_pair(&pair);
    compare_table();
}

#endif
