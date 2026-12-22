// Contract in host_system.h.
#include "host_system.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <time.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "error_queue.h"

// The most bytes one getentropy call gives (POSIX.1-2024).
#define ENTROPY_CALL_MAX 256

void host_random(void *io, uint8_t *p, size_t n) {
    (void)io;
    while (n > 0) {
        size_t take = n < ENTROPY_CALL_MAX ? n : ENTROPY_CALL_MAX;
        if (getentropy(p, take) != 0) {
            // A session that went on would use a key anyone can guess.
            abort();
        }
        p += take;
        n -= take;
    }
}

uint64_t host_seconds(void *io) {
    (void)io;
    time_t now = time(NULL);
    return now > 0 ? (uint64_t)now : 0;
}

uint64_t host_milliseconds(void) {
    struct timespec now = {0};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec < 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

// The size of the open file f, or -1 when the system cannot tell.
static long file_size(FILE *f) {
    if (fseek(f, 0, SEEK_END) != 0) {
        return -1;
    }
    long size = ftell(f);
    if (fseek(f, 0, SEEK_SET) != 0) {
        return -1;
    }
    return size;
}

int host_read_file(const char *path, uint8_t **bytes, size_t *len) {
    *bytes = NULL;
    *len = 0;
    if (path == NULL) {
        ERRQ_PUT(ERR_LIB_SYS, ERR_R_PASSED_NULL_PARAMETER, "no file name");
        return 0;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        ERRQ_PUT_SYSTEM_TEXT(errno, path);
        return 0;
    }
    long size = file_size(f);
    uint8_t *block = NULL;
    if (size > 0 && (size_t)size <= HOST_FILE_LEN_MAX) {
        block = OPENSSL_zalloc((size_t)size + 1); // the byte after the file stays zero
    }
    size_t got = block != NULL ? fread(block, 1, (size_t)size, f) : 0;
    (void)fclose(f);
    if (block == NULL || got != (size_t)size) {
        ERRQ_PUT(ERR_LIB_SYS, ERR_R_SYS_LIB, "the file is empty, too long or cannot be read");
        OPENSSL_clear_free(block, size > 0 ? (size_t)size + 1 : 0);
        return 0;
    }
    *bytes = block;
    *len = got;
    return 1;
}

int RAND_bytes(unsigned char *buf, int num) {
    if (num < 0) {
        return 0;
    }
    host_random(NULL, buf, (size_t)num);
    return 1;
}

int RAND_priv_bytes(unsigned char *buf, int num) {
    return RAND_bytes(buf, num);
}

int RAND_status(void) {
    return 1;
}

int RAND_poll(void) {
    return 1;
}
