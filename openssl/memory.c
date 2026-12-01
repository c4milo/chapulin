// The layer's memory: the three calls CRYPTO_set_mem_functions names, and
// the calls built on them (crypto.h). No other file of the layer names
// malloc, realloc or free, and chapulin's object names none.
#include <openssl/crypto.h>

#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void *default_malloc(size_t num, const char *file, int line) {
    (void)file;
    (void)line;
    return malloc(num);
}

static void *default_realloc(void *addr, size_t num, const char *file, int line) {
    (void)file;
    (void)line;
    return realloc(addr, num);
}

static void default_free(void *addr, const char *file, int line) {
    (void)file;
    (void)line;
    free(addr);
}

static CRYPTO_malloc_fn mem_malloc = default_malloc;
static CRYPTO_realloc_fn mem_realloc = default_realloc;
static CRYPTO_free_fn mem_free = default_free;
// 1 once a block came from mem_malloc or mem_realloc. From then on the
// three calls stay, so each block goes back to the call that gave it.
static atomic_int mem_allocated;

int CRYPTO_set_mem_functions(CRYPTO_malloc_fn malloc_fn, CRYPTO_realloc_fn realloc_fn,
                             CRYPTO_free_fn free_fn) {
    if (atomic_load(&mem_allocated)) {
        return 0;
    }
    if (malloc_fn != NULL) {
        mem_malloc = malloc_fn;
    }
    if (realloc_fn != NULL) {
        mem_realloc = realloc_fn;
    }
    if (free_fn != NULL) {
        mem_free = free_fn;
    }
    return 1;
}

void CRYPTO_get_mem_functions(CRYPTO_malloc_fn *malloc_fn, CRYPTO_realloc_fn *realloc_fn,
                              CRYPTO_free_fn *free_fn) {
    if (malloc_fn != NULL) {
        *malloc_fn = mem_malloc;
    }
    if (realloc_fn != NULL) {
        *realloc_fn = mem_realloc;
    }
    if (free_fn != NULL) {
        *free_fn = mem_free;
    }
}

void *CRYPTO_malloc(size_t num, const char *file, int line) {
    if (num == 0) {
        return NULL;
    }
    atomic_store(&mem_allocated, 1);
    return mem_malloc(num, file, line);
}

void *CRYPTO_zalloc(size_t num, const char *file, int line) {
    void *block = CRYPTO_malloc(num, file, line);
    if (block != NULL) {
        memset(block, 0, num);
    }
    return block;
}

void *CRYPTO_realloc(void *addr, size_t num, const char *file, int line) {
    if (addr == NULL) {
        return CRYPTO_malloc(num, file, line);
    }
    if (num == 0) {
        CRYPTO_free(addr, file, line);
        return NULL;
    }
    atomic_store(&mem_allocated, 1);
    return mem_realloc(addr, num, file, line);
}

void CRYPTO_free(void *ptr, const char *file, int line) {
    if (ptr != NULL) {
        mem_free(ptr, file, line);
    }
}

void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line) {
    if (ptr == NULL) {
        return;
    }
    OPENSSL_cleanse(ptr, num);
    CRYPTO_free(ptr, file, line);
}

void *CRYPTO_memdup(const void *str, size_t siz, const char *file, int line) {
    if (str == NULL || siz == 0) {
        return NULL;
    }
    void *copy = CRYPTO_malloc(siz, file, line);
    if (copy != NULL) {
        memcpy(copy, str, siz);
    }
    return copy;
}

char *CRYPTO_strdup(const char *str, const char *file, int line) {
    if (str == NULL) {
        return NULL;
    }
    return CRYPTO_memdup(str, strlen(str) + 1, file, line);
}

// A word of memory that may alias any object, so that the wipe may store
// through it whatever the bytes held before.
#if defined(__GNUC__) || defined(__clang__)
typedef size_t __attribute__((__may_alias__)) wipe_word;
#else
typedef unsigned char wipe_word;
#endif

// Every store goes through a volatile lvalue, so the compiler keeps each
// one and cannot replace the loops with a call it may then remove. The
// bytes up to a word's boundary and after the last whole word go one at a
// time, and the words between them a word at a time: a connection frees
// tens of kilobytes, and a byte at a time took longer than its handshake's
// key exchange.
void OPENSSL_cleanse(void *ptr, size_t len) {
    volatile unsigned char *bytes = ptr;
    size_t i = 0;
    while (i < len && ((uintptr_t)(bytes + i) % sizeof(wipe_word)) != 0) {
        bytes[i++] = 0;
    }
    for (; len - i >= sizeof(wipe_word); i += sizeof(wipe_word)) {
        *(volatile wipe_word *)(bytes + i) = 0;
    }
    while (i < len) {
        bytes[i++] = 0;
    }
}
