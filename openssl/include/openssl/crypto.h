// The libcrypto calls a TLS program makes around libssl: memory, the
// library's start, its version and a wipe.
//
// Memory is the layer's one resource of its own (docs/decisions.md 256).
// Every object the API hands out comes from CRYPTO_malloc, and
// CRYPTO_set_mem_functions names the three calls behind it. The default
// is the C library's malloc, realloc and free. chapulin's own object
// allocates nothing.
#ifndef OPENSSL_CRYPTO_H
#define OPENSSL_CRYPTO_H

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include <openssl/configuration.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void *(*CRYPTO_malloc_fn)(size_t num, const char *file, int line);
typedef void *(*CRYPTO_realloc_fn)(void *addr, size_t num, const char *file, int line);
typedef void (*CRYPTO_free_fn)(void *addr, const char *file, int line);

// Names the three calls every allocation of the layer goes through.
// Returns 1. Returns 0, and changes nothing, once the layer has
// allocated: a block must go back to the call that gave it. A NULL
// argument keeps that call as it is.
int CRYPTO_set_mem_functions(CRYPTO_malloc_fn malloc_fn, CRYPTO_realloc_fn realloc_fn,
                             CRYPTO_free_fn free_fn);
void CRYPTO_get_mem_functions(CRYPTO_malloc_fn *malloc_fn, CRYPTO_realloc_fn *realloc_fn,
                              CRYPTO_free_fn *free_fn);

void *CRYPTO_malloc(size_t num, const char *file, int line);
void *CRYPTO_zalloc(size_t num, const char *file, int line);
void *CRYPTO_realloc(void *addr, size_t num, const char *file, int line);
void CRYPTO_free(void *ptr, const char *file, int line);
// Wipes the num bytes at ptr, then frees them.
void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line);
char *CRYPTO_strdup(const char *str, const char *file, int line);
void *CRYPTO_memdup(const void *str, size_t siz, const char *file, int line);

#define OPENSSL_malloc(num) CRYPTO_malloc(num, OPENSSL_FILE, OPENSSL_LINE)
#define OPENSSL_zalloc(num) CRYPTO_zalloc(num, OPENSSL_FILE, OPENSSL_LINE)
#define OPENSSL_realloc(addr, num) CRYPTO_realloc(addr, num, OPENSSL_FILE, OPENSSL_LINE)
#define OPENSSL_free(addr) CRYPTO_free(addr, OPENSSL_FILE, OPENSSL_LINE)
#define OPENSSL_clear_free(addr, num) CRYPTO_clear_free(addr, num, OPENSSL_FILE, OPENSSL_LINE)
#define OPENSSL_strdup(str) CRYPTO_strdup(str, OPENSSL_FILE, OPENSSL_LINE)
#define OPENSSL_memdup(str, s) CRYPTO_memdup((str), s, OPENSSL_FILE, OPENSSL_LINE)

// Writes zero to the len bytes at ptr, through stores the compiler keeps.
void OPENSSL_cleanse(void *ptr, size_t len);

// Compares the len bytes at in_a with the len bytes at in_b. Returns 0
// when they are equal, and another value when they differ. Its time does
// not show where they differ: it reads every byte of both and branches
// on none. A program compares a MAC or a password hash with it, never
// with memcmp.
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);

// A program's own pointers in an object: in a connection, a context, a
// store and a store's verification context of the layer, and in an
// object of the program's own (CRYPTO_EX_INDEX_APP). Index 0 holds a
// pointer with no registration, as SSL_set_app_data sets it. A program
// registers further indexes of a class with CRYPTO_get_ex_new_index, and
// each object of the class then runs the index's new_func when it is
// made and its free_func when it is freed. A class holds 32 indexes,
// 0 among them. The layer has no call that copies an object, so it calls
// no dup_func. The members are OpenSSL's, and a program reads none of
// them.
struct crypto_ex_data_st {
    OSSL_LIB_CTX *ctx;
    struct stack_st_void *sk;
};

#define CRYPTO_EX_INDEX_SSL 0
#define CRYPTO_EX_INDEX_SSL_CTX 1
#define CRYPTO_EX_INDEX_SSL_SESSION 2
#define CRYPTO_EX_INDEX_X509 3
#define CRYPTO_EX_INDEX_X509_STORE 4
#define CRYPTO_EX_INDEX_X509_STORE_CTX 5
#define CRYPTO_EX_INDEX_DH 6
#define CRYPTO_EX_INDEX_DSA 7
#define CRYPTO_EX_INDEX_EC_KEY 8
#define CRYPTO_EX_INDEX_RSA 9
#define CRYPTO_EX_INDEX_ENGINE 10
#define CRYPTO_EX_INDEX_UI 11
#define CRYPTO_EX_INDEX_BIO 12
#define CRYPTO_EX_INDEX_APP 13
#define CRYPTO_EX_INDEX_UI_METHOD 14
#define CRYPTO_EX_INDEX_RAND_DRBG 15
#define CRYPTO_EX_INDEX_DRBG CRYPTO_EX_INDEX_RAND_DRBG
#define CRYPTO_EX_INDEX_OSSL_LIB_CTX 16
#define CRYPTO_EX_INDEX_EVP_PKEY 17
#define CRYPTO_EX_INDEX__COUNT 18

typedef void CRYPTO_EX_new(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl,
                           void *argp);
typedef void CRYPTO_EX_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl,
                            void *argp);
typedef int CRYPTO_EX_dup(CRYPTO_EX_DATA *to, const CRYPTO_EX_DATA *from, void **from_d, int idx,
                          long argl, void *argp);

// Registers an index of a class, the SSL, SSL_CTX, X509_STORE,
// X509_STORE_CTX or APP class, and returns it, 1 to 31. Returns -1 with
// an error queued for another class and for a class whose 31 indexes are
// taken. Any thread may call it at any time.
int CRYPTO_get_ex_new_index(int class_index, long argl, void *argp, CRYPTO_EX_new *new_func,
                            CRYPTO_EX_dup *dup_func, CRYPTO_EX_free *free_func);
// Stops an index's callbacks for the objects made and freed after it.
// The index is not given again. Returns 1, and 0 with an error queued
// for an index that is not registered.
int CRYPTO_free_ex_index(int class_index, int idx);

// Starts ad, an object's pointers, all NULL, and runs the new_func of
// each index of the class with obj. Returns 1, and 0 with an error
// queued for a class out of range or a NULL ad. It allocates nothing.
int CRYPTO_new_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad);
// Runs the free_func of each index of the class with obj and the
// index's pointer, then frees what CRYPTO_set_ex_data allocated.
void CRYPTO_free_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad);
// Stores val at idx, 0 to 31, and returns 1. The first pointer an object
// holds allocates its buffer. Returns 0 with an error queued for another
// idx and when the allocation fails.
int CRYPTO_set_ex_data(CRYPTO_EX_DATA *ad, int idx, void *val);
// The pointer at idx, or NULL for one never set or another idx.
void *CRYPTO_get_ex_data(const CRYPTO_EX_DATA *ad, int idx);

#define OPENSSL_INIT_NO_LOAD_CRYPTO_STRINGS 0x00000001L
#define OPENSSL_INIT_LOAD_CRYPTO_STRINGS 0x00000002L
#define OPENSSL_INIT_ADD_ALL_CIPHERS 0x00000004L
#define OPENSSL_INIT_ADD_ALL_DIGESTS 0x00000008L
#define OPENSSL_INIT_LOAD_CONFIG 0x00000040L
#define OPENSSL_INIT_NO_LOAD_CONFIG 0x00000080L
#define OPENSSL_INIT_NO_ATEXIT 0x00080000L

// The layer needs no start and no end: it holds no table to build and
// reads no configuration file. Each call returns 1 for every opts value
// and reads no settings. OPENSSL_cleanup does nothing.
int OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings);
void OPENSSL_cleanup(void);

#define OPENSSL_VERSION 0
#define OPENSSL_CFLAGS 1
#define OPENSSL_BUILT_ON 2
#define OPENSSL_PLATFORM 3
#define OPENSSL_DIR 4
#define OPENSSL_VERSION_STRING 6
#define OPENSSL_FULL_VERSION_STRING 7
#define OPENSSL_CPU_INFO 9

// The texts and numbers of opensslv.h, for a program that asks the
// library and not its headers. A type this layer has no text for
// answers "not available".
const char *OpenSSL_version(int type);
unsigned long OpenSSL_version_num(void);
unsigned int OPENSSL_version_major(void);
unsigned int OPENSSL_version_minor(void);
unsigned int OPENSSL_version_patch(void);

#define SSLeay OpenSSL_version_num
#define SSLeay_version OpenSSL_version

#ifdef __cplusplus
}
#endif
#endif
