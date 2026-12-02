// A program's own pointers in an object (openssl/crypto.h): the indexes
// a program registers for a class, and the pointers an object holds at
// them. Contracts in openssl/crypto.h, ssl.h, ssl_ctx.h and x509_vfy.h.
//
// The registry is the process's, as OpenSSL's is: one table for each
// class, which any thread may add to. A thread takes a slot with one
// atomic add and marks it live once its callbacks are written, so no lock
// is held and no loop waits. A call that runs the callbacks of a class
// reads the live slots alone: a slot that another thread still writes
// counts as one registered after the call.
//
// An object holds its pointers in an array that the first
// CRYPTO_set_ex_data allocates, so an object of which a program sets no
// pointer allocates nothing for them.
#include <stdatomic.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>

#include "error_queue.h"

// The most indexes of one class: index 0, a program's own pointer as
// SSL_set_app_data sets it, and 31 that programs register. A program
// registers a few, once, when it starts.
#define EX_INDEXES_MAX 32

// The states of a slot of the registry.
#define EX_SLOT_UNWRITTEN 0
#define EX_SLOT_LIVE 1
#define EX_SLOT_FREED 2

// What a program registered for one index.
typedef struct {
    long argl;
    void *argp;
    CRYPTO_EX_new *new_func;
    CRYPTO_EX_free *free_func;
} ex_callbacks;

typedef struct {
    atomic_int state;
    ex_callbacks callbacks;
} ex_slot;

// Slot i of a class is index i + 1: index 0 is never registered.
static ex_slot registry[CRYPTO_EX_INDEX__COUNT][EX_INDEXES_MAX - 1];
static atomic_int slots_taken[CRYPTO_EX_INDEX__COUNT];

// The pointers of one object, which CRYPTO_EX_DATA.sk names.
struct stack_st_void {
    void *values[EX_INDEXES_MAX];
};

static int class_valid(int class_index) {
    return class_index >= 0 && class_index < CRYPTO_EX_INDEX__COUNT;
}

// Whether the layer runs a class's callbacks for each object of it: the
// classes whose objects hold a program's pointers, and the class of a
// program's own objects.
static int class_registers(int class_index) {
    return class_index == CRYPTO_EX_INDEX_SSL || class_index == CRYPTO_EX_INDEX_SSL_CTX ||
           class_index == CRYPTO_EX_INDEX_X509_STORE ||
           class_index == CRYPTO_EX_INDEX_X509_STORE_CTX || class_index == CRYPTO_EX_INDEX_APP;
}

int CRYPTO_get_ex_new_index(int class_index, long argl, void *argp, CRYPTO_EX_new *new_func,
                            CRYPTO_EX_dup *dup_func, CRYPTO_EX_free *free_func) {
    if (!class_valid(class_index)) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_PASSED_INVALID_ARGUMENT, "no such class");
        return -1;
    }
    // The layer has no call that copies an object, so it never calls
    // dup_func.
    (void)dup_func;
    if (!class_registers(class_index)) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_UNSUPPORTED,
                 "the layer keeps a program's pointers in SSL, SSL_CTX, X509_STORE and "
                 "X509_STORE_CTX objects and in a program's own");
        return -1;
    }
    int slot = atomic_fetch_add(&slots_taken[class_index], 1);
    if (slot < 0 || slot >= EX_INDEXES_MAX - 1) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_UNSUPPORTED, "a class holds 31 registered indexes");
        return -1;
    }
    ex_slot *entry = &registry[class_index][slot];
    entry->callbacks = (ex_callbacks){argl, argp, new_func, free_func};
    atomic_store_explicit(&entry->state, EX_SLOT_LIVE, memory_order_release);
    return slot + 1;
}

int CRYPTO_free_ex_index(int class_index, int idx) {
    if (!class_valid(class_index) || idx < 1 || idx >= EX_INDEXES_MAX) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_PASSED_INVALID_ARGUMENT, NULL);
        return 0;
    }
    int expected = EX_SLOT_LIVE;
    if (!atomic_compare_exchange_strong(&registry[class_index][idx - 1].state, &expected,
                                        EX_SLOT_FREED)) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_PASSED_INVALID_ARGUMENT, "the index is not registered");
        return 0;
    }
    return 1;
}

// The live slots of a class, copied, so a callback may register an index
// of its own while the caller walks the copy. Returns how many it copied.
static size_t live_slots(int class_index, ex_callbacks copy[EX_INDEXES_MAX - 1],
                         int index[EX_INDEXES_MAX - 1]) {
    int taken = atomic_load(&slots_taken[class_index]);
    size_t count = 0;
    for (int slot = 0; slot < taken && slot < EX_INDEXES_MAX - 1; slot++) {
        const ex_slot *entry = &registry[class_index][slot];
        if (atomic_load_explicit(&entry->state, memory_order_acquire) != EX_SLOT_LIVE) {
            continue;
        }
        copy[count] = entry->callbacks;
        index[count] = slot + 1;
        count++;
    }
    return count;
}

int CRYPTO_new_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad) {
    if (!class_valid(class_index) || ad == NULL) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_PASSED_INVALID_ARGUMENT, NULL);
        return 0;
    }
    ad->ctx = NULL;
    ad->sk = NULL;
    ex_callbacks copy[EX_INDEXES_MAX - 1];
    int index[EX_INDEXES_MAX - 1];
    size_t count = live_slots(class_index, copy, index);
    for (size_t i = 0; i < count; i++) {
        if (copy[i].new_func != NULL) {
            copy[i].new_func(obj, NULL, ad, index[i], copy[i].argl, copy[i].argp);
        }
    }
    return 1;
}

void CRYPTO_free_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad) {
    if (!class_valid(class_index) || ad == NULL) {
        return;
    }
    ex_callbacks copy[EX_INDEXES_MAX - 1];
    int index[EX_INDEXES_MAX - 1];
    size_t count = live_slots(class_index, copy, index);
    for (size_t i = 0; i < count; i++) {
        if (copy[i].free_func != NULL) {
            copy[i].free_func(obj, CRYPTO_get_ex_data(ad, index[i]), ad, index[i], copy[i].argl,
                              copy[i].argp);
        }
    }
    OPENSSL_free(ad->sk);
    ad->sk = NULL;
}

int CRYPTO_set_ex_data(CRYPTO_EX_DATA *ad, int idx, void *val) {
    if (ad == NULL || idx < 0 || idx >= EX_INDEXES_MAX) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_PASSED_INVALID_ARGUMENT, "an index is 0 to 31");
        return 0;
    }
    if (ad->sk == NULL) {
        ad->sk = OPENSSL_zalloc(sizeof *ad->sk);
        if (ad->sk == NULL) {
            ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE, NULL);
            return 0;
        }
    }
    ad->sk->values[idx] = val;
    return 1;
}

void *CRYPTO_get_ex_data(const CRYPTO_EX_DATA *ad, int idx) {
    if (ad == NULL || ad->sk == NULL || idx < 0 || idx >= EX_INDEXES_MAX) {
        return NULL;
    }
    return ad->sk->values[idx];
}
