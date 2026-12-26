// The stack calls. Contract in openssl/stack.h.
#include <limits.h>
#include <stddef.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/stack.h>

#include "error_queue.h"
#include "stack_free_thunk.h"
#include "stack_trim.h"

// The items a new stack has space for, which doubles when it is full.
#define STACK_CAPACITY_INITIAL 4

struct stack_st {
    int count;
    int capacity;
    const void **items;
    stack_free_thunk free_thunk;
};

int OPENSSL_sk_num(const OPENSSL_STACK *st) {
    return st != NULL ? st->count : -1;
}

void *OPENSSL_sk_value(const OPENSSL_STACK *st, int i) {
    if (st == NULL || i < 0 || i >= st->count) {
        return NULL;
    }
    // An item is the program's pointer, which the stack holds as const
    // and gives back as the program pushed it, as OpenSSL does.
    return (void *)st->items[i];
}

OPENSSL_STACK *OPENSSL_sk_new_null(void) {
    OPENSSL_STACK *st = OPENSSL_zalloc(sizeof *st);
    if (st == NULL) {
        ERRQ_PUT(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE, NULL);
    }
    return st;
}

OPENSSL_STACK *stack_set_free_thunk(OPENSSL_STACK *st, stack_free_thunk free_thunk) {
    if (st != NULL) {
        st->free_thunk = free_thunk;
    }
    return st;
}

#if CH_OPENSSL_API >= 4
OPENSSL_STACK *OPENSSL_sk_set_thunks(OPENSSL_STACK *st, OPENSSL_sk_freefunc_thunk f_thunk) {
    return stack_set_free_thunk(st, f_thunk);
}

OPENSSL_STACK *OPENSSL_sk_set_cmp_thunks(OPENSSL_STACK *st,
                                         int (*c_thunk)(int (*)(const void *, const void *),
                                                        const void *, const void *)) {
    (void)c_thunk;
    return st;
}

OPENSSL_STACK *OPENSSL_sk_set_copy_thunks(OPENSSL_STACK *st, OPENSSL_sk_copyfunc_thunk cp_thunk) {
    (void)cp_thunk;
    return st;
}
#endif

// Makes space for one more item. Returns 0 when the stack holds INT_MAX
// items or the allocation fails.
static int grow(OPENSSL_STACK *st) {
    if (st->count < st->capacity) {
        return 1;
    }
    if (st->capacity > INT_MAX / 2) {
        return 0;
    }
    int capacity = st->capacity == 0 ? STACK_CAPACITY_INITIAL : st->capacity * 2;
    const void **items =
        (const void **)OPENSSL_realloc((void *)st->items, (size_t)capacity * sizeof st->items[0]);
    if (items == NULL) {
        return 0;
    }
    st->items = items;
    st->capacity = capacity;
    return 1;
}

int OPENSSL_sk_push(OPENSSL_STACK *st, const void *data) {
    if (st == NULL || !grow(st)) {
        ERRQ_PUT(ERR_LIB_CRYPTO, st == NULL ? ERR_R_PASSED_NULL_PARAMETER : ERR_R_MALLOC_FAILURE,
                 NULL);
        return 0;
    }
    st->items[st->count] = data;
    st->count++;
    return st->count;
}

void *OPENSSL_sk_pop(OPENSSL_STACK *st) {
    if (st == NULL || st->count == 0) {
        return NULL;
    }
    st->count--;
    return (void *)st->items[st->count];
}

void OPENSSL_sk_free(OPENSSL_STACK *st) {
    if (st == NULL) {
        return;
    }
    OPENSSL_free((void *)st->items);
    OPENSSL_free(st);
}

void OPENSSL_sk_pop_free(OPENSSL_STACK *st, OPENSSL_sk_freefunc func) {
    if (st == NULL) {
        return;
    }
    for (int i = 0; i < st->count; i++) {
        void *item = (void *)st->items[i];
        if (item == NULL) {
            continue;
        }
        // A stack with a thunk frees through its type's own call. One
        // without calls func as the sk_ macro of line 3 cast it, as
        // OpenSSL 3.5 does.
        if (st->free_thunk != NULL) {
            st->free_thunk(func, item);
        } else {
            func(item);
        }
    }
    OPENSSL_sk_free(st);
}

void stack_trim(OPENSSL_STACK *st, int count) {
    if (count >= 0 && count <= st->count) {
        st->count = count;
    }
}
