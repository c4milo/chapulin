// The stack calls that the sk_ macros of a typed stack expand to
// (openssl/safestack.h). A stack is a list of pointers, in the order
// they were pushed. A program reads one with the sk_ macros of its
// type, and names no call here itself.
//
// The layer has the calls that read, fill and free a stack. It has none
// that sorts, searches, copies or removes one item.
#ifndef OPENSSL_STACK_H
#define OPENSSL_STACK_H

#include <openssl/macros.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct stack_st OPENSSL_STACK;

typedef int (*OPENSSL_sk_compfunc)(const void *, const void *);
typedef void (*OPENSSL_sk_freefunc)(void *);
#if CH_OPENSSL_API >= 4
typedef void (*OPENSSL_sk_freefunc_thunk)(OPENSSL_sk_freefunc, void *);
#endif
typedef void *(*OPENSSL_sk_copyfunc)(const void *);
#if CH_OPENSSL_API >= 4
typedef void *(*OPENSSL_sk_copyfunc_thunk)(OPENSSL_sk_copyfunc, const void *);
#endif

// How many items the stack holds, or -1 for NULL, and the item at an
// index, or NULL for an index the stack does not have.
int OPENSSL_sk_num(const OPENSSL_STACK *st);
void *OPENSSL_sk_value(const OPENSSL_STACK *st, int i);

// A stack of no item, or NULL with an error queued when the allocation
// fails.
OPENSSL_STACK *OPENSSL_sk_new_null(void);

#if CH_OPENSSL_API >= 4
// Gives st the call that frees one item through its type's own free
// call, which the sk_ macros of line 4 pass, and returns st. Line 3 has
// no such call, as OpenSSL 3.5 has none (docs/decisions.md 303).
OPENSSL_STACK *OPENSSL_sk_set_thunks(OPENSSL_STACK *st, OPENSSL_sk_freefunc_thunk f_thunk);

// The sk_ macros of line 4 also pass the calls that compare and copy two
// items through their type's own calls (docs/decisions.md 301). Each
// call returns st and keeps nothing: the layer has no call that sorts,
// searches or copies a stack, so no call reads them.
// clang-format off
OPENSSL_STACK *OPENSSL_sk_set_cmp_thunks(OPENSSL_STACK *st, int (*c_thunk)(int (*)(const void *, const void *), const void *, const void *));
// clang-format on
OPENSSL_STACK *OPENSSL_sk_set_copy_thunks(OPENSSL_STACK *st, OPENSSL_sk_copyfunc_thunk cp_thunk);
#endif

// Puts data behind the last item. Returns how many items the stack then
// holds, or 0 with an error queued: for NULL, and when an allocation
// fails.
int OPENSSL_sk_push(OPENSSL_STACK *st, const void *data);

// Takes the last item off the stack and returns it. Returns NULL for
// NULL and for a stack of no item, and queues no error.
void *OPENSSL_sk_pop(OPENSSL_STACK *st);

// OPENSSL_sk_free frees the stack and none of its items.
// OPENSSL_sk_pop_free frees each item with func first. Each takes NULL.
void OPENSSL_sk_free(OPENSSL_STACK *st);
void OPENSSL_sk_pop_free(OPENSSL_STACK *st, OPENSSL_sk_freefunc func);

#ifdef __cplusplus
}
#endif
#endif
