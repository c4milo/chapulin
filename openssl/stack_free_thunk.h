// The call that frees one item of a stack through its type's own free
// call. The layer's reads give each stack they make one, at both lines.
// Line 4 also exports the setter as OPENSSL_sk_set_thunks, and line 3
// has no such call, as OpenSSL 3.5 has none (docs/decisions.md 303).
#ifndef CHAPULIN_OPENSSL_STACK_FREE_THUNK_H
#define CHAPULIN_OPENSSL_STACK_FREE_THUNK_H

#include <openssl/stack.h>

typedef void (*stack_free_thunk)(OPENSSL_sk_freefunc, void *);

// Gives st the call that OPENSSL_sk_pop_free makes for each item, and
// returns st. Returns NULL for NULL.
OPENSSL_STACK *stack_set_free_thunk(OPENSSL_STACK *st, stack_free_thunk free_thunk);

#endif
