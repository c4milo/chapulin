// A stack's items past a count, dropped. The layer's reads that append to
// a program's stack include this header, and a program sees none of it.
#ifndef CHAPULIN_OPENSSL_STACK_TRIM_H
#define CHAPULIN_OPENSSL_STACK_TRIM_H

#include <openssl/stack.h>

// Drops the items of st past the first count, and frees none of them. A
// read that appended items and then failed calls it after it frees them,
// so the program's stack holds what it held. count is st's count before
// the read: 0 to OPENSSL_sk_num(st).
void stack_trim(OPENSSL_STACK *st, int count);

#endif
