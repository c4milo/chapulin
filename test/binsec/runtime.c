// The calls a freestanding compile of test/binsec's drivers makes, as
// byte loops, and the halt address of each run (docs/decisions.md 350).
// A binary that BINSEC reads links no libc, so these stand in for it.
// None of them takes a secret length or a secret address, so a loop's
// count leaks nothing a run declares secret.
#include <stddef.h>

#include "driver.h"

void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int value, size_t n);
int memcmp(const void *a, const void *b, size_t n);

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *out = dst;
    const unsigned char *in = src;
    for (size_t i = 0; i < n; i++) {
        out[i] = in[i];
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *out = dst;
    const unsigned char *in = src;
    if (out < in) {
        for (size_t i = 0; i < n; i++) {
            out[i] = in[i];
        }
    } else {
        for (size_t i = n; i > 0; i--) {
            out[i - 1] = in[i - 1];
        }
    }
    return dst;
}

void *memset(void *dst, int value, size_t n) {
    unsigned char *out = dst;
    for (size_t i = 0; i < n; i++) {
        out[i] = (unsigned char)value;
    }
    return dst;
}

// It returns at the first byte that differs, so its time shows where the
// two inputs differ. The library compares secrets with ct_memeq alone, and
// test/binsec/leak_main.c's control calls this to leak on purpose.
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a;
    const unsigned char *y = b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) {
            return x[i] - y[i];
        }
    }
    return 0;
}

#ifdef __ARM_EABI__
// The Arm EABI's runtime calls, which clang writes for a block copy or
// clear on thumbv7m. The EABI's memset takes (dest, n, c), not libc's
// order.
void __aeabi_memcpy(void *dst, const void *src, size_t n);
void __aeabi_memcpy4(void *dst, const void *src, size_t n);
void __aeabi_memcpy8(void *dst, const void *src, size_t n);
void __aeabi_memmove(void *dst, const void *src, size_t n);
void __aeabi_memmove4(void *dst, const void *src, size_t n);
void __aeabi_memmove8(void *dst, const void *src, size_t n);
void __aeabi_memset(void *dst, size_t n, int value);
void __aeabi_memset4(void *dst, size_t n, int value);
void __aeabi_memset8(void *dst, size_t n, int value);
void __aeabi_memclr(void *dst, size_t n);
void __aeabi_memclr4(void *dst, size_t n);
void __aeabi_memclr8(void *dst, size_t n);

void __aeabi_memcpy(void *dst, const void *src, size_t n) {
    (void)memcpy(dst, src, n);
}
void __aeabi_memcpy4(void *dst, const void *src, size_t n) {
    (void)memcpy(dst, src, n);
}
void __aeabi_memcpy8(void *dst, const void *src, size_t n) {
    (void)memcpy(dst, src, n);
}
void __aeabi_memmove(void *dst, const void *src, size_t n) {
    (void)memmove(dst, src, n);
}
void __aeabi_memmove4(void *dst, const void *src, size_t n) {
    (void)memmove(dst, src, n);
}
void __aeabi_memmove8(void *dst, const void *src, size_t n) {
    (void)memmove(dst, src, n);
}
void __aeabi_memset(void *dst, size_t n, int value) {
    (void)memset(dst, value, n);
}
void __aeabi_memset4(void *dst, size_t n, int value) {
    (void)memset(dst, value, n);
}
void __aeabi_memset8(void *dst, size_t n, int value) {
    (void)memset(dst, value, n);
}
void __aeabi_memclr(void *dst, size_t n) {
    (void)memset(dst, 0, n);
}
void __aeabi_memclr4(void *dst, size_t n) {
    (void)memset(dst, 0, n);
}
void __aeabi_memclr8(void *dst, size_t n) {
    (void)memset(dst, 0, n);
}
#endif

__attribute__((noinline)) void done(void) {
    for (;;) {
        __asm__ volatile("");
    }
}
