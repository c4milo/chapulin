// The control of each target (docs/decisions.md 350): memcmp returns at
// the first byte that differs, so its branch reads the secret. A run that
// finds this binary secure has a fault of its setup, not a verdict.
#include <stddef.h>

#include "driver.h"

int memcmp(const void *a, const void *b, size_t n);

unsigned char secret[16];
unsigned char known[16] = {1, 2, 3};
volatile int result;

void _start(void);

void _start(void) {
    result = memcmp(secret, known, sizeof secret);
    done();
}
