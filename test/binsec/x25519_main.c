// X25519's ladder under BINSEC's checkct (docs/decisions.md 350). The run
// declares the scalar secret and fixes the point at the base point, 9.
#include <stdint.h>

#include "driver.h"
#include "x25519.h"

uint8_t scalar[X25519_LEN];
uint8_t point[X25519_LEN] = {9};
uint8_t out[X25519_LEN];
volatile int result;

void _start(void);

void _start(void) {
    result = x25519(out, scalar, point);
    done();
}
