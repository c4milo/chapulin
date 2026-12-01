// Random bytes for a program. The layer draws them from the operating
// system, the source its own sessions draw from (docs/openssl.md, "Random
// bytes").
#ifndef OPENSSL_RAND_H
#define OPENSSL_RAND_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// Writes num random bytes to buf. Returns 1, or 0 for a negative num.
// The program stops if the operating system gives no bytes: a caller
// that went on would use a key anyone can guess.
int RAND_bytes(unsigned char *buf, int num);
int RAND_priv_bytes(unsigned char *buf, int num);
// 1: the source is the operating system's, and needs no seed.
int RAND_status(void);
int RAND_poll(void);

#ifdef __cplusplus
}
#endif
#endif
