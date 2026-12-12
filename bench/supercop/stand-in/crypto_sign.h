// The declarations of SUPERCOP's crypto_sign.h, which do-part writes for
// each implementation. `bench/supercop.sh --build` compiles chapulin's
// adapter over this file and runs no SUPERCOP code.
#include "api.h"

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m,
                unsigned long long mlen, const unsigned char *sk);
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm,
                     unsigned long long smlen, const unsigned char *pk);
