// The declarations of SUPERCOP's crypto_kem.h, which do-part writes for
// each implementation. `bench/supercop.sh --build` compiles chapulin's
// adapter over this file and runs no SUPERCOP code.
#include "api.h"

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_enc(unsigned char *c, unsigned char *k, const unsigned char *pk);
int crypto_kem_dec(unsigned char *k, const unsigned char *c, const unsigned char *sk);
