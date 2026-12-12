// A main that names each call of chapulin's crypto_sign adapter, so the
// link of `bench/supercop.sh --build` resolves each one. No run calls
// them: the build runs nothing it links.
#include "crypto_sign.h"

int main(int argc, char **argv) {
    unsigned char *p = (unsigned char *)argv[0];
    unsigned long long n = 0;
    if (argc < 10) {
        return 0;
    }
    return crypto_sign_keypair(p, p) + crypto_sign(p, &n, p, 0, p) +
           crypto_sign_open(p, &n, p, n, p);
}
