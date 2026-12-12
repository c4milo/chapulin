// A main that names each call of chapulin's crypto_kem adapter, so the
// link of `bench/supercop.sh --build` resolves each one. No run calls
// them: the build runs nothing it links.
#include "crypto_kem.h"

int main(int argc, char **argv) {
    unsigned char *p = (unsigned char *)argv[0];
    if (argc < 10) {
        return 0;
    }
    return crypto_kem_keypair(p, p) + crypto_kem_enc(p, p, p) + crypto_kem_dec(p, p, p);
}
