// Writes the public inputs of test/binsec/mlkem_decaps_main.c to standard
// output as a C header (docs/decisions.md 350): the encapsulation key with
// its hash, a ciphertext of that key, and the same ciphertext with one bit
// changed, which the implicit rejection refuses. The key's secret parts,
// s and z, are the run's secrets, so the header holds no value of them.
// test/ct-binsec.sh builds it for the host and runs it once.
#include <stdint.h>
#include <stdio.h>

#include "mlkem.h"
#include "widemul_answer.h"

// The byte and the bit of the ciphertext that the refused copy changes.
#define REFUSED_BYTE 17
#define REFUSED_BIT 0x04U

static void print_array(const char *name, const uint8_t *bytes, size_t n) {
    printf("static const uint8_t %s[%zu] = {", name, n);
    for (size_t i = 0; i < n; i++) {
        printf("%s%u", i == 0 ? "" : ",", bytes[i]);
    }
    printf("};\n");
}

int main(void) {
    uint8_t d[32];
    uint8_t z[32];
    uint8_t m[32];
    for (unsigned i = 0; i < 32; i++) {
        d[i] = (uint8_t)i;
        z[i] = (uint8_t)(100 + i);
        m[i] = (uint8_t)(200 + i);
    }
    static uint8_t dk[MLKEM_DK_LEN];
    static uint8_t ct[MLKEM_CT_LEN];
    uint8_t ss[MLKEM_SS_LEN];
    mlkem_keygen_dk(0, dk, d, z);
    if (mlkem_encaps_derand(0, WIDEMUL_NOT_STATED, ct, ss, dk + MLKEM_DK_EK_AT, m) != 0) {
        return 1;
    }
    printf("// Written by test/binsec/mlkem_vectors_gen.c. Do not edit.\n");
    printf("#define MLKEM_VECTORS_S_LEN %u\n", (unsigned)MLKEM_DK_EK_AT);
    printf("#define MLKEM_VECTORS_EK_H_LEN %u\n", (unsigned)(MLKEM_EK_LEN + 32));
    print_array("ek_h", dk + MLKEM_DK_EK_AT, MLKEM_EK_LEN + 32);
    print_array("ct_matching", ct, MLKEM_CT_LEN);
    ct[REFUSED_BYTE] ^= REFUSED_BIT;
    print_array("ct_refused", ct, MLKEM_CT_LEN);
    return 0;
}
