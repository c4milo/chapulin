// Lab only, never merged: loops one PQC operation of chapulin for a
// profiler. argv: op (keygen|sign|verify|kem_keygen|encaps|decaps), cpu
// value, count.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drbg.h"
#include "mldsa.h"
#include "mldsa_signer.h"
#include "mlkem.h"
#include "widemul.h"

void ch_rand_bytes(uint8_t *out, size_t n);
_Noreturn void ch_assert_fail(const char *cond, const char *file, int line);
_Noreturn void ch_assert_fail(const char *cond, const char *file, int line) {
    (void)fprintf(stderr, "assert %s %s:%d\n", cond, file, line);
    abort();
}

static uint8_t sk[MLDSA87_SK_LEN], pk[MLDSA87_PK_LEN], sig[MLDSA87_SIG_LEN];
static uint8_t dk[MLKEM_DK_LEN], ct[MLKEM_CT_LEN], ss[MLKEM_SS_LEN];

int main(int argc, char **argv) {
    if (argc < 4) {
        return 2;
    }
    uint8_t s0[48] = {7};
    ch_drbg_seed(s0, sizeof s0);
    const char *op = argv[1];
    uint32_t cpu = (uint32_t)strtoul(argv[2], NULL, 0);
    long count = strtol(argv[3], NULL, 0);
    uint8_t wm = widemul_of_cpu(cpu);
    uint8_t seed[32] = {1}, rnd[32], msg[32] = {2}, d[32] = {3}, z[32] = {4}, m[32] = {5};
    mldsa87_keygen_cpu(cpu, sk, pk, seed);
    ch_rand_bytes(rnd, sizeof rnd);
    mldsa87_sign_cpu(cpu, sig, sk, sizeof sk, pk, sizeof pk, msg, sizeof msg, NULL, 0, rnd);
    mlkem_keygen_dk_cpu(cpu, dk, d, z);
    const uint8_t *ek = dk + 384 * MLKEM_K;
    mlkem_encaps_derand_cpu(cpu, wm, ct, ss, ek, m);
    unsigned acc = 0;
    for (long i = 0; i < count; i++) {
        if (strcmp(op, "keygen") == 0) {
            seed[0] = (uint8_t)i;
            acc += (unsigned)mldsa87_keygen_cpu(cpu, sk, pk, seed);
        } else if (strcmp(op, "sign") == 0) {
            ch_rand_bytes(rnd, sizeof rnd);
            acc += (unsigned)mldsa87_sign_cpu(cpu, sig, sk, sizeof sk, pk, sizeof pk, msg,
                                              sizeof msg, NULL, 0, rnd);
        } else if (strcmp(op, "verify") == 0) {
            acc += (unsigned)mldsa87_verify_cpu(cpu, pk, sizeof pk, msg, sizeof msg, NULL, 0, sig,
                                                sizeof sig);
        } else if (strcmp(op, "kem_keygen") == 0) {
            d[0] = (uint8_t)i;
            mlkem_keygen_dk_cpu(cpu, dk, d, z);
            acc += dk[0];
        } else if (strcmp(op, "encaps") == 0) {
            m[0] = (uint8_t)i;
            acc += (unsigned)mlkem_encaps_derand_cpu(cpu, wm, ct, ss, ek, m);
        } else {
            mlkem_decaps_cpu(cpu, wm, ss, ct, dk);
            acc += ss[0];
        }
    }
    printf("%u\n", acc);
    return 0;
}
