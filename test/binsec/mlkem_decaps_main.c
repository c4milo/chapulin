// ML-KEM-768 decapsulation under BINSEC's checkct (docs/decisions.md 350).
// The run declares s and z secret: the decapsulation key's vector and its
// implicit-rejection value. The key's public half and the ciphertext are
// fixed. MLKEM_REFUSED picks the ciphertext with one bit changed, which
// the implicit rejection refuses, so a second run reads that path.
// DRIVER_CPU names the session's ch_cfg.cpu value in a host object.
#include <stdint.h>
#include <string.h>

#include "driver.h"
#include "mlkem.h"
#include "mlkem_vectors.h"
#include "widemul_answer.h"

#ifdef CH_CPU_RUNTIME
#define DRIVER_WIDEMUL widemul_of_cpu(DRIVER_CPU)
#else
#define DRIVER_CPU 0
#define DRIVER_WIDEMUL WIDEMUL_BUILD_ANSWER
#endif

#ifdef MLKEM_REFUSED
#define DRIVER_CT ct_refused
#else
#define DRIVER_CT ct_matching
#endif

uint8_t s[MLKEM_VECTORS_S_LEN];
uint8_t z[32];
uint8_t dk[MLKEM_DK_LEN];
uint8_t ss[MLKEM_SS_LEN];

void _start(void);

void _start(void) {
    memcpy(dk, s, sizeof s);
    memcpy(dk + sizeof s, ek_h, sizeof ek_h);
    memcpy(dk + sizeof s + sizeof ek_h, z, sizeof z);
    mlkem_decaps(DRIVER_CPU, DRIVER_WIDEMUL, ss, DRIVER_CT, dk);
    done();
}
