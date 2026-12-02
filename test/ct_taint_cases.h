// The public-key cases of the Valgrind taint lane, which test/ct_taint_keys.c defines.
#ifndef CH_TEST_CT_TAINT_CASES_H
#define CH_TEST_CT_TAINT_CASES_H

#include <stdint.h>

// Runs X25519, P-256 and P-521 ECDH, the P-256 signers, RSA-PSS signing, ML-KEM and ML-DSA-87
// signing under cpu, a ch_cfg.cpu value, and returns the count of cases whose public output was
// wrong.
int ct_taint_public_key_cases(uint32_t cpu);

// secp521r1's two key pairs and their two secrets under the answer widemul
// (test/ct_taint_p521.c, docs/decisions.md 258). Returns 1 when every public output is right.
int ct_taint_p521_case(uint8_t widemul);

#endif
