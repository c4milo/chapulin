// Proves: in a host object, each SHA-256 call of an RSA-PSS encoding runs
// on the path that the signer's cpu value names (docs/decisions.md 334).
// rsa_pss_encode runs each update and each final of H and of MGF1 on
// sha256_hw.c's code where cpu holds CH_CPU_CONSTANT_TIME_SHA256, and on
// sha256.c's where it does not, for any cpu value. The encoder is also
// memory safe and free of UB in a host object, at the largest encoded
// message it writes, as proof/rsa_pss_encode_harness.c proves it in a
// device object.
//
// rsa_pss_sign and rsa_sign64.c's entry each call this encoder with their
// own cpu argument. No formula here holds an entry: the private operation
// between its key test and its return never leaves symbolic execution
// (proof/rsa_sign_harness.c). bin/hash_runtime_test counts the hash calls
// of each entry on each path.
//
// SHA-256 is proof/sha256_path_stubs.h's, on both paths. The salt is any
// bytes but the all-zero draw, for proof/rsa_pss_encode_harness.c's
// reason.
#ifndef CH_CPU_RUNTIME
#error "the rsa_pss_encode_host proof compiles a host object's arm: -DCH_CPU_RUNTIME"
#endif
#include "harness.h"

#include <stdint.h>

#include "sha256_path_stubs.h"

#include "rsa_pss_encode.c"

int main(void) {
    uint8_t msg_hash[32];
    uint8_t salt[SLEN];
    uint8_t em[CH_RSA_MODULUS_MAX];
    fill_nondet(msg_hash, sizeof msg_hash);
    fill_nondet(salt, sizeof salt);
    uint8_t any = 0;
    for (size_t i = 0; i < sizeof salt; i++) {
        any |= salt[i];
    }
    __CPROVER_assume(any != 0);
    fill_nondet(em, sizeof em);
    uint32_t cpu = nondet_u32();
    rsa_pss_encode(cpu, msg_hash, salt, em, CH_RSA_MODULUS_MAX);
    __CPROVER_assert(hash_path == sha256_on_instructions(cpu),
                     "each hash call of the encoding runs on the path the cpu value names");
    return 0;
}
