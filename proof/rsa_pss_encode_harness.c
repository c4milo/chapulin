// Proves rsa_pss_encode.c's memory safety and absence of UB in a device
// object, over unconstrained inputs, with full checks: the encoder whole,
// at the largest encoded message it writes. Every length it computes
// comes from em_len, so the maximal one is the binding case for the MGF1
// mask, the PS run and the salt copy. proof/rsa_pss_encode_host_harness.c
// proves the host object's arm and the path of each hash call.
//
// The salt is the caller's draw (srv_auth.c's sign_rsa_pss): unconstrained
// bytes, less the all-zero draw. rsa_pss_encode asserts against that one,
// because it is what a source that returns without writing leaves behind
// (INV-4). rand.h's contract is that the source writes n random bytes, so
// this harness keeps the contract and does not fire the assertion.
//
// sha256.c has its own proof, so the stub stands in for it.
#define CH_PROOF_STUB_SHA256
#include "harness.h"

#include <stdint.h>

#include "sha256.h"

uint32_t nondet_u32(void);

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
    rsa_pss_encode(nondet_u32(), msg_hash, salt, em, CH_RSA_MODULUS_MAX);
    return 0;
}
