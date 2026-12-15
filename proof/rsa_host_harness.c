// Proves: in a host object, each SHA-256 call of an RSA-PSS decode runs on
// the path that its caller's cpu value names (docs/decisions.md 334).
//
// - rsa_pss_verify_cpu runs each update and each final of MGF1 and of H' on
//   sha256_hw.c's code where cpu holds CH_CPU_CONSTANT_TIME_SHA256, and on
//   sha256.c's where it does not, for any cpu value.
// - rsa_pss_verify, which takes no value, runs each on sha256.c's code.
// - A call that answers 1 ran the decode's hashes.
//
// The two calls are also memory safe and free of UB in a host object, over
// any modulus bytes below the top one, any signature, any message hash and
// any claimed signature length. The top modulus byte is 0x80, the first of
// the three alignments of proof/rsa_harness.c. That file states why a call
// pins the byte, and it proves the other two alignments and the two
// lemmas. No path of a hash call reads the alignment.
//
// Stubs. SHA-256 is proof/sha256_path_stubs.h's, on both paths. rsa_vp1
// and rsa_vp1_cpu hold the contract rsa.h states and answer any em, as
// proof/rsa_harness.c's rsa_vp1 does.
#ifndef CH_CPU_RUNTIME
#error "the rsa_host proof compiles a host object's arm: -DCH_CPU_RUNTIME"
#endif
#include "harness.h"

#include "ct.h"
#include "sha256_path_stubs.h"

#include "rsa.c"

static void public_operation(const uint8_t *n, size_t n_len, const uint8_t *sig, uint8_t *em) {
    __CPROVER_assert(__CPROVER_r_ok(n, n_len), "vp1: n readable");
    __CPROVER_assert((n[n_len - 1] & 1) == 1, "vp1: n odd");
    __CPROVER_assert(__CPROVER_r_ok(sig, n_len), "vp1: sig readable");
    __CPROVER_assert(__CPROVER_w_ok(em, n_len), "vp1: em writable");
    fill_nondet(em, n_len);
}

void rsa_vp1(const uint8_t *n, size_t n_len, const uint8_t *sig, uint8_t *em) {
    public_operation(n, n_len, sig, em);
}

void rsa_vp1_cpu(uint32_t cpu, const uint8_t *n, size_t n_len, const uint8_t *sig, uint8_t *em) {
    (void)cpu;
    public_operation(n, n_len, sig, em);
}

int main(void) {
    size_t n_len = CH_RSA_MODULUS_MAX;
    uint8_t n[CH_RSA_MODULUS_MAX];
    uint8_t sig[CH_RSA_MODULUS_MAX];
    uint8_t hash[HLEN];
    fill_nondet(n, n_len);
    fill_nondet(sig, n_len);
    fill_nondet(hash, HLEN);
    n[0] = 0x80; // top bit set: emLen == n_len, off == 0, zero_bits == 1

    if (nondet_u8() & 1) {
        uint32_t cpu = nondet_u32();
        int valid = rsa_pss_verify_cpu(cpu, n, n_len, hash, sig, nondet_size_t());
        __CPROVER_assert(hash_path == HASH_PATH_NONE || hash_path == sha256_on_instructions(cpu),
                         "each hash call of the decode runs on the path the cpu value names");
        __CPROVER_assert(valid != 1 || hash_path != HASH_PATH_NONE,
                         "a valid signature ran the decode's hashes");
    } else {
        int valid = rsa_pss_verify(n, n_len, hash, sig, nondet_size_t());
        __CPROVER_assert(hash_path == HASH_PATH_NONE || hash_path == 0,
                         "with no value, each hash call of the decode runs on sha256.c");
        __CPROVER_assert(valid != 1 || hash_path != HASH_PATH_NONE,
                         "a valid signature ran the decode's hashes");
    }
    return 0;
}
