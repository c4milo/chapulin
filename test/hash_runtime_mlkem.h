// bin/hash_runtime_test's row for ML-KEM-768, which a TRUST=webpki object holds for the hybrid
// (docs/decisions.md 339). test/hash_runtime_test.c alone includes this file, after it defines
// output and the row type. In any other build check_mlkem checks nothing.
//
// The row derives a key pair, encapsulates to it and decapsulates the ciphertext, each under the
// row's value. It writes the two secrets and the first bytes of the ciphertext into output. Each
// SHA-3 and SHAKE call of the three takes the value: G, H, J, the PRF of the noise and the XOF of
// the matrix. So check_mlkem requires each call on the path that names_sha3 names.
//
// On arm64 a value with the SHA-3 bit samples six entries of the matrix on the two-way Keccak, so
// the row makes fewer SHAKE calls than under CH_CPU_PROBED alone. So check_mlkem does not compare
// the counts with that run's, as check_row does. It requires calls on the path names_sha3 names,
// none on the other path, and none on SHA-256 or SHA-512. The binary links
// test/keccak_neon_count.c in keccak_neon.c's place, so those pairs run on the plain form, and no
// SHA-3 instruction runs.
//
// On x86-64 the binary links no mlkem_avx2.c, whose code runs AVX2 instructions. The three
// entries below stand in for its calls. Each runs mlkem.c's own entry with CH_CPU_AVX2 cleared,
// so a value with the bit counts the calls of mlkem.c's text. mlkem_avx2.c compiles the same
// text once more, and bin/mlkem_hw_equiv_test counts that copy's calls on a CPU with AVX2.
// test/mlkem_stand_in.h stops a second entry of a stand-in.
#ifndef CH_TEST_HASH_RUNTIME_MLKEM_H
#define CH_TEST_HASH_RUNTIME_MLKEM_H

#ifdef CH_TRUST_WEBPKI
#include <stdio.h>
#include <string.h>

#include "cpu_cfg.h"
#include "mlkem.h"
#include "widemul.h"

_Static_assert(2 * MLKEM_SS_LEN + 64 + 1 <= OUTPUT,
               "output holds the two secrets, 64 bytes of ct and the verdict");

#ifdef __x86_64__
#include "mlkem_stand_in.h"

void mlkem_keygen_dk_rank_avx2(uint32_t cpu, unsigned rank, uint8_t *dk, const uint8_t d[32],
                               const uint8_t z[32]) {
    mlkem_stand_in_enter();
    mlkem_keygen_dk_rank(cpu & ~(uint32_t)CH_CPU_AVX2, rank, dk, d, z);
    mlkem_stand_in_leave();
}

int mlkem_encaps_derand_rank_avx2(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t *ct,
                                  uint8_t ss[MLKEM_SS_LEN], const uint8_t *ek,
                                  const uint8_t m[32]) {
    mlkem_stand_in_enter();
    int rc = mlkem_encaps_derand_rank(cpu & ~(uint32_t)CH_CPU_AVX2, widemul, rank, ct, ss, ek, m);
    mlkem_stand_in_leave();
    return rc;
}

void mlkem_decaps_rank_avx2(uint32_t cpu, uint8_t widemul, unsigned rank, uint8_t ss[MLKEM_SS_LEN],
                            const uint8_t *ct, const uint8_t *dk) {
    mlkem_stand_in_enter();
    mlkem_decaps_rank(cpu & ~(uint32_t)CH_CPU_AVX2, widemul, rank, ss, ct, dk);
    mlkem_stand_in_leave();
}
#endif

static void row_mlkem(uint32_t cpu) {
    static uint8_t ek[MLKEM_EK_LEN];
    static uint8_t dk[MLKEM_DK_LEN];
    static uint8_t ct[MLKEM_CT_LEN];
    uint8_t widemul = widemul_of_cpu(cpu);
    mlkem_keygen_derand(cpu, ek, dk, input, input + 32);
    int refused = mlkem_encaps_derand(cpu, widemul, ct, output, ek, input + 64);
    mlkem_decaps(cpu, widemul, output + MLKEM_SS_LEN, ct, dk);
    size_t ct_at = 2 * (size_t)MLKEM_SS_LEN;
    memcpy(output + ct_at, ct, 64);
    output[ct_at + 64] = (uint8_t)refused;
}

// Whether a hash made at least one call of each kind.
static int each_kind_called(const hash_calls *a) {
    return a->updates != 0 && a->finals != 0 && a->whole_messages != 0;
}

// The row under cpu, against the same row under CH_CPU_PROBED alone.
static void check_mlkem(uint32_t cpu) {
    uint8_t want[OUTPUT];
    memset(output, 0, sizeof output);
    row_mlkem(CH_CPU_PROBED);
    memcpy(want, output, sizeof want);
    memset(output, 0, sizeof output);
    reset_calls();
    row_mlkem(cpu);
    int on_hw = names_sha3(cpu);
    int sha3_ok = each_kind_called(on_hw ? &sha3_hw_calls : &sha3_portable_calls) &&
                  no_calls(on_hw ? &sha3_portable_calls : &sha3_hw_calls);
    int sha2_ok = no_calls(&sha256_portable_calls) && no_calls(&sha256_hw_calls) &&
                  no_calls(&sha512_c_calls) && no_calls(&sha512_hw_calls);
    int bytes_ok = memcmp(output, want, sizeof want) == 0;
    CHECK(sha3_ok);
    CHECK(sha2_ok);
    CHECK(bytes_ok);
    if (!sha3_ok) {
        (void)fprintf(stderr,
                      "hash runtime: ML-KEM-768 under ch_cfg.cpu 0x%x: SHA-3 made %lu, %lu and %lu "
                      "calls on sha3.c and %lu, %lu and %lu on sha3_hw.c\n",
                      (unsigned)cpu, sha3_portable_calls.updates, sha3_portable_calls.finals,
                      sha3_portable_calls.whole_messages, sha3_hw_calls.updates,
                      sha3_hw_calls.finals, sha3_hw_calls.whole_messages);
    }
}
#else
static void check_mlkem(uint32_t cpu) {
    (void)cpu;
}
#endif

#endif
