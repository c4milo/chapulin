// bin/hash_runtime_test's row for ML-KEM-768, which a TRUST=webpki object holds for the hybrid
// (docs/decisions.md 339). test/hash_runtime_test.c alone includes this file, after it defines
// output and the row type. In any other build check_mlkem checks nothing.
//
// The row derives a key pair, encapsulates to it and decapsulates the ciphertext, each under the
// row's value. It writes the two secrets and the first bytes of the ciphertext into output. Each
// SHA-3 and SHAKE call of the three takes the value: G, H, J, the PRF of the noise and the XOF of
// the matrix. So check_mlkem requires each call on the path that names_sha3 names.
//
// On arm64 a value with the SHA-3 bit or the EOR3 bit samples each row of the matrix on the three
// Keccak states of keccak_neon.c, under clang and gcc alike (docs/decisions.md 343), so the row
// makes fewer SHAKE calls than under CH_CPU_PROBED alone. So check_mlkem does not compare the
// counts with that run's, as check_row does. It requires calls on the path names_sha3 names, none
// on the other path, and none on SHA-256 or SHA-512. It also requires one three of streams for each
// row of each of the three matrices, three permutations of the three states or more for each, and
// no pair of streams, under such a value, and no call into keccak_neon.c under any other. Under
// such a value the noise of each of the three calls goes to keccak_neon_shake256 twice, one three
// of nonces at a time, with one permutation a call, on EOR3 and plain NEON under the EOR3 bit
// alone, and on SVE2's XAR and BCAX under the EOR3 bit and CH_CPU_SVE2 where the object holds that
// form (docs/decisions.md 357 and 359). The
// binary links test/keccak_neon_count.c in keccak_neon.c's place, so those permutations run on the
// plain form, and no SHA-3 or SVE2 instruction runs. test/hash_runtime_test.c runs the row under
// the EOR3 bit too, with and without CH_CPU_SVE2, which its 256 values do not hold.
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

#ifdef __aarch64__
#include "keccak_neon_count.h"

// Whether the row samples its matrices on the three states: written apart from keccak_neon.h's
// keccak_neon_runs_x3, so a change to that test fails here.
static int names_x3(uint32_t cpu) {
    return (cpu & (CH_CPU_CONSTANT_TIME_SHA3 | CH_CPU_CONSTANT_TIME_EOR3)) != 0;
}

// The calls of keccak_neon_shake256 that the three calls make for their noise under a value that
// names the three states: ML-KEM-768's key generation draws 6 nonces, two threes, and its
// encapsulation and its decapsulation 7 each, two threes and one nonce on one state.
#define NOISE_CALLS 6UL
_Static_assert(MLKEM_K == MLKEM_RANK_768, "NOISE_CALLS counts ML-KEM-768's draws");

// The calls into keccak_neon.c since the last reset: one three of streams for each row of the
// matrices of a key generation, an encapsulation and a decapsulation under a value that names the
// three states, each of at least three blocks, NOISE_CALLS calls of keccak_neon_shake256, and
// nothing else.
static int x3_calls_ok(uint32_t cpu) {
    const keccak_neon_calls *got = &keccak_neon_counted;
    unsigned long starts = names_x3(cpu) ? 3UL * MLKEM_K : 0;
    unsigned long streams = names_x3(cpu) ? NOISE_CALLS : 0;
    // The matrix is public, so it runs on the four SHA-3 instructions under either bit, and never
    // on the form of EOR3 and plain NEON that the secret streams take (docs/decisions.md 347). The
    // noise runs on that form under the EOR3 bit alone, one permutation a call.
    // CH_CPU_SVE2 moves them to the SVE2 form where the object holds it (docs/decisions.md 359).
    unsigned long secret = (cpu & CH_CPU_CONSTANT_TIME_SHA3) != 0 ? 0 : streams;
    unsigned long sve2 = keccak_neon_count_on_sve2(cpu) ? secret : 0;
    unsigned long eor3 = secret - sve2;
    int ok = got->starts_x3 == starts && got->x3 >= 3 * starts && (starts != 0 || got->x3 == 0) &&
             got->shake256 == streams && got->x3_eor3 == eor3 && got->x3_sve2 == sve2 &&
             got->starts == 0 && got->plain == 0 && got->sha3 == 0;
    if (!ok) {
        (void)fprintf(stderr,
                      "hash runtime: ML-KEM-768 under ch_cfg.cpu 0x%x started %lu threes of "
                      "streams, not %lu, ran %lu permutations of three states on the SHA-3 "
                      "instructions, %lu on EOR3 and plain NEON, not %lu, and %lu on SVE2, not "
                      "%lu, started %lu pairs, and squeezed %lu threes of noise streams, not %lu\n",
                      (unsigned)cpu, got->starts_x3, starts, got->x3, got->x3_eor3, eor3,
                      got->x3_sve2, sve2, got->starts, got->shake256, streams);
    }
    return ok;
}
#else
static int x3_calls_ok(uint32_t cpu) {
    (void)cpu;
    return 1;
}
#endif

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
#ifdef __aarch64__
    keccak_neon_counted = (keccak_neon_calls){0, 0, 0, 0, 0, 0, 0, 0};
#endif
    row_mlkem(cpu);
    int on_hw = names_sha3(cpu);
    int sha3_ok = each_kind_called(on_hw ? &sha3_hw_calls : &sha3_portable_calls) &&
                  no_calls(on_hw ? &sha3_portable_calls : &sha3_hw_calls);
    int sha2_ok = no_calls(&sha256_portable_calls) && no_calls(&sha256_hw_calls) &&
                  no_calls(&sha512_c_calls) && no_calls(&sha512_hw_calls);
    int bytes_ok = memcmp(output, want, sizeof want) == 0;
    CHECK(sha3_ok);
    CHECK(x3_calls_ok(cpu));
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

// The values beyond the 256 of test/hash_runtime_test.c that pick a path of ML-KEM's: on arm64
// the EOR3 bit, above their eight bits, which picks the three Keccak states for the matrix
// (docs/decisions.md 343), and the EOR3 bit with CH_CPU_SVE2, which picks the SVE2 form of the
// three states for the noise (docs/decisions.md 359).
static void check_mlkem_more_values(void) {
#ifdef __aarch64__
    check_mlkem(CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_EOR3);
    check_mlkem(CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_EOR3 | CH_CPU_SVE2);
#endif
}

#endif
