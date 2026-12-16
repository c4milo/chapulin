// bin/x86_kernels_test's Keccak rows: ML-KEM's three session calls and sha3.h's four entries.
// test/x86_kernels_test.c alone includes this file, on x86-64, after it defines CHECK, failures,
// payload, fill, names_avx2 and widemul_of_cpu.
//
// mlkem.h's entries run mlkem_avx2.c's copy, whose matrix is on the four-way Keccak, where the
// value holds CH_CPU_AVX2 (docs/decisions.md 107). test/x86_kernels_count.c counts the calls into
// it.
//
// sha3.h's four entries that take a session's ch_cfg.cpu run sha3_hw.c's x86-64 copy, sha3.c on
// ANDN and RORX, where the value holds CH_CPU_BMI1 and CH_CPU_BMI2_ADX (docs/decisions.md 217).
// The binary links test/x86_kernels_count.c's six stand-ins in that file's place: each counts a
// call and runs it on sha3.c. ML-KEM's three session calls hand the value to their SHA-3 and
// SHAKE calls, so they send calls to the copy where the value holds both bits, and none anywhere
// else (docs/decisions.md 339).
#ifndef CH_TEST_X86_KERNELS_KECCAK_H
#define CH_TEST_X86_KERNELS_KECCAK_H

#include <string.h>

#include "keccak_avx2.h"
#include "mlkem.h"
#include "sha3.h"
#include "x86_kernels_count.h"

// Whether the calls into ML-KEM's copy since the last look are these, each
// with the session's value cpu, and resets them. The copy passes the value
// to the four-way Keccak, whose form it picks (docs/decisions.md 311).
static int mlkem_calls_are(uint32_t cpu, unsigned long keygen, unsigned long encaps,
                           unsigned long decaps) {
    int same = x86_mlkem_keygen_calls == keygen && x86_mlkem_encaps_calls == encaps &&
               x86_mlkem_decaps_calls == decaps &&
               (keygen + encaps + decaps == 0 || x86_mlkem_cpu == cpu);
    if (!same) {
        (void)fprintf(stderr,
                      "calls: ML-KEM's copy, key generation %lu, encapsulation %lu, decapsulation "
                      "%lu under 0x%x; want %lu, %lu, %lu under 0x%x\n",
                      x86_mlkem_keygen_calls, x86_mlkem_encaps_calls, x86_mlkem_decaps_calls,
                      (unsigned)x86_mlkem_cpu, keygen, encaps, decaps, (unsigned)cpu);
    }
    x86_mlkem_cpu = 0;
    x86_mlkem_keygen_calls = 0;
    x86_mlkem_encaps_calls = 0;
    x86_mlkem_decaps_calls = 0;
    return same;
}

// ML-KEM's three calls under a session's value: each runs mlkem_avx2.c's
// copy where the value holds CH_CPU_AVX2 and mlkem.c's own code everywhere
// else, and gives the bytes of the same call under 0. The encapsulation key sits at dk + 1152, as
// mlkem.h says.
static void check_mlkem(uint32_t cpu) {
    uint8_t d[32];
    uint8_t z[32];
    uint8_t m[32];
    fill(d, sizeof d, 0x55);
    fill(z, sizeof z, 0x66);
    fill(m, sizeof m, 0x77);
    static uint8_t dk[MLKEM_DK_LEN];
    static uint8_t dk_cpu[MLKEM_DK_LEN];
    mlkem_keygen_dk(0, dk, d, z);
    mlkem_keygen_dk(cpu, dk_cpu, d, z);
    CHECK(mlkem_calls_are(cpu, names_avx2(cpu), 0, 0));
    CHECK(memcmp(dk_cpu, dk, sizeof dk) == 0);

    const uint8_t *ek = dk + 1152;
    uint8_t widemul = widemul_of_cpu(cpu);
    uint8_t ct[MLKEM_CT_LEN];
    uint8_t ct_cpu[MLKEM_CT_LEN];
    uint8_t ss[MLKEM_SS_LEN];
    uint8_t ss_cpu[MLKEM_SS_LEN];
    CHECK(mlkem_encaps_derand(0, widemul, ct, ss, ek, m) == 0);
    CHECK(mlkem_encaps_derand(cpu, widemul, ct_cpu, ss_cpu, ek, m) == 0);
    CHECK(mlkem_calls_are(cpu, 0, names_avx2(cpu), 0));
    CHECK(memcmp(ct_cpu, ct, sizeof ct) == 0 && memcmp(ss_cpu, ss, sizeof ss) == 0);

    uint8_t back[MLKEM_SS_LEN];
    mlkem_decaps(cpu, widemul, back, ct, dk);
    CHECK(mlkem_calls_are(cpu, 0, 0, names_avx2(cpu)));
    CHECK(memcmp(back, ss, sizeof back) == 0);
}

// keccak_avx2.h's choice between the two forms of the four-way permutation:
// keccak_avx512.c's where the value holds CH_CPU_AVX512, and keccak_avx2.c's
// anywhere else (docs/decisions.md 311). The callers run the four-way
// Keccak only where the value holds CH_CPU_AVX2, so the check asks the
// choice of those values alone.
static void check_keccak_forms(uint32_t cpu) {
    if ((cpu & CH_CPU_AVX2) == 0) {
        return;
    }
    keccak_x4 s;
    memset(&s, 0, sizeof s);
    x86_keccak_avx2_calls = 0;
    x86_keccak_avx512_calls = 0;
    keccak_avx2_permute_cpu(&s, cpu);
    unsigned long avx512 = (cpu & CH_CPU_AVX512) != 0;
    CHECK(x86_keccak_avx512_calls == avx512 && x86_keccak_avx2_calls == 1 - avx512);
}

// Whether calls into sha3_hw.c's copy happened since the last look where any is 1, and none
// happened where any is 0, and resets the count. bin/hash_runtime_test and
// bin/mlkem_hw_equiv_test hold each SHA-3 call of ML-KEM to the path its value names.
static int sha3_bmi_calls_seen(unsigned long any) {
    int same = (x86_sha3_bmi_calls != 0) == (any != 0);
    if (!same) {
        (void)fprintf(stderr, "x86 kernels: %lu calls into sha3_hw.c's copy, and want %s\n",
                      x86_sha3_bmi_calls, any != 0 ? "one or more" : "none");
    }
    x86_sha3_bmi_calls = 0;
    return same;
}

// Whether the calls into sha3_hw.c's copy since the last look are want, and
// a reset of the count.
static int sha3_bmi_calls_are(unsigned long want) {
    int same = x86_sha3_bmi_calls == want;
    if (!same) {
        (void)fprintf(stderr, "x86 kernels: %lu calls into sha3_hw.c's copy, not %lu\n",
                      x86_sha3_bmi_calls, want);
    }
    x86_sha3_bmi_calls = 0;
    return same;
}

// sha3.h's four entries that take a value: each runs sha3_hw.c's copy where the value holds
// CH_CPU_BMI1 and CH_CPU_BMI2_ADX, written here apart from sha3_on_instructions, and sha3.c
// anywhere else, with the same bytes. Then ML-KEM's three session calls, which send SHA-3 and
// SHAKE calls to the copy where the value holds both bits, and none anywhere else.
static void check_sha3(uint32_t cpu) {
    unsigned long copy = (cpu & CH_CPU_BMI1) != 0 && (cpu & CH_CPU_BMI2_ADX) != 0;
    uint8_t want[SHA3_512_LEN];
    uint8_t got[SHA3_512_LEN];
    x86_sha3_bmi_calls = 0;
    sha3_256(payload, PAYLOAD, want);
    sha3_256_cpu(cpu, payload, PAYLOAD, got);
    CHECK(sha3_bmi_calls_are(copy));
    CHECK(memcmp(got, want, SHA3_256_LEN) == 0);
    sha3_512(payload, PAYLOAD, want);
    sha3_512_cpu(cpu, payload, PAYLOAD, got);
    CHECK(sha3_bmi_calls_are(copy));
    CHECK(memcmp(got, want, SHA3_512_LEN) == 0);
    shake s;
    shake256_init(&s);
    shake_absorb(&s, payload, PAYLOAD);
    shake_squeeze(&s, want, sizeof want);
    shake256_init(&s);
    shake_absorb_cpu(cpu, &s, payload, PAYLOAD);
    shake_squeeze_cpu(cpu, &s, got, sizeof got);
    CHECK(sha3_bmi_calls_are(2 * copy));
    CHECK(memcmp(got, want, sizeof got) == 0);
    check_mlkem(cpu);
    CHECK(sha3_bmi_calls_seen(copy));
}

#endif
