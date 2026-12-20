// The vector registers each entry of mldsa_vector.c leaves, for
// bin/mldsa_vector_equiv_test alone, which includes this file after its
// counters and rng_next. The AVX2 entries end with VZEROALL
// (docs/decisions.md 174), and the sixteen lanes with avx512_wipe_registers
// (docs/decisions.md 318 and 329).
#ifndef CH_TEST_MLDSA_VECTOR_REGISTERS_H
#define CH_TEST_MLDSA_VECTOR_REGISTERS_H

#if MLD_VECTOR && defined(__x86_64__)
#include "avx2_registers.h"
#include "avx512_registers.h"

// A row's entries and its vector, MLD_L polynomials each, and its sums in memory, for the
// calls of mld_vector_row and mld_avx512_row (docs/decisions.md 349).
static mld_poly register_rows[2 * MLD_L];
static mld_row_sums register_sums;

// One call of c, then the read of ymm0 to ymm15, which must hold zero.
static void avx2_call_clears(avx2_call *c, const char *name) {
    size_t at = 0;
    avx2_set_call_store(c, 0);
    compared++;
    if (!avx2_registers_hold(0, &at)) {
        failures++;
        (void)fprintf(stderr,
                      "mldsa vector equivalence: registers: ymm%zu word %zu holds 0x%016llx after "
                      "%s\n",
                      at / AVX2_REGISTER_WORDS, at % AVX2_REGISTER_WORDS,
                      (unsigned long long)avx2_register_word(at), name);
    }
}

// The row's call that keeps its sums, the call that reduces them, and the fused product, whose
// arguments differ from the table's.
static void avx2_row_registers_cases(avx2_call *c) {
    for (size_t k = 0; k < sizeof register_rows / sizeof register_rows[0]; k++) {
        for (size_t i = 0; i < MLD_N; i++) {
            register_rows[k].coeffs[i] = (int32_t)(uint32_t)rng_next();
        }
    }
    const uintptr_t r = (uintptr_t)&register_rows[0];
    const uintptr_t sums = (uintptr_t)&register_sums;
    const uintptr_t a = (uintptr_t)&register_rows[0];
    const uintptr_t b = (uintptr_t)&register_rows[MLD_L];
    const uintptr_t flags[] = {MLD_ROW_FIRST, MLD_ROW_LAST};
    c->call = (avx2_function)mld_vector_row;
    for (size_t f = 0; f < 2; f++) {
        uintptr_t arguments[] = {r, sums, a, b, MLD_L, flags[f]};
        memcpy(c->argument, arguments, sizeof arguments);
        avx2_call_clears(c, "mld_vector_row");
    }
    uintptr_t plus[] = {r, a, b, b + sizeof(mld_poly), 0, 0};
    c->call = (avx2_function)mld_vector_product_plus;
    memcpy(c->argument, plus, sizeof plus);
    avx2_call_clears(c, "mld_vector_product_plus");
}

// What each entry leaves in ymm0 to ymm15. The signer's lanes hold s1, s2,
// t0, y and c there, so each entry ends with VZEROALL (docs/decisions.md
// 174). The block of assembly runs first with no call, and its stores
// must hold every bit set, so a zero after a call is the call's.
static void avx2_registers_cases(void) {
    static mld_poly r;
    static mld_poly a;
    static mld_poly b;
    // r is in the inverse NTT's bound, [-2^23, 2^23) (mldsa_poly.h), and the inverse runs first.
    // Each entry after it takes the coefficients the one before it leaves.
    for (size_t i = 0; i < MLD_N; i++) {
        uint64_t draw = rng_next();
        r.coeffs[i] = below(draw, 1U << 24) - (1 << 23);
        a.coeffs[i] = (int32_t)(uint32_t)(draw >> 32);
        b.coeffs[i] = (int32_t)(uint32_t)rng_next();
    }
    static const struct {
        const char *name;
        avx2_function call;
    } entries[] = {
        {"mld_vector_invntt_tomont", (avx2_function)mld_vector_invntt_tomont},
        {"mld_vector_ntt",           (avx2_function)mld_vector_ntt          },
        {"mld_vector_pointwise",     (avx2_function)mld_vector_pointwise    },
        {"mld_vector_center",        (avx2_function)mld_vector_center       },
        {"mld_vector_freeze",        (avx2_function)mld_vector_freeze       },
        {"mld_vector_low_check",     (avx2_function)mld_vector_low_check    },
        {"mld_vector_hints",         (avx2_function)mld_vector_hints        },
        {"mld_vector_w1",            (avx2_function)mld_vector_w1           },
        {"mld_vector_unpack_mask",   (avx2_function)mld_vector_unpack_mask  },
    };
    static uint32_t hint_count;
    size_t at = 0;
    avx2_call c = {
        NULL, {(uintptr_t)&r, (uintptr_t)&a, (uintptr_t)&b, (uintptr_t)&hint_count, 0, 0}
    };
    avx2_set_call_store(&c, 0);
    compared++;
    if (!avx2_registers_hold(UINT64_MAX, &at)) {
        failures++;
        (void)fprintf(stderr,
                      "mldsa vector equivalence: registers: the block of assembly left ymm%zu "
                      "word %zu unset, so it tests nothing\n",
                      at / AVX2_REGISTER_WORDS, at % AVX2_REGISTER_WORDS);
        return;
    }
#ifdef TEST_ADDRESS_SANITIZER
    printf("mldsa vector equivalence: SKIP the registers after the AVX2 entries: this binary "
           "runs under AddressSanitizer, whose code at an entry's return writes a vector "
           "register after VZEROALL\n");
    return;
#endif
    for (size_t e = 0; e < sizeof entries / sizeof entries[0]; e++) {
        c.call = entries[e].call;
        avx2_set_call_store(&c, 0);
        compared++;
        if (!avx2_registers_hold(0, &at)) {
            failures++;
            (void)fprintf(stderr,
                          "mldsa vector equivalence: registers: ymm%zu word %zu holds "
                          "0x%016llx after %s\n",
                          at / AVX2_REGISTER_WORDS, at % AVX2_REGISTER_WORDS,
                          (unsigned long long)avx2_register_word(at), entries[e].name);
        }
    }
    avx2_row_registers_cases(&c);
#if MLD_VECTOR_ETA_PASSES
    // mld_vector_eta_coefficients takes an array of MLD_VECTOR_ETA_ROOM entries, longer than
    // a polynomial (docs/decisions.md 319).
    static uint16_t entries_eta[MLD_VECTOR_ETA_ROOM];
    for (size_t i = 0; i < MLD_VECTOR_ETA_ROOM; i++) {
        entries_eta[i] = (uint16_t)rng_next();
    }
    c.call = (avx2_function)mld_vector_eta_coefficients;
    c.argument[1] = (uintptr_t)entries_eta;
    avx2_set_call_store(&c, 0);
    compared++;
    if (!avx2_registers_hold(0, &at)) {
        failures++;
        (void)fprintf(stderr,
                      "mldsa vector equivalence: registers: ymm%zu word %zu holds 0x%016llx after "
                      "mld_vector_eta_coefficients\n",
                      at / AVX2_REGISTER_WORDS, at % AVX2_REGISTER_WORDS,
                      (unsigned long long)avx2_register_word(at));
    }
    // mld_vector_eta_entries_avx2 holds the half-bytes of the secret stream and their counts in
    // the lanes (docs/decisions.md 336).
    static uint8_t stream_eta[ETA_VECTOR_BYTES];
    for (size_t i = 0; i < sizeof stream_eta; i++) {
        stream_eta[i] = (uint8_t)rng_next();
    }
    c.call = (avx2_function)mld_vector_eta_entries_avx2;
    c.argument[0] = (uintptr_t)entries_eta;
    c.argument[1] = (uintptr_t)stream_eta;
    c.argument[2] = (uintptr_t)sizeof stream_eta;
    avx2_set_call_store(&c, 0);
    compared++;
    if (!avx2_registers_hold(0, &at)) {
        failures++;
        (void)fprintf(stderr,
                      "mldsa vector equivalence: registers: ymm%zu word %zu holds 0x%016llx after "
                      "mld_vector_eta_entries_avx2\n",
                      at / AVX2_REGISTER_WORDS, at % AVX2_REGISTER_WORDS,
                      (unsigned long long)avx2_register_word(at));
    }
#endif
}

// Whether this run compares mldsa_avx512.h's sixteen lanes: where this CPU has what
// CH_CPU_AVX512 names. Returns -1 where CH_REQUIRE_AVX512 is 1 and this CPU lacks it
// (docs/decisions.md 318 and 329).
static int avx512_run(void) {
    if (x86_cpu_has_avx512()) {
        return 1;
    }
    if (x86_avx512_required()) {
        (void)fprintf(stderr, "mldsa vector equivalence: this CPU lacks what CH_CPU_AVX512 "
                              "names, and CH_REQUIRE_AVX512 is 1\n");
        return -1;
    }
    printf("mldsa vector equivalence: SKIP the sixteen lanes: this CPU lacks what CH_CPU_AVX512 "
           "names\n");
    return 0;
}

// After each entry of the sixteen lanes, zmm0 to zmm31 and k1 to k7 must read zero, which
// avx512_wipe_registers writes: the signer's coefficients pass through them. The sanitizer
// lane skips the read, as avx2_registers_cases does.
static void avx512_registers_cases(void) {
#ifdef TEST_ADDRESS_SANITIZER
    printf("mldsa vector equivalence: SKIP the registers after the sixteen lanes: this binary "
           "runs under AddressSanitizer\n");
    return;
#endif
    static mld_poly r;
    static mld_poly a;
    static mld_poly b;
    // r is in the inverse NTT's bound and the inverse runs first, as in avx2_registers_cases.
    for (size_t i = 0; i < MLD_N; i++) {
        r.coeffs[i] = below(rng_next(), 1U << 24) - (1 << 23);
        a.coeffs[i] = (int32_t)(uint32_t)rng_next();
        b.coeffs[i] = (int32_t)(uint32_t)rng_next();
    }
    // The fourth argument: mld_avx512_hints's count, or mld_avx512_use_hint's hint_count, the
    // largest a signature holds. The register read needs no order in a's bytes.
    static uint32_t hint_count;
    static const struct {
        const char *name;
        avx512_function call;
        uintptr_t fourth;
    } entries[] = {
        {"mld_avx512_invntt_tomont", (avx512_function)mld_avx512_invntt_tomont, 0        },
        {"mld_avx512_ntt",           (avx512_function)mld_avx512_ntt,           0        },
        {"mld_avx512_pointwise",     (avx512_function)mld_avx512_pointwise,     0        },
        {"mld_avx512_center",        (avx512_function)mld_avx512_center,        0        },
        {"mld_avx512_low_check",     (avx512_function)mld_avx512_low_check,     0        },
        {"mld_avx512_hints",         (avx512_function)mld_avx512_hints,         1        },
        {"mld_avx512_use_hint",      (avx512_function)mld_avx512_use_hint,      MLD_OMEGA},
    };
    for (size_t e = 0; e < sizeof entries / sizeof entries[0]; e++) {
        uintptr_t fourth = entries[e].fourth == 1 ? (uintptr_t)&hint_count : entries[e].fourth;
        avx512_call c = {
            entries[e].call, {(uintptr_t)&r, (uintptr_t)&a, (uintptr_t)&b, fourth, 0, 0}
        };
        compared++;
        failures += avx512_call_clears(c, entries[e].name);
    }
    // The row's two calls and the fused product, as avx2_row_registers_cases makes them.
    const uintptr_t rows = (uintptr_t)&register_rows[0];
    const uintptr_t vector = (uintptr_t)&register_rows[MLD_L];
    const uintptr_t flags[] = {MLD_ROW_FIRST, MLD_ROW_LAST};
    for (size_t f = 0; f < 2; f++) {
        avx512_call c = {
            (avx512_function)mld_avx512_row,
            {rows, (uintptr_t)&register_sums, rows, vector, MLD_L, flags[f]}
        };
        compared++;
        failures += avx512_call_clears(c, "mld_avx512_row");
    }
    avx512_call plus = {
        (avx512_function)mld_avx512_product_plus,
        {rows, rows, vector, vector + sizeof(mld_poly), 0, 0}
    };
    compared++;
    failures += avx512_call_clears(plus, "mld_avx512_product_plus");
}
#endif

#endif
