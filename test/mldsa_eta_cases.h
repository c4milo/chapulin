// The equivalence cases of RejBoundedPoly's entries and passes, which
// test/mldsa_vector_equiv_test.c alone includes, after its counters, its generator and CASES,
// and before test/mldsa_vector_registers.h, which reads ETA_VECTOR_BYTES (docs/decisions.md 313,
// 319, 321 and 336).
#ifndef CH_TEST_MLDSA_ETA_CASES_H
#define CH_TEST_MLDSA_ETA_CASES_H

#if MLD_VECTOR_ETA
// The bytes of a stream the lanes take: the multiples of 16 below MLDS_ETA_STREAM_BYTES, as
// mldsa_sign_pack.c's MLDS_ETA_VECTOR_BYTES.
#define ETA_VECTOR_BYTES (MLDS_ETA_STREAM_BYTES & ~(size_t)15)

#if MLD_VECTOR_ETA_PASSES
// Whether this run compares mld_vector_eta_coefficients's passes, which run on NEON, and on
// x86-64 where the CPU has AVX2 (docs/decisions.md 319 and 321). mld_vector_eta_passes_run
// holds for CH_CPU_PROBED | CH_CPU_AVX2 on both architectures.
static int eta_passes;
#endif

static void compare_eta(const char *what, const uint8_t stream[MLDS_ETA_STREAM_BYTES]) {
    uint16_t loop[2 * ETA_VECTOR_BYTES];
    uint16_t lanes[2 * ETA_VECTOR_BYTES];
    uint32_t loop_count = mlds_eta_entries(loop, stream, 0, ETA_VECTOR_BYTES, 0);
    uint32_t lane_count = mld_vector_eta_entries(lanes, stream, ETA_VECTOR_BYTES);
    compared++;
    if (loop_count != lane_count || memcmp(loop, lanes, sizeof loop) != 0) {
        failures++;
        (void)fprintf(stderr,
                      "mldsa vector equivalence: eta entries of %s differ, counts %u and %u\n",
                      what, (unsigned)loop_count, (unsigned)lane_count);
    }
#if MLD_VECTOR_ETA_PASSES && defined(__x86_64__)
    if (eta_passes) {
        uint16_t wide[2 * ETA_VECTOR_BYTES];
        uint32_t wide_count = mld_vector_eta_entries_avx2(wide, stream, ETA_VECTOR_BYTES);
        compared++;
        if (loop_count != wide_count || memcmp(loop, wide, sizeof loop) != 0) {
            failures++;
            (void)fprintf(stderr,
                          "mldsa vector equivalence: eta entries on AVX2 of %s differ, counts %u "
                          "and %u\n",
                          what, (unsigned)loop_count, (unsigned)wide_count);
        }
    }
#endif
#if MLD_VECTOR_ETA_PASSES
    if (eta_passes) {
        mld_poly want;
        mld_poly got;
        uint32_t want_ok = mlds_eta_from_stream(&want, stream);
        uint32_t got_ok = mlds_eta_from_stream_cpu(CH_CPU_PROBED | CH_CPU_AVX2, &got, stream);
        compared++;
        if (want_ok != got_ok || memcmp(want.coeffs, got.coeffs, sizeof want.coeffs) != 0) {
            failures++;
            (void)fprintf(stderr,
                          "mldsa vector equivalence: eta passes of %s differ, verdicts %u and %u\n",
                          what, (unsigned)want_ok, (unsigned)got_ok);
        }
    }
#endif
}

// A half-byte that is 15 with a chance of one in `rate`, and a random
// half-byte otherwise.
static uint8_t half_byte_with_15s(uint64_t draw, unsigned rate) {
    return (draw % rate) == 0 ? 15U : (uint8_t)((draw >> 8) & 15U);
}

static void fill_with_15s(uint8_t stream[MLDS_ETA_STREAM_BYTES], unsigned rate) {
    for (size_t i = 0; i < MLDS_ETA_STREAM_BYTES; i++) {
        uint64_t draw = rng_next();
        uint8_t low = half_byte_with_15s(draw, rate);
        uint8_t high = half_byte_with_15s(draw >> 16, rate);
        stream[i] = (uint8_t)(low | (high << 4));
    }
}

// A half-byte that is 15 except with a chance of one in `rate`, so a stream keeps about
// 962 / rate values, and the passes for move bits 8 and 9 move most of them.
static void fill_mostly_15s(uint8_t stream[MLDS_ETA_STREAM_BYTES], unsigned rate) {
    for (size_t i = 0; i < MLDS_ETA_STREAM_BYTES; i++) {
        uint64_t draw = rng_next();
        uint8_t low = (draw % rate) == 0 ? (uint8_t)((draw >> 8) % 15U) : 15U;
        uint8_t high = ((draw >> 16) % rate) == 0 ? (uint8_t)((draw >> 24) % 15U) : 15U;
        stream[i] = (uint8_t)(low | (high << 4));
    }
}

static void eta_cases(void) {
    uint8_t stream[MLDS_ETA_STREAM_BYTES];
    static const unsigned MOSTLY[] = {2, 3, 4, 8};
    for (int c = 0; c < CASES; c++) {
        for (size_t r = 0; r < sizeof MOSTLY / sizeof MOSTLY[0]; r++) {
            fill_mostly_15s(stream, MOSTLY[r]);
            compare_eta("a stream of mostly 15s", stream);
        }
    }
    for (unsigned value = 0; value < 256; value++) {
        memset(stream, (int)value, sizeof stream);
        compare_eta("a stream of one byte value", stream);
    }
    static const unsigned RATES[] = {1, 2, 4};
    for (int c = 0; c < CASES; c++) {
        for (size_t i = 0; i < sizeof stream; i++) {
            stream[i] = (uint8_t)rng_next();
        }
        compare_eta("a random stream", stream);
        for (size_t r = 0; r < sizeof RATES / sizeof RATES[0]; r++) {
            fill_with_15s(stream, RATES[r]);
            compare_eta("a stream with 15s", stream);
        }
    }
}
#endif

#endif
