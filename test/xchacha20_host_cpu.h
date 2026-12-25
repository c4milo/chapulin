// Test code only: the bits this CPU has of what xchacha20.h's calls run on
// (docs/decisions.md 362), as a ch_cfg.cpu value: the multiply bit, which
// the test states as every host test does; on x86-64 AVX2 and AVX-512
// IFMA; on arm64 SVE2. bin/xchacha20_test and the Wycheproof
// XChaCha20-Poly1305 test run each vector under this value and under
// CH_CPU_PROBED.
#ifndef CH_TEST_XCHACHA20_HOST_CPU_H
#define CH_TEST_XCHACHA20_HOST_CPU_H

#include <stdint.h>

#include "cpu_cfg.h"
#include "sve2_cpu.h"
#include "x86_kernels_cpu.h"

static inline uint32_t xchacha20_host_cpu(void) {
    uint32_t cpu = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
#ifdef __x86_64__
    if (x86_cpu_has_avx2()) {
        cpu |= CH_CPU_AVX2;
    }
    if (x86_cpu_has_avx512_ifma()) {
        cpu |= CH_CPU_AVX512_IFMA;
    }
#else
    if (cpu_has_sve2()) {
        cpu |= CH_CPU_SVE2;
    }
#endif
    return cpu;
}

#endif
