// The ch_cfg.cpu value that the SUPERCOP adapters hand to each chapulin
// call. It is the value that cpu_value in bench/cpu_value.sh gives on the
// same CPU, so SUPERCOP times the paths that bench/primitives.sh times.
// bench/supercop.sh compiles bench/supercop/cpu_value.c over this file and
// stops when the two values differ.
//
// The value holds CH_CPU_PROBED and CH_CPU_CONSTANT_TIME_MULTIPLY, and the
// bit of each set of instructions the CPU reports, by the rules of
// cpu_value. Like the bench, the adapters set no mode: neither PSTATE.DIT
// nor DOITM. So the value names the paths to time and states nothing that
// a deployment can rely on (examples/cpu_probe.c states a value for a
// deployment). BENCH_CPU in the environment wins, as it does for
// cpu_value.
//
// SUPERCOP compiles each implementation itself, with flags of its own, so
// the probe runs in the program at run time. A constructor runs it before
// main: SUPERCOP's programs set RLIMIT_NOFILE to 0 before they time, and
// the probe on Linux arm64 opens a file.
#ifndef CH_SUPERCOP_CPU_VALUE_H
#define CH_SUPERCOP_CPU_VALUE_H

#include <stdint.h>
#include <stdlib.h>

#include "chapulin/cpu_cfg.h"

#if defined(__x86_64__)

// CPUID at leaf and subleaf: EAX, EBX, ECX and EDX.
static void supercop_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t r[4]) {
    __asm__ volatile("cpuid"
                     : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                     : "a"(leaf), "c"(subleaf));
}

// XCR0, the register states the operating system saves. Linux reports
// AVX2 and AVX-512 in /proc/cpuinfo only where it saves their registers.
static uint64_t supercop_xcr0(void) {
    uint32_t eax = 0;
    uint32_t edx = 0;
    __asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return ((uint64_t)edx << 32) | eax;
}

static int supercop_bit(uint32_t word, unsigned bit) {
    return (int)((word >> bit) & 1U);
}

static uint32_t supercop_probe(void) {
    uint32_t value = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
    uint32_t r0[4];
    uint32_t r1[4];
    uint32_t r7[4] = {0, 0, 0, 0};
    supercop_cpuid(0, 0, r0);
    supercop_cpuid(1, 0, r1);
    if (r0[0] >= 7) {
        supercop_cpuid(7, 0, r7);
    }
    uint32_t ecx1 = r1[2];
    uint32_t ebx7 = r7[1];
    uint32_t ecx7 = r7[2];
    uint64_t xcr0 = supercop_bit(ecx1, 27) ? supercop_xcr0() : 0;
    int ymm_saved = (xcr0 & 0x6U) == 0x6U;
    int zmm_saved = ymm_saved && (xcr0 & 0xe0U) == 0xe0U;
    int avx2 = ymm_saved && supercop_bit(ebx7, 5);
    int avx512f = zmm_saved && supercop_bit(ebx7, 16);
    int vaes = supercop_bit(ecx7, 9) && supercop_bit(ecx7, 10);
    if (supercop_bit(ecx1, 25) && supercop_bit(ecx1, 1)) {
        value |= CH_CPU_CONSTANT_TIME_AES;
    }
    if (supercop_bit(ebx7, 29) && supercop_bit(ecx1, 9) && supercop_bit(ecx1, 19)) {
        value |= CH_CPU_CONSTANT_TIME_SHA256;
    }
    if (avx2) {
        value |= CH_CPU_AVX2;
        if (vaes) {
            value |= CH_CPU_VAES;
        }
    }
    if (avx512f && supercop_bit(ebx7, 21)) {
        value |= CH_CPU_AVX512_IFMA;
    }
    if (avx512f && supercop_bit(ebx7, 30) && supercop_bit(ebx7, 31) && vaes) {
        value |= CH_CPU_AVX512;
    }
    if (supercop_bit(ebx7, 8) && supercop_bit(ebx7, 19)) {
        value |= CH_CPU_BMI2_ADX;
    }
    if (supercop_bit(ebx7, 3)) {
        value |= CH_CPU_BMI1;
    }
    return value;
}

#elif defined(__aarch64__) && defined(__APPLE__)

#include <sys/sysctl.h>

// Whether macOS reports a feature, such as hw.optional.arm.FEAT_SHA3.
static int supercop_reports(const char *name) {
    int value = 0;
    size_t value_len = sizeof value;
    return sysctlbyname(name, &value, &value_len, NULL, 0) == 0 && value == 1;
}

static uint32_t supercop_probe(void) {
    uint32_t value = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
    if (supercop_reports("hw.optional.arm.FEAT_AES") &&
        supercop_reports("hw.optional.arm.FEAT_PMULL")) {
        value |= CH_CPU_CONSTANT_TIME_AES;
    }
    if (supercop_reports("hw.optional.arm.FEAT_SHA256")) {
        value |= CH_CPU_CONSTANT_TIME_SHA256;
    }
    if (supercop_reports("hw.optional.arm.FEAT_SHA512")) {
        value |= CH_CPU_CONSTANT_TIME_SHA512;
    }
    if (supercop_reports("hw.optional.arm.FEAT_SHA3")) {
        value |= CH_CPU_CONSTANT_TIME_EOR3 | CH_CPU_CONSTANT_TIME_SHA3;
    }
    if (supercop_reports("hw.optional.arm.FEAT_SVE2")) {
        value |= CH_CPU_SVE2;
    }
    return value;
}

#elif defined(__aarch64__) && defined(__linux__)

#include <stdio.h>
#include <sys/auxv.h>

#define SUPERCOP_HWCAP_AES (1UL << 3)
#define SUPERCOP_HWCAP_PMULL (1UL << 4)
#define SUPERCOP_HWCAP_SHA2 (1UL << 6)
#define SUPERCOP_HWCAP_SHA3 (1UL << 17)
#define SUPERCOP_HWCAP_SHA512 (1UL << 21)
#define SUPERCOP_HWCAP2_SVE2 (1UL << 1)

// Whether cpu0 is an Arm Neoverse N2, implementer 0x41 and part 0xd49, as
// bench/neoverse.sh reads them. MIDR_EL1 holds the implementer in bits 31
// to 24 and the part in bits 15 to 4.
static int supercop_neoverse_n2(void) {
    FILE *f = fopen("/sys/devices/system/cpu/cpu0/regs/identification/midr_el1", "r");
    unsigned long midr = 0;
    int parsed = f != NULL && fscanf(f, "%lx", &midr) == 1;
    if (f != NULL) {
        (void)fclose(f);
    }
    return parsed && ((midr >> 24) & 0xffUL) == 0x41UL && ((midr >> 4) & 0xfffUL) == 0xd49UL;
}

static uint32_t supercop_probe(void) {
    uint32_t value = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
    unsigned long hwcap = getauxval(AT_HWCAP);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);
    if ((hwcap & (SUPERCOP_HWCAP_AES | SUPERCOP_HWCAP_PMULL)) ==
        (SUPERCOP_HWCAP_AES | SUPERCOP_HWCAP_PMULL)) {
        value |= CH_CPU_CONSTANT_TIME_AES;
    }
    if ((hwcap & SUPERCOP_HWCAP_SHA2) != 0) {
        value |= CH_CPU_CONSTANT_TIME_SHA256;
    }
    if ((hwcap & SUPERCOP_HWCAP_SHA512) != 0) {
        value |= CH_CPU_CONSTANT_TIME_SHA512;
    }
    if ((hwcap & SUPERCOP_HWCAP_SHA3) != 0) {
        value |= CH_CPU_CONSTANT_TIME_EOR3;
        if (!supercop_neoverse_n2()) {
            value |= CH_CPU_CONSTANT_TIME_SHA3;
        }
    }
    if ((hwcap2 & SUPERCOP_HWCAP2_SVE2) != 0) {
        value |= CH_CPU_SVE2;
    }
    return value;
}

#else
#error                                                                                             \
    "bench/supercop/cpu_value.h has no probe for this system: chapulin's host object runs on arm64 and x86-64"
#endif

// The value each call takes. The constructor below writes it once.
static uint32_t supercop_cpu = CH_CPU_PROBED;

__attribute__((constructor)) static void supercop_cpu_init(void) {
    const char *stated = getenv("BENCH_CPU");
    if (stated != NULL && stated[0] != '\0') {
        supercop_cpu = (uint32_t)strtoul(stated, NULL, 0);
        return;
    }
    supercop_cpu = supercop_probe();
}

#endif
