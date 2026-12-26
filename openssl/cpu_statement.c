// The probe behind cpu_statement.h, on Linux and macOS, on arm64 and
// x86-64. It follows examples/cpu_probe.c, with the statement of timing
// cpu_statement.h gives.
#include "cpu_statement.h"

#include <stdatomic.h>
#include <stdio.h>

#include "chapulin_object.h"

#ifdef __x86_64__
#include <cpuid.h>
#include <immintrin.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#else
#include <sys/auxv.h>
#endif

#ifdef __aarch64__

#ifdef __APPLE__
// Whether the Mac's kernel reports a feature, such as hw.optional.arm.FEAT_SHA3.
static int reports(const char *name) {
    int value = 0;
    size_t value_len = sizeof value;
    return sysctlbyname(name, &value, &value_len, NULL, 0) == 0 && value == 1;
}

#define HAS_DIT() reports("hw.optional.arm.FEAT_DIT")
#define HAS_AES_PMULL()                                                                            \
    (reports("hw.optional.arm.FEAT_AES") && reports("hw.optional.arm.FEAT_PMULL"))
#define HAS_SHA256() reports("hw.optional.arm.FEAT_SHA256")
#define HAS_SHA512() reports("hw.optional.arm.FEAT_SHA512")
#define HAS_SHA3() reports("hw.optional.arm.FEAT_SHA3")
#define HAS_SVE2() reports("hw.optional.arm.FEAT_SVE2")
static int is_neoverse_n2(void) {
    return 0;
}
#else
// Linux's auxiliary vector: arm64 code outside the kernel cannot read the ID registers itself.
#ifndef HWCAP_DIT
#define HWCAP_DIT (1UL << 24)
#endif
#ifndef HWCAP2_SVE2
#define HWCAP2_SVE2 (1UL << 1)
#endif
#define HAS_DIT() ((getauxval(AT_HWCAP) & HWCAP_DIT) != 0)
#define HAS_AES_PMULL()                                                                            \
    ((getauxval(AT_HWCAP) & (HWCAP_AES | HWCAP_PMULL)) == (HWCAP_AES | HWCAP_PMULL))
#define HAS_SHA256() ((getauxval(AT_HWCAP) & HWCAP_SHA2) != 0)
#define HAS_SHA512() ((getauxval(AT_HWCAP) & HWCAP_SHA512) != 0)
#define HAS_SHA3() ((getauxval(AT_HWCAP) & HWCAP_SHA3) != 0)
#define HAS_SVE2() ((getauxval(AT_HWCAP2) & HWCAP2_SVE2) != 0)

// Whether cpu0 is an Arm Neoverse N2, from its MIDR_EL1, which Linux publishes in sysfs:
// implementer in bits 31 to 24, part number in bits 15 to 4. Its SHA-3 instructions run Keccak
// slower than its general registers (docs/decisions.md 240 and 244).
static int is_neoverse_n2(void) {
    FILE *f = fopen("/sys/devices/system/cpu/cpu0/regs/identification/midr_el1", "r");
    unsigned long midr = 0;
    int parsed = f != NULL && fscanf(f, "%lx", &midr) == 1;
    if (f != NULL) {
        (void)fclose(f);
    }
    return parsed && ((midr >> 24) & 0xffUL) == 0x41UL && ((midr >> 4) & 0xfffUL) == 0xd49UL;
}
#endif

static uint32_t probe(void) {
    uint32_t value = CH_CPU_PROBED;
    if (HAS_SVE2()) {
        value |= CH_CPU_SVE2;
    }
    if (!HAS_DIT()) {
        return value;
    }
    value |= CH_CPU_CONSTANT_TIME_MULTIPLY;
    if (HAS_AES_PMULL()) {
        value |= CH_CPU_CONSTANT_TIME_AES;
    }
    if (HAS_SHA256()) {
        value |= CH_CPU_CONSTANT_TIME_SHA256;
    }
    if (HAS_SHA512()) {
        value |= CH_CPU_CONSTANT_TIME_SHA512;
    }
    if (HAS_SHA3()) {
        value |= CH_CPU_CONSTANT_TIME_EOR3;
        if (!is_neoverse_n2()) {
            value |= CH_CPU_CONSTANT_TIME_SHA3;
        }
    }
    return value;
}

// PSTATE.DIT is bit 24 of the DIT register. The register is written by
// its encoding, so the file builds with no -march flag.
#define DIT_BIT (UINT64_C(1) << 24)

uint64_t cpu_timing_enter(void) {
    if (!(cpu_statement_value() & CH_CPU_CONSTANT_TIME_MULTIPLY)) {
        return DIT_BIT; // no FEAT_DIT: leave has nothing to put back
    }
    uint64_t before;
    __asm__ volatile("mrs %0, s3_3_c4_c2_5" : "=r"(before));
    __asm__ volatile(".inst 0xd503415f" ::: "memory"); // MSR DIT with the immediate 1
    return before & DIT_BIT;
}

void cpu_timing_leave(uint64_t entered) {
    if (entered == 0) {
        __asm__ volatile(".inst 0xd503405f" ::: "memory"); // MSR DIT with the immediate 0
    }
}

#else // __x86_64__

// The registers one CPUID leaf fills, zero where the CPU has no such leaf.
struct cpuid_leaf {
    unsigned int eax;
    unsigned int ebx;
    unsigned int ecx;
    unsigned int edx;
};

static struct cpuid_leaf read_leaf(unsigned int number) {
    struct cpuid_leaf leaf = {0, 0, 0, 0};
    (void)__get_cpuid_count(number, 0, &leaf.eax, &leaf.ebx, &leaf.ecx, &leaf.edx);
    return leaf;
}

// Whether word holds every bit of mask, which is a sum of <cpuid.h>'s bit_ constants.
static int has_all(unsigned int word, unsigned int mask) {
    return (word & mask) == mask;
}

// The register sets XCR0 says the system saves at a context switch: bits 1 and 2 for the 256-bit
// registers, and bits 5, 6 and 7 beside them for the 512-bit and the mask registers.
#define XCR0_AVX 0x06U
#define XCR0_AVX512 0xe6U

// XCR0's low half, or 0 where the system has not turned XGETBV on.
__attribute__((target("xsave"))) static unsigned int read_xcr0(const struct cpuid_leaf *leaf1) {
    return has_all(leaf1->ecx, bit_OSXSAVE) ? (unsigned int)_xgetbv(0) : 0;
}

// The probe reads CPUID itself. __builtin_cpu_supports would name __cpu_model, which libgcc defines
// and Zig's compiler runtime does not, so no program would link under zig cc (docs/decisions.md
// 365).
static uint32_t probe(void) {
    uint32_t value = CH_CPU_PROBED | CH_CPU_CONSTANT_TIME_MULTIPLY;
    const struct cpuid_leaf leaf1 = read_leaf(1);
    const struct cpuid_leaf leaf7 = read_leaf(7);
    const unsigned int xcr0 = read_xcr0(&leaf1);
    // AVX2 and AVX-512 count only where the system saves their registers.
    const int avx2 = has_all(xcr0, XCR0_AVX) && has_all(leaf7.ebx, bit_AVX2);
    const int avx512f = has_all(xcr0, XCR0_AVX512) && has_all(leaf7.ebx, bit_AVX512F);
    const int aes_pclmul = has_all(leaf1.ecx, bit_AES | bit_PCLMUL);
    if (aes_pclmul) {
        value |= CH_CPU_CONSTANT_TIME_AES;
    }
    if (avx2) {
        value |= CH_CPU_AVX2;
    }
    if (aes_pclmul && avx2 && has_all(leaf7.ecx, bit_VAES | bit_VPCLMULQDQ)) {
        value |= CH_CPU_VAES;
        if (avx512f && has_all(leaf7.ebx, bit_AVX512BW | bit_AVX512VL)) {
            value |= CH_CPU_AVX512;
        }
    }
    if (avx512f && has_all(leaf7.ebx, bit_AVX512IFMA)) {
        value |= CH_CPU_AVX512_IFMA;
    }
    if (has_all(leaf7.ebx, bit_BMI2 | bit_ADX)) {
        value |= CH_CPU_BMI2_ADX;
    }
    if (has_all(leaf7.ebx, bit_BMI)) {
        value |= CH_CPU_BMI1;
    }
    return value;
}

uint64_t cpu_timing_enter(void) {
    return 0;
}

void cpu_timing_leave(uint64_t entered) {
    (void)entered;
}

#endif

uint32_t cpu_statement_value(void) {
    // 0 until the first probe. Two threads that probe at once write the same value.
    static _Atomic uint32_t stated;
    uint32_t value = atomic_load(&stated);
    if (value == 0) {
        value = probe();
        atomic_store(&stated, value);
    }
    return value;
}
