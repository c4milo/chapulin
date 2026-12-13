// What an x86-64 kernel leaves in zmm0 to zmm31 and k1 to k7 when it
// returns. A kernel that held a secret in a register VZEROALL does not clear,
// ymm16 to ymm31 or a mask register, calls avx512_wipe_registers before it
// returns (avx512_wipe.h, docs/decisions.md 121). No output shows whether it
// did, so a test reads the registers back.
//
// avx512_set_call_store sets every bit of the 32 vector registers and of k1
// to k7, calls the kernel and stores the registers, in one block of
// assembly, so no instruction the compiler picks runs between the three. A
// test runs the same block with no call first, whose stores must hold every
// bit set, so a zero after the call is the call's. test/avx2_registers.h
// does the same for ymm0 to ymm15, and test/avx512_wipe_test.c for the wipe
// alone.
//
// Included on x86-64 alone, by test/mldsa_avx2_equiv_test.c, which runs it
// on a CPU with what CH_CPU_AVX512 names.
#ifndef CH_TEST_AVX512_REGISTERS_H
#define CH_TEST_AVX512_REGISTERS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define AVX512_VECTOR_REGISTERS 32
#define AVX512_VECTOR_WORDS 8
#define AVX512_MASK_REGISTERS 7
// zmm0 to zmm31, eight 64-bit words each, then k1 to k7, one word each.
#define AVX512_STORED_WORDS (AVX512_VECTOR_REGISTERS * AVX512_VECTOR_WORDS + AVX512_MASK_REGISTERS)
// The bits a stored mask register holds: the 16 KXNORW sets.
#define AVX512_MASK_BITS UINT64_C(0xffff)

// The stored words that the vector registers fill, as a size_t, so a
// compare or a difference with a size_t index widens no int product.
#define AVX512_VECTOR_STORED_WORDS ((size_t)AVX512_VECTOR_REGISTERS * AVX512_VECTOR_WORDS)

// The kernel as the block of assembly calls it. A test casts the kernel's
// own pointer to this type, which no C call goes through: the block puts
// the arguments where the System V ABI passes the first six integer and
// pointer arguments, rdi, rsi, rdx, rcx, r8 and r9, and calls the address.
typedef void (*avx512_function)(void);

typedef struct {
    avx512_function call; // NULL: the block calls nothing
    uintptr_t argument[6];
} avx512_call;

// The registers as the block of assembly stored them.
static uint64_t avx512_registers[AVX512_STORED_WORDS];

// Every bit of the 32 vector registers and of k1 to k7 set, c->call called
// on c->argument where it is not NULL, and the registers stored to
// avx512_registers: zmm0 to zmm31 at 64 bytes each, then the 16 bits of each
// mask register in a word of its own. VPTERNLOGD with the truth table 0xff
// writes 1 whatever its inputs hold, and KXNORW of k0 with itself sets every
// bit. The block reads the six arguments and the kernel's address from
// block, 8 bytes each in that order, into rdi, rsi, rdx, rcx, r8, r9 and
// rax, before it lowers the stack pointer past the 128 bytes below it that
// this function may use, to a multiple of 64 bytes. After the call it
// restores the stack pointer. block is an array on this function's frame,
// so the block reads it before the stack pointer moves, as
// test/avx2_registers.h states why. It names as changed every vector
// register, k1 to k7, and every general register the System V ABI lets a
// call change, so the compiler keeps block, the stores' address and the
// saved stack pointer in registers a call saves.
__attribute__((target("avx512f"), noinline)) static void
avx512_set_call_store(const avx512_call *c) {
    uintptr_t block[7];
    for (size_t i = 0; i < 6; i++) {
        block[i] = c->argument[i];
    }
    block[6] = (uintptr_t)c->call;
    uintptr_t stack_pointer;
    __asm__ volatile("vpternlogd $0xff, %%zmm0, %%zmm0, %%zmm0\n\t"
                     "vpternlogd $0xff, %%zmm1, %%zmm1, %%zmm1\n\t"
                     "vpternlogd $0xff, %%zmm2, %%zmm2, %%zmm2\n\t"
                     "vpternlogd $0xff, %%zmm3, %%zmm3, %%zmm3\n\t"
                     "vpternlogd $0xff, %%zmm4, %%zmm4, %%zmm4\n\t"
                     "vpternlogd $0xff, %%zmm5, %%zmm5, %%zmm5\n\t"
                     "vpternlogd $0xff, %%zmm6, %%zmm6, %%zmm6\n\t"
                     "vpternlogd $0xff, %%zmm7, %%zmm7, %%zmm7\n\t"
                     "vpternlogd $0xff, %%zmm8, %%zmm8, %%zmm8\n\t"
                     "vpternlogd $0xff, %%zmm9, %%zmm9, %%zmm9\n\t"
                     "vpternlogd $0xff, %%zmm10, %%zmm10, %%zmm10\n\t"
                     "vpternlogd $0xff, %%zmm11, %%zmm11, %%zmm11\n\t"
                     "vpternlogd $0xff, %%zmm12, %%zmm12, %%zmm12\n\t"
                     "vpternlogd $0xff, %%zmm13, %%zmm13, %%zmm13\n\t"
                     "vpternlogd $0xff, %%zmm14, %%zmm14, %%zmm14\n\t"
                     "vpternlogd $0xff, %%zmm15, %%zmm15, %%zmm15\n\t"
                     "vpternlogd $0xff, %%zmm16, %%zmm16, %%zmm16\n\t"
                     "vpternlogd $0xff, %%zmm17, %%zmm17, %%zmm17\n\t"
                     "vpternlogd $0xff, %%zmm18, %%zmm18, %%zmm18\n\t"
                     "vpternlogd $0xff, %%zmm19, %%zmm19, %%zmm19\n\t"
                     "vpternlogd $0xff, %%zmm20, %%zmm20, %%zmm20\n\t"
                     "vpternlogd $0xff, %%zmm21, %%zmm21, %%zmm21\n\t"
                     "vpternlogd $0xff, %%zmm22, %%zmm22, %%zmm22\n\t"
                     "vpternlogd $0xff, %%zmm23, %%zmm23, %%zmm23\n\t"
                     "vpternlogd $0xff, %%zmm24, %%zmm24, %%zmm24\n\t"
                     "vpternlogd $0xff, %%zmm25, %%zmm25, %%zmm25\n\t"
                     "vpternlogd $0xff, %%zmm26, %%zmm26, %%zmm26\n\t"
                     "vpternlogd $0xff, %%zmm27, %%zmm27, %%zmm27\n\t"
                     "vpternlogd $0xff, %%zmm28, %%zmm28, %%zmm28\n\t"
                     "vpternlogd $0xff, %%zmm29, %%zmm29, %%zmm29\n\t"
                     "vpternlogd $0xff, %%zmm30, %%zmm30, %%zmm30\n\t"
                     "vpternlogd $0xff, %%zmm31, %%zmm31, %%zmm31\n\t"
                     "kxnorw %%k0, %%k0, %%k1\n\t"
                     "kxnorw %%k0, %%k0, %%k2\n\t"
                     "kxnorw %%k0, %%k0, %%k3\n\t"
                     "kxnorw %%k0, %%k0, %%k4\n\t"
                     "kxnorw %%k0, %%k0, %%k5\n\t"
                     "kxnorw %%k0, %%k0, %%k6\n\t"
                     "kxnorw %%k0, %%k0, %%k7\n\t"
                     "cmpq $0, 48(%[block])\n\t"
                     "je 1f\n\t"
                     "movq 0(%[block]), %%rdi\n\t"
                     "movq 8(%[block]), %%rsi\n\t"
                     "movq 16(%[block]), %%rdx\n\t"
                     "movq 24(%[block]), %%rcx\n\t"
                     "movq 32(%[block]), %%r8\n\t"
                     "movq 40(%[block]), %%r9\n\t"
                     "movq 48(%[block]), %%rax\n\t"
                     "movq %%rsp, %[stack_pointer]\n\t"
                     "subq $128, %%rsp\n\t"
                     "andq $-64, %%rsp\n\t"
                     "call *%%rax\n\t"
                     "movq %[stack_pointer], %%rsp\n\t"
                     "1:\n\t"
                     "vmovdqu64 %%zmm0, 0(%[out])\n\t"
                     "vmovdqu64 %%zmm1, 64(%[out])\n\t"
                     "vmovdqu64 %%zmm2, 128(%[out])\n\t"
                     "vmovdqu64 %%zmm3, 192(%[out])\n\t"
                     "vmovdqu64 %%zmm4, 256(%[out])\n\t"
                     "vmovdqu64 %%zmm5, 320(%[out])\n\t"
                     "vmovdqu64 %%zmm6, 384(%[out])\n\t"
                     "vmovdqu64 %%zmm7, 448(%[out])\n\t"
                     "vmovdqu64 %%zmm8, 512(%[out])\n\t"
                     "vmovdqu64 %%zmm9, 576(%[out])\n\t"
                     "vmovdqu64 %%zmm10, 640(%[out])\n\t"
                     "vmovdqu64 %%zmm11, 704(%[out])\n\t"
                     "vmovdqu64 %%zmm12, 768(%[out])\n\t"
                     "vmovdqu64 %%zmm13, 832(%[out])\n\t"
                     "vmovdqu64 %%zmm14, 896(%[out])\n\t"
                     "vmovdqu64 %%zmm15, 960(%[out])\n\t"
                     "vmovdqu64 %%zmm16, 1024(%[out])\n\t"
                     "vmovdqu64 %%zmm17, 1088(%[out])\n\t"
                     "vmovdqu64 %%zmm18, 1152(%[out])\n\t"
                     "vmovdqu64 %%zmm19, 1216(%[out])\n\t"
                     "vmovdqu64 %%zmm20, 1280(%[out])\n\t"
                     "vmovdqu64 %%zmm21, 1344(%[out])\n\t"
                     "vmovdqu64 %%zmm22, 1408(%[out])\n\t"
                     "vmovdqu64 %%zmm23, 1472(%[out])\n\t"
                     "vmovdqu64 %%zmm24, 1536(%[out])\n\t"
                     "vmovdqu64 %%zmm25, 1600(%[out])\n\t"
                     "vmovdqu64 %%zmm26, 1664(%[out])\n\t"
                     "vmovdqu64 %%zmm27, 1728(%[out])\n\t"
                     "vmovdqu64 %%zmm28, 1792(%[out])\n\t"
                     "vmovdqu64 %%zmm29, 1856(%[out])\n\t"
                     "vmovdqu64 %%zmm30, 1920(%[out])\n\t"
                     "vmovdqu64 %%zmm31, 1984(%[out])\n\t"
                     "kmovw %%k1, %%eax\n\t"
                     "movq %%rax, 2048(%[out])\n\t"
                     "kmovw %%k2, %%eax\n\t"
                     "movq %%rax, 2056(%[out])\n\t"
                     "kmovw %%k3, %%eax\n\t"
                     "movq %%rax, 2064(%[out])\n\t"
                     "kmovw %%k4, %%eax\n\t"
                     "movq %%rax, 2072(%[out])\n\t"
                     "kmovw %%k5, %%eax\n\t"
                     "movq %%rax, 2080(%[out])\n\t"
                     "kmovw %%k6, %%eax\n\t"
                     "movq %%rax, 2088(%[out])\n\t"
                     "kmovw %%k7, %%eax\n\t"
                     "movq %%rax, 2096(%[out])\n\t"
                     : [stack_pointer] "=&r"(stack_pointer)
                     : [block] "r"(block), [out] "r"(avx512_registers)
                     : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
                       "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "xmm16",
                       "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23", "xmm24",
                       "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31", "k1", "k2",
                       "k3", "k4", "k5", "k6", "k7", "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                       "r10", "r11", "cc", "memory");
    // The block wrote stack_pointer, and nothing reads it after the block.
    (void)stack_pointer;
}

// Whether every stored word is value, a mask register's word value's low 16
// bits. Where one is not, *at takes its index in avx512_registers.
static int avx512_registers_hold(uint64_t value, size_t *at) {
    for (size_t i = 0; i < AVX512_STORED_WORDS; i++) {
        uint64_t want =
            i < AVX512_VECTOR_STORED_WORDS ? value : value & AVX512_MASK_BITS;
        if (avx512_registers[i] != want) {
            *at = i;
            return 0;
        }
    }
    return 1;
}

// The register that stored word at, for a failure's message.
static void avx512_register_name(size_t at, char *name, size_t size) {
    if (at < AVX512_VECTOR_STORED_WORDS) {
        (void)snprintf(name, size, "zmm%zu word %zu", at / AVX512_VECTOR_WORDS,
                       at % AVX512_VECTOR_WORDS);
    } else {
        (void)snprintf(name, size, "k%zu", at - AVX512_VECTOR_STORED_WORDS + 1);
    }
}

// 0 where call leaves zero in zmm0 to zmm31 and k1 to k7, and 1 after a
// line on stderr where it does not. The block with no call runs first and
// must store every bit set, so a zero after call is call's. what names the
// call in the line.
static int avx512_call_clears(avx512_call call, const char *what) {
    avx512_call none = {
        NULL, {0, 0, 0, 0, 0, 0}
    };
    size_t at = 0;
    char name[32];
    avx512_set_call_store(&none);
    if (!avx512_registers_hold(UINT64_MAX, &at)) {
        avx512_register_name(at, name, sizeof name);
        (void)fprintf(stderr, "%s: the block of assembly left %s unset, so it tests nothing\n",
                      what, name);
        return 1;
    }
    avx512_set_call_store(&call);
    if (!avx512_registers_hold(0, &at)) {
        avx512_register_name(at, name, sizeof name);
        (void)fprintf(stderr, "%s: %s holds 0x%016llx after the call\n", what, name,
                      (unsigned long long)avx512_registers[at]);
        return 1;
    }
    return 0;
}

#endif
