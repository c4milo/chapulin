// What an arm64 kernel leaves in v0 to v31 when it returns. keccak_neon_shake256 holds secret
// lanes in those registers and writes zero to them before it returns (docs/decisions.md 309 and
// 347). No
// stream shows whether it did, so a test reads the registers back, as test/avx2_registers.h does
// for x86-64.
//
// neon_set_call_store sets every bit of the 32 registers, calls the kernel and stores the
// registers, in one block of assembly, so no instruction the compiler picks runs between the
// three. A test runs the same block with no call first, whose stores must hold every bit set, so
// a zero after the call is the call's.
//
// The procedure call standard has a function restore the lower 64 bits of v8 to v15 to its
// caller's values, so those halves hold the block's ones after any call. neon_registers_wiped
// reads them apart: each must hold every bit set, and every other word must hold zero.
//
// Included on arm64 alone, by test/keccak_neon_equiv_test.c.
#ifndef CH_TEST_NEON_REGISTERS_H
#define CH_TEST_NEON_REGISTERS_H

#include <stddef.h>
#include <stdint.h>

#define NEON_REGISTERS 32
#define NEON_REGISTER_WORDS 2

// The kernel as the block of assembly calls it. A test casts the kernel's own pointer to this
// type, which no C call goes through: the block puts the arguments in x0 to x5, where the
// procedure call standard passes the first six integer and pointer arguments, and calls the
// address.
typedef void (*neon_function)(void);

typedef struct {
    neon_function call; // NULL: the block calls nothing
    uintptr_t argument[6];
} neon_call;

// v0 to v31 as the block of assembly stored them, two 64-bit words each, the lower first.
static uint64_t neon_registers[NEON_REGISTERS][NEON_REGISTER_WORDS];

// Every bit of v0 to v31 set, c->call called on c->argument where it is not NULL, and the 32
// registers stored to neon_registers. The block reads the six arguments and the kernel's address
// from block, 8 bytes each in that order, into x0 to x5 and x9 before it sets a vector register.
// It names as changed the 32 vector registers and every general register the standard lets a
// call change, x18 aside, which the platform keeps, so the compiler keeps block and the stores'
// address in registers a call saves.
__attribute__((noinline)) static void neon_set_call_store(const neon_call *c) {
    uintptr_t block[7];
    for (size_t i = 0; i < 6; i++) {
        block[i] = c->argument[i];
    }
    block[6] = (uintptr_t)c->call;
    __asm__ volatile("ldp x0, x1, [%[block]]\n\t"
                     "ldp x2, x3, [%[block], #0x10]\n\t"
                     "ldp x4, x5, [%[block], #0x20]\n\t"
                     "ldr x9, [%[block], #0x30]\n\t"
                     "movi v0.2d, #0xffffffffffffffff\n\tmovi v1.2d, #0xffffffffffffffff\n\t"
                     "movi v2.2d, #0xffffffffffffffff\n\tmovi v3.2d, #0xffffffffffffffff\n\t"
                     "movi v4.2d, #0xffffffffffffffff\n\tmovi v5.2d, #0xffffffffffffffff\n\t"
                     "movi v6.2d, #0xffffffffffffffff\n\tmovi v7.2d, #0xffffffffffffffff\n\t"
                     "movi v8.2d, #0xffffffffffffffff\n\tmovi v9.2d, #0xffffffffffffffff\n\t"
                     "movi v10.2d, #0xffffffffffffffff\n\tmovi v11.2d, #0xffffffffffffffff\n\t"
                     "movi v12.2d, #0xffffffffffffffff\n\tmovi v13.2d, #0xffffffffffffffff\n\t"
                     "movi v14.2d, #0xffffffffffffffff\n\tmovi v15.2d, #0xffffffffffffffff\n\t"
                     "movi v16.2d, #0xffffffffffffffff\n\tmovi v17.2d, #0xffffffffffffffff\n\t"
                     "movi v18.2d, #0xffffffffffffffff\n\tmovi v19.2d, #0xffffffffffffffff\n\t"
                     "movi v20.2d, #0xffffffffffffffff\n\tmovi v21.2d, #0xffffffffffffffff\n\t"
                     "movi v22.2d, #0xffffffffffffffff\n\tmovi v23.2d, #0xffffffffffffffff\n\t"
                     "movi v24.2d, #0xffffffffffffffff\n\tmovi v25.2d, #0xffffffffffffffff\n\t"
                     "movi v26.2d, #0xffffffffffffffff\n\tmovi v27.2d, #0xffffffffffffffff\n\t"
                     "movi v28.2d, #0xffffffffffffffff\n\tmovi v29.2d, #0xffffffffffffffff\n\t"
                     "movi v30.2d, #0xffffffffffffffff\n\tmovi v31.2d, #0xffffffffffffffff\n\t"
                     "cbz x9, 1f\n\t"
                     "blr x9\n\t"
                     "1:\n\t"
                     "stp q0, q1, [%[out]]\n\tstp q2, q3, [%[out], #0x20]\n\t"
                     "stp q4, q5, [%[out], #0x40]\n\tstp q6, q7, [%[out], #0x60]\n\t"
                     "stp q8, q9, [%[out], #0x80]\n\tstp q10, q11, [%[out], #0xa0]\n\t"
                     "stp q12, q13, [%[out], #0xc0]\n\tstp q14, q15, [%[out], #0xe0]\n\t"
                     "stp q16, q17, [%[out], #0x100]\n\tstp q18, q19, [%[out], #0x120]\n\t"
                     "stp q20, q21, [%[out], #0x140]\n\tstp q22, q23, [%[out], #0x160]\n\t"
                     "stp q24, q25, [%[out], #0x180]\n\tstp q26, q27, [%[out], #0x1a0]\n\t"
                     "stp q28, q29, [%[out], #0x1c0]\n\tstp q30, q31, [%[out], #0x1e0]\n\t"
                     :
                     : [block] "r"(block), [out] "r"(neon_registers)
                     : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11",
                       "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22",
                       "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "x0", "x1",
                       "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
                       "x14", "x15", "x16", "x17", "x30", "cc", "memory");
}

// Whether every stored word holds value. Where one does not, *at takes its place: the register
// times NEON_REGISTER_WORDS plus the word.
static int neon_registers_hold(uint64_t value, size_t *at) {
    for (size_t i = 0; i < NEON_REGISTERS; i++) {
        for (size_t j = 0; j < NEON_REGISTER_WORDS; j++) {
            if (neon_registers[i][j] != value) {
                *at = i * NEON_REGISTER_WORDS + j;
                return 0;
            }
        }
    }
    return 1;
}

// Whether the registers hold what a call that wipes them leaves: every bit set in the lower
// half of v8 to v15, which the call restored, and zero in every other word. Where a word does
// not, *at names it as neon_registers_hold does.
static int neon_registers_wiped(size_t *at) {
    for (size_t i = 0; i < NEON_REGISTERS; i++) {
        for (size_t j = 0; j < NEON_REGISTER_WORDS; j++) {
            int restored = i >= 8 && i <= 15 && j == 0;
            if (neon_registers[i][j] != (restored ? UINT64_MAX : 0)) {
                *at = i * NEON_REGISTER_WORDS + j;
                return 0;
            }
        }
    }
    return 1;
}

// The stored word at, as neon_registers_hold names it.
static uint64_t neon_register_word(size_t at) {
    return neon_registers[at / NEON_REGISTER_WORDS][at % NEON_REGISTER_WORDS];
}

#endif
