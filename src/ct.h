// Constant-time byte operations. Everything in the stack that touches
// secret bytes compares through ct_memeq and wipes through ct_wipe; no
// secret ever decides a branch or a memory index anywhere else either.
#ifndef CH_CT_H
#define CH_CT_H

#include <stddef.h>
#include <stdint.h>

// chapulin needs a size_t of at least 32 bits, and every CI lane has one.
// A narrower size_t would truncate counts the code keeps in one, such as
// the records an AES-GCM write key has left, up to 2^24 - 1 (tls_write.c),
// so a build for such a target stops here. test/size-floor.sh checks that
// a 16-bit target fails here and a 32-bit one compiles.
_Static_assert(SIZE_MAX >= 0xFFFFFFFFU, "chapulin needs a size_t of at least 32 bits");

// 1 if a[0..n) == b[0..n), 0 otherwise. Time depends only on n.
uint32_t ct_memeq(const uint8_t *a, const uint8_t *b, size_t n);

// Writes zero to p[0..n) and nothing else. Every store goes through a
// volatile lvalue, so no compiler can delete the writes, even when the
// caller never reads the buffer again, and ct_wipe calls no memset
// (ct_wipe.c says why). p may be null when n is 0.
void ct_wipe(void *p, size_t n);

// CT_DECLASSIFY(p, n) marks the n bytes at p as a value that is not secret
// past this point: a verdict the caller sees, such as a tag check or a
// range check, or a value the protocol publishes, such as ECDSA's r and s.
// Each call says which, and the code branches on the bytes after it. The
// macro expands to nothing in every build but one: the taint lane's test
// binary, which -DCH_CT_TAINT builds (make ct-taint, docs/decisions.md 155).
// There it tells Valgrind's Memcheck that the bytes are defined, so the
// branch on them is no report. The Makefile refuses the define for every
// other build.
#ifdef CH_CT_TAINT
#include <valgrind/memcheck.h>
#define CT_DECLASSIFY(p, n) ((void)VALGRIND_MAKE_MEM_DEFINED((p), (n)))
#else
#define CT_DECLASSIFY(p, n) ((void)0)
#endif

// ct_memeq for a verdict the caller sees, such as a tag check or an
// assertion: the same answer in the same time, marked public by
// CT_DECLASSIFY before the caller branches on it.
static inline uint32_t ct_memeq_public(const uint8_t *a, const uint8_t *b, size_t n) {
    uint32_t verdict = ct_memeq(a, b, n);
    CT_DECLASSIFY(&verdict, sizeof verdict);
    return verdict;
}

// Whether the target's widening multiply is constant-time is a claim about
// silicon, and no architecture macro carries it.
//
// This header used to grant __x86_64__ and __aarch64__ that claim, and refuse
// riscv for lacking one. The refusal was right and the grants were not, on the
// same evidence: RISC-V publishes Zkt to attest data-independent latency, Arm
// publishes FEAT_DIT and Intel publishes DOITM, and all three exist because
// the base architectures do not promise it. A part that does not declare the
// feature promises nothing, whichever vendor made it. The mechanism cannot be
// repaired either -- clang defines no __ARM_FEATURE_DIT even at
// -march=armv8.4-a+dit, so the preprocessor cannot tell a part that has it
// from one that does not.
//
// So there is no list. Every target gets the decomposition unless its build
// says otherwise, which is the safe default: being wrong about a part costs
// speed, where the old default cost the guarantee silently.
//
// Three macros steer it, and CH_CT_WIDEMUL wins over the other two:
//
//   CH_NATIVE_WIDEMUL  the build of a device object asserts that the
//                      widening multiply it runs, the 32x32->64 multiply
//                      below, takes a time that does not depend on its
//                      operands. The Makefile passes it for the test
//                      binaries of the portable code, where nothing secret
//                      is at risk and solver time is; firmware passes it
//                      only with a vendor statement. `make lib
//                      WIDEMUL=native` puts it in the packaged object, and
//                      the object's cc-stamp records it.
//   CH_CPU_RUNTIME     a host object (cpu_cfg.h), which holds both
//                      multiplies, and each session's
//                      CH_CPU_CONSTANT_TIME_MULTIPLY bit in ch_cfg.cpu
//                      picks one. A file built on the multiply
//                      compiles under its own names on the
//                      decomposition, and again as <file>_native.c,
//                      whose widemul_native.h defines
//                      CH_WIDEMUL_NATIVE_COPY and names every function
//                      _native. That copy alone takes the native
//                      multiply, scalar or vector, and widemul.h's
//                      dispatchers run it for a session with the bit
//                      alone. The vector multiply is the lane multiply of
//                      poly1305_vector.c, NEON's UMULL and UMLAL or SSE2's
//                      PMULUDQ, which only that copy holds, so the bit
//                      states its timing too (docs/decisions.md 83). On
//                      x86-64 the copy also holds poly1305_avx2.c's
//                      VPMULUDQ, whose timing the bit states
//                      (docs/decisions.md 110), and poly1305_ifma.c's
//                      AVX-512 IFMA products, whose timing the bit
//                      states too, as the paragraph on IFMA below says.
//                      X25519's second copy is x25519_wide.c's
//                      field, on ct_mul128 below, which the same
//                      dispatchers run for the same sessions. The build
//                      states nothing about the part:
//                      the caller's bit does, for the CPU and the mode
//                      the session runs in. So the build refuses
//                      CH_NATIVE_WIDEMUL beside it, which would give the
//                      decomposed copy the native multiply too
//                      (docs/decisions.md 87 and 89).
//   CH_CT_WIDEMUL      force the decomposition, whatever else is set.
//                      bin/timing and proof/ctwidemul_harness.c use it to
//                      measure and prove the path that ships, and
//                      `make ct-widemul-check` runs the unit, ML-KEM and
//                      Wycheproof vectors over it.
//
// What the decomposition rests on, stated plainly: it removes the 32-to-64
// multiply, and what is left is the 32-to-32 one. ARM documents that as
// single-cycle on the M3, so the guarantee is complete there. mips32r2 is
// weaker -- GCC's 4K scheduler model says the 3-operand mul stalls by operand
// size, so the decomposition narrows every operand to 16 bits and makes the
// sequence uniform, but the residual timing of mul itself is undocumented. A
// part that must not depend on that needs a build with no multiply
// instruction at all, which softmul.c supplies only where the compiler
// already emits calls (a core with no multiplier). Closing that gap for a
// core that has a variable-time multiplier is not done.
//
// See https://github.com/c4milo/chapulin/issues/53.
#if defined(CH_CPU_RUNTIME) && defined(CH_NATIVE_WIDEMUL)
#error "a host object takes the multiply's timing from ch_cfg.cpu: drop -DCH_NATIVE_WIDEMUL"
#endif
#if defined(CH_WIDEMUL_NATIVE_COPY) && !defined(CH_CPU_RUNTIME)
#error "a _native copy (widemul_native.h) compiles into a host object alone"
#endif
#if (defined(CH_NATIVE_WIDEMUL) || defined(CH_WIDEMUL_NATIVE_COPY)) && !defined(CH_CT_WIDEMUL)
#define CH_WIDEMUL_NATIVE 1
#endif

// Whether an AES instruction, or the carry-less multiply GHASH runs on beside
// it, runs in constant time is a claim of the same kind, and so is whether an
// AES peripheral does under AES=extern. -DCH_SUITE_AES_GCM is how a build says
// it carries a TLS cipher suite whose AEAD is AES-GCM, so its AES key is what
// hkdf_expand_label derives from a traffic secret. SUITE=aesgcm declares it,
// and the rules below stop the compiler on that build instead of letting it
// take the table a device object defaults to. The rules sit here rather than
// in cfg.h, beside CH_NATIVE_WIDEMUL rather than beside the trust modes,
// because each is one claim about what a part does with secret operands.
//
// A suite build is one of two objects, and each makes its claim in its own
// place:
//
//   CH_CPU_RUNTIME a host object (cpu_cfg.h), which holds the AES
//                  instructions beside the portable code. The claim is the
//                  caller's, for each session: CH_CPU_CONSTANT_TIME_AES in
//                  ch_cfg.cpu states that this CPU's AES instructions and
//                  its carry-less multiply run in constant time, in the
//                  mode the session's thread runs in. AES-GCM needs both
//                  under one key: the AES rounds produce the keystream and
//                  the hash subkey, and GHASH multiplies by that subkey on
//                  PMULL or PCLMULQDQ (ghash_hw.c). A session without the
//                  bit offers and selects ChaCha20 alone (suite.h), so no
//                  traffic key reaches AES there. The statement covers the
//                  256-bit forms too, VAESENC and VPCLMULQDQ on ymm
//                  registers, which gcm_vaes.c's kernels are to run where
//                  the caller also sets CH_CPU_VAES. docs/decisions.md
//                  entry 50 says why one statement carries both
//                  instructions, and entry 89 why the caller makes it.
//   CH_AES_EXTERN and CH_AES_EXTERN_CONSTANT_TIME
//                  a device object on AES=extern, whose build asserts that
//                  the peripheral behind the image's ch_aes_block runs in
//                  constant time, for AES-128 and AES-256 keys. GHASH runs
//                  on gcm.c's portable multiply under that value, 128
//                  masked steps per block with no table and no branch on a
//                  subkey bit, so the flag claims nothing about GHASH.
//                  Firmware defines it only with a vendor statement about
//                  the peripheral. Nothing in this tree can observe a
//                  peripheral's timing, so the statement is the whole
//                  claim. docs/decisions.md entry 68 says why it stays a
//                  build statement.
//
// A device object on AES=soft reads a 256-byte S-box at an index computed
// from the key, so it takes no suite. CH_NATIVE_AES, the build's statement
// about the AES instructions before docs/decisions.md 89, is gone, and a
// build that still writes it stops here rather than stating nothing.
//
// INV-26 in docs/invariants.md states the bound these keep and what the
// refused build would still need. test/quic-builds.sh is the catch target.
#ifdef CH_NATIVE_AES
#error "CH_NATIVE_AES is gone: a host object's caller states the AES timing (cpu_cfg.h)"
#endif
#ifdef CH_SUITE_AES_GCM
#if !defined(CH_CPU_RUNTIME) && !defined(CH_AES_EXTERN)
#error "CH_SUITE_AES_GCM needs a host object or AES=extern: the AES=soft S-box reads the key"
#endif
#if defined(CH_AES_EXTERN) && !defined(CH_AES_EXTERN_CONSTANT_TIME)
#error "CH_SUITE_AES_GCM on AES=extern needs -DCH_AES_EXTERN_CONSTANT_TIME (aes_block.h)"
#endif
#endif

// The wide X25519 field (x25519_wide.c), which a host object holds beside
// x25519.c's, multiplies two 64-bit words into a 128-bit product: MUL and
// UMULH on arm64, MUL or MULX on x86-64. Whether that multiply runs in
// constant time is a claim about silicon of the same kind as the one about
// the 32x32->64 multiply, and one statement covers both: the caller's
// CH_CPU_CONSTANT_TIME_MULTIPLY bit in ch_cfg.cpu. The two vendor lists a
// caller can cite name both widths, and each holds only in the mode its
// vendor names (cpu_cfg.h). Arm lists MADD, whose alias MUL is, and UMULH
// among the instructions whose timing is independent of their data while
// PSTATE.DIT is 1, on a core that implements FEAT_DIT. Intel lists MUL,
// IMUL and MULX among its data operand independent timing (DOIT)
// instructions, which on Ice Lake, Gracemont and later parts holds only
// while the operating system has set IA32_UARCH_MISC_CTL[DOITM]. Nothing in
// this tree sets either mode. widemul.h calls the field for a session with
// the bit alone, and no build define makes it run.
//
// On x86-64 the same statement covers AVX-512 IFMA's 52-bit products,
// VPMADD52LUQ and VPMADD52HUQ, which multiply eight pairs of 52-bit digits
// and add bits 51..0 or bits 103..52 of each product to a 64-bit lane.
// For a session whose ch_cfg.cpu holds CH_CPU_AVX512_IFMA beside the bit,
// rsa_sign64.c runs RSA signing's exponentiations and its check on them,
// and on its 64-bit words for every other (docs/decisions.md 120), and
// poly1305.c's native copy runs Poly1305's long updates on them in
// poly1305_ifma.c (docs/decisions.md 121).
//
// The field needs unsigned __int128, the type of the product, which gcc
// and clang have on 64-bit targets and on none of the 32-bit targets this
// tree builds for. The host test requires the type, and cpu_cfg.h refuses
// CH_CPU_RUNTIME for a target without it, so the multiply below exists in
// a host object alone. docs/decisions.md entries
// 52 and 89 say why the field is a host object's and why it shares the
// multiply's bit. INV-34 in docs/invariants.md states the word bounds the
// field keeps.
#ifdef CH_CPU_RUNTIME
// The product type of ct_mul128. C11 has no 128-bit integer, and
// __extension__ keeps -Wpedantic from saying so.
__extension__ typedef unsigned __int128 ct_u128;

// a * b, widened to 128 bits, on the multiply the session's
// CH_CPU_CONSTANT_TIME_MULTIPLY bit states. It is a function rather than
// an operator at each call so that proof/x25519_wide_stubs.h can replace
// it with a contract, the way proof/x25519_stubs.h replaces ct_widemul_s.
static inline ct_u128 ct_mul128(uint64_t a, uint64_t b) {
    return (ct_u128)a * b;
}
#endif

// a * b, widened, using only 32-to-32 multiplies.
//
// A 32-to-64 multiply is variable-time on some cores -- the Cortex-M3's umull
// returns sooner when both operands are below 65536, and has undocumented
// early exits on zero and powers of two, which has been used to extract
// Curve25519 keys. Its 32-to-32 mul is constant-time, so four 16x16 products
// and a recombination out of shifts and adds are not. The operands' halves are
// full width by construction, so nothing here depends on the values (INV-16,
// https://github.com/c4milo/chapulin/issues/53).
//
// The recombination is Hacker's Delight's mulhu ladder in 32-bit arithmetic,
// and the two words meet only in the last line. None of its sums can
// overflow: each product is at most (2^16-1)^2, each shifted-down piece at
// most 2^16-1, and t, w1 and hi are one product plus one or two such pieces.
// Keeping every sum in 32 bits is what defeats gcc: `(uint64_t)lh + hl`, the
// form this used to take, is a 64-bit sum of a product gcc can prove fits 32
// bits, and gcc's widening_mul pass turns that into one umlal per call on the
// M3 (45 in poly1305 at -O2, where it widened more of the sum)
// (https://github.com/c4milo/chapulin/issues/106). Here nothing is widened
// before an add, so there is nothing for the pass to find.
//
// gcc's other route is a machine pattern, not a pass: on mips32r2 a 32-bit
// `product + x` is one madd through the HI/LO pair, and at -O2 the register
// allocator takes it for two of the 75 such sums poly1305's block inlines,
// on the same 16-bit halves. lint-wide-multiply-gcc records those two under
// the mips gcc at -O2 (WIDEMUL_CEILING_SPEC in the Makefile). The one form
// that hands gcc no such sum splits every product into 16-bit columns before
// any add, and costs 38% of AEAD seal on mips32r2, so this ladder stays
// (https://github.com/c4milo/chapulin/issues/122).
//
// A compiler can add a pattern, so the form proves nothing by itself:
// lint-wide-multiply and lint-wide-multiply-gcc read what each compiler emits
// and hold every file at its recorded ceiling, and ct_widemul_opaque below is
// the one caller shape that needed a different form.
static inline uint64_t ct_widemul(uint32_t a, uint32_t b) {
#ifdef CH_WIDEMUL_NATIVE
    return (uint64_t)a * b;
#else
    uint32_t al = a & 0xFFFFU;
    uint32_t ah = a >> 16;
    uint32_t bl = b & 0xFFFFU;
    uint32_t bh = b >> 16;
    uint32_t ll = al * bl;
    uint32_t lh = al * bh;
    uint32_t hl = ah * bl;
    uint32_t hh = ah * bh;
    uint32_t t = hl + (ll >> 16);
    uint32_t w1 = (t & 0xFFFFU) + lh;
    uint32_t hi = hh + (t >> 16) + (w1 >> 16);
    uint32_t lo = (w1 << 16) | (ll & 0xFFFFU);
    return ((uint64_t)hi << 32) | lo;
#endif
}

// a * b, widened, for a caller whose operands the compiler can prove narrow.
//
// ct_widemul is four 16x16 products, and the optimiser is entitled to drop the
// ones it can prove are zero. Where it proves a whole half zero it collapses
// the remainder and may re-synthesize the widening instruction the
// decomposition existed to avoid: clang 22 at -Os does exactly that for
// mlk_compress on rv32imac, emitting slli then mulhu on the path that decodes
// the shared secret.
//
// Reading the operands through volatile stops the inference, at the cost of a
// store and a load each. That is why this is a separate entry rather than
// ct_widemul's behaviour: the barrier costs 45% of poly1305's block on a
// Cortex-M3, and poly1305 does not need it -- its operands are wide by
// construction, so nothing is provably zero. Use this only where a caller's
// operand has a compile-time bound under 2^16, and say so at the call site.
//
// The recombination is not ct_widemul's. mlk_compress reads only the high
// word of the product, and LLVM's AggressiveInstCombine (foldMulHigh) knows
// the ladder above, and three other shift-and-mask shapes, as the high word
// of a 32x32 product: where the low word is dead it replaces the four
// products with one widening multiply -- umull on the M3, mulhu on rv32imac,
// multu on mips32r2 -- volatile operands or not
// (https://github.com/c4milo/chapulin/issues/106). It does not know a carry
// taken as a compare, `sum < addend`, so this form takes its two carries that
// way. It costs more than the ladder, which is why ct_widemul does not use it.
static inline uint64_t ct_widemul_opaque(uint32_t a, uint32_t b) {
#ifdef CH_WIDEMUL_NATIVE
    return (uint64_t)a * b;
#else
    volatile uint32_t va = a;
    volatile uint32_t vb = b;
    uint32_t oa = va;
    uint32_t ob = vb;
    uint32_t al = oa & 0xFFFFU;
    uint32_t ah = oa >> 16;
    uint32_t bl = ob & 0xFFFFU;
    uint32_t bh = ob >> 16;
    uint32_t ll = al * bl;
    uint32_t lh = al * bh;
    uint32_t hl = ah * bl;
    uint32_t hh = ah * bh;
    uint32_t mid = lh + hl;
    uint32_t mid_carry = (uint32_t)(mid < lh);
    uint32_t lo = ll + (mid << 16);
    uint32_t lo_carry = (uint32_t)(lo < ll);
    uint32_t hi = hh + (mid >> 16) + (mid_carry << 16) + lo_carry;
    return ((uint64_t)hi << 32) | lo;
#endif
}

// a * k for a 64-bit a and a small constant k, low 64 bits.
//
// Writing a constant multiply as shifts does not work: the optimiser
// recognises the pattern and emits the wide multiply again. Routing the
// low half through ct_widemul survives, because four 16x16 products are
// not a shape it folds back.
static inline uint64_t ct_mulsmall(uint64_t a, uint32_t k) {
#ifdef CH_WIDEMUL_NATIVE
    return a * k;
#else
    uint64_t lo = ct_widemul((uint32_t)a, k);
    uint32_t hi = (uint32_t)(a >> 32) * k; // only the low 32 bits survive the shift
    return lo + ((uint64_t)hi << 32);
#endif
}

// The signed form: Hacker's Delight's mulhs ladder, which is ct_widemul's
// with each high half sign-extended and the two shifts that carry t and w1
// into the high word arithmetic. A low half is a value in [0, 2^16) and a
// high half one in [-2^15, 2^15), so lh, hl and hh are signed products that
// fit 32 bits, and the 32-to-32 multiply returns the low 32 bits of a signed
// product as it does of an unsigned one. None of the sums can overflow as a
// signed value: a product of a high half and a low half lies within
// 2^31 - 2^15 of zero, t adds a piece below 2^16 to one and w1 adds a piece
// below 2^16 to another, and hi is hh, within 2^30 of zero, plus two pieces
// within 2^15. The sums are written on uint32_t, where wrapping is defined,
// and proof/ctwidemul_harness.c proves the product.
//
// No step reads a sign bit by itself, so there is no mask for a compiler to
// turn into a jump. This used to be ct_widemul over the bit patterns with two
// corrections of the high word, `ub & (a >> 31)` and `ua & (b >> 31)`. In
// x25519's mul the first mask is the same for a whole row, and clang for
// x86-64 kept the row's products in vector registers and chose between `ub`
// and zero with a jump on the sign of a word of a field element
// (docs/decisions.md 125). Before that the masks were `0 - (ua >> 31)`, and
// gcc's match.pd rewrote `X & -Y` as `X * Y`, a widening multiply by a secret
// bit (https://github.com/c4milo/chapulin/issues/106).
//
// A right shift of a negative value is the implementation's to define, and
// every compiler chapulin targets defines it as an arithmetic shift.
static inline int64_t ct_widemul_s(int32_t a, int32_t b) {
#ifdef CH_WIDEMUL_NATIVE
    return (int64_t)a * b;
#else
    uint32_t al = (uint32_t)a & 0xFFFFU;
    uint32_t ah = (uint32_t)(a >> 16);
    uint32_t bl = (uint32_t)b & 0xFFFFU;
    uint32_t bh = (uint32_t)(b >> 16);
    uint32_t ll = al * bl;
    uint32_t lh = al * bh;
    uint32_t hl = ah * bl;
    uint32_t hh = ah * bh;
    uint32_t t = hl + (ll >> 16);
    uint32_t w1 = (t & 0xFFFFU) + lh;
    uint32_t hi = hh + (uint32_t)((int32_t)t >> 16) + (uint32_t)((int32_t)w1 >> 16);
    uint32_t lo = (w1 << 16) | (ll & 0xFFFFU);
    return (int64_t)(((uint64_t)hi << 32) | lo);
#endif
}

// ENTRY_FRAME_WORD() is the first statement of an entry that calls its body
// and then the wipe of the stack below (docs/decisions.md 292 and 293). An
// entry's frame is live while its wipe runs, so no wipe covers it. On
// x86-64 a call pushes the return address, so such an entry moves the stack
// by one word more to align it. clang makes that move with a push of rax,
// which the entry did not set. rax holds what the call before left there:
// poly1305_init leaves the last word of the key. So on x86-64 the entry
// holds one word, which takes that place in its frame, and writes zero to
// it. The store goes through a volatile lvalue, so the compiler cannot
// delete it. No code reads the word, and the attribute says so to the
// compiler. No other target of this tree pays for the word: there an
// entry's frame holds the return address and registers that the entry
// saves for its caller. test/chacha-builds.sh names each entry that holds
// the word. The macro stands at the end of this file, so it moves no line of
// a declaration above it. proof/run.sh keys each harness on its preprocessed
// source, which holds those lines.
#ifdef __x86_64__
#define ENTRY_FRAME_WORD() __attribute__((unused)) volatile uintptr_t frame_word = 0
#else
#define ENTRY_FRAME_WORD() ((void)0)
#endif

#endif
