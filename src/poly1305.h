// Poly1305 one-time authenticator (RFC 8439 §2.5). 26-bit words with
// 64-bit products — portable C11, constant time: no branches or memory
// indices depend on the key or the message.
#ifndef CH_POLY1305_H
#define CH_POLY1305_H

#include <stddef.h>
#include <stdint.h>

#define POLY1305_KEY 32
#define POLY1305_TAG 16

typedef struct {
    uint32_t r[5];   // clamped key half, multiplier
    uint32_t h[5];   // accumulator
    uint32_t pad[4]; // key half added at the end
    uint8_t block[16];
    size_t fill;
} poly1305;

void poly1305_init(poly1305 *p, const uint8_t key[POLY1305_KEY]);
void poly1305_update(poly1305 *p, const uint8_t *in, size_t n);
// Writes the tag and wipes the context.
void poly1305_final(poly1305 *p, uint8_t tag[POLY1305_TAG]);

// The bytes of stack that the update and final entries wipe below their own frame after the
// block loop on the 16x16 decomposition (docs/decisions.md 288): a device object's, and a host
// object's copy under its own names, which compiles to the same code (test/widemul-builds.sh).
// An update that runs no block writes no value of r or of the accumulator, and wipes nothing.
// bin/poly1305_wipe_test measures how deep the loop and the final write under each compiler,
// and requires that inside the length.
#define POLY1305_BELOW_LEN 640

#ifdef CH_CPU_RUNTIME
// The native copies of the entries above that are built on the widening multiply,
// which a host object holds beside them (poly1305_native.c, widemul_native.h) and
// widemul.h's dispatchers call for WIDEMUL_CONSTANT_TIME.
void poly1305_update_native(poly1305 *p, const uint8_t *in, size_t n);
void poly1305_final_native(poly1305 *p, uint8_t tag[POLY1305_TAG]);

// poly1305_update_native without the wipe of the stack below it, for aead_avx512.c's one pass
// alone. aead.c's caller of that pass wipes the stack below the whole pass after it, so no
// byte of it is wiped twice (docs/decisions.md 288).
void poly1305_update_unwiped_native(poly1305 *p, const uint8_t *in, size_t n);

// The bytes of stack that the native copy's update and final entries wipe below their own frame
// after the path they ran (docs/decisions.md 288): POLY1305_NATIVE_BELOW_LEN after the block
// loop, POLY1305_VECTOR_BELOW_LEN after poly1305_vector.c, and POLY1305_AVX2_BELOW_LEN and
// POLY1305_IFMA_BELOW_LEN after the two x86-64 kernels. Each length covers the deepest frames
// its path wrote under every compiler measured, at -Os, -O2 and -O3:
// bin/poly1305_equiv_test and bin/poly1305_equiv_test_os measure each path and require it inside
// its length. The IFMA kernel's depth at -Os was read from the objects (docs/decisions.md 377).
#define POLY1305_NATIVE_BELOW_LEN 512
#define POLY1305_VECTOR_BELOW_LEN 1536
#define POLY1305_AVX2_BELOW_LEN 2688
#define POLY1305_IFMA_BELOW_LEN 2816
#endif

// The three entries below exist in an x86-64 host object whose Poly1305 runs on the native
// multiply. CH_CT_WIDEMUL, which forces the 16x16 decomposition, turns off CH_POLY1305_VECTOR
// in poly1305.c's native copy, and with it CH_POLY1305_AVX2 and CH_POLY1305_IFMA, so the copy
// defines none of them (poly1305_avx2.h, poly1305_ifma.h). They are declared under that
// condition, so a file that calls one where none exists fails to compile, not to link.
#if defined(CH_CPU_RUNTIME) && defined(__x86_64__) && !defined(CH_CT_WIDEMUL)
// poly1305_update_native, with the whole groups of eight blocks of an update that holds
// POLY1305_AVX2_MIN bytes or more of whole blocks on poly1305_avx2.c's kernel (poly1305_native.c,
// poly1305_avx2.h). widemul.h's widemul_poly1305_update_cpu calls it for a session whose
// ch_cfg.cpu holds CH_CPU_AVX2 under the answer WIDEMUL_CONSTANT_TIME.
//
// Requires: a CPU with AVX2.
void poly1305_update_avx2_native(poly1305 *p, const uint8_t *in, size_t n);

// poly1305_update_avx2_native without the wipe of the stack below it, for aead_avx2.c's one
// pass alone, for the reason poly1305_update_unwiped_native gives.
//
// Requires: a CPU with AVX2.
void poly1305_update_avx2_unwiped_native(poly1305 *p, const uint8_t *in, size_t n);

// poly1305_update_native, with the whole groups of sixteen blocks of an update that holds
// POLY1305_IFMA_MIN bytes or more of whole blocks on poly1305_ifma.c's kernel (poly1305_native.c,
// poly1305_ifma.h). widemul.h's widemul_poly1305_update_cpu calls it for a session whose
// ch_cfg.cpu holds CH_CPU_AVX512_IFMA under the answer WIDEMUL_CONSTANT_TIME.
//
// Requires: a CPU with AVX-512F and AVX-512 IFMA.
void poly1305_update_ifma_native(poly1305 *p, const uint8_t *in, size_t n);
#endif

#endif
