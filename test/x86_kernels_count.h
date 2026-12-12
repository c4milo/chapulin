// The calls bin/x86_kernels_test counts into an x86-64 host object's
// kernels (docs/decisions.md 89, 90, 107, 110, 128 and 130):
// chacha20_avx2.c's chacha20_avx2_xor, chacha20_avx512.c's
// chacha20_avx512_xor, gcm_vaes.c's three entries, gcm_avx512_kernel.c's
// four functions, the three session calls of mlkem_avx2.c,
// poly1305_avx2.c's poly1305_avx2_blocks_native, poly1305_ifma.c's
// poly1305_ifma_blocks_native and sha512_avx2.c's
// sha512_avx2_compress_blocks.
// test/x86_kernels_count.c defines the fifteen, each as a count and a call
// to the code it stands beside, which computes the same bytes, and the
// binary links that file in place of the kernel sources. gcm_avx512.c's
// two entries stay, so the binary reads that each call of the 512-bit
// kernel is followed by avx512_wipe_registers, which
// test/rsa_ifma_sign_count.c counts. So the library's
// sources run unchanged, no instruction of a kernel runs, and the test
// reads which calls the library sent to a kernel, on any x86-64 CPU. The
// binary counts the calls into rsa_ifma.c's rsa_ifma_public the same way,
// through test/rsa_ifma_count.h.
//
// The names are this test's alone, as test/aes_runtime_count.h's are.
#ifndef CH_TEST_X86_KERNELS_COUNT_H
#define CH_TEST_X86_KERNELS_COUNT_H

#include <stdint.h>

// Calls to chacha20_avx2_xor and to chacha20_avx512_xor.
extern unsigned long x86_avx2_calls;
extern unsigned long x86_avx512_calls;
// Calls to gcm_seal_passes_vaes, gcm_open_passes_vaes and
// gcm_counter_blocks_vaes.
extern unsigned long x86_vaes_seal_calls;
extern unsigned long x86_vaes_open_calls;
extern unsigned long x86_vaes_counter_calls;
// Calls to gcm_avx512_kernel.c's seals and opens, at either key size.
extern unsigned long x86_gcm_avx512_seal_calls;
extern unsigned long x86_gcm_avx512_open_calls;
// Calls to the three session calls of mlkem_avx2.c, ML-KEM's copy for the
// four-way Keccak (docs/decisions.md 107): mlkem_keygen_dk_rank_avx2,
// mlkem_encaps_derand_rank_avx2 and mlkem_decaps_rank_avx2.
extern unsigned long x86_mlkem_keygen_calls;
extern unsigned long x86_mlkem_encaps_calls;
extern unsigned long x86_mlkem_decaps_calls;
// The ch_cfg.cpu value the last of those three calls took, which picks the
// form of the four-way Keccak inside the copy (docs/decisions.md 311).
extern uint32_t x86_mlkem_cpu;
// Calls to the two forms of the four-way permutation, keccak_avx2.c's
// keccak_avx2_permute and keccak_avx512.c's keccak_avx512_permute. Their
// stand-ins count and compute nothing: test/x86_kernels_keccak.h reads the
// form keccak_avx2.h's keccak_avx2_permute_cpu picks, and no state
// (docs/decisions.md 311).
extern unsigned long x86_keccak_avx2_calls;
extern unsigned long x86_keccak_avx512_calls;
// Calls to poly1305_avx2_blocks_native, the AVX2 Poly1305 kernel's entry
// in poly1305.c's native copy (docs/decisions.md 110).
extern unsigned long x86_poly1305_avx2_calls;
// Calls to poly1305_ifma_blocks_native, the AVX-512 IFMA Poly1305 kernel's
// entry in the same copy.
extern unsigned long x86_poly1305_ifma_calls;
// Calls to sha512_avx2_compress_blocks, SHA-512's compression function with
// its message schedule in AVX2 registers (docs/decisions.md 128).
extern unsigned long x86_sha512_avx2_calls;
// Calls to sha3_hw.c's x86-64 copy that run the permutation: sha3_256_hw,
// sha3_512_hw, shake_absorb_hw and shake_squeeze_hw (docs/decisions.md 217).
extern unsigned long x86_sha3_bmi_calls;
// Calls to aead_avx2.c's aead_avx2_seal and aead_avx2_open, the one-pass
// ChaCha20-Poly1305 (docs/decisions.md 199).
extern unsigned long x86_aead_avx2_seal_calls;
extern unsigned long x86_aead_avx2_open_calls;
// Calls to aead_avx512.c's aead_avx512_seal and aead_avx512_open, the
// AVX-512 one pass (docs/decisions.md 226).
extern unsigned long x86_aead_avx512_seal_calls;
extern unsigned long x86_aead_avx512_open_calls;

#endif
