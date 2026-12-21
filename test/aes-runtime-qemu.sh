#!/usr/bin/env bash
# Shows that a host object's session runs an instruction set only where its
# caller's ch_cfg.cpu names it (docs/decisions.md 81, 89, 90 and 93). It
# builds host binaries for x86-64 and for arm64, statically, and runs them
# under qemu-x86_64 and qemu-aarch64 on CPU models that lack instructions,
# where each such instruction raises SIGILL.
#
# The x86-64 half, on a model without AES-NI, PCLMULQDQ and AVX2:
#
#   - bin/aes_runtime_test "absent" must pass: the published vectors of
#     RFC 9001 and RFC 9369 Appendix A, byte for byte, on the table and the
#     portable GHASH.
#   - bin/quic_loop_aes and bin/webpki_loop_aes "absent" must pass: whole
#     QUIC and TCP handshakes, resumptions and pin rows between this
#     tree's client and server, both ends stating the probe's bit alone,
#     in the objects that hold the instructions. Their ChaCha20 runs on
#     SSE2.
#   - bin/aes_runtime_test "present" must die of SIGILL, which is what shows
#     the CPU model traps the AES instructions, and so that the runs above
#     executed none.
#   - bin/quic_test_hw's vectors, whose first pass states the AES bit, must
#     die of SIGILL too.
#   - each loop with "cpu 0x9 0x9", both ends stating CH_CPU_AVX2 beside
#     the probe's bit, must die of SIGILL: its records or packets run
#     chacha20_avx2.c's kernel, which shows the model traps AVX2, and so
#     that the runs above executed none of it.
#
# On a model without AVX2 alone, which gcm_vaes.c's kernels need beside
# VAES and VPCLMULQDQ:
#
#   - bin/aes_runtime_test "present" and each loop with "cpu 0x7 0x7" must
#     pass: under the AES bit without CH_CPU_VAES, AES-GCM runs gcm_hw.c's
#     128-bit loops and no kernel.
#   - each loop with "cpu 0x17 0x17", both ends adding CH_CPU_VAES, must
#     die of SIGILL: its AES-GCM runs the kernels.
#
# On the model with every instruction qemu has, where it has the kernels':
#
#   - each loop with one end stating a kernel's bit and the other not, in
#     both orders, must pass: 0xd against 0x5, the AVX2 ChaCha20 against
#     SSE2, 0xf against 0x7, AES-256-GCM's SHA-384 on sha512_avx2.c's
#     kernel against the plain C, and 0x1f against 0x7, the VAES AES-GCM
#     against the 128-bit loops. A qemu that lacks a kernel's instructions
#     skips its rows.
#
# On a model without the SHA extensions:
#
#   - each loop with "cpu 0x5 0x5" and with "cpu 0x7 0x7", both ends
#     leaving CH_CPU_CONSTANT_TIME_SHA256 clear, must pass: the first runs
#     ChaCha20 and its key schedule on SHA-256, the second AES-256-GCM
#     and its key schedule on SHA-384, and every SHA-256 call of both runs
#     sha256.c.
#   - each loop with "cpu 0x25 0x25" and with "cpu 0x27 0x27", the same
#     values with the bit, must die of SIGILL: a session with the bit
#     hashes its transcript on sha256_hw.c's instructions, which shows the
#     model traps them, and so that the runs above executed none.
#   - bin/aes_runtime_test "present" must pass: its rows state the AES bit
#     and no hash bit, so HKDF derives their Initial keys on sha256.c.
#
# On the model with every instruction qemu has, with
# CH_REQUIRE_HASH_INSTRUCTIONS=1 in the environment, so a qemu without
# the SHA extensions fails these rows and does not skip them:
#
#   - bin/sha2_equiv_test must pass: sha256_hw.c against sha256.c over
#     every length and split it tries, and no value of a call in the stack
#     the call leaves (test/sha2_equiv_test.c). It holds sha512.c's first
#     arm, the plain C a host object runs, to its second on both targets,
#     as gcc compiles each (docs/decisions.md 127). For x86-64 it also
#     holds sha512_hw.c over sha512_avx2.c's kernel to that second arm,
#     with CH_REQUIRE_X86_KERNELS=1, so a qemu without AVX2 fails the row:
#     the digests, no word of a call in the stack it leaves, the sums at a
#     multiple of 32 bytes, and ymm0 to ymm15 zero after the kernel
#     (docs/decisions.md 128). The kernel has a body on x86-64 alone, so
#     on an arm64 machine this is the run that holds it.
#   - bin/sha512_test_host and bin/hkdf384_test_host under 0xd, which
#     names CH_CPU_AVX2, must pass for x86-64: FIPS 180-4's SHA-384 and
#     SHA-512 vectors, RFC 4231's HMAC-SHA-384 cases and a
#     TLS_AES_256_GCM_SHA384 key schedule on the kernel.
#   - bin/sha2_equiv_test must pass once more as clang compiles it for
#     x86-64. Of the compilers measured, clang writes the deepest frames
#     of the two SHA-512 compression functions a host object holds: under
#     clang 18.1.3 sha512_compress_blocks writes 264 bytes below its
#     caller and the AVX2 kernel 272, where gcc 13.3's write 200 and 208
#     or 224. clang also addresses slots of sha512_compress_blocks below
#     the stack pointer, in the red zone, which -Wframe-larger-than does
#     not count, so make lint-stack cannot stand in for this run. The
#     wiped lengths SHA512_COMPRESS_BLOCKS_BELOW_LEN and
#     SHA512_AVX2_BELOW_LEN have to cover clang's frames, because
#     build.zig builds the object with clang, and every other run of the
#     binary's stack checks for x86-64 is a gcc build.
#
# For x86-64, compiled and not run:
#
#   - make lint-stack-run must pass for the TRUST=webpki object with
#     SUITE=aesgcm: every frame of an x86-64 host object that holds
#     sha512_hw.c and sha512_avx2.c under its budget, the kernel's under
#     STACK_BUDGET_SHA512_AVX2. sha512_avx2.c has a body on x86-64 alone,
#     so on an arm64 machine this is the run that reads its frame.
#   - each loop with one end stating the SHA-256 bit and the other not, in
#     both orders, must pass: 0x25 against 0x5 and 0x27 against 0x7, so
#     the instructions and sha256.c compute the same transcript hashes
#     and the same keys.
#
# On any model:
#
#   - bin/x86_kernels_test must pass. It counts the calls the library
#     sends to each kernel under each ch_cfg.cpu value and runs none of a
#     kernel's instructions (test/x86_kernels_test.c).
#   - bin/p256_equiv_test must pass for x86-64 and for arm64: the wide
#     P-256 files against the files under their own names
#     (test/p256_equiv_test.c), on the two forms of p256_wide_word.h's
#     carry steps that gcc reads, the intrinsics for x86-64 and the
#     128-bit sums for arm64 (docs/decisions.md 94). clang reads a third
#     form, so a machine whose compiler is clang compiles no line of the
#     intrinsics.
#   - bin/mlkem_vector_equiv_test must pass for x86-64 and for arm64: the
#     vector NTT on SSE2 and on NEON against mlkem_poly.c's loops
#     (test/mlkem_vector_equiv_test.c, docs/decisions.md 101). A machine's
#     own compiler reads one of the file's two arms, so this is the run
#     that holds the other.
#   - bin/mldsa_vector_equiv_test and bin/mldsa_runtime_test must pass for
#     arm64 and for x86-64: ML-DSA-87's lanes on NEON and on AVX2 against
#     the verifier's and the signer's loops, and the count of the calls
#     into the lanes under each ch_cfg.cpu value (docs/decisions.md 172
#     and 174). A machine's own compiler reads one of mldsa_vector.c's two
#     arms, so this is the run that holds the other. The x86-64
#     equivalence runs on the max model with CH_REQUIRE_X86_KERNELS=1, so
#     a qemu without AVX2 fails the row and does not skip it. It also
#     reads ymm0 to ymm15 back as zero after each AVX2 entry.
#
# On the model with every instruction qemu has, which has the AES
# instructions on both architectures:
#
#   - bin/aes_equiv_test must pass for x86-64 and for arm64: aes_hw.c's
#     AES-NI arm and its Arm arm against quic_aes_soft.c's table, and the
#     search of the stack each key expansion leaves
#     (test/aes_equiv_test.c, docs/decisions.md 123). The two arms expand
#     a key in different code, and a machine's own compiler reads one, so
#     this is the run that holds the other.
#
# On the model with every instruction qemu has, with
# CH_REQUIRE_X86_KERNELS=1 in the environment, so a qemu without AVX2
# fails the row and does not skip it:
#
#   - bin/mlkem_avx2_equiv_test must pass for x86-64: the four-way Keccak
#     in AVX2 against sha3.c's SHAKE128, and ML-KEM's copy over it against
#     mlkem.c (test/mlkem_avx2_equiv_test.c, docs/decisions.md 107). Both
#     files have a body on x86-64 alone, so on an arm64 machine this is
#     the run that holds them.
#   - bin/mldsa_avx2_equiv_test must pass for x86-64: ML-DSA-87's
#     four-way sampler of A against mld_sample_ntt, and the calls over it
#     against the calls that take no value
#     (test/mldsa_avx2_equiv_test.c, docs/decisions.md 178).
#   - bin/poly1305_equiv_test must pass for x86-64: the AVX2 Poly1305 and
#     the SSE2 path against poly1305.c's loop, and the search of the stack
#     each leaves for the powers of r (test/poly1305_equiv_test.c,
#     docs/decisions.md 110). The kernel has a body on x86-64 alone.
#
# On any model, for x86-64:
#
#   - bin/tcp_blocking_loop_host and bin/webpki_auth_host must pass. On
#     the stand-ins test/rsa_ifma_count.c, test/rsa_ifma_sign_count.c and
#     test/aead_avx512_count.c, which run no AVX-512 instruction, they
#     count the RSA public operations each caller of the two verifiers
#     sends to AVX-512 IFMA: a pinned CertificateVerify, ch_srv_check's
#     check of the RSA identity, and a webpki chain with RSA links and its
#     CertificateVerify (test/tcp_blocking_loop_ifma.h,
#     test/webpki_auth_ifma.h). The first also counts the handshake's
#     ChaCha20 calls into the AVX-512 kernel. Only an x86-64 object sends
#     any, so on an arm64 machine this is the run that holds the callers.
#   - bin/rsa_addcarry_equiv_test and bin/rsa_sign_equiv_test must pass,
#     built by gcc for x86-64 with rsa_mont64_addcarry.c's rows on: the
#     rows on the _addcarry_u64 form of their add with carry against
#     rsa_mont64.c's loops, and the signer on the rows against the ladder,
#     with the search of the stack below it (docs/decisions.md 122). The
#     host object's rsa_mont64.c must call both row entries under that gcc.
#     A gcc build for x86-64 alone runs the rows, so on a machine whose
#     compiler is clang this is the run that holds them.
#
# On the model with every instruction qemu has, with
# CH_REQUIRE_X86_KERNELS=1 in the environment, so a qemu without AVX2
# fails the row and does not skip it:
#
#   - bin/rsa_avx2_equiv_test must pass for x86-64: rsa_avx2.c's RSA public
#     operation on AVX2 against the same file over its lane model, and
#     rsa_vp1_cpu under CH_CPU_AVX2 against rsa_vp1
#     (test/rsa_avx2_equiv_test.c, docs/decisions.md 122). The kernel has
#     a body on x86-64 alone.
#
# On a model without AES-NI, PCLMULQDQ, AVX2 and the SHA extensions:
#
#   - bin/hash_runtime_test and bin/hash_runtime_exporter_test must pass.
#     They count the calls into each hash's two paths under every
#     ch_cfg.cpu value and run no instruction a bit names
#     (test/hash_runtime_test.c). The first is a QUIC TRUST=webpki object,
#     as the Makefile builds it, so its rows hold the ticket's hash calls
#     (docs/decisions.md 132). The second is a TCP server object, so its
#     rows hold the server's hash calls (test/hash_runtime_srv.h). Each
#     binary links the lists that the Makefile's rule links.
#
# On a model without AVX-512 IFMA, which rsa_ifma.c's kernel runs:
#
#   - bin/webpki_loop_aes with "cpu 0x1 0x1" must pass: its server's
#     ch_srv_check verifies an RSA-PSS signature, and with the probe's bit
#     alone the public operation runs on rsa_mont64.c
#     (test/webpki_loop_runtime.h).
#   - the same loop with "cpu 0x101 0x101", both ends adding
#     CH_CPU_AVX512_IFMA, must die of SIGILL: that check runs the
#     operation on the kernel, which shows the model traps the kernel's
#     instructions, and so that the row above ran none of them.
#
# QEMU's TCG implements no AVX-512 instruction (QEMU 11.1.2 warns that it
# cannot give a model avx512f or avx512ifma), so no model here runs the
# kernel. The nightly's rsa-ifma-sde job runs it under Intel's Software
# Development Emulator (test/platforms.mk, rsa-ifma-sde-check).
#
# The arm64 half holds the SHA-512 bit, which an arm64 object alone
# defines. QEMU's cortex-a72 model has FEAT_AES, FEAT_PMULL and FEAT_SHA256
# and no FEAT_SHA512, and its max model has all four. On cortex-a72:
#
#   - each loop with "cpu 0x25 0x25" and with "cpu 0x27 0x27", both ends
#     leaving CH_CPU_CONSTANT_TIME_SHA512 clear, must pass: the second runs
#     AES-256-GCM, whose key schedule and transcript run SHA-384, on
#     sha512.c.
#   - each loop with "cpu 0x65 0x65" and with "cpu 0x67 0x67", the same
#     values with the bit, must die of SIGILL: a session with the bit
#     hashes its transcript on sha512_hw.c's instructions.
#   - bin/hash_runtime_test and bin/hash_runtime_exporter_test must pass
#     as an arm64 object, which alone compiles the SHA-512 entries they
#     count.
#
# On max, with CH_REQUIRE_HASH_INSTRUCTIONS=1:
#
#   - bin/sha2_equiv_test must pass: sha256_hw.c's arm64 arm against
#     sha256.c, and sha512_hw.c and sha512.c's first arm against
#     sha512.c's second.
#   - each loop with one end stating the SHA-512 bit and the other not, in
#     both orders, must pass: 0x65 against 0x25 and 0x67 against 0x27.
#
# The arm64 half once more as clang compiles it, for the SHA-3 bit: an
# arm64 object holds Keccak on the SHA-3 instructions where clang compiled
# it and nowhere else (docs/decisions.md 99). cortex-a72 has no FEAT_SHA3
# either, and every handshake of the two loops runs ML-KEM. On cortex-a72:
#
#   - each loop with "cpu 0x25 0x25" and with "cpu 0x27 0x27" must pass.
#   - each loop with "cpu 0xa5 0xa5" and with "cpu 0xa7 0xa7", the same
#     values with the SHA-3 bit, must die of SIGILL: a session with the bit
#     runs ML-KEM's hashes on the instructions.
#
# On max, with CH_REQUIRE_HASH_INSTRUCTIONS=1:
#
#   - bin/sha3_hw_equiv_test must pass: sha3_hw.c against sha3.c, and the
#     search of the stack each kind of call leaves.
#   - bin/mlkem_hw_equiv_test must pass: ML-KEM's calls on sha3_hw.c
#     against its calls on sha3.c, each on the path its value names.
#   - each loop with one end stating the SHA-3 bit and the other not, in
#     both orders, must pass: 0xa5 against 0x25 and 0xa7 against 0x27.
#
# No QEMU arm64 model turns FEAT_AES or FEAT_SHA256 off (QEMU 8.2 and
# 10.2), so for those two the arm64 half of the claim rests on the call
# counts bin/aes_runtime_test and bin/hash_runtime_test read and on
# test/aes-runtime-disasm.sh, which finds the instructions in aes_hw.c's,
# ghash_hw.c's, gcm_hw.c's and sha256_hw.c's functions alone.
#
# One argument runs part of this, which is what a violation names as its
# catch when its edit shows on one architecture alone, so that its verdict
# is the same on every machine:
#
#   x86-kernels       bin/x86_kernels_test for x86-64, for the violations
#                     of chacha20.c's use_avx2 and gcm_vaes.h's
#                     gcm_use_vaes
#   sha2-equiv        bin/sha2_equiv_test for x86-64 and for arm64, for the
#                     violations of what sha256_hw.c and sha512_hw.c
#                     compute and wipe
#   sha512-avx2       bin/sha2_equiv_test, bin/sha512_test_host and
#                     bin/hkdf384_test_host for x86-64, for the violations
#                     of sha512_avx2.c's kernel and of the wipe after it,
#                     and under a gcc make lint-schedule-order-gcc, for
#                     the violation of the flag the Makefile gives that
#                     file
#   sha512-stack      make lint-stack-run for the x86-64 host object that
#                     holds sha512_avx2.c, and bin/sha2_equiv_test for
#                     x86-64 built with clang, for the violations of the
#                     kernel's frame budget and of the two wiped lengths
#                     that gcc's frames fit and clang's do not
#   sha3-stack        bin/sha3_equiv_test_host and bin/sha3_hw_equiv_test
#                     for x86-64 with -fno-omit-frame-pointer, built with
#                     gcc and with clang, for the violations of the loops
#                     of keccak_rounds_inverted and keccak_rounds_andn,
#                     whose values fit the registers that remain with rbp
#                     kept
#   sha3-device       bin/sha3_equiv_test as a device object builds it,
#                     for x86-64 and for arm64 under gcc and under clang,
#                     at -O2 and at -Os, and for mips32r2 under gcc, for
#                     the violations of sha3.c's wipe of the stack below
#                     its entries
#   arm64-hash-count  the three counting binaries for arm64, for the
#                     violations of the entries an arm64 object alone
#                     compiles and of the copy gcm_use_eor3 picks
#   p256-equiv        bin/p256_equiv_test for x86-64 and for arm64, for the
#                     violations of the intrinsics in p256_wide_word.h's
#                     carry steps
#   keccak            bin/sha3_hw_equiv_test, bin/mlkem_hw_equiv_test and
#                     bin/mldsa_runtime_test for arm64, built with clang,
#                     for the violations of what sha3_hw.c computes and
#                     leaves on the stack and of the path ML-DSA-87's
#                     hashes take
#   mlkem-vector      bin/mlkem_vector_equiv_test for x86-64 and for arm64,
#                     for the violations of mlkem_vector.c's SSE2 and NEON
#                     arms
#   mldsa-vector      bin/mldsa_vector_equiv_test and bin/mldsa_runtime_test
#                     for arm64 and for x86-64, for the violations of
#                     mldsa_vector.c's two arms and of the dispatch to it
#   poly1305-avx2     bin/poly1305_equiv_test for x86-64, for the
#                     violations of poly1305_avx2.c
#   aead-avx2         bin/aead_avx2_equiv_test for x86-64, for the
#                     violations of aead_avx2.c's one-pass ChaCha20-Poly1305
#                     (docs/decisions.md 199)
#   chacha20-avx2     bin/chacha20_equiv_test for x86-64, for the
#                     violation of chacha20_avx2.c's clear of its
#                     registers
#   vector-neon       bin/chacha20_equiv_test and bin/poly1305_equiv_test
#                     for arm64, for the violations of the NEON arms of
#                     chacha20_vector.c and poly1305_vector.c: the block
#                     in general registers, the residue checks that run
#                     on NEON alone, and the passes of four pairs
#   sve2              bin/chacha20_equiv_test for arm64, built with clang,
#                     for the violations of chacha20_sve2.c's copy of the
#                     128-bit path, at each SVE vector length
#   keccak-neon       bin/keccak_neon_equiv_test for arm64, built with the
#                     arm64 gcc, which runs the plain form, the three states
#                     and the secret streams in both their forms, and with
#                     clang, which runs the SHA-3 form of the pair too, and
#                     bin/mldsa_runtime_test for arm64, for the violations
#                     of keccak_neon.c, its round and its two samplers,
#                     which have a body on arm64 alone (docs/decisions.md
#                     198, 343 and 347)
#   aes-equiv         bin/aes_equiv_test for x86-64 and for arm64, for the
#                     violations of aes_hw.c's two key expansions
#   ghash-equiv       bin/ghash_equiv_test for arm64, for the violations
#                     of gcm_arm64.c, whose whole AEAD has a body on arm64
#                     alone
#   mlkem-avx2        bin/mlkem_avx2_equiv_test for x86-64, for the
#                     violations of keccak_avx2.c and mlkem_avx2.c
#   mldsa-avx2        bin/mldsa_avx2_equiv_test for x86-64, for the
#                     violations of mldsa_avx2.c and its two callers
#   rsa-ifma-callers  bin/tcp_blocking_loop_host and bin/webpki_auth_host
#                     for x86-64, for the violations of the callers that
#                     hand the RSA verifiers a session's ch_cfg.cpu
#   rsa-ifma          bin/webpki_loop_aes for x86-64, its rows on the
#                     model without AVX-512 IFMA alone
#   rsa-addcarry      bin/rsa_addcarry_equiv_test and bin/rsa_sign_equiv_test
#                     for x86-64 under gcc, for the violations of the rows'
#                     intrinsic, their wipes and the define that picks them
#   rsa-avx2          bin/rsa_avx2_equiv_test for x86-64, for the
#                     violations of rsa_avx2_lanes.h's instructions
#   x25519-adx        bin/x25519_adx_equiv_test and bin/widemul_runtime_test
#                     for x86-64, for the violations of x25519_adx.c's
#                     assembly
#   p256-adx          bin/p256_adx_equiv_test, bin/p256_adx_verify_equiv_test
#                     and bin/widemul_runtime_test for x86-64, for the
#                     violations of p256_adx_asm.h's assembly
#   p256-arm64        bin/p256_arm64_equiv_test,
#                     bin/p256_arm64_verify_equiv_test and
#                     bin/widemul_runtime_test for arm64, built with gcc,
#                     for the violations of p256_arm64_asm.h's assembly
#   widemul-dispatch  bin/widemul_runtime_test alone, for x86-64 and for
#                     arm64 under gcc, for the violations of the dispatch
#                     that picks x25519_adx.c's field and the two P-256
#                     copies. The three parts above run it after their
#                     equivalence tests, which take minutes under qemu and
#                     cannot see such a violation (docs/decisions.md 333).
#   rsa-adx           bin/rsa_mont64_adx_test and bin/rsa_sign_equiv_test
#                     for x86-64, for the violations of
#                     rsa_mont64_adx_asm.h's assembly
#   sha3-bmi          bin/sha3_hw_equiv_test, bin/hash_runtime_test,
#                     bin/mlkem_hw_equiv_test and its ML-KEM-1024 twin, and
#                     bin/mldsa_signer_test_host for x86-64, the last on a
#                     model without BMI1 and on one without BMI2 too, for
#                     the violations of sha3_hw.c's x86-64 copy and of the
#                     dispatch that picks it, in mlkem_avx2.c's copy too
#   x86-loops         the x86-64 rows of the two loops, the vectors and the
#                     counting binaries, on each model without what a
#                     ch_cfg.cpu value does not name, for the violations a
#                     handshake on x86-64 alone shows
#   arm64-loops       the arm64 rows of the two loops, as the arm64 gcc and
#                     as clang build them, for the violations a handshake
#                     on arm64 alone shows
#
# The run with no argument runs the rows of the two loops last, after
# every part above. A violation that only those rows catch names
# x86-loops or arm64-loops, so that its check builds and runs those rows
# alone and not the whole run of 20 to 40 minutes.
#
# Linux only: qemu-user runs a Linux binary. X86_CC and ARM64_CC name the
# two compilers. Each is cc by default where cc targets its architecture,
# and x86_64-linux-gnu-gcc or aarch64-linux-gnu-gcc where it does not.
# KECCAK_ARM64_CC names the clang that builds the SHA-3 rows for arm64,
# clang by default; it links with the libraries ARM64_CC's toolchain
# carries. SHA512_X86_64_CLANG names the clang that builds
# bin/sha2_equiv_test for x86-64 a second time, clang by default; it links
# with the libraries X86_CC's toolchain carries. SHA3_X86_64_CLANG names
# the clang that builds bin/sha3_equiv_test_host for x86-64 with the frame
# pointer, clang by default, which links the same way. SHA3_DEVICE_CLANG
# names the clang that builds bin/sha3_equiv_test as a device object for
# x86-64 and for arm64, clang by default, which links the same way.
# MIPS_CC names the gcc that builds it for mips32r2 under -march=mips32r2,
# mips-linux-gnu-gcc by default, and QEMU_MIPS the emulator that runs it. The
# mips job in .github/workflows/check.yml runs this script on every push,
# because the qemu-user package it installs carries both emulators, and
# test/docker-aes-runtime-qemu.sh runs it in a container elsewhere.
cd "$(dirname "$0")/.." || exit 1
# Several runs below must die of SIGILL. Under a core limit above 0,
# qemu-user writes the guest's core file into this directory, and the
# kernel may write qemu's own: 9 MB and 153 MB in an ubuntu:24.04
# container.
ulimit -c 0
only=${1:-}
case "$only" in
"" | x86-kernels | sha2-equiv | sha512-avx2 | sha512-stack | sha3-stack | arm64-hash-count | p256-equiv | keccak | mlkem-vector | \
    mldsa-vector | mlkem-avx2 | mldsa-avx2 | poly1305-avx2 | aead-avx2 | chacha20-avx2 | vector-neon | sve2 | keccak-neon | aes-equiv | ghash-equiv | rsa-ifma-callers | rsa-ifma | \
    rsa-addcarry | rsa-avx2 | x25519-adx | p256-adx | p256-arm64 | widemul-dispatch | rsa-adx | sha3-bmi | sha3-device | x86-loops | arm64-loops) ;;
*)
    echo "usage: $0 [x86-kernels | sha2-equiv | sha512-avx2 | sha512-stack | sha3-stack | arm64-hash-count | p256-equiv | keccak | mlkem-vector | mldsa-vector | mlkem-avx2 | mldsa-avx2 | poly1305-avx2 | aead-avx2 | chacha20-avx2 | vector-neon | sve2 | keccak-neon | aes-equiv | ghash-equiv | rsa-ifma-callers | rsa-ifma | rsa-addcarry | rsa-avx2 | x25519-adx | p256-adx | p256-arm64 | widemul-dispatch | rsa-adx | sha3-bmi | sha3-device | x86-loops | arm64-loops]" >&2
    exit 2
    ;;
esac

# The compiler for one architecture: the one the environment names, or cc
# where cc targets the architecture, or the cross gcc.
compiler_for() { # $1 = the environment's value, $2 = the target's macro, $3 = the cross gcc
    local cc=$1
    if [ -z "$cc" ]; then
        cc=$3
        cc -dM -E -x c /dev/null 2> /dev/null | grep -qw "$2" && cc=cc
    fi
    "$cc" -dM -E -x c /dev/null 2> /dev/null | grep -qw "$2" ||
        { echo "aes-runtime-qemu: $cc does not compile for $2; set X86_CC or ARM64_CC" >&2; exit 1; }
    printf '%s\n' "$cc"
}
# A part that runs one architecture's binaries needs that architecture's
# compiler and emulator alone.
x86_cc=""
arm64_cc=""
x86_qemu=${QEMU_X86_64:-qemu-x86_64}
arm64_qemu=${QEMU_AARCH64:-qemu-aarch64}
if [ "$only" != arm64-hash-count ] && [ "$only" != keccak ] && [ "$only" != ghash-equiv ] &&
    [ "$only" != vector-neon ] && [ "$only" != sve2 ] && [ "$only" != keccak-neon ] && [ "$only" != p256-arm64 ] &&
    [ "$only" != arm64-loops ]; then
    x86_cc=$(compiler_for "${X86_CC:-}" __x86_64__ x86_64-linux-gnu-gcc) || exit 1
    command -v "$x86_qemu" > /dev/null || { echo "aes-runtime-qemu: $x86_qemu is missing" >&2; exit 1; }
fi
if [ "$only" != x86-kernels ] && [ "$only" != mlkem-avx2 ] && [ "$only" != mldsa-avx2 ] &&
    [ "$only" != poly1305-avx2 ] && [ "$only" != aead-avx2 ] &&
    [ "$only" != chacha20-avx2 ] &&
    [ "$only" != rsa-ifma-callers ] && [ "$only" != rsa-ifma ] && [ "$only" != rsa-addcarry ] &&
    [ "$only" != rsa-avx2 ] && [ "$only" != sha512-avx2 ] && [ "$only" != sha512-stack ] &&
    [ "$only" != sha3-stack ] &&
    [ "$only" != x25519-adx ] && [ "$only" != p256-adx ] && [ "$only" != rsa-adx ] && [ "$only" != sha3-bmi ] &&
    [ "$only" != x86-loops ]; then
    arm64_cc=$(compiler_for "${ARM64_CC:-}" __aarch64__ aarch64-linux-gnu-gcc) || exit 1
    command -v "$arm64_qemu" > /dev/null || { echo "aes-runtime-qemu: $arm64_qemu is missing" >&2; exit 1; }
fi
# clang for arm64, the one compiler under which sha3_hw.c has a body, and
# the one here that builds chacha20_sve2.c's copy: gcc 13, Ubuntu
# 24.04's arm64 gcc, ships no <arm_neon_sve_bridge.h>.
keccak_cc=""
if [ -z "$only" ] || [ "$only" = keccak ] || [ "$only" = keccak-neon ] || [ "$only" = sve2 ] ||
    [ "$only" = arm64-loops ]; then
    keccak_cc=${KECCAK_ARM64_CC:-clang}
    "$keccak_cc" --target=aarch64-linux-gnu -dM -E -x c /dev/null 2> /dev/null | grep -qw __clang__ ||
        { echo "aes-runtime-qemu: $keccak_cc is not a clang that compiles for aarch64; set KECCAK_ARM64_CC" >&2; exit 1; }
fi
# clang for x86-64, which builds bin/sha2_equiv_test a second time.
sha512_clang=""
if [ -z "$only" ] || [ "$only" = sha512-stack ]; then
    sha512_clang=${SHA512_X86_64_CLANG:-clang}
    "$sha512_clang" --target=x86_64-linux-gnu -dM -E -x c /dev/null 2> /dev/null | grep -qw __clang__ ||
        { echo "aes-runtime-qemu: $sha512_clang is not a clang that compiles for x86-64; set SHA512_X86_64_CLANG" >&2; exit 1; }
fi
# clang for x86-64, which builds bin/sha3_equiv_test_host with the frame
# pointer.
sha3_clang=""
if [ -z "$only" ] || [ "$only" = sha3-stack ]; then
    sha3_clang=${SHA3_X86_64_CLANG:-clang}
    "$sha3_clang" --target=x86_64-linux-gnu -dM -E -x c /dev/null 2> /dev/null | grep -qw __clang__ ||
        { echo "aes-runtime-qemu: $sha3_clang is not a clang that compiles for x86-64; set SHA3_X86_64_CLANG" >&2; exit 1; }
fi
# clang for x86-64 and arm64, and gcc and qemu for mips32r2, which build
# and run bin/sha3_equiv_test as a device object.
sha3_device_clang=""
mips_cc=""
mips_qemu=${QEMU_MIPS:-qemu-mips}
if [ -z "$only" ] || [ "$only" = sha3-device ]; then
    sha3_device_clang=${SHA3_DEVICE_CLANG:-clang}
    for target in x86_64-linux-gnu aarch64-linux-gnu; do
        "$sha3_device_clang" --target=$target -dM -E -x c /dev/null 2> /dev/null | grep -qw __clang__ ||
            { echo "aes-runtime-qemu: $sha3_device_clang is not a clang that compiles for $target; set SHA3_DEVICE_CLANG" >&2; exit 1; }
    done
    mips_cc=${MIPS_CC:-mips-linux-gnu-gcc}
    "$mips_cc" -dM -E -x c /dev/null 2> /dev/null | grep -qw __mips__ ||
        { echo "aes-runtime-qemu: $mips_cc does not compile for mips; set MIPS_CC" >&2; exit 1; }
    command -v "$mips_qemu" > /dev/null || { echo "aes-runtime-qemu: $mips_qemu is missing" >&2; exit 1; }
fi
x86_out=bin/qemu
arm64_out=bin/qemu-arm64
# bin/sha3_equiv_test as a device object builds it, one binary for each
# target, compiler and level.
device_out=bin/qemu-device
# The binary clang builds for x86-64, and the kernel's object under it.
x86_clang_out=bin/qemu-clang
mkdir -p "$x86_out" "$arm64_out" "$x86_clang_out" "$device_out"
# No -DCH_NATIVE_WIDEMUL: every binary here is a host object, which holds
# both multiplies and whose ct.h refuses the define.
flags=(-Wall -Wextra -Wpedantic -Werror -std=c11 -O2 -D_DEFAULT_SOURCE -static -Isrc -Iinclude/chapulin -Iinclude -I. -Itest
       -DCH_RAND_EXTERN)
runtime=(-DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME)
both=(-DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI)
exporter=(-DCH_EXPORTER -DHKDF_LABEL_MAX=32)
# Each binary links the sources its rule in the Makefile links, one list
# a line, so each list here is the one check links. X86_64_TARGET=yes
# makes each list name avx512_wipe.c where an x86-64 host object holds it,
# whatever this machine's compiler targets.
lists=$(make -s --no-print-directory print-aes-runtime-qemu-srcs X86_64_TARGET=yes) ||
    { echo "aes-runtime-qemu: make print-aes-runtime-qemu-srcs failed" >&2; exit 1; }
read -r -a quic_srcs <<< "$(sed -n 1p <<< "$lists")"
read -r -a tcp_srcs <<< "$(sed -n 2p <<< "$lists")"
read -r -a runtime_test_srcs <<< "$(sed -n 3p <<< "$lists")"
read -r -a quic_test_hw_srcs <<< "$(sed -n 4p <<< "$lists")"
read -r -a kernels_test_srcs <<< "$(sed -n 5p <<< "$lists")"
read -r -a sha2_equiv_srcs <<< "$(sed -n 6p <<< "$lists")"
read -r -a hash_count_srcs <<< "$(sed -n 7p <<< "$lists")"
read -r -a hash_count_quic_srcs <<< "$(sed -n 8p <<< "$lists")"
read -r -a p256_equiv_srcs <<< "$(sed -n 9p <<< "$lists")"
read -r -a sha3_hw_equiv_srcs <<< "$(sed -n 10p <<< "$lists")"
read -r -a mlkem_hw_equiv_srcs <<< "$(sed -n 11p <<< "$lists")"
read -r -a mlkem_vector_equiv_srcs <<< "$(sed -n 12p <<< "$lists")"
read -r -a mlkem_avx2_equiv_srcs <<< "$(sed -n 13p <<< "$lists")"
read -r -a poly1305_equiv_srcs <<< "$(sed -n 14p <<< "$lists")"
read -r -a blocking_counted_srcs <<< "$(sed -n 15p <<< "$lists")"
read -r -a webpki_auth_counted_srcs <<< "$(sed -n 16p <<< "$lists")"
read -r -a aes_equiv_srcs <<< "$(sed -n 17p <<< "$lists")"
read -r -a rsa_addcarry_equiv_srcs <<< "$(sed -n 18p <<< "$lists")"
read -r -a rsa_sign_equiv_srcs <<< "$(sed -n 19p <<< "$lists")"
read -r -a rsa_avx2_equiv_srcs <<< "$(sed -n 20p <<< "$lists")"
read -r -a sha512_test_host_srcs <<< "$(sed -n 21p <<< "$lists")"
read -r -a hkdf384_test_host_srcs <<< "$(sed -n 22p <<< "$lists")"
read -r -a chacha20_equiv_srcs <<< "$(sed -n 23p <<< "$lists")"
read -r -a ghash_equiv_srcs <<< "$(sed -n 24p <<< "$lists")"
read -r -a x25519_adx_equiv_srcs <<< "$(sed -n 25p <<< "$lists")"
read -r -a widemul_runtime_srcs <<< "$(sed -n 26p <<< "$lists")"
read -r -a p256_verify_equiv_srcs <<< "$(sed -n 27p <<< "$lists")"
read -r -a mldsa_vector_equiv_srcs <<< "$(sed -n 28p <<< "$lists")"
read -r -a mldsa_runtime_srcs <<< "$(sed -n 29p <<< "$lists")"
read -r -a mldsa_avx2_equiv_srcs <<< "$(sed -n 30p <<< "$lists")"
read -r -a rsa_mont64_adx_test_srcs <<< "$(sed -n 31p <<< "$lists")"
read -r -a keccak_neon_equiv_srcs <<< "$(sed -n 32p <<< "$lists")"
read -r -a aead_avx2_equiv_srcs <<< "$(sed -n 33p <<< "$lists")"
read -r -a mldsa_signer_host_srcs <<< "$(sed -n 34p <<< "$lists")"
read -r -a hash_count_srv_srcs <<< "$(sed -n 35p <<< "$lists")"
[ "${#hash_count_srv_srcs[@]}" -gt 0 ] ||
    { echo "aes-runtime-qemu: make print-aes-runtime-qemu-srcs printed fewer than thirty-five lists" >&2; exit 1; }
# avx512_wipe.c has a body for x86-64 alone. For arm64 it is a translation
# unit with no declaration, which -Wpedantic refuses, so the arm64 builds
# link these copies of the lists they take, without it. Since the
# four-way Keccak on AVX-512VL (docs/decisions.md 311), ML-KEM's list holds
# it too.
arm64_quic_srcs=()
arm64_tcp_srcs=()
arm64_hash_count_srcs=()
arm64_runtime_test_srcs=()
arm64_ghash_equiv_srcs=()
for src in "${ghash_equiv_srcs[@]}"; do [ "$src" = src/avx512_wipe.c ] || arm64_ghash_equiv_srcs+=("$src"); done
for src in "${quic_srcs[@]}"; do [ "$src" = src/avx512_wipe.c ] || arm64_quic_srcs+=("$src"); done
for src in "${tcp_srcs[@]}"; do [ "$src" = src/avx512_wipe.c ] || arm64_tcp_srcs+=("$src"); done
for src in "${hash_count_srcs[@]}"; do [ "$src" = src/avx512_wipe.c ] || arm64_hash_count_srcs+=("$src"); done
for src in "${runtime_test_srcs[@]}"; do [ "$src" = src/avx512_wipe.c ] || arm64_runtime_test_srcs+=("$src"); done
arm64_mlkem_hw_equiv_srcs=()
for src in "${mlkem_hw_equiv_srcs[@]}"; do [ "$src" = src/avx512_wipe.c ] || arm64_mlkem_hw_equiv_srcs+=("$src"); done
# ML-DSA-87's vector list holds it too since the sixteen lanes (docs/decisions.md 318).
arm64_mldsa_vector_equiv_srcs=()
for src in "${mldsa_vector_equiv_srcs[@]}"; do [ "$src" = src/avx512_wipe.c ] || arm64_mldsa_vector_equiv_srcs+=("$src"); done
# sha512_avx2.c compiles apart from every other source: where gcc compiles
# for x86-64 the Makefile gives that file a flag no other file gets
# (SHA512_AVX2_UNIT there, docs/decisions.md 128). So each list a binary
# for x86-64 links names, in the source's place, the object make's rule
# builds under this script's compiler for x86-64. The arm64 lists keep the
# source, which holds nothing for arm64.
x86_quic_srcs=()
x86_tcp_srcs=()
x86_runtime_test_srcs=()
x86_sha2_equiv_srcs=()
x86_webpki_auth_counted_srcs=()
x86_sha512_test_host_srcs=()
x86_hkdf384_test_host_srcs=()
if [ -n "$x86_cc" ]; then
    x86_unit=$(make -s --no-print-directory sha512-avx2-unit CC="$x86_cc" SHA512_AVX2_UNIT_DIR="$x86_out") &&
        [ -f "$x86_unit" ] ||
        { echo "aes-runtime-qemu: make sha512-avx2-unit built no object under $x86_cc" >&2; exit 1; }
    x86_quic_srcs=("${quic_srcs[@]/#src\/sha512_avx2.c/$x86_unit}")
    x86_tcp_srcs=("${tcp_srcs[@]/#src\/sha512_avx2.c/$x86_unit}")
    x86_runtime_test_srcs=("${runtime_test_srcs[@]/#src\/sha512_avx2.c/$x86_unit}")
    x86_sha2_equiv_srcs=("${sha2_equiv_srcs[@]/#src\/sha512_avx2.c/$x86_unit}")
    x86_webpki_auth_counted_srcs=("${webpki_auth_counted_srcs[@]/#src\/sha512_avx2.c/$x86_unit}")
    x86_sha512_test_host_srcs=("${sha512_test_host_srcs[@]/#src\/sha512_avx2.c/$x86_unit}")
    x86_hkdf384_test_host_srcs=("${hkdf384_test_host_srcs[@]/#src\/sha512_avx2.c/$x86_unit}")
fi

# Runs one binary on a CPU model and requires its exit status. A run that
# must pass prints what it wrote when it does not.
expect_on() { # $1 = qemu, $2 = its binaries' directory, $3 = model, $4 = the status, $5 = what a wrong status means, $6... = binary and arguments
    local emulator=$1 out=$2 model=$3 want=$4 meaning=$5 rc=0
    shift 5
    "$emulator" -cpu "$model" "$out/$1" "${@:2}" > "$out/row.log" 2>&1 || rc=$?
    [ "$rc" -eq "$want" ] && return 0
    [ "$want" -ne 0 ] || cat "$out/row.log" >&2
    echo "aes-runtime-qemu: $emulator on $model, $* exited $rc and not $want: $meaning" >&2
    exit 1
}
expect() { expect_on "$x86_qemu" "$x86_out" "$@"; }
expect_arm64() { expect_on "$arm64_qemu" "$arm64_out" "$@"; }
sigill=132
# QEMU's arm64 model without FEAT_SHA512 and FEAT_SHA3, which has FEAT_AES,
# FEAT_PMULL and FEAT_SHA256.
no_sha512=cortex-a72
no_sha3=cortex-a72
# QEMU's arm64 model without SVE2: cortex-a72 has no SVE at all.
no_sve2=cortex-a72
# QEMU's x86-64 model without AVX-512 IFMA. Its max model has no AVX-512
# instruction today, and the minus sign keeps the rows' meaning on a QEMU
# that adds them.
no_ifma='max,-avx512ifma'
# The two loops that arm64-loops and x86-loops build for their
# architecture: this tree's QUIC and TCP client and server in the
# ROLE=both TRUST=webpki suite object.
loops=(quic_loop_aes webpki_loop_aes)

# bin/webpki_loop_aes for x86-64: this tree's TCP client and server in the
# ROLE=both TRUST=webpki suite object.
build_webpki_loop() {
    "$x86_cc" "${flags[@]}" -DCH_TRANSPORT_TCP_NONBLOCKING "${both[@]}" "${runtime[@]}" \
        -o "$x86_out/webpki_loop_aes" test/webpki_loop_test.c "${x86_tcp_srcs[@]}"
}

# The rows of CH_CPU_AVX512_IFMA. Each row's server runs ch_srv_check under
# its value before the handshake, and that check verifies an RSA-PSS
# signature, on rsa_ifma.c's kernel where the value holds the bit.
rsa_ifma_rows() {
    expect "$no_ifma" 0 "a server without CH_CPU_AVX512_IFMA ran an AVX-512 instruction" \
        webpki_loop_aes cpu 0x1 0x1
    expect "$no_ifma" "$sigill" "a server with CH_CPU_AVX512_IFMA ran no AVX-512 IFMA instruction" \
        webpki_loop_aes cpu 0x101 0x101
}

if [ -z "$only" ] || [ "$only" = x86-kernels ]; then
    "$x86_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING "${runtime[@]}" -o "$x86_out/x86_kernels_test" \
        test/x86_kernels_test.c test/x86_kernels_count.c "${kernels_test_srcs[@]}" || exit 1
    expect max 0 "a call ran a kernel its ch_cfg.cpu value does not name, or ran none where it does" \
        x86_kernels_test
fi
if [ "$only" = x86-kernels ]; then
    echo "aes-runtime-qemu: bin/x86_kernels_test counted each kernel's calls under every ch_cfg.cpu value"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = p256-equiv ]; then
    # The wide P-256 files against the files under their own names, on the
    # two forms of the carry steps that gcc reads: the intrinsics for
    # x86-64 and the 128-bit sums for arm64. Each define names its form, so
    # a row runs it under any compiler, and not the form that compiler
    # would pick.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DP256_WIDE_CARRY=P256_WIDE_CARRY_INTRINSIC \
        -o "$x86_out/p256_equiv_test" test/p256_equiv_test.c "${p256_equiv_srcs[@]}" || exit 1
    expect max 0 \
        "the wide P-256 files on the x86-64 intrinsics and the files under their own names disagree, or a wide call left a word on the stack" \
        p256_equiv_test
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DP256_WIDE_CARRY=P256_WIDE_CARRY_SUM \
        -o "$arm64_out/p256_equiv_test" test/p256_equiv_test.c "${p256_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "the wide P-256 files on the 128-bit sums and the files under their own names disagree, or a wide call left a word on the stack" \
        p256_equiv_test
fi
if [ "$only" = p256-equiv ]; then
    echo "aes-runtime-qemu: bin/p256_equiv_test held the wide P-256 files to the files under their own names, on the intrinsics for x86-64 and on the 128-bit sums for arm64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = mlkem-vector ]; then
    # The vector NTT against mlkem_poly.c's loops, on SSE2 for x86-64 and
    # on NEON for arm64.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/mlkem_vector_equiv_test" \
        test/mlkem_vector_equiv_test.c "${mlkem_vector_equiv_srcs[@]}" || exit 1
    expect max 0 "the vector NTT on SSE2 and src/mlkem_poly.c's loops disagree" mlkem_vector_equiv_test
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$arm64_out/mlkem_vector_equiv_test" \
        test/mlkem_vector_equiv_test.c "${mlkem_vector_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 "the vector NTT on NEON and src/mlkem_poly.c's loops disagree" mlkem_vector_equiv_test
fi
if [ "$only" = mlkem-vector ]; then
    echo "aes-runtime-qemu: bin/mlkem_vector_equiv_test held the vector NTT to src/mlkem_poly.c's loops, on SSE2 for x86-64 and on NEON for arm64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = mldsa-vector ]; then
    # ML-DSA-87's lanes against the verifier's and the signer's loops, and
    # the calls into them under each ch_cfg.cpu value, on NEON for arm64
    # and on AVX2 for x86-64. The rules in the Makefile pass
    # CH_CPU_RUNTIME, and the counting one CH_MLDSA_SIGN_TEST, so these
    # lines do too. The counting binary runs no lane instruction, so it
    # runs on any model.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/mldsa_vector_equiv_test" \
        test/mldsa_vector_equiv_test.c "${mldsa_vector_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_X86_KERNELS=1 expect max 0 \
        "ML-DSA-87's lanes on AVX2 and the loops disagree, or an AVX2 entry left a register written" \
        mldsa_vector_equiv_test
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -o "$x86_out/mldsa_runtime_test" \
        test/mldsa_runtime_test.c "${mldsa_runtime_srcs[@]}" || exit 1
    expect max 0 "an ML-DSA-87 call ran on the AVX2 lanes where its ch_cfg.cpu value does not pick them, or off them where it does" \
        mldsa_runtime_test
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$arm64_out/mldsa_vector_equiv_test" \
        test/mldsa_vector_equiv_test.c "${arm64_mldsa_vector_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 "ML-DSA-87's lanes on NEON and the loops disagree" mldsa_vector_equiv_test
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -o "$arm64_out/mldsa_runtime_test" \
        test/mldsa_runtime_test.c "${mldsa_runtime_srcs[@]}" || exit 1
    expect_arm64 max 0 "an ML-DSA-87 call ran on the lanes where its ch_cfg.cpu value does not pick them, or off them where it does" \
        mldsa_runtime_test
fi
if [ "$only" = mldsa-vector ]; then
    echo "aes-runtime-qemu: bin/mldsa_vector_equiv_test held ML-DSA-87's lanes to the loops on NEON for arm64 and on AVX2 for x86-64, and bin/mldsa_runtime_test counted the calls into them under each ch_cfg.cpu value on both"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = mlkem-avx2 ]; then
    # The four-way Keccak against sha3.c and ML-KEM's copy over it against
    # mlkem.c, which have a body on x86-64 alone.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/mlkem_avx2_equiv_test" \
        test/mlkem_avx2_equiv_test.c "${mlkem_avx2_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_X86_KERNELS=1 expect max 0 \
        "the four-way Keccak and src/sha3.c disagree, or ML-KEM's copy over it and src/mlkem.c do" \
        mlkem_avx2_equiv_test
fi
if [ "$only" = mlkem-avx2 ]; then
    echo "aes-runtime-qemu: bin/mlkem_avx2_equiv_test held the four-way Keccak to src/sha3.c and ML-KEM's copy over it to src/mlkem.c, on AVX2 for x86-64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = mldsa-avx2 ]; then
    # ML-DSA-87's four-way sampler of A against mld_sample_ntt, and the
    # signer's and the verifier's calls over it against the calls that take
    # no value, which have a body on x86-64 alone (docs/decisions.md 178).
    # The rule in the Makefile passes CH_CPU_RUNTIME and CH_MLDSA_SIGN_TEST,
    # so this line does too.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -o "$x86_out/mldsa_avx2_equiv_test" \
        test/mldsa_avx2_equiv_test.c "${mldsa_avx2_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_X86_KERNELS=1 expect max 0 \
        "ML-DSA-87's four-way sampler of A and mld_sample_ntt disagree, or a call over it and the call that takes no value do" \
        mldsa_avx2_equiv_test
fi
if [ "$only" = mldsa-avx2 ]; then
    echo "aes-runtime-qemu: bin/mldsa_avx2_equiv_test held ML-DSA-87's four-way sampler of A to mld_sample_ntt, and the calls over it to the calls that take no value, on AVX2 for x86-64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = poly1305-avx2 ]; then
    # The AVX2 Poly1305 and the SSE2 path against poly1305.c's loop. The
    # kernel has a body on x86-64 alone.
    "$x86_cc" "${flags[@]}" -o "$x86_out/poly1305_equiv_test" test/poly1305_equiv_test.c \
        "${poly1305_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_X86_KERNELS=1 expect max 0 \
        "the AVX2 Poly1305 or the SSE2 path and src/poly1305.c's loop disagree, or a call left a power of r on the stack" \
        poly1305_equiv_test
fi
if [ "$only" = poly1305-avx2 ]; then
    echo "aes-runtime-qemu: bin/poly1305_equiv_test held the AVX2 Poly1305 and the SSE2 path to src/poly1305.c's loop, on AVX2 for x86-64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = aead-avx2 ]; then
    # The one-pass ChaCha20-Poly1305 against the two-pass AEAD, the stack
    # each entry leaves and ymm0 to ymm15 after each. The file has a body
    # on x86-64 alone, and the rule in the Makefile passes CH_CPU_RUNTIME.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/aead_avx2_equiv_test" \
        test/aead_avx2_equiv_test.c "${aead_avx2_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_X86_KERNELS=1 expect max 0 \
        "the one-pass ChaCha20-Poly1305 and the two-pass AEAD disagree, or an entry left the key, a power of r or a register" \
        aead_avx2_equiv_test
fi
if [ "$only" = aead-avx2 ]; then
    echo "aes-runtime-qemu: bin/aead_avx2_equiv_test held the one-pass ChaCha20-Poly1305 to the two-pass AEAD, on AVX2 for x86-64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = chacha20-avx2 ]; then
    # The AVX2 ChaCha20 and the SSE2 path against chacha20.c's loop, and
    # ymm0 to ymm15 after the AVX2 kernel. The kernel has a body on x86-64
    # alone.
    "$x86_cc" "${flags[@]}" -o "$x86_out/chacha20_equiv_test" test/chacha20_equiv_test.c \
        "${chacha20_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_X86_KERNELS=1 expect max 0 \
        "the AVX2 ChaCha20 or the SSE2 path and src/chacha20.c's loop disagree, or the AVX2 kernel left a register it wrote" \
        chacha20_equiv_test
fi
if [ "$only" = chacha20-avx2 ]; then
    echo "aes-runtime-qemu: bin/chacha20_equiv_test held the AVX2 ChaCha20 and the SSE2 path to src/chacha20.c's loop, on AVX2 for x86-64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = vector-neon ]; then
    # The NEON ChaCha20 and Poly1305 against chacha20.c's and poly1305.c's
    # loops, with the searches of the stack each call leaves, which run on
    # NEON alone. avx512_wipe.c has no body for arm64.
    arm64_chacha20_equiv_srcs=()
    for src in "${chacha20_equiv_srcs[@]}"; do
        [ "$src" = src/avx512_wipe.c ] || arm64_chacha20_equiv_srcs+=("$src")
    done
    "$arm64_cc" "${flags[@]}" -o "$arm64_out/chacha20_equiv_test" test/chacha20_equiv_test.c \
        "${arm64_chacha20_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "the NEON ChaCha20 and src/chacha20.c's loop disagree, or a call left the key or a block's words on the stack" \
        chacha20_equiv_test
    "$arm64_cc" "${flags[@]}" -o "$arm64_out/poly1305_equiv_test" test/poly1305_equiv_test.c \
        "${poly1305_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "the NEON Poly1305 and src/poly1305.c's loop disagree, or a call left a power of r on the stack" \
        poly1305_equiv_test
fi
if [ "$only" = vector-neon ]; then
    echo "aes-runtime-qemu: bin/chacha20_equiv_test and bin/poly1305_equiv_test held the NEON ChaCha20 and Poly1305 to the portable loops, for arm64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = sve2 ]; then
    # chacha20_sve2.c's copy of the 128-bit path against chacha20.c's loop,
    # with the search of the stack each call leaves, as clang compiles it
    # for arm64 (docs/decisions.md 242). The copy runs the low 128 bits of
    # each SVE register, so it must agree at every vector length QEMU's max
    # model takes, from 16 bytes to 256. On cortex-a72, which has no SVE,
    # the binary skips the copy.
    sve2_chacha20_equiv_srcs=()
    for src in "${chacha20_equiv_srcs[@]}"; do
        [ "$src" = src/avx512_wipe.c ] || sve2_chacha20_equiv_srcs+=("$src")
    done
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -o "$arm64_out/chacha20_equiv_sve2" \
        test/chacha20_equiv_test.c "${sve2_chacha20_equiv_srcs[@]}" || exit 1
    for length in 16 32 64 256; do
        CH_REQUIRE_SVE2=1 expect_arm64 "max,sve-default-vector-length=$length" 0 \
            "the SVE2 copy and src/chacha20.c's loop disagree at a vector length of $length bytes, a call left the key on the stack, or the object holds no copy" \
            chacha20_equiv_sve2
    done
    expect_arm64 "$no_sve2" 0 "bin/chacha20_equiv_test ran the SVE2 copy on a model without SVE2" \
        chacha20_equiv_sve2
fi
if [ "$only" = sve2 ]; then
    echo "aes-runtime-qemu: as clang compiles it for arm64, bin/chacha20_equiv_test held src/chacha20_sve2.c's copy to src/chacha20.c's loop at SVE vector lengths of 16, 32, 64 and 256 bytes, and found no key on the stack"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = keccak-neon ]; then
    # The two-way Keccak, the three states, their samplers and the secret
    # streams against sha3.c, mlk_sample_ntt and mld_sample_ntt: on plain
    # NEON, the three states in each form and the secret streams as gcc
    # builds them, and on every form as clang builds it, under qemu's max
    # model, which has FEAT_SHA3 and SVE2. Then ML-DSA-87's counts of the
    # threes of streams each row starts, of the calls for the secret
    # streams, and of the form of each permutation, as gcc and as clang
    # build them.
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$arm64_out/keccak_neon_equiv_test" \
        test/keccak_neon_equiv_test.c "${keccak_neon_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 \
        "the two-way Keccak, the three states, a sampler over them or the secret streams disagree with sha3.c, mlk_sample_ntt or mld_sample_ntt, or the secret streams left a value" \
        keccak_neon_equiv_test
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME \
        -o "$arm64_out/keccak_neon_equiv_clang_test" test/keccak_neon_equiv_test.c "${keccak_neon_equiv_srcs[@]}" ||
        exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 CH_REQUIRE_SVE2=1 expect_arm64 max 0 \
        "a form of the two-way or the three-way Keccak, as clang builds it, disagrees with sha3.c or the proven samplers" \
        keccak_neon_equiv_clang_test
    # The SVE2 form of the three states writes whole SVE registers, so its
    # streams, the registers it leaves and the stack below its calls must
    # hold at each vector length QEMU's max model takes, from 16 bytes to
    # 256 (docs/decisions.md 359). The run above took the model's default.
    for length in 16 32 256; do
        CH_REQUIRE_HASH_INSTRUCTIONS=1 CH_REQUIRE_SVE2=1 expect_arm64 "max,sve-default-vector-length=$length" 0 \
            "a form of the three-way Keccak, as clang builds it, disagrees with sha3.c or left a value at an SVE vector length of $length bytes" \
            keccak_neon_equiv_clang_test
    done
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -o "$arm64_out/mldsa_runtime_neon_test" \
        test/mldsa_runtime_test.c "${mldsa_runtime_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "an ML-DSA-87 row of A started other threes of streams on the three Keccak states, the signer made other calls for its secret streams, or a permutation ran on the wrong form" \
        mldsa_runtime_neon_test
    # The same counts as clang builds the object, which holds the SVE2 form
    # of the three states whatever the cross gcc's release: gcc 13 builds
    # none, so there CH_CPU_SVE2 picks no form (docs/decisions.md 359).
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST \
        -o "$arm64_out/mldsa_runtime_neon_clang_test" test/mldsa_runtime_test.c "${mldsa_runtime_srcs[@]}" ||
        exit 1
    expect_arm64 max 0 \
        "as clang builds it, an ML-DSA-87 row of A started other threes of streams, the signer made other calls for its secret streams, or a permutation ran on the wrong form" \
        mldsa_runtime_neon_clang_test
fi
if [ "$only" = keccak-neon ]; then
    echo "aes-runtime-qemu: bin/keccak_neon_equiv_test held the two-way Keccak, the three states, their samplers and the secret streams to sha3.c and the proven samplers on every form for arm64, the SVE2 form at SVE vector lengths of 16, 32, 64 and 256 bytes, and bin/mldsa_runtime_test counted the threes of streams of A, the calls for the secret streams and the form of each permutation"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = aes-equiv ]; then
    # aes_hw.c against quic_aes_soft.c's table, on AES-NI for x86-64 and
    # on the Arm AES instructions for arm64, with the search of the stack
    # each key expansion leaves. test/aes_equiv_hw.c defines
    # CH_CPU_RUNTIME itself, as the Makefile's rule says, so no line here
    # passes it.
    "$x86_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING -o "$x86_out/aes_equiv_test" \
        test/aes_equiv_test.c "${aes_equiv_srcs[@]}" || exit 1
    expect max 0 \
        "src/aes_hw.c's AES-NI arm and the table disagree, or a key expansion left a word it computed on the stack" \
        aes_equiv_test
    "$arm64_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING -o "$arm64_out/aes_equiv_test" \
        test/aes_equiv_test.c "${aes_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "src/aes_hw.c's Arm arm and the table disagree, or a key expansion left a word it computed on the stack" \
        aes_equiv_test
fi
if [ "$only" = aes-equiv ]; then
    echo "aes-runtime-qemu: bin/aes_equiv_test held src/aes_hw.c to the table and found no word of a schedule on the stack, on AES-NI for x86-64 and on the Arm AES instructions for arm64"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = ghash-equiv ]; then
    # ghash_hw.c's GHASH and gcm_arm64.c's whole seal and open against
    # gcm.c's portable path, with the search of the stack below one seal
    # and one open for a power of the hash subkey. gcm_arm64.c has a body
    # on arm64 alone, so an x86-64 runner reads none of its lines, and the
    # binary runs under qemu-aarch64's max model, which has the AES and
    # carry-less multiply instructions. The rule in the Makefile passes
    # CH_CPU_RUNTIME, so this line does too.
    "$arm64_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME \
        -o "$arm64_out/ghash_equiv_test" test/ghash_equiv_test.c "${arm64_ghash_equiv_srcs[@]}" ||
        exit 1
    expect_arm64 max 0 \
        "src/ghash_hw.c or src/gcm_arm64.c and src/gcm.c's portable path disagree, or an arm64 seal or open left a power of the hash subkey on the stack" \
        ghash_equiv_test
fi
if [ "$only" = ghash-equiv ]; then
    echo "aes-runtime-qemu: bin/ghash_equiv_test held src/ghash_hw.c and src/gcm_arm64.c to src/gcm.c's portable path and found no power of the hash subkey on the stack, on the Arm AES and carry-less multiply instructions"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = rsa-ifma-callers ]; then
    # The binaries that count the RSA public operations each caller of the
    # two verifiers sends to AVX-512 IFMA, as their rules in the Makefile
    # build them. They link test/rsa_ifma_count.c in place of rsa_ifma.c,
    # and the Makefile's other stand-ins in place of the AVX-512 signer,
    # ChaCha20 and Poly1305, so no row runs an AVX-512 instruction and any
    # model runs them.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_ROLE_SERVER -DCH_ROLE_BOTH \
        -o "$x86_out/tcp_blocking_loop_host" test/tcp_blocking_loop_test.c "${blocking_counted_srcs[@]}" ||
        exit 1
    expect max 0 \
        "a pinned CertificateVerify or ch_srv_check's check sent RSA's public operation to AVX-512 IFMA under a value without CH_CPU_AVX512_IFMA, or none under a value with it" \
        tcp_blocking_loop_host
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_TRUST_WEBPKI \
        -o "$x86_out/webpki_auth_host" test/webpki_auth_test.c "${x86_webpki_auth_counted_srcs[@]}" || exit 1
    expect max 0 \
        "a webpki chain's link or its CertificateVerify sent RSA's public operation to AVX-512 IFMA under a value without CH_CPU_AVX512_IFMA, or none under a value with it" \
        webpki_auth_host
fi
if [ "$only" = rsa-ifma-callers ]; then
    echo "aes-runtime-qemu: as an x86-64 object, each caller of the RSA verifiers sent the public operation to AVX-512 IFMA exactly where its session's ch_cfg.cpu held CH_CPU_AVX512_IFMA"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = rsa-addcarry ]; then
    # rsa_mont64_addcarry.c's rows, which a gcc build for x86-64 alone runs
    # (docs/decisions.md 122): the host object's rsa_mont64.c calls both row
    # entries under a gcc, and neither under a clang X86_CC names. The two
    # binaries name the rows, so they run them under either, as their rules
    # in the Makefile do for bin/rsa_addcarry_equiv_test.
    rows_called=1
    "$x86_cc" -dM -E -x c /dev/null | grep -qw __clang__ && rows_called=0
    "$x86_cc" -std=c11 -O2 -DCH_RAND_EXTERN -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -c src/rsa_mont64.c -o "$x86_out/rsa_mont64.o" ||
        exit 1
    for symbol in rsa_mont64_addcarry_mul rsa_mont64_addcarry_square; do
        called=0
        nm -u "$x86_out/rsa_mont64.o" | grep -qw "$symbol" && called=1
        [ "$called" = "$rows_called" ] ||
            { echo "aes-runtime-qemu: src/rsa_mont64.c under $x86_cc calls $symbol: $called, where a gcc build alone does" >&2
              exit 1; }
    done
    rows=(-DCH_CPU_RUNTIME -DRSA_MONT64_ADDCARRY=1 -DRSA_MONT64_BLOCKS=0 -DCH_RSA_MODULUS_MAX=512)
    "$x86_cc" "${flags[@]}" "${rows[@]}" -o "$x86_out/rsa_addcarry_equiv_test" "${rsa_addcarry_equiv_srcs[@]}" ||
        exit 1
    expect max 0 "the rows on _addcarry_u64 and src/rsa_mont64.c's loops disagree" rsa_addcarry_equiv_test
    "$x86_cc" "${flags[@]}" "${rows[@]}" -o "$x86_out/rsa_sign_equiv_test" test/rsa_sign_equiv_test.c \
        "${rsa_sign_equiv_srcs[@]}" || exit 1
    expect max 0 \
        "the signer on the rows and the ladder disagree, or a call left a value it computed from the key on the stack" \
        rsa_sign_equiv_test
fi
if [ -z "$only" ] || [ "$only" = rsa-avx2 ]; then
    # RSA's public operation on AVX2 against its lane model, which has a
    # body on x86-64 alone. The binary builds at the 512-byte bound, where
    # the kernel holds both digit widths.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=512 -o "$x86_out/rsa_avx2_equiv_test" \
        "${rsa_avx2_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_X86_KERNELS=1 expect max 0 \
        "src/rsa_avx2.c on AVX2 and its lane model disagree, or rsa_vp1_cpu under CH_CPU_AVX2 and rsa_vp1 do" \
        rsa_avx2_equiv_test
fi
if [ "$only" = rsa-avx2 ]; then
    echo "aes-runtime-qemu: bin/rsa_avx2_equiv_test held src/rsa_avx2.c on AVX2 to its lane model, and rsa_vp1_cpu under CH_CPU_AVX2 to rsa_vp1, for x86-64"
    exit 0
fi
if [ "$only" = widemul-dispatch ]; then
    # The dispatch rows of x25519-adx, p256-adx and p256-arm64, without their
    # equivalence tests. Under qemu bin/x25519_adx_equiv_test alone took 7.5
    # minutes on an idle runner, and it calls no dispatch
    # (docs/decisions.md 333). avx512_wipe.c has no body for arm64, so the
    # arm64 list leaves it out.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/widemul_runtime_test" "${widemul_runtime_srcs[@]}" ||
        exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "an X25519 or P-256 dispatch ran a field the session's ch_cfg.cpu does not name" widemul_runtime_test
    dispatch_arm64_srcs=()
    for src in "${widemul_runtime_srcs[@]}"; do
        [ "$src" = src/avx512_wipe.c ] || dispatch_arm64_srcs+=("$src")
    done
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$arm64_out/widemul_runtime_test" \
        "${dispatch_arm64_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "a P-256 dispatch ran a field the session's ch_cfg.cpu does not name" widemul_runtime_test
    echo "aes-runtime-qemu: bin/widemul_runtime_test held the X25519 and P-256 dispatch to the field each ch_cfg.cpu value names, for x86-64 and for arm64 under gcc"
    exit 0
fi
if [ -z "$only" ] || [ "$only" = x25519-adx ]; then
    # x25519_adx.c, whose body compiles for x86-64 alone, and the dispatch in
    # widemul.h that picks it (docs/decisions.md 165). qemu's max model has
    # BMI2 and ADX, so both binaries run every row.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_X25519_ADX_TEST -o "$x86_out/x25519_adx_equiv_test" \
        "${x25519_adx_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "src/x25519_adx.c's assembly and its model, or the field and the 16-word one, disagree" \
        x25519_adx_equiv_test
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/widemul_runtime_test" "${widemul_runtime_srcs[@]}" ||
        exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "widemul_x25519_cpu ran a field the session's ch_cfg.cpu does not name" widemul_runtime_test
fi
if [ "$only" = x25519-adx ]; then
    echo "aes-runtime-qemu: for x86-64, bin/x25519_adx_equiv_test held src/x25519_adx.c's assembly to its model and the field to the 16-word one, and bin/widemul_runtime_test held widemul_x25519_cpu to the field each value names"
    exit 0
fi
if [ -z "$only" ] || [ "$only" = p256-adx ]; then
    # The x86-64 P-256 field's copy of the wide files, whose product and
    # square compile for x86-64 alone, and the dispatch in widemul.h and
    # p256.c that picks it (docs/decisions.md 171). qemu's max model has
    # BMI2 and ADX, so every binary runs every row.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/p256_adx_equiv_test" \
        test/p256_adx_equiv_test.c "${p256_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "src/p256_adx_asm.h's assembly and its model, or the copy and the files under their own names, disagree, or a call left a word on the stack" \
        p256_adx_equiv_test
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/p256_adx_verify_equiv_test" \
        test/p256_adx_verify_equiv_test.c "${p256_verify_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "the copy's verifier and the 32-bit verifier disagree" p256_adx_verify_equiv_test
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/widemul_runtime_test" "${widemul_runtime_srcs[@]}" ||
        exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "a P-256 dispatch ran a field the session's ch_cfg.cpu does not name" widemul_runtime_test
fi
if [ -z "$only" ] || [ "$only" = rsa-adx ]; then
    # rsa_mont64_adx.c, whose body compiles for x86-64 alone, and the signer
    # that runs it under CH_CPU_BMI2_ADX beside the multiply bit
    # (docs/decisions.md 183). qemu's max model has BMI2 and ADX, so both
    # binaries run every row.
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=512 -o "$x86_out/rsa_mont64_adx_test" \
        "${rsa_mont64_adx_test_srcs[@]}" || exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "src/rsa_mont64_adx.c's assembly and its model, or the model and src/rsa_mont64.c, disagree" \
        rsa_mont64_adx_test
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=512 -o "$x86_out/rsa_sign_equiv_test" \
        test/rsa_sign_equiv_test.c "${rsa_sign_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "the signer on MULX and ADX and the ladder disagree, or a call left a value it computed from the key on the stack" \
        rsa_sign_equiv_test
fi
if [ "$only" = rsa-adx ]; then
    echo "aes-runtime-qemu: for x86-64, bin/rsa_mont64_adx_test held src/rsa_mont64_adx.c's assembly to its model and src/rsa_mont64.c, and bin/rsa_sign_equiv_test held the signer on it to the ladder and found nothing on the stack"
    exit 0
fi
if [ -z "$only" ] || [ "$only" = sha3-bmi ]; then
    # sha3_hw.c's x86-64 copy of sha3.c on ANDN and RORX, and the dispatch in
    # sha3.h that picks it for a value with CH_CPU_BMI1 and CH_CPU_BMI2_ADX
    # (docs/decisions.md 217). qemu's max model has BMI1, BMI2 and ADX. The
    # two other models lack AVX2 too, because glibc's AVX2 string functions
    # run TZCNT, a BMI1 instruction, and BZHI, a BMI2 one.
    no_bmi1='max,-bmi1,-avx2'
    no_bmi2='max,-bmi2,-avx2'
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/sha3_hw_equiv_test" test/sha3_hw_equiv_test.c \
        "${sha3_hw_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 \
        "src/sha3_hw.c's x86-64 copy and src/sha3.c disagree, or a call left a lane it computed on the stack" \
        sha3_hw_equiv_test
    "$x86_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI "${runtime[@]}" \
        -o "$x86_out/hash_runtime_test" test/hash_runtime_test.c "${hash_count_srcs[@]}" \
        "${hash_count_quic_srcs[@]}" || exit 1
    expect max 0 "a SHA-3 call ran a path the session's ch_cfg.cpu does not name" hash_runtime_test
    # ML-KEM's SHA-3 and SHAKE calls on each path, and on max mlkem_avx2.c's
    # copy too, at both ranks (docs/decisions.md 339).
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/mlkem_hw_equiv_test" test/mlkem_hw_equiv_test.c \
        "${mlkem_hw_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 \
        "ML-KEM's calls on src/sha3_hw.c's x86-64 copy and on src/sha3.c disagree, a call ran on a path its value does not name, or a call left its noise on the stack" \
        mlkem_hw_equiv_test
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLKEM_1024 -o "$x86_out/mlkem_hw_equiv_test_1024" \
        test/mlkem_hw_equiv_test.c "${mlkem_hw_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 \
        "ML-KEM-1024's calls on src/sha3_hw.c's x86-64 copy and on src/sha3.c disagree, a call ran on a path its value does not name, or a call left its noise on the stack" \
        mlkem_hw_equiv_test_1024
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -o "$x86_out/mldsa_signer_test_host" \
        test/mldsa_signer_test.c "${mldsa_signer_host_srcs[@]}" || exit 1
    CH_REQUIRE_BMI1=1 CH_REQUIRE_BMI2_ADX=1 expect max 0 \
        "ML-DSA-87's vectors failed with its SHAKE calls on src/sha3_hw.c's x86-64 copy" \
        mldsa_signer_test_host 0xc05
    expect "$no_bmi1" 0 "a session without CH_CPU_BMI1 ran src/sha3_hw.c's x86-64 copy" \
        mldsa_signer_test_host 0x405
    expect "$no_bmi2" 0 "a session without CH_CPU_BMI2_ADX ran src/sha3_hw.c's x86-64 copy" \
        mldsa_signer_test_host 0x805
fi
if [ "$only" = sha3-bmi ]; then
    echo "aes-runtime-qemu: for x86-64, bin/sha3_hw_equiv_test held src/sha3_hw.c's copy on ANDN and RORX to src/sha3.c and found no lane on the stack, bin/hash_runtime_test held the dispatch to the path each value names, bin/mlkem_hw_equiv_test held ML-KEM's calls on each path to each other at both ranks, and bin/mldsa_signer_test_host ran ML-DSA-87's vectors on the copy under both bits, and with one of them on $no_bmi1 and $no_bmi2"
    exit 0
fi
if [ "$only" = p256-adx ]; then
    echo "aes-runtime-qemu: for x86-64, bin/p256_adx_equiv_test held src/p256_adx_asm.h's assembly to its model and the copy to the files under their own names, bin/p256_adx_verify_equiv_test held its verifier to the 32-bit one, and bin/widemul_runtime_test held the dispatch to the field each value names"
    exit 0
fi
if [ -z "$only" ] || [ "$only" = p256-arm64 ]; then
    # The arm64 P-256 field's copy of the wide files, whose product and
    # square compile for arm64 alone, and the dispatch in widemul.h and
    # p256.c that picks it (docs/decisions.md 215), as gcc compiles them.
    # Every arm64 core has the instructions. avx512_wipe.c has no body for
    # arm64, so the counting binary's list leaves it out.
    arm64_widemul_runtime_srcs=()
    for src in "${widemul_runtime_srcs[@]}"; do
        [ "$src" = src/avx512_wipe.c ] || arm64_widemul_runtime_srcs+=("$src")
    done
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$arm64_out/p256_arm64_equiv_test" \
        test/p256_arm64_equiv_test.c "${p256_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "src/p256_arm64_asm.h's assembly and its model, or the copy and the files under their own names, disagree, or a call left a word on the stack" \
        p256_arm64_equiv_test
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$arm64_out/p256_arm64_verify_equiv_test" \
        test/p256_arm64_verify_equiv_test.c "${p256_verify_equiv_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "the copy's verifier and the 32-bit verifier disagree" p256_arm64_verify_equiv_test
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$arm64_out/widemul_runtime_test" \
        "${arm64_widemul_runtime_srcs[@]}" || exit 1
    expect_arm64 max 0 \
        "a P-256 dispatch ran a field the session's ch_cfg.cpu does not name" widemul_runtime_test
fi
if [ "$only" = p256-arm64 ]; then
    echo "aes-runtime-qemu: for arm64 under gcc, bin/p256_arm64_equiv_test held src/p256_arm64_asm.h's assembly to its model and the copy to the files under their own names, bin/p256_arm64_verify_equiv_test held its verifier to the 32-bit one, and bin/widemul_runtime_test held the dispatch to the field each value names"
    exit 0
fi

if [ "$only" = rsa-addcarry ]; then
    echo "aes-runtime-qemu: under gcc for x86-64 src/rsa_mont64.c called the rows, bin/rsa_addcarry_equiv_test held them to the loops on _addcarry_u64, and bin/rsa_sign_equiv_test held the signer on them to the ladder and found nothing on the stack"
    exit 0
fi

if [ "$only" = rsa-ifma ]; then
    build_webpki_loop || exit 1
    rsa_ifma_rows
    echo "aes-runtime-qemu: on $no_ifma bin/webpki_loop_aes passed with both ends stating the probe's bit alone, and died of SIGILL with both stating CH_CPU_AVX512_IFMA"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = keccak ]; then
    # sha3_hw.c against sha3.c, with the search of the stack each kind of
    # call leaves, and ML-KEM's calls on sha3_hw.c against its calls on
    # sha3.c, as clang compiles them for arm64, on the model with
    # every instruction. The binaries fail where the model lacks FEAT_SHA3
    # or the object holds no Keccak on the instructions, so these rows
    # cannot pass by skipping.
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME \
        -o "$arm64_out/sha3_hw_equiv_test" test/sha3_hw_equiv_test.c "${sha3_hw_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 \
        "src/sha3_hw.c and src/sha3.c disagree, a call left a lane it computed on the stack, the object holds no Keccak on the instructions, or this qemu's max model lacks FEAT_SHA3" \
        sha3_hw_equiv_test
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME \
        -o "$arm64_out/mlkem_hw_equiv_test" test/mlkem_hw_equiv_test.c "${arm64_mlkem_hw_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 \
        "ML-KEM's calls on src/sha3_hw.c and on src/sha3.c disagree, a call ran on a path its value does not name, the object holds no Keccak on the instructions, or this qemu's max model lacks FEAT_SHA3" \
        mlkem_hw_equiv_test
    # ML-KEM-1024's rows take three entries on the three Keccak states and
    # the fourth alone (docs/decisions.md 343).
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLKEM_1024 \
        -o "$arm64_out/mlkem_hw_equiv_test_1024" test/mlkem_hw_equiv_test.c "${arm64_mlkem_hw_equiv_srcs[@]}" ||
        exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 \
        "ML-KEM-1024's calls on src/sha3_hw.c and on src/sha3.c disagree, a call ran on a path its value does not name, the object holds no Keccak on the instructions, or this qemu's max model lacks FEAT_SHA3" \
        mlkem_hw_equiv_test_1024
    # ML-DSA-87's SHAKE calls under each ch_cfg.cpu value, as clang
    # compiles them for arm64: only there does the SHA-3 bit name a path,
    # so only this build counts them on both (test/mldsa_sha3_count.h).
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST \
        -o "$arm64_out/mldsa_runtime_keccak_test" test/mldsa_runtime_test.c "${mldsa_runtime_srcs[@]}" || exit 1
    expect_arm64 max 0 "an ML-DSA-87 SHAKE call ran on a path its ch_cfg.cpu value does not name" \
        mldsa_runtime_keccak_test
fi
if [ "$only" = keccak ]; then
    echo "aes-runtime-qemu: as clang compiles them for arm64, bin/sha3_hw_equiv_test held src/sha3_hw.c to src/sha3.c and found no lane on the stack, bin/mlkem_hw_equiv_test held ML-KEM's calls on src/sha3_hw.c to its calls on src/sha3.c at both ranks, and bin/mldsa_runtime_test counted ML-DSA-87's SHAKE calls on each path"
    exit 0
fi

# bin/sha2_equiv_test for x86-64, which both parts below run.
build_x86_sha2_equiv() {
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_HASH_SHA384 "${exporter[@]}" \
        -o "$x86_out/sha2_equiv_test" test/sha2_equiv_test.c "${x86_sha2_equiv_srcs[@]}"
}

if [ -z "$only" ] || [ "$only" = sha512-avx2 ]; then
    # sha512_hw.c over sha512_avx2.c's kernel against sha512.c's second
    # arm, with the search of the stack each kind of call leaves, where the
    # sums lie and what ymm0 to ymm15 hold after the kernel, and then the
    # published vectors on the kernel. The binaries fail where the model
    # lacks AVX2, so these rows cannot pass by skipping.
    build_x86_sha2_equiv || exit 1
    CH_REQUIRE_X86_KERNELS=1 CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 \
        "src/sha512_hw.c over the AVX2 kernel and src/sha512.c's second arm disagree, a call left a value it computed on the stack or in a vector register, the sums do not lie at a multiple of 32 bytes, or this qemu's max model lacks AVX2" \
        sha2_equiv_test
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -o "$x86_out/sha512_test_host" test/sha512_test.c \
        "${x86_sha512_test_host_srcs[@]}" || exit 1
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_HASH_SHA384 -o "$x86_out/hkdf384_test_host" \
        test/hkdf384_test.c "${x86_hkdf384_test_host_srcs[@]}" || exit 1
    for b in sha512_test_host hkdf384_test_host; do
        CH_REQUIRE_X86_KERNELS=1 expect max 0 \
            "a published SHA-384, SHA-512 or HMAC-SHA-384 vector fails on the AVX2 kernel, or this qemu's max model lacks AVX2" \
            "$b" 0xd
    done
    # The order of the kernel's instructions as this gcc wrote them, in the
    # two commands of the Makefile that compile the file: a quarter of a
    # schedule step after each round, which gcc keeps only under the flag
    # the Makefile gives the file. A clang takes no such flag, and make
    # lint-schedule-order reads clang's order on every machine.
    if ! "$x86_cc" -dM -E -x c /dev/null | grep -qw __clang__; then
        make -s --no-print-directory lint-schedule-order-gcc CC="$x86_cc" ||
            { echo "aes-runtime-qemu: under $x86_cc the kernel's schedule does not lie among its rounds" >&2; exit 1; }
    fi
fi
if [ "$only" = sha512-avx2 ]; then
    echo "aes-runtime-qemu: bin/sha2_equiv_test held src/sha512_hw.c over src/sha512_avx2.c's kernel to src/sha512.c's second arm on AVX2 for x86-64, found no word of a call on the stack and none in ymm0 to ymm15, and bin/sha512_test_host and bin/hkdf384_test_host ran the published vectors on it"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = sha512-stack ]; then
    # The frames of the x86-64 host object that holds sha512_avx2.c, each
    # under its budget. make check runs this lint for the same object
    # (check-stack-suite), and compiles the kernel there only where its
    # compiler targets x86-64.
    make -s --no-print-directory lint-stack-run CC="$x86_cc" RAND=extern TRUST=webpki SUITE=aesgcm ||
        { echo "aes-runtime-qemu: under $x86_cc a frame of the TRUST=webpki SUITE=aesgcm object for x86-64 is over its budget" >&2; exit 1; }
    # bin/sha2_equiv_test as clang compiles it for x86-64, for the depth
    # each SHA-512 compression function writes below its caller and the
    # search of the stack each kind of call leaves. The kernel compiles
    # apart here too, in the object make's rule builds under this clang.
    clang_unit=$(make -s --no-print-directory sha512-avx2-unit CC="$sha512_clang --target=x86_64-linux-gnu" \
        SHA512_AVX2_UNIT_DIR="$x86_clang_out") && [ -f "$clang_unit" ] ||
        { echo "aes-runtime-qemu: make sha512-avx2-unit built no object under $sha512_clang for x86-64" >&2; exit 1; }
    "$sha512_clang" --target=x86_64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME -DCH_HASH_SHA384 "${exporter[@]}" \
        -o "$x86_clang_out/sha2_equiv_test" test/sha2_equiv_test.c "${sha2_equiv_srcs[@]/#src\/sha512_avx2.c/$clang_unit}" ||
        exit 1
    CH_REQUIRE_X86_KERNELS=1 CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_on "$x86_qemu" "$x86_clang_out" max 0 \
        "as $sha512_clang compiles them for x86-64, a SHA-512 compression function writes below the stack its caller wipes, a call left a value it computed on the stack or in a vector register, a path disagrees with src/sha512.c's second arm, or this qemu's max model lacks AVX2" \
        sha2_equiv_test
fi
if [ "$only" = sha512-stack ]; then
    echo "aes-runtime-qemu: under $x86_cc every frame of the x86-64 host object that holds src/sha512_avx2.c was under its budget, and as $sha512_clang compiled it for x86-64 bin/sha2_equiv_test found each SHA-512 compression function's frame inside the stack its caller wipes and no word of a call on the stack"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = sha3-stack ]; then
    # bin/sha3_equiv_test_host and bin/sha3_hw_equiv_test for x86-64 with
    # -fno-omit-frame-pointer, under gcc and under clang. Each searches the
    # stack each SHA-3 call leaves: the first after sha3.c's form of
    # decision 216, the second after sha3_hw.c's copy on ANDN and RORX,
    # which the max model runs. With rbp kept as the frame pointer, as
    # macOS keeps it, a round has one general register fewer
    # (docs/decisions.md 218).
    sha3_lists=$(make -s --no-print-directory print-sha3-host-lists) ||
        { echo "aes-runtime-qemu: make print-sha3-host-lists failed" >&2; exit 1; }
    read -r -a sha3_equiv_host_srcs <<< "$(sed -n 2p <<< "$sha3_lists")"
    read -r -a sha3_hw_equiv_host_srcs <<< "$(sed -n 3p <<< "$sha3_lists")"
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -fno-omit-frame-pointer \
        -o "$x86_out/sha3_equiv_test_host_fp" "${sha3_equiv_host_srcs[@]}" || exit 1
    "$x86_cc" "${flags[@]}" -DCH_CPU_RUNTIME -fno-omit-frame-pointer \
        -o "$x86_out/sha3_hw_equiv_test_fp" "${sha3_hw_equiv_host_srcs[@]}" || exit 1
    "$sha3_clang" --target=x86_64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME -fno-omit-frame-pointer \
        -o "$x86_clang_out/sha3_equiv_test_host_fp" "${sha3_equiv_host_srcs[@]}" || exit 1
    "$sha3_clang" --target=x86_64-linux-gnu "${flags[@]}" -DCH_CPU_RUNTIME -fno-omit-frame-pointer \
        -o "$x86_clang_out/sha3_hw_equiv_test_fp" "${sha3_hw_equiv_host_srcs[@]}" || exit 1
    for sha3_out in "$x86_out" "$x86_clang_out"; do
        expect_on "$x86_qemu" "$sha3_out" max 0 \
            "built in $sha3_out for x86-64 with the frame pointer, a call of src/sha3.c left a value it computed from its input on the stack, or src/sha3.c disagrees with FIPS 202" \
            sha3_equiv_test_host_fp
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_on "$x86_qemu" "$sha3_out" max 0 \
            "built in $sha3_out for x86-64 with the frame pointer, a call of src/sha3_hw.c's copy left a value it computed from its input on the stack, the copy disagrees with src/sha3.c, or this qemu's max model lacks BMI1 or BMI2" \
            sha3_hw_equiv_test_fp
    done
fi
if [ "$only" = sha3-stack ]; then
    echo "aes-runtime-qemu: as $x86_cc and $sha3_clang compiled them for x86-64 with the frame pointer, bin/sha3_equiv_test_host and bin/sha3_hw_equiv_test found no value a SHA-3 call computed from its input on the stack"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = sha3-device ]; then
    # bin/sha3_equiv_test as a device object builds it, which runs
    # keccak_f1600_plain: each entry of sha3.c wipes SHA3_BELOW_LEN bytes of
    # the stack below its body (docs/decisions.md 219). The binary measures
    # how deep each body writes below its caller, and searches the stack
    # each kind of call leaves. Each build is the frames of one compiler at
    # one level: gcc and clang for x86-64 and arm64 at -O2 and at -Os, the
    # level of a firmware build, and gcc for mips32r2, whose bodies write
    # the deepest of the builds measured. It links the list
    # bin/sha3_equiv_test_host links, and no -DCH_CPU_RUNTIME.
    sha3_lists=$(make -s --no-print-directory print-sha3-host-lists) ||
        { echo "aes-runtime-qemu: make print-sha3-host-lists failed" >&2; exit 1; }
    read -r -a sha3_device_srcs <<< "$(sed -n 2p <<< "$sha3_lists")"
    for level in -O2 -Os; do
        "$x86_cc" "${flags[@]}" "$level" -o "$device_out/sha3_equiv_test_x86_gcc$level" "${sha3_device_srcs[@]}" || exit 1
        "$sha3_device_clang" --target=x86_64-linux-gnu "${flags[@]}" "$level" \
            -o "$device_out/sha3_equiv_test_x86_clang$level" "${sha3_device_srcs[@]}" || exit 1
        "$arm64_cc" "${flags[@]}" "$level" -o "$device_out/sha3_equiv_test_arm64_gcc$level" "${sha3_device_srcs[@]}" || exit 1
        "$sha3_device_clang" --target=aarch64-linux-gnu "${flags[@]}" "$level" \
            -o "$device_out/sha3_equiv_test_arm64_clang$level" "${sha3_device_srcs[@]}" || exit 1
        "$mips_cc" "${flags[@]}" -march=mips32r2 "$level" -o "$device_out/sha3_equiv_test_mips_gcc$level" "${sha3_device_srcs[@]}" || exit 1
        for build in x86_gcc x86_clang; do
            expect_on "$x86_qemu" "$device_out" max 0 \
                "built as a device object for x86-64 ($build, $level), a body of src/sha3.c wrote below the stack its entry wipes, a call left a value it computed from its input on the stack, or src/sha3.c disagrees with FIPS 202" \
                "sha3_equiv_test_$build$level"
        done
        for build in arm64_gcc arm64_clang; do
            expect_on "$arm64_qemu" "$device_out" max 0 \
                "built as a device object for arm64 ($build, $level), a body of src/sha3.c wrote below the stack its entry wipes, a call left a value it computed from its input on the stack, or src/sha3.c disagrees with FIPS 202" \
                "sha3_equiv_test_$build$level"
        done
        "$mips_qemu" "$device_out/sha3_equiv_test_mips_gcc$level" > "$device_out/row.log" 2>&1 || {
            cat "$device_out/row.log" >&2
            echo "aes-runtime-qemu: built as a device object for mips32r2 by $mips_cc at $level, a body of src/sha3.c wrote below the stack its entry wipes, a call left a value it computed from its input on the stack, or src/sha3.c disagrees with FIPS 202" >&2
            exit 1
        }
    done
fi
if [ "$only" = sha3-device ]; then
    echo "aes-runtime-qemu: built as a device object by $x86_cc and $sha3_device_clang for x86-64, by $arm64_cc and $sha3_device_clang for arm64 and by $mips_cc for mips32r2, at -O2 and at -Os, bin/sha3_equiv_test found each body of src/sha3.c inside the stack its entry wipes and no value a SHA-3 call computed from its input on the stack"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = sha2-equiv ]; then
    # sha256_hw.c against sha256.c, sha512_hw.c against sha512.c's second
    # arm, and sha512.c's first arm against it, each on the model with
    # every instruction. The binary fails where the model lacks a hash's
    # instructions, so these rows cannot pass by skipping, and for x86-64
    # it fails where the model lacks AVX2, which sha512_hw.c's kernel runs.
    build_x86_sha2_equiv || exit 1
    CH_REQUIRE_X86_KERNELS=1 CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 \
        "src/sha256_hw.c and src/sha256.c disagree, src/sha512_hw.c over the AVX2 kernel disagrees with src/sha512.c's second arm, a call left a value it computed on the stack, or this qemu's max model lacks the SHA extensions or AVX2" \
        sha2_equiv_test
    "$arm64_cc" "${flags[@]}" -DCH_CPU_RUNTIME -DCH_HASH_SHA384 "${exporter[@]}" \
        -o "$arm64_out/sha2_equiv_test" test/sha2_equiv_test.c "${sha2_equiv_srcs[@]}" || exit 1
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 \
        "src/sha256_hw.c or src/sha512_hw.c disagrees with the portable code, a call left a value it computed on the stack, or this qemu's max model lacks FEAT_SHA256 or FEAT_SHA512" \
        sha2_equiv_test
fi
if [ "$only" = sha2-equiv ]; then
    echo "aes-runtime-qemu: bin/sha2_equiv_test held src/sha256_hw.c to src/sha256.c, src/sha512.c's first arm to its second and src/sha512_hw.c to that second arm, on x86-64 and arm64"
    exit 0
fi

# The two hash counting binaries for arm64, which alone compiles the
# SHA-512 entries. They run no hash instruction, so the model without FEAT_SHA512
# runs them.
if [ -z "$only" ] || [ "$only" = arm64-hash-count ]; then
    "$arm64_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI "${runtime[@]}" \
        -o "$arm64_out/hash_runtime_test" test/hash_runtime_test.c "${arm64_hash_count_srcs[@]}" \
        "${hash_count_quic_srcs[@]}" || exit 1
    "$arm64_cc" "${flags[@]}" "${runtime[@]}" "${exporter[@]}" -DCH_ROLE_SERVER \
        -o "$arm64_out/hash_runtime_exporter_test" test/hash_runtime_test.c "${arm64_hash_count_srcs[@]}" \
        "${hash_count_srv_srcs[@]}" || exit 1
    for b in hash_runtime_test hash_runtime_exporter_test; do
        expect_arm64 "$no_sha512" 0 \
            "a hash call ran on a path its ch_cfg.cpu value does not name" "$b"
    done
    # bin/aes_runtime_test for arm64, which counts the calls into
    # gcm_arm64_eor3.c's copy under the SHA-3 bit and without it
    # (docs/decisions.md 158). That copy runs EOR3, so the max model runs it.
    "$arm64_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING "${runtime[@]}" -o "$arm64_out/aes_runtime_test" \
        test/aes_runtime_test.c test/aes_runtime_soft.c test/aes_runtime_hw.c test/aes_runtime_arm64_eor3.c \
        "${arm64_runtime_test_srcs[@]}" || exit 1
    expect_arm64 max 0 "an AES-GCM call ran a copy gcm_use_eor3 does not pick for its ch_cfg.cpu value" \
        aes_runtime_test present
fi
if [ "$only" = arm64-hash-count ]; then
    echo "aes-runtime-qemu: the two counting binaries counted each hash's calls under every ch_cfg.cpu value in an arm64 object, and bin/aes_runtime_test each AES-GCM copy's"
    exit 0
fi

if [ -z "$only" ] || [ "$only" = arm64-loops ]; then
    # The arm64 half: the two loops as an arm64 host object, whose sessions
    # hash SHA-384 on the SHA-512 instructions exactly where their ch_cfg.cpu
    # holds the SHA-512 bit.
    "$arm64_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING "${both[@]}" "${runtime[@]}" \
        -o "$arm64_out/quic_loop_aes" test/quic_loop_test.c "${arm64_quic_srcs[@]}" || exit 1
    "$arm64_cc" "${flags[@]}" -DCH_TRANSPORT_TCP_NONBLOCKING "${both[@]}" "${runtime[@]}" \
        -o "$arm64_out/webpki_loop_aes" test/webpki_loop_test.c "${arm64_tcp_srcs[@]}" || exit 1
    for b in "${loops[@]}"; do
        for bits in 0x25 0x27; do
            expect_arm64 "$no_sha512" 0 "a session without the SHA-512 bit ran a SHA-512 instruction" \
                "$b" cpu "$bits" "$bits"
        done
        for bits in 0x65 0x67; do
            expect_arm64 "$no_sha512" "$sigill" "a session with the SHA-512 bit ran no SHA-512 instruction" \
                "$b" cpu "$bits" "$bits"
        done
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-512 instructions and src/sha512.c disagree" "$b" cpu 0x65 0x25
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-512 instructions and src/sha512.c disagree" "$b" cpu 0x25 0x65
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-512 instructions and src/sha512.c disagree" "$b" cpu 0x67 0x27
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-512 instructions and src/sha512.c disagree" "$b" cpu 0x27 0x67
    done

    # The two loops once more as clang compiles them for arm64, the one object
    # that holds Keccak on the SHA-3 instructions. Every handshake runs ML-KEM,
    # whose hashes run on the instructions exactly where an end's ch_cfg.cpu
    # holds the SHA-3 bit.
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING "${both[@]}" \
        "${runtime[@]}" -o "$arm64_out/quic_loop_keccak" test/quic_loop_test.c "${arm64_quic_srcs[@]}" || exit 1
    "$keccak_cc" --target=aarch64-linux-gnu "${flags[@]}" -DCH_TRANSPORT_TCP_NONBLOCKING "${both[@]}" \
        "${runtime[@]}" -o "$arm64_out/webpki_loop_keccak" test/webpki_loop_test.c "${arm64_tcp_srcs[@]}" || exit 1
    for b in quic_loop_keccak webpki_loop_keccak; do
        for bits in 0x25 0x27; do
            expect_arm64 "$no_sha3" 0 "a session without the SHA-3 bit ran a SHA-3 instruction" \
                "$b" cpu "$bits" "$bits"
        done
        for bits in 0xa5 0xa7; do
            expect_arm64 "$no_sha3" "$sigill" "a session with the SHA-3 bit ran no SHA-3 instruction" \
                "$b" cpu "$bits" "$bits"
        done
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-3 instructions and src/sha3.c disagree" "$b" cpu 0xa5 0x25
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-3 instructions and src/sha3.c disagree" "$b" cpu 0x25 0xa5
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-3 instructions and src/sha3.c disagree" "$b" cpu 0xa7 0x27
        CH_REQUIRE_HASH_INSTRUCTIONS=1 expect_arm64 max 0 "the SHA-3 instructions and src/sha3.c disagree" "$b" cpu 0x27 0xa7
    done
    # The same two loops for CH_CPU_SVE2: a session with the bit runs its
    # ChaCha20 records and packets on chacha20_sve2.c's copy, which clang
    # compiles. Neither end states the AES bit, so each session holds
    # ChaCha20 alone (docs/decisions.md 242).
    for b in quic_loop_keccak webpki_loop_keccak; do
        expect_arm64 "$no_sve2" "$sigill" "a session with CH_CPU_SVE2 ran no SVE2 instruction" \
            "$b" cpu 0x1025 0x1025
        CH_REQUIRE_SVE2=1 expect_arm64 max 0 "the SVE2 copy and the NEON path disagree" "$b" cpu 0x1025 0x25
        CH_REQUIRE_SVE2=1 expect_arm64 max 0 "the SVE2 copy and the NEON path disagree" "$b" cpu 0x25 0x1025
    done
fi
if [ "$only" = arm64-loops ]; then
    echo "aes-runtime-qemu: on arm64's $no_sha512 the loops' rows without the SHA-512 bit passed and the rows with it" \
        "died of SIGILL, and on max one end on the SHA-512 instructions and the other on src/sha512.c agreed; as" \
        "clang compiles arm64, on $no_sha3 the rows without the SHA-3 bit passed and the rows with it died of" \
        "SIGILL, on max one end on the SHA-3 instructions and the other on src/sha3.c agreed, on $no_sve2 the" \
        "rows with CH_CPU_SVE2 died of SIGILL, and on max one end on src/chacha20_sve2.c's copy and the other" \
        "on the NEON path agreed"
    exit 0
fi

# Only the run with no argument and x86-loops come here: every other
# part exited above.
"$x86_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING "${runtime[@]}" -o "$x86_out/aes_runtime_test" \
    test/aes_runtime_test.c test/aes_runtime_soft.c test/aes_runtime_hw.c "${x86_runtime_test_srcs[@]}" || exit 1
"$x86_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING "${both[@]}" "${runtime[@]}" \
    -o "$x86_out/quic_loop_aes" test/quic_loop_test.c "${x86_quic_srcs[@]}" || exit 1
build_webpki_loop || exit 1
"$x86_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME -DCH_AES_256_TEST \
    -o "$x86_out/quic_test_hw" test/quic_vectors.c "${quic_test_hw_srcs[@]}" || exit 1
"$x86_cc" "${flags[@]}" -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI "${runtime[@]}" \
    -o "$x86_out/hash_runtime_test" test/hash_runtime_test.c "${hash_count_srcs[@]}" \
    "${hash_count_quic_srcs[@]}" || exit 1
"$x86_cc" "${flags[@]}" "${runtime[@]}" "${exporter[@]}" -DCH_ROLE_SERVER \
    -o "$x86_out/hash_runtime_exporter_test" test/hash_runtime_test.c "${hash_count_srcs[@]}" \
    "${hash_count_srv_srcs[@]}" || exit 1

# No AES-NI, PCLMULQDQ or AVX2.
bare='max,-aes,-pclmulqdq,-avx2'
for b in aes_runtime_test "${loops[@]}"; do
    expect "$bare" 0 "a row without the AES bit and without CH_CPU_AVX2 ran one of their instructions" \
        "$b" absent
done
expect "$bare" "$sigill" "the model does not trap the AES instructions" aes_runtime_test present
expect "$bare" "$sigill" "the vectors that state the AES bit ran no AES instruction" quic_test_hw
for b in "${loops[@]}"; do
    expect "$bare" "$sigill" "a session with CH_CPU_AVX2 ran no AVX2 instruction" "$b" cpu 0x9 0x9
done

# AES-NI and PCLMULQDQ, and no AVX2, so no VAES kernel either.
no_avx2='max,-avx2'
expect "$no_avx2" 0 "the AES bit alone ran a 256-bit instruction" aes_runtime_test present
for b in "${loops[@]}"; do
    expect "$no_avx2" 0 "a session with the AES bit and without CH_CPU_VAES ran a 256-bit instruction" \
        "$b" cpu 0x7 0x7
    expect "$no_avx2" "$sigill" "a session with CH_CPU_VAES beside the AES bit ran no kernel" \
        "$b" cpu 0x17 0x17
done

# No SHA extensions. A session hashes on them exactly where its
# ch_cfg.cpu holds the SHA-256 bit.
no_sha='max,-sha-ni'
for b in "${loops[@]}"; do
    for bits in 0x5 0x7; do
        expect "$no_sha" 0 "a session without the SHA-256 bit ran a SHA instruction" \
            "$b" cpu "$bits" "$bits"
    done
    for bits in 0x25 0x27; do
        expect "$no_sha" "$sigill" "a session with the SHA-256 bit ran no SHA instruction" \
            "$b" cpu "$bits" "$bits"
    done
done
expect "$no_sha" 0 "a row without the SHA-256 bit derived its Initial keys on a SHA instruction" \
    aes_runtime_test present

# None of the instructions a ch_cfg.cpu bit names. The two binaries that
# count each hash's calls run every path on the portable code and seal
# their Initial packet on the table, so they must pass here.
no_named="$bare,-sha-ni"
for b in hash_runtime_test hash_runtime_exporter_test; do
    expect "$no_named" 0 "a binary that counts hash calls ran an instruction a ch_cfg.cpu bit names" "$b"
done

# No AVX-512 IFMA.
rsa_ifma_rows

# Every instruction this qemu has. One end on the SHA extensions and the
# other on sha256.c must compute the same transcript hashes and keys: with
# ChaCha20, whose key schedule runs SHA-256, and with AES-256-GCM, whose
# transcript takes SHA-256 beside SHA-384.
for b in "${loops[@]}"; do
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 "the SHA extensions and src/sha256.c disagree" "$b" cpu 0x25 0x5
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 "the SHA extensions and src/sha256.c disagree" "$b" cpu 0x5 0x25
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 "the SHA extensions and src/sha256.c disagree" "$b" cpu 0x27 0x7
    CH_REQUIRE_HASH_INSTRUCTIONS=1 expect max 0 "the SHA extensions and src/sha256.c disagree" "$b" cpu 0x7 0x27
done

# Every instruction this qemu has. One end on a kernel and the other on
# the 128-bit path must compute the same records and packets. The probe is
# the one the test binaries ask their CPU with (test/x86_kernels_cpu.h).
cat > "$x86_out/probe.c" << 'PROBE'
#include <stdio.h>

#include "x86_kernels_cpu.h"

int main(void) {
    printf("%s %s\n", x86_cpu_has_avx2() ? "avx2" : "-",
           x86_cpu_has_vaes() ? "vaes vpclmulqdq" : "-");
    return 0;
}
PROBE
"$x86_cc" "${flags[@]}" -o "$x86_out/probe" "$x86_out/probe.c" || exit 1
cpuid=$("$x86_qemu" -cpu max "$x86_out/probe") ||
    { echo "aes-runtime-qemu: the CPU probe failed on max" >&2; exit 1; }
mixed="no handshake between a kernel and a 128-bit path: this qemu's max model lacks AVX2"
if grep -qw avx2 <<< "$cpuid"; then
    mixed="one end on the AVX2 ChaCha20 and the other on SSE2 agreed"
    for b in "${loops[@]}"; do
        expect max 0 "the AVX2 ChaCha20 and the SSE2 one disagree" "$b" cpu 0xd 0x5
        expect max 0 "the AVX2 ChaCha20 and the SSE2 one disagree" "$b" cpu 0x5 0xd
    done
    # Both ends state the AES bit, so they run AES-256-GCM, whose
    # transcript and key schedule hash with SHA-384: on sha512_avx2.c's
    # kernel at the end with CH_CPU_AVX2 and on the plain C at the other.
    mixed="$mixed, so did one on the AVX2 SHA-384 and the other on the plain C"
    for b in "${loops[@]}"; do
        expect max 0 "the AVX2 SHA-384 and the plain C one disagree" "$b" cpu 0xf 0x7
        expect max 0 "the AVX2 SHA-384 and the plain C one disagree" "$b" cpu 0x7 0xf
    done
    if grep -qw vaes <<< "$cpuid" && grep -qw vpclmulqdq <<< "$cpuid"; then
        mixed="$mixed, and so did one on the VAES AES-GCM and the other on the 128-bit loops"
        for b in "${loops[@]}"; do
            expect max 0 "the VAES AES-GCM and the 128-bit one disagree" "$b" cpu 0x1f 0x7
            expect max 0 "the VAES AES-GCM and the 128-bit one disagree" "$b" cpu 0x7 0x1f
        done
    fi
fi
if [ "$only" = x86-loops ]; then
    echo "aes-runtime-qemu: on $bare the rows without the AES bit and without CH_CPU_AVX2 passed in the" \
        "vectors and both loops, and the rows with either died of SIGILL; on $no_avx2 the rows with the AES bit" \
        "passed and the rows that add CH_CPU_VAES died of SIGILL; on $no_sha the rows without the SHA-256 bit" \
        "passed and the rows with it died of SIGILL; on $no_named the two binaries that count each hash's calls" \
        "passed; on $no_ifma the webpki loop passed without CH_CPU_AVX512_IFMA and died of SIGILL with it; and" \
        "on max one end on the SHA extensions and the other on src/sha256.c agreed, and $mixed"
    exit 0
fi

echo "aes-runtime-qemu: on $bare the rows without the AES bit and without CH_CPU_AVX2 passed in the" \
    "vectors and both loops, and the rows with either died of SIGILL; on $no_avx2 the rows with" \
    "the AES bit passed and the rows that add CH_CPU_VAES died of SIGILL; on $no_sha the rows" \
    "without the SHA-256 bit passed and the rows with it died of SIGILL; on $no_named the two" \
    "binaries that count each hash's calls passed; on $no_ifma the webpki loop passed without" \
    "CH_CPU_AVX512_IFMA and died of SIGILL with it; on max, src/sha256_hw.c" \
    "agreed with src/sha256.c, src/sha512_hw.c over the AVX2 kernel agreed with src/sha512.c and left no word" \
    "on the stack or in ymm0 to ymm15, as $sha512_clang compiled them for x86-64 each SHA-512" \
    "compression function's frame lay inside the stack its caller wipes, every frame of the" \
    "object that holds the kernel was under its budget," \
    "one end on the SHA extensions and the other on src/sha256.c agreed, and" \
    "$mixed; on arm64's $no_sha512 the rows without the SHA-512 bit passed and the rows with it" \
    "died of SIGILL, and on its max src/sha512_hw.c agreed with src/sha512.c and one end on the SHA-512" \
    "instructions and the other on src/sha512.c agreed; as clang compiles arm64, on $no_sha3 the rows" \
    "without the SHA-3 bit passed and the rows with it died of SIGILL, and on max src/sha3_hw.c agreed" \
    "with src/sha3.c and left no lane on the stack, ML-KEM's calls on it agreed with its calls on src/sha3.c, and one end on" \
    "the SHA-3 instructions and the other on src/sha3.c agreed; on $no_sve2 the rows with CH_CPU_SVE2" \
    "died of SIGILL, and on max one end on src/chacha20_sve2.c's copy and the other on the NEON path" \
    "agreed; the vector NTT agreed with" \
    "src/mlkem_poly.c's loops on SSE2 and on NEON; src/aes_hw.c agreed with the table and left no word of a" \
    "schedule on the stack on AES-NI and on the Arm AES instructions; built as a device object for" \
    "x86-64, arm64 and mips32r2, bin/sha3_equiv_test found each body of src/sha3.c inside the stack" \
    "its entry wipes and no value a SHA-3 call computed on the stack; and each caller of the RSA" \
    "verifiers sent the public operation to AVX-512 IFMA exactly where its session's ch_cfg.cpu" \
    "held the bit"
