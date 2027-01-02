CC ?= cc
# -D_DEFAULT_SOURCE: glibc hides POSIX and getrandom under -std=c11 without
# it; macOS ignores it.
CFLAGS ?= -Wall -Wextra -Wpedantic -Werror -std=c11 -O2 -D_DEFAULT_SOURCE
# INV-19: -Wvla bans variable frames everywhere; the frame budget is
# enforced per library source by lint-stack, because host test mains
# legitimately keep whole vector tables in their frames.
CFLAGS += -Wvla
# A caller's ch_tls, ch_tcp, ch_quic and ch_dnssec_hash are byte storage, and each public call
# reads them as the _priv struct in it (session_storage.h). C11 6.5p7 lets an optimizer assume
# the two types never alias, so every compile turns that assumption off (docs/decisions.md 185).
# lib-check refuses an object compiled without it, as after a CFLAGS on the command line.
CFLAGS += -fno-strict-aliasing
STACK_BUDGET := 2560
# A TRUST=webpki object verifies RSA-4096, so rsa_vp1's word arrays are
# 128 words wide instead of 96: measured 3,168 bytes (clang 23 -O2,
# arm64) and 3,128 (Arm GNU gcc 16.2 -O2, Cortex-M3), against 2,400 and
# 2,360 at the device bound. The mode is host-side (docs/webpki.md), so
# its ceiling is 4 kB rather than a device's 2.5 kB; it still catches a
# new buffer. The hybrid ceiling below raises it further, because the
# same object carries ML-KEM in every build.
ifeq ($(TRUST),webpki)
STACK_BUDGET := 4096
endif
# A KEX=pq raw or ca client takes a ceiling of its own, which the KEX
# block below sets, because KEX takes its default there.
# A PROFILE=cnsa2 client builds its hello around ML-KEM-1024's 3,168-byte
# decapsulation key, and decapsulates beside the same key: measured 3,520
# bytes in hsf_build_client_hello and 3,264 in hsf_derive_handshake_secrets
# (Apple clang 21 -O2, arm64), on each transport. 4 kB covers both and
# still catches a new buffer (docs/decisions.md 151).
ifeq ($(PROFILE),cnsa2)
STACK_BUDGET := 4096
endif
# ML-KEM's own sources get their own ceiling, set by ML-KEM's working
# memory rather than chapulin's plumbing: K-PKE encrypt holds the vector r
# and four polynomials, and K-PKE decrypt and the key expansion code one
# polynomial of each other vector at a time (docs/decisions.md 177).
# Measured with Apple clang 23 -O2 on arm64: mlk_pke_encrypt at 3,664
# bytes at ML-KEM-768, 4,176 at ML-KEM-1024 and 4,192 in an object that
# runs both ranks, whose vectors hold four polynomials. gcc 13.3 -O2 on
# x86-64 gives 3,712, 4,224 and 4,256.
# 4.5 kB covers every object. The ceiling applies to KEX_HYBRID_SRCS
# alone, so every other file in an object that carries ML-KEM (KEX=pq,
# every TRUST=webpki object since docs/decisions.md 53, and every server
# role since docs/decisions.md 54) keeps the ceiling above and a new
# buffer there still fails. See docs/invariants.md INV-19 and
# docs/performance.md's memory table.
STACK_BUDGET_KEX_HYBRID := 4608
# mlkem_avx2.c compiles mlkem.c's text once more. Its row sampler holds
# the row's three entries, so mlk_matvec_row's frame is 2,656 bytes where
# mlkem.c's is 1,120 (docs/decisions.md 107). Its noise source holds four
# PRF streams and their inputs, 676 bytes, in the frames of K-PKE key
# generation and encryption (docs/decisions.md 312). gcc 15.2 -O2 on
# x86-64 gives its K-PKE encrypt 4,880 bytes in an object that runs both
# ranks and 4,864 at ML-KEM-1024, where mlkem.c's take 4,256 and 4,224.
# So the copy takes a ceiling of its own, 5 kB, and mlkem.c keeps the one
# above.
STACK_KEX_HYBRID_COPIES = $(if $(filter src/mlkem.c,$(KEX_HYBRID_SRCS)),src/mlkem_avx2.c)
STACK_BUDGET_KEX_HYBRID_AVX2 := 5120
# An arm64 host object's mlkem.c draws its noise on a source of its own,
# which holds three PRF streams and their inputs, 540 bytes, in the frames
# of K-PKE key generation and encryption (docs/decisions.md 357). gcc 13.3
# -O2 for arm64 gives the key generation 4,896 bytes and the encryption
# 4,800 in an object that runs both ranks, where they took 4,352 and
# 4,272, and clang 23 4,864 and 4,752. So mlkem.c takes a ceiling of its
# own there, the copy's 5 kB, and keeps the one above in every other
# object. STACK_KEX_HYBRID_NEON is yes where lint-stack compiles such an
# object.
STACK_BUDGET_KEX_HYBRID_NEON := 5120
# rsa_sign64.c, the RSA signer a host object runs on 64-bit words, gets
# its own ceiling too, set by what a CRT signature holds at once.
# rsa_sign64_sp1 holds a modulus record for each prime, the message, the
# two halves, the recombined signature and the candidate it checks:
# measured 4,368 bytes at the 384-byte bound and 5,776 at the 512-byte one
# with Apple clang 21 on arm64, and 4,544 and 6,016 with gcc 13.3 on
# x86-64, all at -O2. rsa_sign64_power holds a table of sixteen powers,
# each as long as a prime: 3,408 and 4,496, and 3,328 and 4,416. Only a
# host object holds the file, and docs/decisions.md 95 says why the
# window is sixteen entries. The ceiling applies to that file alone.
STACK_BUDGET_RSA_SIGN64 := 6656
# rsa_ifma_sign.c, the signer's exponentiations on AVX-512 IFMA, which only
# an x86-64 host object holds, gets its own ceiling too. Its frames are
# the two primes' tables in digits, which the pair entry holds at once,
# and the array rsa_ifma_sign_wipe_below clears, RSA_IFMA_SIGN_BELOW_LEN
# bytes: 20,480 at the 512-byte bound (rsa_ifma_sign.h, docs/decisions.md
# 120). The ceiling applies to that file alone.
STACK_BUDGET_RSA_IFMA_SIGN := 21504
# p256_wide_wipe.c, which only a host object holds, gets its own ceiling
# too: its frame is the array it wipes after each wide P-256 call, and the
# array must reach as deep as the deepest of them. p256_wide_mul writes
# 2,560 bytes below its caller under gcc 13.3 for x86-64 on the 128-bit
# sums, so the array is 3,072 bytes (p256_wide_wipe.h, docs/decisions.md
# 114).
STACK_BUDGET_P256_WIDE_WIPE := 3584
# rsa_sign64_wipe.c, which only a host object holds, gets its own ceiling
# for the same reason: its frame is the array it wipes after each of
# rsa_sign64.c's private calls, RSA_SIGN64_BELOW_LEN bytes, 16,384 at the
# 512-byte bound. gcc 15.2 for x86-64 wrote 12,416 bytes below the caller
# of rsa_sign64_sp1 (rsa_sign64_wipe.h, docs/decisions.md 181).
STACK_BUDGET_RSA_SIGN64_WIPE := 16896
# sha512_compress_blocks.c, which only a host object holds, gets a ceiling
# below every other: sha512.c wipes SHA512_COMPRESS_BLOCKS_BELOW_LEN
# bytes, 512, of the stack below each call of the file's one function, so
# that function's frame has to lie inside them. The frame is 224 bytes
# under Apple clang 21 and clang 23 and 160 under gcc 13.3 for arm64, and
# 152 under clang 23 and 176 under gcc 13.3 for x86-64, all at -O2, and
# beside it the function pushes the registers it saves and its caller
# the return address. 384 leaves 128 bytes for those, and a frame that
# grows past it fails here before bin/sha2_equiv_test measures the depth
# it writes (docs/decisions.md 127).
STACK_BUDGET_SHA512_COMPRESS_BLOCKS := 384
# sha512_avx2.c, the same function with its message schedule in AVX2
# registers, which only an x86-64 host object holds, gets the same ceiling
# for the same reason: sha512_hw.c wipes SHA512_AVX2_BELOW_LEN bytes, 512,
# of the stack below each call of it. Its frame is 192 bytes under gcc
# 13.3 and 248 under clang 18 and clang 23 at -O2, and beside it the
# function pushes six registers, aligns its frame to 32 bytes and its
# caller pushes the return address (docs/decisions.md 128). The file has
# a body on x86-64 alone, in an object with SUITE=aesgcm alone, so the
# ceiling is read where lint-stack compiles such an object for x86-64:
# check-stack-suite does in CI's check job and in test/docker-check.sh's
# image, and the qemu lane's sha512-stack part does under its gcc for
# x86-64 on every machine with docker.
STACK_BUDGET_SHA512_AVX2 := 384
# sha3.c gets a ceiling of its own. In an object that runs
# keccak_f1600_plain, each entry that runs the permutation wipes
# SHA3_BELOW_LEN bytes, 1,024, of the stack below its body, and the array
# of that wipe is a frame of this file (docs/decisions.md 219). The
# ceiling is that length, read from sha3.c, and 512 bytes more, the
# margin gcm_avx512.c's wipe takes. So a wipe that grows past it fails
# here, and so does a frame of the sponge that grows as large.
# bin/sha3_equiv_test measures how deep the bodies under the entries
# write, and requires that inside the length.
SHA3_BELOW_LEN := $(shell sed -n 's/^.define SHA3_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/sha3.c)
STACK_BUDGET_SHA3 := $(shell expr $(SHA3_BELOW_LEN) + 512)
# chacha20.c gets a ceiling of its own the same way: chacha20_block and a
# device object's chacha20_xor wipe CHACHA20_BELOW_LEN bytes, 512, of the
# stack below their bodies, and the array of that wipe is a frame of this
# file (docs/decisions.md 229). bin/chacha20_wipe_test measures how deep the
# bodies write, and requires that inside the length.
# A host object's chacha20_xor and chacha20_xor_cpu wipe
# CHACHA20_XOR_BELOW_LEN bytes, 1,280, after the 128-bit, SVE2 and AVX2
# paths and CHACHA20_AVX512_BELOW_LEN bytes, 2,816, after the AVX-512
# kernel (docs/decisions.md 274), so there the ceiling is the longer
# array's. Each path's file is held 512 bytes under its length, as
# gcm_avx512_kernel.c is: a length cut short fails here on any machine,
# and bin/chacha20_equiv_test measures the whole depth on a CPU with the
# path's instructions.
CHACHA20_BELOW_LEN := $(shell sed -n 's/^.define CHACHA20_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/chacha20.c)
CHACHA20_XOR_BELOW_LEN := $(shell sed -n 's/^.define CHACHA20_XOR_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/chacha20.h)
CHACHA20_AVX512_BELOW_LEN := $(shell sed -n 's/^.define CHACHA20_AVX512_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/chacha20.h)
STACK_BUDGET_CHACHA20 = $(shell expr $(if $(filter -DCH_CPU_RUNTIME,$(LIB_DEF)),$(CHACHA20_AVX512_BELOW_LEN),$(CHACHA20_BELOW_LEN)) + 512)
STACK_BUDGET_CHACHA20_PATH := $(shell expr $(CHACHA20_XOR_BELOW_LEN) - 512)
STACK_BUDGET_CHACHA20_AVX512 := $(shell expr $(CHACHA20_AVX512_BELOW_LEN) - 512)
# Poly1305 and the AEAD take ceilings of their own the same way.
# poly1305_update and poly1305_final wipe the stack below them after the
# path they ran, and a host object's aead.c wipes it after a one-pass
# kernel (docs/decisions.md 288). Each length is read from its header. The
# file of each wipe array is held under its longest array and 512 bytes
# more. Each path's file is held 512 bytes under its length, so a length
# cut short fails here. bin/poly1305_wipe_test, bin/poly1305_equiv_test
# and the two one-pass equivalence tests measure the whole depth of each
# path. A device object's aead.c wipes nothing, and keeps the default
# ceiling.
poly1305_len = $(shell sed -n 's/^.define $(1) \([0-9][0-9]*\)$$/\1/p' $(2))
POLY1305_BELOW_LEN := $(call poly1305_len,POLY1305_BELOW_LEN,src/poly1305.h)
POLY1305_VECTOR_BELOW_LEN := $(call poly1305_len,POLY1305_VECTOR_BELOW_LEN,src/poly1305.h)
POLY1305_AVX2_BELOW_LEN := $(call poly1305_len,POLY1305_AVX2_BELOW_LEN,src/poly1305.h)
POLY1305_IFMA_BELOW_LEN := $(call poly1305_len,POLY1305_IFMA_BELOW_LEN,src/poly1305.h)
AEAD_AVX2_BELOW_LEN := $(call poly1305_len,AEAD_AVX2_BELOW_LEN,src/aead_avx2.h)
AEAD_AVX512_BELOW_LEN := $(call poly1305_len,AEAD_AVX512_BELOW_LEN,src/aead_avx512.h)
STACK_BUDGET_POLY1305 := $(shell expr $(POLY1305_BELOW_LEN) + 512)
STACK_BUDGET_POLY1305_NATIVE := $(shell expr $(POLY1305_IFMA_BELOW_LEN) + 512)
STACK_BUDGET_POLY1305_VECTOR := $(shell expr $(POLY1305_VECTOR_BELOW_LEN) - 512)
STACK_BUDGET_POLY1305_AVX2 := $(shell expr $(POLY1305_AVX2_BELOW_LEN) - 512)
STACK_BUDGET_POLY1305_IFMA := $(shell expr $(POLY1305_IFMA_BELOW_LEN) - 512)
STACK_BUDGET_AEAD := $(shell expr $(AEAD_AVX512_BELOW_LEN) + 512)
STACK_BUDGET_AEAD_AVX2 := $(shell expr $(AEAD_AVX2_BELOW_LEN) - 512)
STACK_BUDGET_AEAD_AVX512 := $(shell expr $(AEAD_AVX512_BELOW_LEN) - 512)
# sha256.c gets a ceiling of its own the same way: sha256_update,
# sha256_final and sha256_of wipe SHA256_BELOW_LEN bytes, 768, of the stack
# below their bodies, and the array of that wipe is a frame of this file
# (docs/decisions.md 268 and 272). bin/sha256_wipe_test measures how deep
# the bodies write, and requires that inside the length; check-march builds
# it again for each instruction set level beyond the baseline.
SHA256_BELOW_LEN := $(shell sed -n 's/^.define SHA256_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/sha256.c)
STACK_BUDGET_SHA256 := $(shell expr $(SHA256_BELOW_LEN) + 512)
# X25519 and P-256's key exchange get ceilings of their own the same way.
# x25519 and x25519_base wipe X25519_BELOW_LEN bytes, 2,432, below the
# 16-word field's ladder, or X25519_WIDE_BELOW_LEN bytes, 3,072, below the
# wide field's ladder and its table's scan. p256_ecdh_keygen_cpu and
# p256_ecdh_cpu wipe P256_ECDH_BELOW_LEN bytes, 1,536, below the 32-bit
# field's point arithmetic (docs/decisions.md 289). Each length is read
# from its header. The file of each wipe array is held under its array and
# 512 bytes more. Each ladder lies in the file of its wipe, so a length cut
# short there fails bin/x25519_wipe_test or bin/x25519_wipe_test_host.
# p256_point.c, p256_field.c and p256_scalar.c are held 512 bytes under
# P-256's length, so a length cut short fails here too.
X25519_BELOW_LEN := $(shell sed -n 's/^.define X25519_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/x25519.h)
X25519_WIDE_BELOW_LEN := $(shell sed -n 's/^.define X25519_WIDE_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/x25519_wide.h)
P256_ECDH_BELOW_LEN := $(shell sed -n 's/^.define P256_ECDH_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/p256_ecdh.h)
STACK_BUDGET_X25519 := $(shell expr $(X25519_BELOW_LEN) + 512)
STACK_BUDGET_X25519_WIDE := $(shell expr $(X25519_WIDE_BELOW_LEN) + 512)
STACK_BUDGET_P256_ECDH := $(shell expr $(P256_ECDH_BELOW_LEN) + 512)
STACK_BUDGET_P256_PATH := $(shell expr $(P256_ECDH_BELOW_LEN) - 512)
# sha512.c gets a ceiling of its own the same way: in a device object
# each of its five calls that hash wipes SHA512_BELOW_LEN bytes, 1,024, of
# the stack below its body, and the array of that wipe is a frame of this
# file (docs/decisions.md 270). sha512_compress.c's one frame has to lie
# inside that length beside a body's frame, so it gets a ceiling of the
# length less 128 bytes. Its frame is 784 bytes under gcc 13.3 and 632
# under clang 18 for x86-64, 824 under mips gcc 12.4, 800 under Bootlin
# gcc 14.3 for rv32 and 800 under Arm GNU gcc 15.3 for the Cortex-M3, the
# largest of -O2 and -Os. bin/residue_diff_test fails on a word of the
# schedule that a frame leaves below the length.
SHA512_BELOW_LEN := $(shell sed -n 's/^.define SHA512_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/sha512.c)
STACK_BUDGET_SHA512 := $(shell expr $(SHA512_BELOW_LEN) + 512)
STACK_BUDGET_SHA512_COMPRESS := $(shell expr $(SHA512_BELOW_LEN) - 128)
# gcm_avx512_kernel.c, the 512-bit AES-GCM kernel, which only an x86-64
# host object holds, gets a ceiling of its own for the same reason:
# gcm_avx512.c's entries wipe GCM_AVX512_BELOW_LEN bytes of the stack below
# each call of it, so its frames have to lie inside them. A kernel calls
# no function: every other function in the file and in gcm_avx512_ghash.h
# carries always_inline, and the lint fails when the kernel's object
# defines one. So a kernel's frame is all the stack it writes. The
# ceiling is that length, read from gcm_avx512_kernel.h, less 512 bytes
# for what a kernel writes beside its frame: the six registers it saves,
# its return address, the alignment of its frame to 64 bytes, the 128-byte
# red zone and the arguments its caller passes on the stack. A wipe
# shortened below a kernel's frame lowers the ceiling under it, and the
# lint fails. For a kernel, -fstack-usage, which counts the frame with
# the registers saved, the return address and the alignment, reported at
# most 1,152 bytes under gcc 13.3 at -O2 and 2,112 at any level from -Og
# to -O3 and -Os, and at most 824 and 952 under clang 23
# (docs/decisions.md 130). gcm_avx512.c gets a ceiling of its
# own too, because its frame is the wipe's array, 512 bytes above that
# length. Both files have a body on x86-64 alone, so the ceilings are read
# where lint-stack compiles a host object for x86-64: check-stack-suite in
# CI's check job and in test/docker-check.sh's image, and
# test/quic-builds.sh, which compiles the kernel for x86-64 with the
# pinned clang under the same ceiling, for the baseline target and for
# x86-64-v4, and requires the same of its object.
GCM_AVX512_BELOW_LEN := $(shell sed -n 's/^.define GCM_AVX512_BELOW_LEN \([0-9][0-9]*\)$$/\1/p' src/gcm_avx512_kernel.h)
STACK_BUDGET_GCM_AVX512 := $(shell expr $(GCM_AVX512_BELOW_LEN) - 512)
STACK_BUDGET_GCM_AVX512_WIPE := $(shell expr $(GCM_AVX512_BELOW_LEN) + 512)
# mldsa.c, ML-DSA-87's verifier, gets a ceiling of its own, set from its
# measured frame (docs/decisions.md 154). mldsa87_challenge holds NTT(z),
# seven polynomials of 1,024 bytes, beside NTT(c), one entry of A and the
# running sum: 10,704 bytes with Apple clang 21 -O2 on arm64 and 10,752
# with gcc 13.3 -O2 on x86-64. 11 kB keeps the margin ML-KEM's ceiling
# keeps. TRUST=raw-mldsa and TRUST=ca-mldsa package the files, and
# lint-stack compiles MLDSA_SRCS in every other build it checks too, so a
# frame that grows fails in every lane; mldsa_poly.c takes the build's
# budget, as every other file does.
MLDSA_SRCS := src/mldsa.c src/mldsa_poly.c
STACK_BUDGET_MLDSA := 11264
# mldsa_signer.c, ML-DSA-87's signer, gets a ceiling of its own, set from
# its measured frame (docs/decisions.md 159). sign_rounds holds one round
# of the rejection loop: NTT(y) or z, w, NTT(c) and two polynomials of
# work, 18 polynomials of 1,024 bytes, with c-tilde and the hint bits:
# 19,120 bytes with Apple clang 21 -O2 on arm64 and with gcc 13.3 -O2 on
# x86-64. It may not be inlined, so the verifier's frame never sits below
# it. 20 kB keeps a margin of about 7%, near the margin ML-KEM's ceiling
# keeps. No packaged object holds the files yet, so lint-stack compiles
# MLDSA_SIGN_SRCS in every build it checks; the other four files take
# the build's budget.
MLDSA_SIGN_SRCS := src/mldsa_signer.c src/mldsa_sign_round.c src/mldsa_sign_steps.c src/mldsa_sign_poly.c src/mldsa_sign_pack.c
STACK_BUDGET_MLDSA_SIGN := 20480
# A host object's signer computes A and the NTTs of s1, s2 and t0 once for
# each signature, and each round reads them (docs/decisions.md 191). So
# its sign_rounds_expanded holds them, 80,896 bytes, beside the round of
# the frame above: 100,048 bytes with Apple clang 21 -O2 on arm64 and
# with gcc 15.2 -O2 on x86-64, and 100,024 with clang 23 for x86-64.
# 104 kB keeps a margin of about 6%. mldsa_signer.c takes it in a host
# object alone, and every other object keeps the ceiling above.
STACK_BUDGET_MLDSA_SIGN_HOST := 106496
# An x86-64 host object samples four entries of a row of A at once on the
# four-way Keccak (docs/decisions.md 178), so two frames hold four
# polynomials where they held one, and each takes a ceiling of its own
# there, set from its measured frame. mldsa.c's challenge holds the four in
# the buffer of the one it held: 13,784 bytes with clang 23 and 13,856 with
# gcc 13.3, at -O2, where both held 10,768 at most. 14.5 kB keeps a margin
# of about 7%. mldsa_sign_steps.c's mlds_matrix_row_avx2 holds them alone:
# 4,152 bytes with clang 23 and 4,224 with gcc 13.3, so 4.5 kB keeps about
# 9%. An arm64 host object samples three entries at once on the three
# Keccak states (docs/decisions.md 343) and takes the same two ceilings:
# challenge holds 14,816 bytes with clang 23 and 14,896 with gcc 13.3 at
# -O2, more than STACK_BUDGET_MLDSA, with the 2,048 bytes of a row's sums
# between its groups (docs/decisions.md 349). Every other object keeps the
# ceilings above. The
# signer's secret streams run four at a time on x86-64 (docs/decisions.md
# 309): mldsa_sign_steps.c's group of four streams of y holds 2,720 bytes
# of them, in a frame of 3,112 bytes with Apple clang 21 for x86-64, inside
# STACK_BUDGET_MLDSA_ROW_AVX2. An x86-64 host object now samples the seven
# entries of a row in one call, on the eight-way Keccak under CH_CPU_AVX512
# (docs/decisions.md 318), so the buffers hold seven polynomials: challenge
# holds 16,824 bytes with clang 23 at -O2, its row's sums in registers
# (docs/decisions.md 349), and mlds_expand 7,336. 18 kB and 8 kB keep
# margins of about 9% and 10%.
STACK_BUDGET_MLDSA_AVX2 := 18432
STACK_BUDGET_MLDSA_ROW_AVX2 := 8192
STACK_MLDSA_AVX2 = $(and $(HOST_TARGET),$(filter -DCH_CPU_RUNTIME,$(LIB_DEF)))
STACK_KEX_HYBRID_NEON = $(if $(and $(HOST_TARGET),$(CC_TARGETS_ARM64),$(filter -DCH_CPU_RUNTIME,$(LIB_DEF))),yes)
# The PROFILE=cnsa2 server (docs/decisions.md 162) takes two more
# ceilings, each set from its measured frame. srv_mldsa.c stages the
# 4,627-byte ML-DSA-87 signature, the 146-byte signed content and the
# srv_frag that streams the CertificateVerify: 5,280 bytes in
# srv_mldsa_send_certificate_verify with Apple clang 21 -O2 on arm64.
# pem_files.c's ch_mldsa_key_from_pem decodes the 4,962-byte DER of the
# key file on its frame: 5,168 bytes with Apple clang 21 and 5,184 with gcc
# 13.3, at -O2. It runs once while the program provisions, and no session
# calls it. Each ceiling applies to the profile's server object alone, so
# pem_files.c keeps the build's budget in every other server.
STACK_BUDGET_SRV_MLDSA := 6144
STACK_BUDGET_PEM_FILES_MLDSA := 5632
# The TRUST=raw-mldsa and TRUST=ca-mldsa clients present an ML-DSA-87
# certificate (docs/decisions.md 257 and 295). hsf_present in
# handshake_flight_last.c stages the whole CertificateVerify, 4,635 bytes
# with the 4,627-byte signature, before the driver's writer takes it: in
# the profile's clients, 4,784 bytes with gcc 13.3 -O2 on x86-64, and
# 4,808 with clang 18 -O2 on x86-64 and on arm64, on each transport. 5 kB
# keeps a margin of about 6%. The clients outside the profile sign a
# content 16 bytes shorter, under SHA-256. The ceiling applies to those
# clients alone, and pem_files.c takes the key file call's ceiling above
# in them too.
STACK_BUDGET_HSF_MLDSA := 5120

# cfg.h makes the entropy pattern a declared build choice with no
# default, so every translation unit that sees cfg.h must say which
# pattern its image uses. Every host binary built here supplies its own
# ch_rand_bytes — test/test_random.h for the test mains, an OS-entropy
# shim in the examples, a stub in the fuzz and proof harnesses that
# reach randomness at all — so they declare it once, here. Three kinds of
# build filter it back out: the packaged object declares through RAND
# below, every build of test/drbg_test.c links the reference generator
# instead of supplying a hook, so it declares CH_RAND_DRBG, the define
# drbg.h declares ch_drbg_seed under, and the RAND=session builds of the
# loop tests hand each session a source of its own (SESSION_CFLAGS).
HOST_RAND_DEF := -DCH_RAND_EXTERN
# ct.h has no architecture allowlist, so every build gets the 16x16
# decomposition unless it says otherwise. These binaries run on a development
# machine and hold no secret worth timing, and the decomposition costs solver
# time in the proofs and wall time in the tests, so the host asserts the native
# multiply. It is an assertion about this machine and nothing else: LIB_CFLAGS
# filters it out below, so the packaged object a consumer links keeps the safe
# default for a target neither we nor the compiler knows.
#
# bin/timing overrides it with -DCH_CT_WIDEMUL, because the t-test exists to
# measure the path that ships. ct-widemul-check builds the vector binaries
# with CT_WIDEMUL_CFLAGS, which filters the assertion out and sets
# -DCH_CT_WIDEMUL, so the published answers run over that path once per
# check-slow.
HOST_WIDEMUL_DEF := -DCH_NATIVE_WIDEMUL
CFLAGS += $(HOST_RAND_DEF) $(HOST_WIDEMUL_DEF)
LIB_CFLAGS = $(filter-out $(HOST_RAND_DEF) $(HOST_WIDEMUL_DEF),$(CFLAGS))
# -DCH_CT_TAINT turns on ct.h's CT_DECLASSIFY, a Valgrind client request,
# and the ct-taint target passes it to bin/ct_taint_test alone
# (docs/decisions.md 155). No library object and no other binary takes it.
ifneq ($(filter -DCH_CT_TAINT%,$(CFLAGS)),)
$(error CFLAGS holds -DCH_CT_TAINT, which builds the taint lane's test binary alone: make ct-taint passes it there)
endif
# The flags of the RAND=session builds of the loop tests, which hand each
# session a source of its own (test/rand_session.h) in place of the host's
# pattern.
SESSION_CFLAGS = $(filter-out $(HOST_RAND_DEF),$(CFLAGS)) -DCH_RAND_SESSION
# Every tool version comes from one file that CI sources and this include
# reads, so a runner and a development machine resolve the same pins. Before
# it, LLVM_MAJOR below was referenced and never defined here, so the pinned
# candidates expanded to bare `llvm-nm-` and a development machine linted
# with whatever clang-tidy it carried
# A missing file is a hard
# error on purpose: unpinned checks are worse than no checks.
include tools/toolchain.env

# Resolve the pinned major first, then fall back. apt.llvm.org installs the
# versioned names, Homebrew installs a versioned keg, and an unversioned
# binary is the last candidate rather than the first -- taking it first is
# what let LLVM 23 run against a tree pinned to 22. Whichever candidate
# wins, lint-toolchain asserts its version before any linter runs, so a
# machine that resolves the wrong one is told which pin it missed instead of
# reporting the code as broken.
LLVM_BIN := /opt/homebrew/opt/llvm/bin
LLVM_PINNED_BIN := /opt/homebrew/opt/llvm@$(LLVM_MAJOR)/bin
CLANG_TIDY ?= $(shell command -v clang-tidy-$(LLVM_MAJOR) \
                || command -v $(LLVM_PINNED_BIN)/clang-tidy \
                || command -v clang-tidy || command -v $(LLVM_BIN)/clang-tidy)
CLANG_FORMAT ?= $(shell command -v clang-format-$(LLVM_MAJOR) \
                  || command -v $(LLVM_PINNED_BIN)/clang-format \
                  || command -v clang-format || command -v $(LLVM_BIN)/clang-format)
CLANG_RV ?= $(shell command -v clang-$(LLVM_MAJOR) \
              || command -v $(LLVM_PINNED_BIN)/clang \
              || command -v $(LLVM_BIN)/clang || command -v clang)
LLVM_NM ?= $(shell command -v llvm-nm-$(LLVM_MAJOR) \
             || command -v $(LLVM_PINNED_BIN)/llvm-nm \
             || command -v llvm-nm || command -v $(LLVM_BIN)/llvm-nm)
CPPCHECK ?= $(shell command -v cppcheck)
# clang-tidy reads each translation unit on its own, so lint-tidy runs
# one process per file, LINT_JOBS at a time. The order and the count
# change the wall time and nothing else. Each process prints its output
# in one piece when it ends, so two files' findings never interleave.
# Each pass in lint-tidy writes its files and flags as one line of
# TIDY_PASSES, and one tools/tidy-each.py run then checks every pass's
# files from one pool. It skips a file that passed before on the same
# inputs: its key covers the file and every header it includes under the
# pass's flags, the flags, the .clang-tidy files and clang-tidy's
# version, and CLANG_RV lists the includes. The script says what the key
# holds.
LINT_JOBS ?= $(shell getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
# The files a stamp names when the check it guards reads the Makefile's
# variables or recipes: the Makefile and the two files it includes
# (tools/stamp.py).
STAMP_MAKEFILES := --file Makefile --file tools/toolchain.env --file test/platforms.mk
# The SHA-256 command the recipes that key on content pipe through.
# Linux and recent macOS releases ship sha256sum; older macOS releases
# ship only shasum.
SHA256 := $(if $(shell command -v sha256sum),sha256sum,shasum -a 256)
# $(call TIDY_EACH,files,compiler flags). One lint-tidy runs at a time in
# a tree: TIDY_PASSES is one fixed path.
TIDY_PASSES := bin/tidy-passes.txt
TIDY_EACH = printf '%s\n' '$(strip $(1)) -- $(strip $(2))' >> $(TIDY_PASSES)
# The target flags of lint-tidy's x86-64 passes over the ML-DSA-87,
# ML-KEM and SHA-3 test mains on an arm64 Mac. Those mains include the C
# library's headers, and the macOS SDK holds them for x86-64 too. An
# x86-64 host reads the mains under its own target, so it needs no such
# pass. An arm64 Linux host has no x86-64 C library headers. So the
# variable is empty on every host but an arm64 Mac.
ifeq ($(shell uname -sm),Darwin arm64)
TIDY_X86_HOSTED = --target=x86_64-apple-macos13 -isysroot $(shell xcrun --show-sdk-path)
endif
CBMC ?= $(shell command -v cbmc)
CXX ?= c++
LAKE ?= $(shell command -v lake || command -v $(HOME)/.elan/bin/lake)
# The Zig build (build.zig) and the localizer it runs; lint-zig-build and
# lint-toolchain read it. CI installs the pinned release on PATH through
# .github/actions/install-zig.
ZIG ?= $(shell command -v zig)

# On CI a missing tool must fail its gate, not skip it: a workflow edit
# that drops an install step would otherwise disable a check silently.
# Locally the skip stays a convenience. Usage: $(call REQUIRE_ON_CI,name)
REQUIRE_ON_CI = @[ -z "$$CI" ] || { echo "$(1): missing on CI; the gate must not skip"; exit 1; }

# spec/ depends on Mathlib (spec/lean/lakefile.toml), and lake compiles from
# source any dependency whose compiled files it does not find. Mathlib
# takes hours to compile, so every `lake build` below first checks for
# the file `lake exe cache get` downloads and names that command when
# the file is missing. CI runs the command in
# .github/actions/fetch-mathlib. Usage: $(call REQUIRE_MATHLIB,name)
MATHLIB_OLEAN := spec/lean/.lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean
REQUIRE_MATHLIB = @[ -f $(MATHLIB_OLEAN) ] || { echo "$(1): $(MATHLIB_OLEAN) is missing, and lake would compile Mathlib from source; run 'cd spec/lean && lake exe cache get' once (spec/lean/CONTRACT.md)"; exit 1; }

# A missing linter fails everywhere, CI or not. A lint gate that skips
# is worse than no gate: check exits 0, the run reads green, and the
# finding lands on CI after the push instead of before it. ac3b0d2
# reached main red exactly that way, with cppcheck and semgrep absent
# and their two SKIP lines scrolled off the top of a thirty-minute run.
# Tools outside the lint target keep REQUIRE_ON_CI: skipping a proof or
# a differential locally costs coverage the pushed branch still gets,
# while skipping a linter hides a verdict that was already available.
# Usage: $(call REQUIRE,name,how to install it)
REQUIRE = @echo "$(1): missing, and a linter must not skip. $(2)"; exit 1
# A lint can run without lint-toolchain: a violation's catch script runs
# one lint alone. So a lint that runs a pinned checker checks the version
# itself, first, before it reads a stamp or runs the checker. Another
# version's verdict does not count: clang-tidy 18, for one, rejects
# .clang-tidy, runs none of its checks and exits 0, and another clang's
# code generation moves lint-wide-multiply's recorded counts.
# test/pinned-checkers.sh checks that each such lint fails on another
# version.
# Usage: $(call REQUIRE_PINNED,lint,checker,ERE its --version matches,the pin)
REQUIRE_PINNED = @"$(2)" --version 2>/dev/null | grep -qE '$(3)' || { echo "$(1): $(2) is $$("$(2)" --version 2>/dev/null | head -1), and the pin is $(4) (tools/toolchain.env)"; exit 1; }

SHELLCHECK ?= shellcheck

# Every shell script the repo ships, asked of git rather than listed here:
# a hand-kept list is what let bench/device-ram.sh fall four modules behind
# the build.
# Quiet on stderr because this runs on every make invocation, a build
# included, and a tree exported without .git -- a release tarball -- would
# otherwise print git's "not a repository" before any compile. An empty
# result is not treated as "nothing to check": lint-shellcheck refuses it,
# so a checker that cannot see its inputs reports no verdict rather than
# success.
SH_SRCS := $(shell git ls-files '*.sh' '.githooks/*' 2>/dev/null)

SRCS := src/ct.c src/ct_wipe.c src/sha256.c src/hkdf.c src/chacha20.c src/poly1305.c src/aead.c src/x25519.c src/p256.c src/rsa.c src/rsa_mont.c \
        src/pem.c src/base64.c src/x509.c src/x509_der.c src/x509_ca.c src/webpki_time.c src/webpki_name.c src/webpki_spki.c src/webpki_ext.c src/buf.c src/record.c src/keysched.c src/io.c src/handshake_message.c src/handshake_parser.c src/handshake_parser_ee.c src/handshake_record.c src/session.c \
        src/handshake_auth.c src/handshake_auth_content.c src/handshake_client_auth.c src/handshake_flight.c src/handshake_flight_last.c src/handshake.c src/handshake_post.c src/tls.c src/tls_entry.c src/session_report.c src/tls_write.c src/softmul.c src/build.c

HDRS := include/chapulin/public_sizes.h include/chapulin/session_storage.h src/tcp_nonblocking_session.h src/dnssec_hash.h src/tls_calls.h src/tls_write_rules.h src/session_convert.h include/chapulin/aes_extern.h include/chapulin/rsa_key.h src/p256_sign_der.h src/rsa_sign64_blind.h src/ct.h src/sha256.h src/hkdf.h src/chacha20.h src/chacha20_vector.h src/chacha20_sve2.h src/chacha20_avx2.h src/chacha20_avx2_lanes.h src/chacha20_avx512.h src/chacha20_avx512_lanes.h src/poly1305.h src/poly1305_vector.h src/poly1305_avx2.h src/poly1305_avx2_lanes.h src/poly1305_ifma.h src/poly1305_ifma_lanes.h src/poly1305_ifma_group.h src/poly1305_scalar.h src/aead.h src/aead_avx2.h src/aead_avx512.h src/poly1305_wide.h src/x25519.h src/x25519_wide.h src/x25519_adx.h src/x25519_adx_asm.h src/x25519_wide_edwards.h src/x25519_wide_ed25519.h src/ed25519_verify.h src/x25519_wide_table.h src/p256.h src/rsa.h src/rsa_mont64.h src/rsa_mont64_blocks.h src/rsa_mont_division.h src/rsa_mont64_addcarry.h src/rsa_mont64_adx.h src/rsa_mont64_adx_asm.h src/rsa_ifma.h src/rsa_ifma_lanes.h src/rsa_ifma_product.h src/rsa_ifma_sign.h src/avx512_wipe.h src/rsa_avx2.h src/rsa_avx2_lanes.h src/rsa_avx2_number.h include/chapulin/ch_assert.h \
        src/pem.h src/base64.h src/base64_codec.h src/pbkdf2.h src/rsa_key_field.h src/ed25519_sign.h src/x25519_wide_ed25519_sign.h src/pem_blocks.h src/x509_pem.h include/chapulin/pem_files.h src/x509.h src/x509_client.h src/x509_der.h include/chapulin/x509_ca.h src/webpki.h src/webpki_name.h include/chapulin/webpki_cfg.h src/webpki_crl.h src/webpki_pin.h src/webpki_time.h src/peer_chain.h src/webpki_ticket.h src/buf.h src/record.h src/keysched.h src/io.h src/handshake_message.h src/handshake_parser.h src/handshake_record.h include/chapulin/cfg.h src/session.h src/session_calls.h src/handshake_auth.h src/handshake.h src/handshake_post.h \
        include/chapulin/tls.h include/chapulin/rand.h src/rand_draw.h include/chapulin/drbg.h src/sha3.h src/sha3_inverted_lanes.h src/sha3_andn.h src/sha3_deferred.h src/keccak_hw.h src/sha1.h include/chapulin/dnssec.h include/chapulin/jws.h include/chapulin/xchacha20.h include/chapulin/xwing.h include/chapulin/aes256_gcm.h include/chapulin/certificate_request.h include/chapulin/scram.h include/chapulin/hash.h include/chapulin/x509_fields.h src/x509_fields_content.h src/certificate_write.h src/certificate_sign_read.h src/tbs_certificate.h src/x509_fields_read.h src/x509_extension_check.h src/sha512.h src/sha512_compress.h src/sha512_compress_blocks.h src/sha512_round_constants.h src/sha512_avx2.h src/p384.h src/p384_field.h src/p256_field.h src/p256_scalar.h src/p256_point.h src/p256_sign.h src/p256_ecdh.h src/p521_field.h src/p521_point.h src/p521_ecdh.h src/rsa_pkcs1.h src/rsa_sign.h src/rsa_pss_encode.h src/rsa_sign64.h src/rsa_sign64_wipe.h src/mlkem.h src/mlkem_noise.h src/mlkem_poly.h src/mlkem_vector.h src/mldsa_vector.h src/mldsa_neon_ntt.h src/mlkem_lanes.h src/mlkem_lanes_sums.h src/mlkem_zetas.h src/mlkem_zetas_lanes.h src/mldsa.h src/mldsa_poly.h src/mldsa_zetas.h src/mldsa_signer.h src/mldsa_sign_round.h src/mldsa_sign_steps.h src/mldsa_sign_poly.h src/mldsa_sign_pack.h src/mldsa_sign_pack_widths.h src/mldsa_ball_lanes.h src/mlkem_avx2.h src/mlkem_rejection_table.h src/mldsa_avx2.h src/mldsa_avx2_lanes.h src/mldsa_eta_sse2.h src/mldsa_eta_avx2.h src/mldsa_eta_neon.h src/mldsa_round_neon.h src/mldsa_rejection_table.h src/mldsa_zetas_halved.h src/mldsa_zetas_remainder.h src/keccak_avx2.h src/keccak_avx512_round.h src/mldsa_avx512.h src/mldsa_avx512_lanes.h src/mldsa_row_neon.h src/mldsa_row_avx2.h src/mldsa_row_avx512.h src/keccak_round_constants.h \
        src/keccak_neon.h src/keccak_neon_round.h src/keccak_neon_round_steps.h src/keccak_neon_x3.h src/mlkem_neon.h src/mldsa_neon.h \
        src/p256_wide_word.h src/p256_wide_field.h src/p256_wide_scalar.h src/p256_wide_inverse.h src/p256_wide_point.h \
        src/p256_wide_mul.h src/p256_wide_table.h src/p256_wide_wipe.h src/p256_wide_verify.h src/p256_wide_verify_point.h \
        src/p256_adx.h src/p256_adx_names.h src/p256_adx_asm.h src/p256_adx_field_inline.h \
        src/p256_arm64.h src/p256_arm64_names.h src/p256_arm64_asm.h src/p256_arm64_field_inline.h \
        src/p384_wide_field.h src/p384_wide_point.h src/p384_wide_verify.h \
        src/handshake_flight.h src/handshake_groups.h src/handshake_client_auth.h include/chapulin/quic.h include/chapulin/quic_cfg.h src/quic_session.h src/quic_version.h src/quic_config.h src/quic_initial.h src/quic_keys.h src/quic_packet.h src/quic_retry.h src/quic_step.h src/quic_fail.h include/chapulin/quic_token.h src/aes.h src/aes_block.h src/aes_public_key.h src/aes_traffic_key.h src/aes_schedule.h src/gcm.h src/gcm_ghash.h src/ghash_hw.h src/ghash_vector.h src/gcm_hw.h src/gcm_arm64.h src/gcm_arm64_passes.h src/gcm_vaes.h src/gcm_avx512.h src/gcm_avx512_kernel.h src/gcm_avx512_ghash.h \
        include/chapulin/srv_cfg.h include/chapulin/srv_cfg_types.h include/chapulin/srv.h src/srv_parser.h src/srv_parser_groups.h src/srv_parser_ext.h src/srv_alpn.h src/srv_client_auth.h src/srv_client_auth_device.h src/srv_message.h src/srv_cookie.h src/srv_ticket.h src/srv_auth.h src/srv_mldsa.h src/srv_out.h src/srv_flight.h src/srv_resume.h src/srv_handshake.h include/chapulin/srv_quic.h include/chapulin/srv_tcp_nonblocking.h src/srv_kex.h include/chapulin/keylog.h \
        include/chapulin/tcp_nonblocking.h src/tcp_nonblocking_frame.h src/tcp_nonblocking_step.h include/chapulin/build.h src/suite.h src/transcript.h include/chapulin/ticket.h \
        include/chapulin/alert.h include/chapulin/alpn_cfg.h include/chapulin/result.h include/chapulin/session_report.h src/widemul.h src/widemul_answer.h src/widemul_p256.h src/widemul_native.h include/chapulin/cpu_cfg.h src/cpu.h src/hash_hw.h include/chapulin/profile_cfg.h
# x509_client_ecdsa.c, x509_client_rsa.c and x509_client_mldsa.c include
# x509.c's text (docs/decisions.md 257). An object with a server role
# compiles the copies and not x509.c under its own name, so no source list of such an
# object names the file. It is a prerequisite here, with the headers, of
# each rule that compiles a copy: without it an edit of x509.c leaves a
# server binary as it was.
HDRS += src/x509.c

# The wide P-256 files and the table of multiples of G the base
# multiplication reads, which a host object holds beside p256_field.c,
# p256_scalar.c and p256_point.c (docs/decisions.md 94): the field and the
# scalar arithmetic on four 64-bit words and the inverse both run
# (docs/decisions.md 115), the points and the two scalar multiplications
# over them, and the wipe of the stack their calls used; and the verifier
# with its own variable-time points (docs/decisions.md 96 and 104). The
# P256_ADX_SRCS are the copy of the field, the points, both scalar
# multiplications and the verifier whose products and squares are MULX,
# ADCX and ADOX, which compiles on x86-64 alone and which widemul.h and
# p256.c run where the session's ch_cfg.cpu holds CH_CPU_BMI2_ADX
# (docs/decisions.md 171). The P256_ARM64_SRCS are the same copy whose
# products and squares are arm64 assembly on registers, which compiles on
# arm64 alone and which widemul.h runs in place of the wide files under the
# multiply bit, and p256.c for every verification (docs/decisions.md 215).
# They are named once, here, for the object, for the test binaries that
# link a host object's P-256 and for the lints.
P256_ADX_SRCS := src/p256_adx_field.c src/p256_adx_point.c src/p256_adx_mul.c src/p256_adx_verify_point.c \
                 src/p256_adx_verify.c
# The four that include p256_adx_asm.h, through p256_adx_field_inline.h
# (docs/decisions.md 175 and 224).
P256_ADX_INLINE_SRCS := src/p256_adx_field.c src/p256_adx_point.c src/p256_adx_mul.c \
                        src/p256_adx_verify_point.c
P256_ARM64_SRCS := src/p256_arm64_field.c src/p256_arm64_point.c src/p256_arm64_mul.c \
                   src/p256_arm64_verify_point.c src/p256_arm64_verify.c
# The four that include p256_arm64_asm.h, through p256_arm64_field_inline.h.
P256_ARM64_INLINE_SRCS := src/p256_arm64_field.c src/p256_arm64_point.c src/p256_arm64_mul.c \
                          src/p256_arm64_verify_point.c
P256_WIDE_SRCS := src/p256_wide_field.c src/p256_wide_scalar.c src/p256_wide_inverse.c src/p256_wide_point.c \
                  src/p256_wide_mul.c src/p256_wide_table.c src/p256_wide_wipe.c src/p256_wide_verify.c \
                  src/p256_wide_verify_point.c $(P256_ADX_SRCS) $(P256_ARM64_SRCS)

# P-384 on six 64-bit words: the field, the points and the verifier over
# them, which a host object holds in place of p384_field.c and of p384.c's
# 32-bit arm (docs/decisions.md 97). They are named once, here, for the
# object, for the test binaries that link a host object's P-384 and for
# the lints.
P384_WIDE_SRCS := src/p384_wide_field.c src/p384_wide_point.c src/p384_wide_verify.c

# The TRANSPORT=quic-nonblocking mode's own sources, named here rather than matched
# by a pattern, for the reason WEBPKI_SRCS is named: an auditor reads
# the object's contents off this line, and an untracked scratch file
# never enters the object. They sit outside SRCS because only one
# transport compiles them; the TRANSPORT axis below names them as its
# add, the way TRUST=webpki names WEBPKI_SRCS.
#
# Every one of them is implemented. `make quic-footprint` reads the tree
# and prints what each file declares and defines, and counts the
# CH_QUIC_STUB marker, which matches nothing now: the two build checks
# that read that marker retired with the last stub (docs/quic.md, "The
# stubs and the marker").
#
# AES implementation. A device object takes the Makefile AES variable:
# AES=soft (default) is the FIPS 197 cipher in C with a 256-byte S-box
# table, and AES=extern leaves ch_aes_block to the image the way
# RAND=extern leaves ch_rand_bytes. One implementation per device object:
# both define the same entries, so the two in one object would not link,
# and AES_IMPL names the one that joins QUIC_SRCS for the portable test
# binaries and AES_ADD below for the object.
#
# A host object (HOST_TARGET below, docs/decisions.md 89) takes no AES
# value. It holds AES_HW_SRCS, the AES instructions and the carry-less
# multiply compiled with no instruction flag: each function in them turns
# the instructions on for itself through the compiler's target attribute,
# so the rest of the object runs on any arm64 or x86-64 CPU. A QUIC host
# object also holds quic_aes_soft.c under names of its own, for the public
# keys of a session whose caller did not set CH_CPU_CONSTANT_TIME_AES; a
# TCP host object has no public key and holds none. The caller's bit
# picks per session (ch_cfg.cpu, cpu_cfg.h). AES=hw and AES=runtime chose
# the instructions when the object was built and are gone.
#
# A TRANSPORT=quic-nonblocking object compiles AES for QUIC Initial
# packets and the Retry tag, and a SUITE=aesgcm object compiles it for the
# two AES-GCM suites over every transport (INV-26). A TCP build without
# the suite compiles no AES, which is why AES_ADD reads the transport and
# the suite: LIB_VARIANT carries AES so two device objects never share a
# path, and aes_block.h refuses a host object's define beside
# -DCH_AES_EXTERN.
#
# Nothing probes a CPU and nothing asks an operating system. aes_hw.c
# states why: the caller probes and states what it found.
# Cipher suite: SUITE=chacha (default) offers TLS_CHACHA20_POLY1305_SHA256
# alone, SUITE=aesgcm offers TLS_AES_128_GCM_SHA256 and
# TLS_AES_256_GCM_SHA384 beside it, over every transport, and meets RFC
# 9846 section 9.1 (docs/decisions.md 58). The second one is a compile
# error unless the build is a host object, whose caller states the AES
# instructions' timing in ch_cfg.cpu, or takes AES=extern and defines
# CH_AES_EXTERN_CONSTANT_TIME, which ct.h checks and INV-26 explains: the
# AES=soft S-box is indexed with the key, and CH_AES_EXTERN_CONSTANT_TIME
# is the build's statement that the peripheral behind ch_aes_block runs
# in constant time (docs/decisions.md 68). The Makefile does not define
# it, because it is a claim about hardware that only the firmware author
# can make.
# PROFILE=cnsa2 (docs/decisions.md 151): CNSA 2.0's algorithms alone, in a
# raw or ca client that authenticates by an external PSK until ML-DSA
# lands. It offers TLS_AES_256_GCM_SHA384 alone and ML-KEM-1024 alone
# (group 0x0202), so it fixes SUITE and KEX, and a value of either on the
# build line asks for something the profile will not give: it is refused.
# PROFILE=general is every other build. The checks on the role, the trust
# mode and AES=extern come below, where those variables are set.
PROFILE ?= general
ifeq ($(PROFILE),cnsa2)
ifneq ($(origin SUITE),undefined)
$(error PROFILE=cnsa2 fixes the cipher suite at TLS_AES_256_GCM_SHA384: drop SUITE=$(SUITE))
endif
ifneq ($(origin KEX),undefined)
$(error PROFILE=cnsa2 fixes the key exchange at ML-KEM-1024: drop KEX=$(KEX))
endif
SUITE := aesgcm
else ifneq ($(PROFILE),general)
$(error PROFILE=$(PROFILE) is not a profile; use PROFILE=general or PROFILE=cnsa2)
endif
SUITE ?= chacha
ifeq ($(SUITE),aesgcm)
SUITE_DEF := -DCH_SUITE_AES_GCM
else ifeq ($(SUITE),chacha)
SUITE_DEF :=
else
$(error SUITE=$(SUITE) is not a cipher suite; use SUITE=chacha or SUITE=aesgcm)
endif

# The AES instructions are six sources rather than one: aes_hw.c runs the
# block cipher on the AES instructions, ghash_hw.c runs GHASH's multiply
# on the carry-less multiply instruction, gcm_hw.c runs counter mode over
# whole blocks and the seal's counter mode and GHASH in one loop on both,
# gcm_vaes.c holds the 256-bit kernels beside gcm_hw.c on x86-64, and
# gcm_avx512.c and gcm_avx512_kernel.c hold the 512-bit kernel that runs a
# whole seal or open on x86-64, its entries and the kernel apart
# (docs/decisions.md 130). gcm.c calls gcm_hw.c and ghash_hw.c in place of
# its own portable multiply and one-block counter loop for a schedule on
# the instructions. AES_HW_SRCS names them once, for AES_ADD below and for
# every host test binary. The 512-bit kernel's entries call avx512_wipe.c,
# which an x86-64 host object holds (AVX512_WIPE_SRCS), and host_srcs adds
# it to a test binary that lists gcm.c.
# gcm_arm64.c and gcm_arm64_eor3.c hold the arm64 host object's whole
# AES-GCM, with its passes in inline assembly, and have no body on any
# other target (docs/decisions.md 158).
GCM_ARM64_SRCS := src/gcm_arm64.c src/gcm_arm64_eor3.c
AES_HW_SRCS := src/aes_hw.c src/ghash_hw.c src/gcm_hw.c $(GCM_ARM64_SRCS) src/gcm_vaes.c src/gcm_avx512.c src/gcm_avx512_kernel.c
# AES-256 outside a suite build, for the test binaries and proof harnesses
# that hold it to FIPS 197 and SP 800-38D on every AES value: on AES=soft
# it compiles the software reference quic_aes_soft.c keeps for that, and
# in a host object the instructions a suite build runs (aes.h). No library
# object takes it: LIB_DEF never names it, lint-trust-separation fails a
# packaged object whose defines carry it, and quic_aes_soft.c holds no
# AES-256 beside the instructions, so the software AES-256 never meets a
# traffic key.
AES_256_TEST_DEF := -DCH_AES_256_TEST
AES ?= soft
ifneq ($(filter hw runtime,$(AES)),)
$(error AES=$(AES) is gone: on arm64 and x86-64 a TRUST=webpki client, ROLE=server and ROLE=both hold the AES instructions and each session picks them from ch_cfg.cpu (docs/decisions.md 89); a device object takes AES=soft or AES=extern)
else ifeq ($(AES),soft)
AES_DEF :=
AES_IMPL := src/quic_aes_soft.c
else ifeq ($(AES),extern)
AES_DEF := -DCH_AES_EXTERN
AES_IMPL := src/aes_extern.c
else
$(error AES=$(AES) is not an AES implementation; use AES=soft or AES=extern)
endif
QUIC_SRCS := src/aes.c $(AES_IMPL) src/gcm.c src/quic_keys.c src/quic_packet.c src/quic_initial.c \
             src/quic_retry.c src/quic_config.c src/quic_fail.c src/quic_step.c src/quic.c src/quic_entry.c
# What SUITE=aesgcm adds to an object: the key expansion and the AEAD,
# which record.c and quic_packet.c call under -DCH_SUITE_AES_GCM, and
# SHA-512's core, which TLS_AES_256_GCM_SHA384's key schedule runs, with
# the AES implementation in AES_ADD below. Without them the object
# imported functions no source in it defined, and lib-check said so. A
# QUIC object already compiles the AES sources through QUIC_SRCS and a
# TRUST=webpki one the SHA-512 core through WEBPKI_SRCS, so LIB_SRCS
# takes out of this list what another axis added.
SUITE_ADD := $(if $(SUITE_DEF),src/aes.c src/gcm.c src/sha512.c src/sha512_compress.c)
# The implementation sources, named whichever ones this build picks, so a
# check that reads every AES choice does not re-derive the list.
AES_IMPL_SRCS := src/quic_aes_soft.c $(AES_HW_SRCS) src/aes_extern.c
# The host test (docs/decisions.md 89). A host object compiles each fast
# path beside the portable code, and each session picks among them at
# init from ch_cfg.cpu, the caller's description of its CPU (cpu_cfg.h). A
# target is a host target when $(CC) passes three probes: it targets arm64
# or x86-64, it targets NEON or SSE2 on a little-endian core, and it has
# unsigned __int128. Every LP64 compiler for the two architectures passes
# all three. A host build passes one define, -DCH_CPU_RUNTIME, and the
# sources choose on it and never on the architecture macros, so every
# proof harness, bench/sram.sh, the test binaries of the portable code and
# a firmware tree's own build compile the code they compiled before.
# CPU_RUNTIME_DEF below gives the define to the products that build a
# host object, and the host test binaries are named only where this
# compiler passes.
HOST_TARGET := $(shell macros=$$($(CC) -dM -E -x c /dev/null 2>/dev/null); \
  printf '%s\n' "$$macros" | grep -qwE '__aarch64__|__x86_64__' && \
  printf '%s\n' "$$macros" | grep -qwE '__ARM_NEON|__SSE2__' && \
  printf '%s\n' "$$macros" | grep -qw '__BYTE_ORDER__ __ORDER_LITTLE_ENDIAN__' && \
  printf '%s\n' "$$macros" | grep -qw '__SIZEOF_INT128__' && echo yes)
# yes where the compiler targets arm64, for the ceiling of an arm64 host
# object's mlkem.c (STACK_BUDGET_KEX_HYBRID_NEON).
CC_TARGETS_ARM64 := $(shell $(CC) -dM -E -x c /dev/null 2>/dev/null | grep -qw __aarch64__ && echo yes)
# The defines of a host test binary that carries the AES-GCM suites: the
# suite, and the host object's define, which ct.h requires beside it.
HOST_SUITE_DEF := -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME
# What lint-quic-partition needs to preprocess the files that guard
# their body on a second macro. Without it, a file guarded on the
# transport or the suite reads as QUIC-only, and a file guarded on the
# transport and an AES choice reads as empty in both runs. Same shape as
# WIDEMUL_DEFINES, with commas between a file's flags.
COMMA := ,
EMPTY :=
SPACE := $(EMPTY) $(EMPTY)
# The defines a SUITE=aesgcm AES=extern build compiles with: it needs no
# flag to turn instructions on, and it states the peripheral's timing.
# The entries join a file's defines with commas and no space, so a space
# does not split an entry into two words.
AES_EXTERN_SUITE_DEF := -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME
AES_EXTERN_SUITE_ENTRY := $(subst $(SPACE),$(COMMA),$(AES_EXTERN_SUITE_DEF))
# The defines a SUITE=aesgcm host object compiles with, where this
# compiler passes the host test, and the AES=extern suite build's where
# it does not, because cpu_cfg.h refuses -DCH_CPU_RUNTIME there.
AES_SUITE_ENTRY := $(if $(HOST_TARGET),-DCH_SUITE_AES_GCM$(COMMA)-DCH_CPU_RUNTIME,$(AES_EXTERN_SUITE_ENTRY))
# The AES and GCM sources a SUITE=aesgcm build compiles carry no quic
# prefix because they are not the mode's: that build compiles them over
# every transport, for TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384.
# Judged with that build's defines, both runs read the text the suite
# compiles, so each file reads as shared rather than QUIC-only, which is
# what it is. aes.c and aes.h then still gain their QUIC arms under the
# transport define, which is why QUIC_CONDITIONAL names them.
# aes_extern.c is one of them: a SUITE=aesgcm AES=extern build compiles
# it over every transport, so it is judged with that build's defines.
# quic_aes_soft.c keeps the prefix and gets no entry: only a QUIC build
# compiles it, a TCP suite build refuses it (INV-26), and its body is what
# a build with neither the suite define nor the host object's compiles.
# quic_token.c and quic_token.h guard their body on CH_ROLE_SERVER as well
# as the transport, because only a server mints or checks a Retry token,
# so without the role define both runs would read nothing.
# x509_ca.h declares ch_pubkey_from_pem, whose name carries the
# transport, only under CH_TRUST_CA, so without that define both runs
# would read the same text. pem_files.h declares the chain and key calls
# only under CH_ROLE_SERVER and the bundle call only under
# CH_TRUST_WEBPKI, and each name carries the transport
# (docs/decisions.md 131). So its entry names the defines of a ROLE=both
# TRUST=webpki object, and both runs read all three calls. srv_cfg.h
# refuses a trust mode in a server-only object. alpn_cfg.h declares the
# ALPN type for a TRUST=webpki build of either transport, for a server
# and for a QUIC build, so its entry names TRUST=webpki and both runs
# read the same text.
QUIC_EXTRA_DEFINES := src/aes.c:$(AES_SUITE_ENTRY) src/aes.h:$(AES_SUITE_ENTRY) \
                      src/aes_block.h:$(AES_SUITE_ENTRY) src/aes_public_key.h:$(AES_SUITE_ENTRY) \
                      src/aes_traffic_key.h:$(AES_SUITE_ENTRY) src/aes_schedule.h:$(AES_SUITE_ENTRY) \
                      src/aes_hw.c:$(AES_SUITE_ENTRY) src/gcm.c:$(AES_SUITE_ENTRY) src/gcm.h:$(AES_SUITE_ENTRY) \
                      src/ghash_hw.c:$(AES_SUITE_ENTRY) src/ghash_hw.h:$(AES_SUITE_ENTRY) \
                      src/ghash_vector.h:$(AES_SUITE_ENTRY) src/gcm_hw.c:$(AES_SUITE_ENTRY) \
                      src/gcm_hw.h:$(AES_SUITE_ENTRY) src/gcm_vaes.c:$(AES_SUITE_ENTRY) \
                      src/gcm_vaes.h:$(AES_SUITE_ENTRY) src/gcm_ghash.h:$(AES_SUITE_ENTRY) \
                      src/gcm_avx512.c:$(AES_SUITE_ENTRY) src/gcm_avx512.h:$(AES_SUITE_ENTRY) \
                      src/gcm_avx512_kernel.c:$(AES_SUITE_ENTRY) src/gcm_avx512_kernel.h:$(AES_SUITE_ENTRY) \
                      src/gcm_avx512_ghash.h:$(AES_SUITE_ENTRY) \
                      src/aes_extern.c:$(AES_EXTERN_SUITE_ENTRY) \
                      src/quic_token.c:-DCH_ROLE_SERVER include/chapulin/quic_token.h:-DCH_ROLE_SERVER \
                      include/chapulin/x509_ca.h:-DCH_TRUST_CA \
                      include/chapulin/pem_files.h:-DCH_ROLE_SERVER$(COMMA)-DCH_ROLE_BOTH$(COMMA)-DCH_TRUST_WEBPKI \
                      include/chapulin/alpn_cfg.h:-DCH_TRUST_WEBPKI
# The files this compiler cannot judge, because the build choice they
# need is one it does not offer. aes_hw.c, ghash_hw.c, ghash_vector.h,
# gcm_hw.c, gcm_vaes.c, gcm_avx512.c, gcm_avx512_kernel.c and
# gcm_avx512_ghash.h hold their
# body under -DCH_CPU_RUNTIME, which cpu_cfg.h refuses on a compiler that
# fails the host test, so lint-quic-partition skips them there and judges
# them everywhere else.
QUIC_UNPROBED := $(if $(HOST_TARGET),,src/aes_hw.c src/ghash_hw.c src/ghash_vector.h src/gcm_hw.c src/gcm_vaes.c src/gcm_avx512.c \
                   src/gcm_avx512_kernel.c src/gcm_avx512_ghash.h)
# The hash sources of a host object hold their body under the same define
# (docs/decisions.md 93), so the lint skips them on such a compiler too.
QUIC_UNPROBED += $(if $(HOST_TARGET),,src/sha256_hw.c src/sha512_hw.c src/sha512_avx2.c src/hash_hw.h src/hkdf_hw.c src/keysched_hw.c)
# So do Keccak on the SHA-3 instructions (docs/decisions.md 99), and the
# four-way Keccak and ML-KEM's copy over it (107).
QUIC_UNPROBED += $(if $(HOST_TARGET),,src/sha3_hw.c src/keccak_hw.h)
QUIC_UNPROBED += $(if $(HOST_TARGET),,src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.h src/mlkem_avx2.c)
# So do the multi-state Keccak and its two samplers (docs/decisions.md 198 and 343).
QUIC_UNPROBED += $(if $(HOST_TARGET),,src/keccak_neon.c src/mlkem_neon.c src/mldsa_neon.c)

# The ROLE=server mode's own sources, named here for the reason
# QUIC_SRCS and WEBPKI_SRCS are named: an auditor reads the object's
# contents off this line, and an untracked scratch file never enters the
# object. They sit outside SRCS because only one role compiles them; the
# ROLE axis below names them as its add.
#
# One concern per pair, dependencies pointing down: srv_ticket (the
# sealed resumption ticket) below srv_parser (the ClientHello parser)
# below srv_message (the messages a server writes) below srv_cookie (the
# HelloRetryRequest cookie) below srv_auth (which identity signs, and
# what the CertificateVerify covers) below srv_resume (which ticket a
# hello resumes, and the NewSessionTicket a connection ends with) below
# srv_kex (which group, the server's key share and the shared secret)
# below srv_flight (the flight handlers) below srv_handshake (the state
# machine) below srv (the public calls).
#
# X509_CLIENT_SRCS is the verifier of the chain a client sends
# (x509_client.h, docs/decisions.md 257): x509.c compiled once more for
# ECDSA P-256, for RSA-PSS and for ML-DSA-87, and the call that picks one.
# Outside PROFILE=cnsa2 the ML-DSA-87 copy compiles to nothing, and under
# it the other two do, since the profile's server holds ML-DSA-87 alone.
X509_CLIENT_SRCS := src/x509_client.c src/x509_client_ecdsa.c src/x509_client_rsa.c src/x509_client_mldsa.c
# SRV_CLIENT_AUTH_ARM_SRCS is a server's authentication of its client
# (srv_client_auth.h): the order of the flight with the host arm, and the
# device arm, which calls X509_CLIENT_SRCS. srv_client_auth_device.c is
# the device arm outside PROFILE=cnsa2, and srv_client_auth_mldsa.c its
# ML-DSA-87 form under it; each compiles to nothing in the other.
# x509_client.c reads a leaf through x509_der.c and x509_pem.c, which a
# library object takes from PEM_READER_SRCS and PEM_FILES_SRCS and a
# test's list names itself.
SRV_CLIENT_AUTH_ARM_SRCS := src/srv_client_auth.c src/srv_client_auth_device.c src/srv_client_auth_mldsa.c
#
# None of them is a stub any more. docs/server.md, "Stubs first",
# states the rule they were written under: each file defined every
# function its header declares from its first commit, so a ROLE=server
# object linked before any handler was implemented.
SRV_SRCS := src/srv_ticket.c src/srv_parser.c src/srv_parser_ext.c src/srv_message.c src/srv_cookie.c src/srv_auth.c \
            src/srv_mldsa.c src/srv_out.c src/srv_resume.c src/srv_kex.c src/srv_alpn.c $(SRV_CLIENT_AUTH_ARM_SRCS) src/srv_flight.c \
            src/srv_handshake.c src/srv.c $(X509_CLIENT_SRCS)
# Which of them were still stubs was read from a marker rather than from
# a hand-kept list: every stub body held one `// CH_SRV_STUB: ` line and
# an implemented body held none. SRV_STUB_SRCS read that marker, and two
# checks carried an exception that list bounded: lint-tidy's stub pass,
# and lib-check's RAND=extern import check, for the object that drew no
# randomness while srv_flight.c was a stub. The marker matches nothing
# now, and the list and both exceptions went with the commit that
# implemented the last stub. The TRANSPORT=quic-nonblocking axis retired the same
# machinery under CH_QUIC_STUB.
# The client driver sources a ROLE=server object does not compile: the
# state machine, the peer-certificate flight, the parsers for the
# messages a server sends, and the ClientHello builder. Their server
# counterparts are in SRV_SRCS.
#
# tls.c and tls_write.c are deliberately absent. They define ch_read,
# ch_write and ch_close, which both roles export, so a server object
# compiles them and the split runs inside tls.c under #ifndef
# CH_ROLE_SERVER.
# handshake_flight.c holds the client's flight handlers, which both
# transports compile and a server does not.
CLIENT_REPLACED := src/handshake.c src/handshake_auth.c src/handshake_auth_content.c src/handshake_client_auth.c src/handshake_parser.c \
                   src/handshake_parser_ee.c src/handshake_message.c src/handshake_flight.c \
                   src/handshake_flight_last.c
# softmul.c is excluded on purpose. It has to define __mulsi3 and
# __muldi3 -- the names the compiler emits, so they replace the runtime
# library's -- and clang-tidy rejects those as reserved identifiers that
# should have internal linkage. Both are true and neither is fixable: the
# ABI picks the names and external linkage is the whole point. Excluding
# one file keeps bugprone-reserved-identifier and misc-use-internal-linkage
# working everywhere else, which disabling them in .clang-tidy would not.
# clang-format still covers it, and so does lint-runtime-symbols.
# The host object's multiply sources and tests (docs/decisions.md 87 and
# 89), which compile only under -DCH_CPU_RUNTIME: the native copies, the
# counting test and the units that compile the files built on the multiply
# again under counted names. lint-tidy reads them in passes of their own.
WIDEMUL_HOST_LINT_C := src/poly1305_native.c src/mlkem_poly_native.c src/poly1305_vector_native.c \
                          src/poly1305_avx2_native.c src/poly1305_ifma_native.c \
                          src/p521_field_native.c src/p521_point_native.c src/p521_ecdh_native.c \
                          test/widemul_runtime_test.c test/widemul_runtime_count.c \
                          test/widemul_count_decomposed.c test/widemul_count_decomposed_point.c \
                          test/widemul_count_decomposed_scalar.c test/widemul_count_native.c \
                          test/widemul_count_native_vector.c test/widemul_count_native_avx2.c \
                          test/widemul_count_decomposed_p521.c test/widemul_count_native_p521.c
# The host object's hash sources and tests (docs/decisions.md 93), which
# compile only under -DCH_CPU_RUNTIME: SHA-256 and SHA-512 on the CPU's
# instructions, SHA-512's AVX2 kernel for x86-64 (docs/decisions.md 128),
# the two copies over them, the equivalence test, and the counting test
# with its counting entries. lint-tidy reads them in passes of their own.
HASH_HOST_LINT_C := src/sha256_hw.c src/sha512_hw.c src/sha512_avx2.c src/hkdf_hw.c src/keysched_hw.c test/sha2_equiv_test.c \
                    src/sha3_hw.c test/sha3_hw_equiv_test.c \
                    test/mlkem_hw_equiv_test.c \
                    test/hash_runtime_test.c test/hash_runtime_count.c \
                    test/hash_runtime_compress_count.c test/hash_runtime_sha3_count.c \
                    test/sha3_route_count.c test/sha3_hw_route_count.c
# RSA's arithmetic on 64-bit words, the signer built on it and their
# equivalence tests (docs/decisions.md 95, 118 and 122), rsa_ifma.c and
# rsa_avx2.c, the public operation on AVX-512 IFMA and on AVX2, each with
# its two tests and the two units that compile it under second names, the
# two kernels' differential mains, and rsa_ifma_sign.c, the signer's
# exponentiations on AVX-512 IFMA, with its tests and counts, which
# compile only under -DCH_CPU_RUNTIME. lint-tidy reads them in passes of
# their own.
RSA_HOST_LINT_C := src/rsa_mont64.c src/rsa_mont64_blocks.c src/rsa_mont64_addcarry.c src/rsa_ifma.c src/rsa_avx2.c src/rsa_sign64.c \
                   src/rsa_ifma_sign.c \
                   test/rsa_ifma_sign_test.c test/rsa_ifma_sign_entries.c \
                   test/rsa_ifma_sign_residue_test.c test/rsa_ifma_sign_count.c test/rsa_mont64_adx_count.c \
                   test/rsa_equiv_test.c \
                   test/rsa_equiv_portable.c \
                   test/rsa_blocks_equiv_test.c test/rsa_mont64_loops.c \
                   test/rsa_ifma_model_test.c test/rsa_ifma_equiv_test.c test/rsa_ifma_model.c \
                   test/rsa_ifma_instructions.c test/diff_rsa_ifma_test.c \
                   test/rsa_avx2_model_test.c test/rsa_avx2_equiv_test.c test/rsa_avx2_model.c \
                   test/rsa_avx2_instructions.c test/diff_rsa_avx2_test.c \
                   test/rsa_sign_equiv_test.c test/rsa_sign_equiv_pieces.c test/diff_rsa_sign_test.c
LINT_C := $(filter-out src/softmul.c,$(SRCS)) src/handshake_groups.c src/drbg.c src/sha3.c src/sha512.c src/sha512_compress.c src/p384.c src/p384_field.c src/p256_field.c src/p256_scalar.c src/p256_point.c src/p256_sign.c src/p256_ecdh.c src/p521_field.c src/p521_point.c src/p521_ecdh.c src/rsa_pkcs1.c src/rsa_sign.c src/rsa_pss_encode.c src/webpki_sigalg.c src/webpki_cert.c src/webpki.c src/webpki_values.c src/webpki_ticket.c src/webpki_pin.c src/webpki_cfg.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/mldsa.c src/mldsa_poly.c $(MLDSA_SIGN_SRCS) test/mldsa_signer_test.c test/unit_test.c test/tls_client.c \
          test/diff_test.c test/diff_mldsa_test.c test/timing_test.c test/drbg_test.c test/softmul_test.c test/rsa_test.c test/rsa_sign_test.c test/sha3_test.c test/sha3_equiv_test.c test/chacha20_wipe_test.c test/poly1305_wipe_test.c test/x25519_wipe_test.c test/p256_ecdh_wipe_test.c test/hmac_wipe_test.c test/sha256_wipe_test.c $(filter-out test/stack_residue.c,$(RESIDUE_DIFF_SRCS)) test/sha512_test.c test/hkdf384_test.c test/p384_test.c test/p256_field_test.c test/p256_sign_test.c test/p256_sign_fault_test.c test/p256_ecdh_test.c test/p521_test.c test/diff_p521_test.c test/rsa_pkcs1_test.c \
          test/webpki_time_test.c test/webpki_name_test.c test/webpki_spki_test.c test/webpki_sigalg_test.c test/webpki_session_test.c test/webpki_resume_test.c test/webpki_cert_test.c test/webpki_chain_test.c \
          test/webpki_auth_test.c test/webpki_encrypted_exts_test.c test/handshake_client_auth_test.c \
          test/mlkem_test.c test/mldsa_test.c test/handshake_strict_test.c test/handshake_sequence_test.c \
          test/cnsa2_test.c test/cnsa2_quic_test.c test/mldsa_sign.c test/x509_mldsa_test.c test/x509_client_test.c \
          test/diff_x509_mldsa_test.c test/x509_client_mldsa_test.c \
          test/x509_strict_test.c $(QUIC_SRCS) $(filter-out $(AES_IMPL),$(AES_IMPL_SRCS)) \
          $(SRV_SRCS) test/srv_auth_test.c test/srv_test.c test/srv_flight_test.c test/tls_server.c \
          src/srv_quic.c src/quic_token.c src/srv_tcp_nonblocking.c test/srv_tcp_nonblocking_test.c test/tcp_nonblocking_loop_test.c test/tcp_blocking_loop_test.c test/webpki_loop_test.c test/exporter_test.c src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/tcp_nonblocking_step.c \
          test/tcp_blocking_key_limit_test.c \
          test/quic_driver_test.c test/quic_loop_test.c test/quic_vectors.c test/diff_quic_test.c \
          test/aes_equiv_test.c test/aes_equiv_soft.c test/aes_equiv_hw.c test/aes_equiv_vaes.c test/aes_equiv_arm64.c test/aes_equiv_arm64_eor3.c \
          test/aes_extern_hook.c test/x86_kernels_test.c test/x86_kernels_count.c test/rsa_ifma_count.c \
          test/gcm_avx512_equiv_test.c test/ct_taint_test.c test/ct_taint_keys.c test/ct_taint_p521.c \
          test/aead_avx512_count.c test/rsa_avx2_count.c \
          test/aes_runtime_test.c test/aes_runtime_soft.c test/aes_runtime_hw.c test/aes_runtime_arm64_eor3.c \
          test/ghash_equiv_test.c test/ghash_equiv_soft.c \
          src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c test/chacha20_equiv_test.c \
          src/aead_avx2.c test/aead_avx2_equiv_test.c src/aead_avx512.c test/aead_avx512_equiv_test.c \
          test/aead_avx512_model.c test/aead_avx512_model_halves.c \
          test/chacha20_equiv_vector.c test/chacha20_equiv_sve2.c test/chacha20_equiv_avx2.c test/chacha20_equiv_avx512.c \
          src/avx512_wipe.c test/avx512_wipe_test.c src/x25519_wide.c \
          test/x25519_equiv_test.c src/x25519_adx.c test/x25519_adx_model.c test/x25519_adx_model_test.c \
          test/x25519_adx_equiv_test.c \
          src/rsa_mont64_adx.c test/rsa_mont64_adx_model.c test/rsa_mont64_adx_test.c \
          $(P256_WIDE_SRCS) test/p256_equiv_test.c test/diff_p256_wide_test.c \
          test/p256_verify_equiv_test.c test/p256_verify_portable.c \
          test/p256_adx_model_test.c test/p256_adx_equiv_test.c test/p256_adx_verify_model_test.c \
          test/p256_adx_verify_equiv_test.c test/p256_arm64_model_test.c test/p256_arm64_equiv_test.c \
          test/p256_arm64_verify_model_test.c test/p256_arm64_verify_equiv_test.c \
          $(P384_WIDE_SRCS) test/p384_equiv_test.c test/p384_equiv_field.c test/p384_equiv_sign.c \
          test/p384_portable.c \
          $(RSA_HOST_LINT_C) \
          src/poly1305_vector.c test/poly1305_equiv_test.c test/poly1305_equiv_vector.c test/stack_residue.c \
          src/poly1305_avx2.c test/poly1305_equiv_avx2.c src/poly1305_ifma.c test/poly1305_equiv_ifma.c \
          test/poly1305_ifma_model.c test/diff_poly1305_ifma_test.c test/diff_poly1305_vector_test.c \
          test/diff_poly1305_wide_test.c \
          src/mlkem_vector.c test/mlkem_vector_equiv_test.c \
          src/mldsa_vector.c test/mldsa_vector_equiv_test.c test/mldsa_runtime_test.c test/mldsa_vector_count.c \
          src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c test/mlkem_avx2_equiv_test.c \
          src/mldsa_avx2.c test/mldsa_avx2_equiv_test.c test/mldsa_avx2_count.c \
          src/keccak_neon.c src/mlkem_neon.c src/mldsa_neon.c test/keccak_neon_equiv_test.c \
          test/keccak_neon_count.c \
          test/diff_x25519_test.c test/build_test.c test/lib_pair_half.c test/lib_pair_main.c \
          test/entropy_recipe.c test/ticket_epoch_test.c test/webpki_ticket_count.c \
          $(WIDEMUL_HOST_LINT_C) $(HASH_HOST_LINT_C) \
          $(wildcard examples/*.c)

# Test-local headers: prerequisites for every binary that includes them,
# so a header edit rebuilds the binaries it changes.
TESTH := test/xwing_vectors.h test/ca_certificate_sign_vectors.h test/xchacha20_host_cpu.h test/certificate_request_vectors.h test/certificate_sign_vectors.h test/x509_fields_extensions.h test/x509_fields_extension_names.h test/x509_fields_extension_values.h test/x509_fields_shapes.h test/x509_fields_lists.h test/x509_fields_content.h test/x509_fields_values.h test/x509_fields_keys.h test/x509_fields_public_keys.h test/x509_fields_times.h test/x509_fields_arcs.h test/x509_fields_integers.h test/x509_fields_characters.h test/test_read.h test/test_write.h test/tcp_nonblocking_seal_tests.h test/tcp_nonblocking_client_auth_tests.h test/tcp_nonblocking_parts_tests.h test/tcp_nonblocking_address_tests.h test/tcp_nonblocking_input_end_tests.h test/tcp_nonblocking_seal_len_max_tests.h test/tcp_nonblocking_exact_fit_tests.h test/tcp_nonblocking_loop_keylog.h test/tcp_nonblocking_loop_send.h test/srv_tcp_nonblocking_extension_tests.h test/srv_tcp_nonblocking_groups_tests.h test/srv_flight_groups_tests.h test/srv_tcp_nonblocking_ccs_tests.h test/srv_quic_alpn_tests.h test/tcp_blocking_ccs_tests.h test/srv_flight_cookie_tests.h test/tcp_nonblocking_buffer_tests.h test/hash_host_cpu.h test/ghash_powers_soft.h test/ghash_equiv_stored.h test/ghash_powers_tests.h test/ct_taint.h test/ct_taint_cases.h test/wycheproof_mlkem.h test/wycheproof_mldsa.h test/session_report_tests.h test/session_ticket_tests.h test/test_ticket.h test/test_clock.h test/pem_fixtures.h test/pem_files_der.h test/pem_files_key_tests.h test/pem_files_chain_tests.h \
         test/pem_files_bundle_tests.h test/pem_files_parameters_tests.h \
         test/diff_pem_files_calls.h test/timing_pem.h test/timing_mldsa.h test/pem_fixtures_mldsa.h \
         test/diff_webpki_chain_anchors.h \
         test/diff_webpki_chain_refused.h \
         test/test_random.h test/test_widemul.h test/test_aead.h test/test_hash.h test/x86_kernels_cpu.h \
         test/mldsa_vector_count.h test/mldsa_signer_frames.h \
         test/hash_instructions_cpu.h test/keccak_neon_x3_cases.h test/keccak_neon_secret_cases.h test/mlkem_rejection_cases.h test/mldsa_rejection_cases.h test/sve2_cpu.h test/hash_runtime_count.h test/hash_runtime_quic.h test/hash_runtime_sha3.h test/hash_runtime_hashes.h \
         test/hash_runtime_mlkem.h test/mlkem_stand_in.h test/sha3_route_count.h \
         test/mlkem_noise_residue.h \
         test/hash_runtime_srv.h test/hash_runtime_webpki.h test/hash_runtime_signers.h test/sha2_equiv_copies.h \
         test/scram_end_point.h \
         test/sha2_equiv_residue.h test/sha2_equiv_sha512.h test/sha2_equiv_copies384.h \
         test/sha2_equiv_residue512.h test/sha2_equiv_residue512_first_arm.h \
         test/sha2_equiv_residue512_avx2.h test/avx2_registers.h test/mldsa_round_cases.h test/mldsa_twiddle_cases.h test/mldsa_eta_cases.h test/mldsa_row_cases.h test/mldsa_runtime_calls.h test/mldsa_avx2_secret_avx512.h test/mldsa_vector_registers.h test/sha2_equiv_length512.h \
         test/sha512_portable.h \
         test/quic_vectors_cpu.h test/x86_kernels_count.h test/x86_kernels_rsa.h test/x86_kernels_sha512.h test/x86_kernels_keccak.h test/x86_kernels_gcm.h test/x86_kernels_aead.h test/aead_avx2_equiv_residue.h test/aead_avx2_equiv_sum.h \
         test/rsa_ifma_count.h test/aead_avx512_count.h test/tcp_blocking_loop_ifma.h test/webpki_auth_ifma.h test/initial_cpu.h \
         test/aes_equiv_counter.h test/aes_equiv_gcm.h test/aes_equiv_residue.h test/ghash_equiv_eor3.h test/ghash_equiv_lengths.h test/ghash_equiv_residue.h test/ghash_equiv_vaes.h test/gcm_avx512_residue.h test/pem_armor.h test/pem_tests.h test/x509_ca_tests.h test/session_tests.h test/session_post_tests.h test/session_record_end_tests.h test/session_split_ticket_tests.h test/session_write_tests.h \
         test/session_alert_tests.h test/session_hello_tests.h \
         test/session_cfg_tests.h test/gcm_tests.h test/quic_initial_tests.h test/quic_packet_tests.h test/p256_tests.h test/p256_field_vectors.h test/p256_sign_vectors.h test/p256_ecdh_vectors.h test/p521_vectors.h test/wycheproof_p256.h test/wycheproof_aes_gcm.h test/diff_driver.h test/diff_p256_wide_inverse.h test/diff_p256_wide_half.h test/diff_p256_wide_mixed.h test/diff_aes.h test/diff_gcm.h test/diff_hash.h test/diff_hash384.h test/diff_hash512.h \
         test/diff_handshake_parser.h test/diff_encrypted_exts.h test/diff_handshake_certificate.h test/diff_p256.h test/diff_pem.h test/diff_record.h test/diff_rsa.h \
         test/diff_x25519.h test/handshake_sequence_server.h test/rfc8439_tests.h test/rfc8448_vectors.h \
         test/cnsa2_mock.h test/cnsa2_mock_client.h test/cnsa2_cases.h test/cnsa2_mldsa_cases.h \
         test/cnsa2_mldsa_client_cases.h test/cnsa2_mldsa_fixture.h \
         test/mldsa_sign.h test/mldsa_cert.h \
         test/chacha20_equiv_residue.h test/chacha20_equiv_residue_avx2.h test/poly1305_equiv_residue.h test/poly1305_equiv_depth.h test/aead_equiv_depth.h test/chacha20_equiv_depth.h test/poly1305_ifma_model.h test/poly1305_ifma_model_lanes.h test/chacha20_avx512_model_lanes.h test/aead_avx512_equiv_residue.h \
         test/p256_equiv_field.h test/p256_equiv_residue.h \
         test/p256_equiv_table.h test/p256_verify_equiv_joint.h \
         test/rfc8448_tests.h \
         test/x509_vectors.h test/x509_client_vectors.h test/x509_client_read_tests.h test/srv_client_device_script.h \
         test/srv_client_device_refusal_tests.h test/srv_client_device_config_tests.h test/webpki_loop_client_device.h \
         test/diff_x509_client_verdict.h test/tls_server_client_device.h \
         test/quic_loop_client_device.h test/srv_quic_client_device_tests.h test/x509_mutate.h test/x509_chain_tests.h test/x509_epoch.h \
         test/x509_exact_fill.h \
         test/x509_spki.h test/diff_x509.h test/diff_x509_kind.h test/diff_x509_bounds.h test/diff_x509_chain.h \
         test/diff_x509_epoch.h test/diff_x509_mutate.h test/diff_x509_random.h \
         test/diff_x509_signed.h test/diff_sha3.h test/diff_sha512.h test/diff_p384.h test/diff_rsa_pkcs1.h \
         test/rsa_pkcs1_vectors.h test/rsa_wide_vectors.h test/rsa_pkcs1_wide_vectors.h \
         test/rsa_sign_vectors.h test/rsa_sign_key.h test/rsa_sign_equiv_residue.h \
         test/rsa_sign_equiv_pieces.h test/rsa_sign_equiv_differential.h \
         test/x25519_adx_model.h test/p256_adx_model.h test/p256_arm64_model.h test/widemul_runtime_p256.h test/rsa_mont64_adx_model.h test/rsa_mont64_adx_count.h test/rsa_sign_equiv_x86.h test/rsa_ifma_model_lanes.h test/rsa_ifma_test.h test/rsa_ifma_entries.h test/rsa_ifma_inputs.h \
         test/rsa_ifma_sign_test.h test/rsa_ifma_sign_count.h test/diff_rsa_ifma_sign.h \
         test/rsa_avx2_model_lanes.h test/rsa_avx2_test.h test/rsa_avx2_entries.h test/rsa_avx2_count.h \
         test/diff_webpki.h test/diff_webpki_common_name.h test/diff_mlkem.h test/mlkem_vectors.h test/webpki_corpus.h test/webpki_sigalg_vectors.h \
         test/diff_webpki_sigalg.h test/hello_exts.h test/webpki_session_cases.h test/webpki_session_anchors.h test/webpki_groups_cases.h test/webpki_p256_cases.h test/webpki_mock_kex.h test/webpki_suite_cases.h test/tcp_nonblocking_read_tests.h test/tcp_nonblocking_record_end_tests.h test/record_edit.h test/tcp_blocking_retry_tests.h test/tcp_blocking_alert_tests.h test/tcp_nonblocking_resume_tests.h test/tcp_nonblocking_group_tests.h test/tcp_nonblocking_coalesced_tests.h test/tcp_nonblocking_close_tests.h test/tcp_nonblocking_alert_tests.h test/tcp_nonblocking_failure_alert_tests.h test/tcp_nonblocking_frame_tests.h test/tcp_nonblocking_ccs_tests.h test/quic_loop_raw.h test/quic_loop_close.h test/quic_loop_webpki.h test/quic_loop_client_auth.h test/quic_loop_presenting.h test/quic_loop_client_raw.h test/quic_loop_pins.h test/webpki_resume_session.h test/webpki_resume_cases.h test/webpki_pins_cases.h test/tls_client_webpki.h test/tls_client_device.h \
         test/webpki_decline_cases.h test/webpki_r2_chain.h test/psk_decline_tests.h \
         test/handshake_strict_alpn.h test/handshake_strict_cert_type.h \
         test/handshake_strict_certificate_request.h \
         test/webpki_cert_mutants.h test/webpki_cert_key_mutants.h test/webpki_cert_values.h test/webpki_ext_mutants.h test/webpki_ext_client_mutants.h test/webpki_ext_rfc5280_mutants.h test/webpki_name_common_name.h test/webpki_client_chain_tests.h test/webpki_loop_client_auth.h test/srv_client_auth_script.h test/diff_webpki_cert.h test/diff_webpki_cert_pool.h \
         test/webpki_auth_vectors.h test/webpki_auth_pins.h test/webpki_leaf_pins.h test/webpki_chain_path.h \
         test/webpki_chain_verdicts.h test/webpki_chain_anchor.h test/webpki_anchor_variants.h test/diff_webpki_cert_anchor.h \
         test/diff_webpki_chain.h test/diff_webpki_client_chain.h test/diff_webpki_pin.h test/diff_webpki_leaf_pin.h test/rxbuf_floor_tests.h \
         test/srv_message_tests.h test/srv_cookie_tests.h test/srv_ticket_tests.h test/srv_resume_tests.h test/srv_resume_issue_tests.h test/srv_flight_tests.h test/srv_alpn_tests.h test/webpki_loop_alpn.h test/webpki_loop_peer_chain.h test/srv_flight_suite_tests.h test/srv_flight_p256_tests.h \
         test/quic_token_tests.h test/quic_token_cpu_tests.h test/quic_retry_tests.h test/quic_version_tests.h test/srv_quic_version_tests.h test/srv_quic_retry_tests.h test/srv_quic_retry_count_tests.h test/srv_quic_retry_vectors.h \
         test/quic_v2_vectors.h test/quic_version2_tests.h test/quic_loop_version.h test/quic_loop_previous.h test/quic_loop_discard.h test/diff_quic.h \
         test/quic_loop_ticket_versions.h \
         test/srv_flight_keys_tests.h test/srv_identity_tests.h test/srv_parser_hello.h test/srv_parser_tests.h test/srv_parser_reader_tests.h \
         test/lib_pair.h test/rand_session.h test/rand_session_cases.h test/tcp_nonblocking_session_tests.h \
         test/tcp_blocking_session_tests.h test/quic_loop_session.h test/key_limit_cases.h test/key_limit_seal_len_max_cases.h \
         test/webpki_loop_order.h test/aes_runtime_count.h test/quic_v1_vectors.h test/quic_loop_runtime.h \
         test/webpki_loop_runtime.h test/tcp_blocking_loop_runtime.h test/widemul_runtime_count.h \
         test/widemul_count_names.h test/tcp_blocking_loop_widemul.h test/tcp_nonblocking_loop_widemul.h \
         test/quic_loop_widemul.h test/webpki_session_widemul.h test/test_cpu.h \
         test/tcp_blocking_loop_cpu.h test/tcp_nonblocking_loop_cpu.h test/quic_loop_cpu.h \
         test/webpki_session_cpu.h test/webpki_ticket_count.h test/webpki_ticket_rows.h \
         test/webpki_loop_tickets.h

# Each axis names its value or stops the build. RAND has done this since
# https://github.com/c4milo/chapulin/issues/41; PIN, TRUST and KEX each
# had a bare else, so a misspelled or not-yet-implemented value resolved
# to the default and every gate passed against a build nobody asked for.
# `make check TRUST=webpki` built and passed as the default mode.
#
# Each axis contributes a filter rather than rewriting LIB_SRCS, and one
# assignment below applies them together. Sequential rewrites made the
# packaged source list depend on the order the axes appear in this file.

# PIN was an axis until the pinned algorithm became half of a TRUST
# value. A build line that still carries one asked for a specific
# verifier, and ignoring it would hand back an object built around
# another, so it is refused by name.
ifdef PIN
$(error PIN is no longer an axis; the pinned algorithm is half of TRUST: use TRUST=raw-rsa, TRUST=raw-ecdsa, TRUST=ca-rsa or TRUST=ca-ecdsa)
endif
# Trust mode, which also names the pinned key's algorithm: TRUST=raw-rsa
# (default) and TRUST=raw-ecdsa pin server keys and ship no certificate
# parser; TRUST=ca-rsa and TRUST=ca-ecdsa pin a CA key and include it;
# TRUST=webpki verifies a public chain against the caller's anchors
# (docs/webpki.md). One mode per packaged object.
#
# One value names both halves because the algorithm is a choice only
# where a key is pinned. A public chain's links are signed by different
# algorithm families, so a webpki object carries every verifier and has
# no algorithm to name, and a server object carries both for the same
# reason. An axis that selects nothing in two of the builds that read it
# is a suffix, not an axis, and writing it as one means the build that
# asks for a verifier it will not get cannot be spelled.
#
# The rsa suffix is RSA-PSS up to 3072 bits (rsa.[ch]); the ecdsa suffix
# is P-256 (p256.[ch], -DCH_PIN_ECDSA). Test binaries compile both
# modules so both stay tested either way; the packaged library object
# carries only the named one.
#
# One consequence of that choice is invisible from the outside and worth
# reading before picking a mode: only TRUST=webpki gives a client the ALPN
# fields, so a raw or ca client offers no application protocol at all and
# cannot speak anything that selects itself by ALPN, HTTP/2 over TLS among
# them (RFC 9113 section 3.1). That is deliberate. Those modes talk to an
# endpoint whose key the device already pins, so the protocol is settled
# when the key is provisioned, and carrying the fields would cost every
# such hello the 270 bytes cfg.h prices at CH_ALPN_MAX. A device that must
# negotiate a protocol takes TRUST=webpki.
#
# The webpki sources are the TRUST=webpki object's alone. They are
# listed by name, not matched by a pattern, for two reasons: an auditor
# reads the object's contents off this line, and an untracked scratch
# file in the tree never enters the object. The chain walk lands file by
# file, and each new webpki*.c file joins that object, and stays out of
# the other two, when a change adds it here. lint-trust-separation fails
# while git tracks a root webpki*.c file this list leaves out. A tree
# without webpki.c still builds; the object then fails every handshake
# closed (handshake_auth.c).
WEBPKI_SRCS := src/webpki_time.c src/webpki_name.c src/webpki_spki.c src/webpki_sigalg.c src/webpki_ext.c \
                src/webpki_cert.c src/webpki.c src/webpki_values.c src/webpki_ticket.c src/webpki_pin.c src/webpki_cfg.c \
                src/peer_chain.c src/webpki_crl.c src/webpki_crl_check.c
# What a TRUST=webpki client signs its CertificateVerify with when a server
# asks it for a certificate (docs/decisions.md 257): the two signers a
# server holds. A host object adds the 64-bit RSA signer below, as it does
# for every object that holds rsa_sign.c.
WEBPKI_SIGN_SRCS := src/p256_sign.c src/rsa_sign.c src/rsa_pss_encode.c
# ch_x509_extension_value_check and the checks of each extension's value
# under it (docs/decisions.md 264). Each compiles to nothing outside a
# CH_TRUST_WEBPKI build, and its public call to nothing outside a
# CH_X509_FIELDS build.
X509_EXTENSION_SRCS := src/x509_extension_check.c src/x509_extension_names.c \
                       src/x509_extension_or_address.c src/x509_extension_policies.c \
                       src/x509_extension_resources.c
# What webpki_values.c reads a certificate's values with
# (docs/decisions.md 265): the readers of a certificate's fields, of its
# strings' characters and of three extensions' values,
# x509_fields_content.c, the DER rules of the values they give,
# x509_fields_calls.c, their public calls, and the checks of each
# extension's value. Each compiles to nothing outside a CH_TRUST_WEBPKI
# build, and each public call to nothing outside a CH_X509_FIELDS build
# (docs/decisions.md 259). A build line that names webpki.c by hand names
# webpki_values.c and these too.
WEBPKI_VALUES_SRCS := src/x509_fields.c src/x509_fields_text.c src/x509_fields_values.c \
                      src/x509_fields_content.c src/x509_fields_calls.c $(X509_EXTENSION_SRCS)
# The verifiers and the SHA-384 core a public chain needs. SRCS lists
# x509_der.c, rsa.c, rsa_mont.c and p256.c already; these five it does
# not, because the device objects never package them. dnssec.c, the
# DNSSEC check, rides with them and compiles to nothing outside a
# CH_DNSSEC build (https://github.com/c4milo/chapulin/issues/189). jws.c,
# the JWS check, and base64_codec.c, its base64url, ride with them the
# same way and compile to nothing outside a CH_JWS build
# (docs/decisions.md 221). scram.c, pbkdf2.c and x509_end_point.c, the
# parts of SCRAM-SHA-256, compile to nothing outside a CH_SCRAM build
# (docs/decisions.md 222), and base64_codec.c serves both axes. hash.c,
# the hashes, HMAC and HKDF as public calls, compiles to nothing outside a
# CH_HASH build (docs/decisions.md 246), and so does xchacha20.c,
# XChaCha20-Poly1305 for stored data, outside a CH_XCHACHA20 build
# (docs/decisions.md 362), xwing.c, the X-Wing KEM, outside a CH_XWING
# build (docs/decisions.md 370), aes256_gcm.c, AES-256-GCM for stored
# data, outside a CH_AES256_GCM build (docs/decisions.md 371), and
# certificate_request.c, certificate_sign.c,
# ca_certificate_sign.c, tbs_certificate.c, certificate_sign_read.c,
# certificate_write.c and p256_key_pem.c outside a CH_CERTIFICATE_REQUEST
# build (docs/decisions.md 363, 364 and 369).
# WEBPKI_VALUES_SRCS are what webpki_values.c reads a certificate's values
# with.
# x509_public_key_check.c, the check of a certificate's key, compiles to
# nothing outside a CH_X509_FIELDS build (docs/decisions.md 266), and so
# does x509_fields_time.c, the reader of a Time's fields
# (docs/decisions.md 279), and x509_fields_arcs.c, the reader of an
# identifier's arcs (docs/decisions.md 281).
WEBPKI_CHAIN_SRCS := src/sha512.c src/sha512_compress.c src/p384.c src/p384_field.c src/rsa_pkcs1.c src/dnssec.c src/sha1.c \
                     src/jws.c src/jws_sign.c src/base64_codec.c src/scram.c src/pbkdf2.c src/x509_end_point.c src/hash.c src/xchacha20.c src/xwing.c src/aes256_gcm.c \
                     src/certificate_request.c src/certificate_sign.c src/ca_certificate_sign.c src/tbs_certificate.c \
                     src/certificate_sign_read.c src/certificate_write.c \
                     src/p256_key_pem.c \
                     $(WEBPKI_VALUES_SRCS) src/x509_public_key_check.c src/x509_fields_time.c \
                     src/x509_fields_arcs.c
# The constant-time P-256 key exchange: p256_ecdh.c over the arithmetic
# p256_sign.c computes with too. p256.c is the variable-time verifier and
# is not among them. Every server role and every TRUST=webpki client
# carries them (docs/decisions.md 63); the device clients do not.
P256_ECDH_SRCS := src/p256_ecdh.c src/p256_point.c src/p256_scalar.c src/p256_field.c
# What a raw or ca client signs its CertificateVerify with: the signer of its
# TRUST value's algorithm alone (docs/decisions.md 257), with the
# constant-time P-256 arithmetic p256_sign.c computes over.
CLIENT_SIGN_RSA_SRCS := src/rsa_sign.c src/rsa_pss_encode.c
CLIENT_SIGN_ECDSA_SRCS := src/p256_sign.c $(P256_ECDH_SRCS)
# A test binary that builds a raw or ca client from $(SRCS) links both
# signers, as test binaries compile both pinned algorithms, so a binary of
# either TRUST value links. CLIENT_SRCS is that list.
CLIENT_SIGN_SRCS := $(CLIENT_SIGN_RSA_SRCS) $(CLIENT_SIGN_ECDSA_SRCS)
CLIENT_SRCS = $(SRCS) $(CLIENT_SIGN_SRCS)
# secp521r1's key exchange: p521_ecdh.c over p521_point.c and p521_field.c.
# A host server object outside PROFILE=cnsa2 carries them, and no other
# object does (docs/decisions.md 261). WIDEMUL_COPIED compiles each once
# more as its native copy there.
P521_ECDH_SRCS := src/p521_ecdh.c src/p521_point.c src/p521_field.c
# What the TRUST=webpki client adds for its key exchange: the retry to
# secp256r1, the group a ServerHello may then select, and the classic
# secrets (handshake_groups.h), with the P-256 arithmetic under them.
WEBPKI_KEX_SRCS := src/handshake_groups.c $(P256_ECDH_SRCS)
# The files that decode an operator's PEM files (pem_files.h,
# docs/decisions.md 131). They are the run of CERTIFICATE blocks, the DER
# readers of a certificate and a P-256 key, and the three public calls. A TRUST=webpki object holds them
# for ch_anchors_from_pem. Every object with a server role holds them for
# ch_chain_from_pem and ch_p256_key_from_pem. Each holds them beside the
# one-block reader and the DER primitives under them, PEM_READER_SRCS.
# SRCS lists those three, and the raw modes and TRUST=none filter them
# out, so a server role adds them back.
PEM_FILES_SRCS := src/pem_blocks.c src/x509_pem.c src/pem_files.c
PEM_READER_SRCS := src/pem.c src/base64.c src/x509_der.c
TRUST ?= raw-rsa
# Provisioning is a public call only where its parser is linked, so
# PUBLIC_CA is set by the two ca arms alone.
ifeq ($(TRUST),raw-rsa)
TRUST_DEF :=
PIN_DEF :=
PUBLIC_CA :=
TRUST_FILTER := $(PEM_READER_SRCS) src/x509.c src/x509_ca.c $(WEBPKI_SRCS)
PIN_FILTER := src/p256.c
TRUST_ADD := $(CLIENT_SIGN_RSA_SRCS)
else ifeq ($(TRUST),raw-ecdsa)
TRUST_DEF :=
PIN_DEF := -DCH_PIN_ECDSA
PUBLIC_CA :=
TRUST_FILTER := $(PEM_READER_SRCS) src/x509.c src/x509_ca.c $(WEBPKI_SRCS)
PIN_FILTER := src/rsa.c src/rsa_mont.c
TRUST_ADD := $(CLIENT_SIGN_ECDSA_SRCS)
else ifeq ($(TRUST),ca-rsa)
TRUST_DEF := -DCH_TRUST_CA
PIN_DEF :=
PUBLIC_CA := ch_pubkey_from_pem
TRUST_FILTER := $(WEBPKI_SRCS)
PIN_FILTER := src/p256.c
TRUST_ADD := $(CLIENT_SIGN_RSA_SRCS)
else ifeq ($(TRUST),ca-ecdsa)
TRUST_DEF := -DCH_TRUST_CA
PIN_DEF := -DCH_PIN_ECDSA
PUBLIC_CA := ch_pubkey_from_pem
TRUST_FILTER := $(WEBPKI_SRCS)
PIN_FILTER := src/rsa.c src/rsa_mont.c
TRUST_ADD := $(CLIENT_SIGN_ECDSA_SRCS)
else ifeq ($(TRUST),raw-mldsa)
# The ML-DSA-87 pair (docs/decisions.md 157 and 295). The verifier joins
# the object, and RSA and P-256 leave it. ML-DSA's SHAKE256 is sha3.c,
# which ML-KEM brings: ML-KEM-1024 under PROFILE=cnsa2, and the
# X25519MLKEM768 hybrid, the one KEX value these builds take, outside it.
# The client also presents its own ML-DSA-87 certificate
# (docs/decisions.md 257): the signer's five files join, with the PEM
# files under ch_mldsa_key_from_pem, and CH_SIGN_MLDSA, the define of the
# object that signs ML-DSA-87 (pem_files.h). x509_pem.c reads its DER
# through x509_der.c, so the PEM readers stay.
TRUST_DEF := -DCH_SIGN_MLDSA
PIN_DEF := -DCH_PIN_MLDSA
PUBLIC_CA :=
TRUST_FILTER := src/x509.c src/x509_ca.c $(WEBPKI_SRCS)
PIN_FILTER := src/rsa.c src/rsa_mont.c src/p256.c
TRUST_ADD := $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) $(PEM_FILES_SRCS)
else ifeq ($(TRUST),ca-mldsa)
TRUST_DEF := -DCH_TRUST_CA -DCH_SIGN_MLDSA
PIN_DEF := -DCH_PIN_MLDSA
PUBLIC_CA := ch_pubkey_from_pem
TRUST_FILTER := $(WEBPKI_SRCS)
PIN_FILTER := src/rsa.c src/rsa_mont.c src/p256.c
TRUST_ADD := $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) $(PEM_FILES_SRCS)
else ifeq ($(TRUST),none)
# The server's value. A server proves its own identity and judges no
# peer certificate, so it reads no certificate parser and names no
# algorithm: ch_srv_check verifies both provisioned identities at boot,
# so the object holds both verifiers and PIN_FILTER stays empty. It
# exists rather than letting a server take the default because a server
# built under raw-rsa is described by a value naming one algorithm the
# object does not honour, and because a recursion that does not name its
# trust value silently inherits one.
TRUST_DEF :=
PIN_DEF :=
PUBLIC_CA :=
TRUST_FILTER := $(PEM_READER_SRCS) src/x509.c src/x509_ca.c $(WEBPKI_SRCS)
PIN_FILTER :=
TRUST_ADD :=
else ifeq ($(TRUST),webpki)
TRUST_DEF := -DCH_TRUST_WEBPKI
# This object carries every verifier, so it names no algorithm and
# filters none out.
PIN_DEF :=
PUBLIC_CA :=
# x509.c and x509_ca.c are the ca modes' certificate readers. pem.c and
# base64.c stay, for ch_anchors_from_pem's bundle.
TRUST_FILTER := src/x509.c src/x509_ca.c
PIN_FILTER :=
TRUST_ADD := $(WEBPKI_CHAIN_SRCS) $(filter-out $(SRCS),$(WEBPKI_SRCS)) $(WEBPKI_KEX_SRCS) $(PEM_FILES_SRCS) \
             $(WEBPKI_SIGN_SRCS)
else
$(error TRUST=$(TRUST) is not a trust mode; use TRUST=raw-rsa, TRUST=raw-ecdsa, TRUST=ca-rsa, TRUST=ca-ecdsa, TRUST=webpki, TRUST=raw-mldsa, TRUST=ca-mldsa, or TRUST=none for ROLE=server)
endif
# Transport: TRANSPORT=tcp-blocking (default) runs the client over TLS records and
# a socket the caller's I/O callbacks drive; TRANSPORT=quic-nonblocking runs the same
# TLS 1.3 handshake over QUIC's CRYPTO frames and protects QUIC packets
# with the keys it produces (docs/quic.md). One transport per packaged
# object, like PIN and TRUST: the two export different public calls, so
# an object cannot carry both.
#
# The six sources a QUIC object replaces: it compiles none of them
# (docs/quic.md, "What is reused, and what changes").
QUIC_REPLACED := src/io.c src/record.c src/session.c src/handshake.c src/tls.c src/tls_entry.c src/tls_write.c
# The sources that keep their TLS text, carry a QUIC arm under #ifdef
# CH_TRANSPORT_QUIC_NONBLOCKING, and cannot be compiled into the object until they
# have one. Every arm landed with the driver, so the list is empty and
# the object compiles all of handshake_parser_ee.c, handshake_record.c,
# handshake_auth.c, handshake_post.c and handshake_message.c. The name
# stays because TRANSPORT_FILTER and tools/quic-partition.py read it: a
# source that loses its arm goes back on this list.
QUIC_PENDING :=
# Each value names what TLS runs over and who does the I/O: chapulin
# through blocking callbacks, or the caller (docs/decisions.md 62). The
# old names stop the build rather than pick a transport.
TRANSPORT ?= tcp-blocking
ifneq ($(filter tls record quic,$(TRANSPORT)),)
$(error TRANSPORT=$(TRANSPORT) is renamed: tls is tcp-blocking, record is tcp-nonblocking, quic is quic-nonblocking)
endif
ifeq ($(TRANSPORT),quic-nonblocking)
TRANSPORT_DEF := -DCH_TRANSPORT_QUIC_NONBLOCKING
TRANSPORT_FILTER := $(QUIC_REPLACED) $(QUIC_PENDING)
TRANSPORT_ADD := $(filter-out $(AES_IMPL),$(QUIC_SRCS))
PUBLIC_TRANSPORT := ch_quic_init ch_quic_initial_keys ch_quic_crypto_in ch_quic_crypto_out \
                    ch_quic_switch_version ch_quic_negotiated_version \
                    ch_quic_seal ch_quic_seal_close ch_quic_open ch_quic_retry_ok ch_quic_key_update \
                    ch_quic_key_phase ch_quic_drop_previous_keys ch_quic_discard \
                    ch_quic_state ch_quic_tls ch_quic_levels_ready ch_quic_alert ch_quic_error_code ch_quic_close \
                    ch_ticket_obfuscated_age ch_alert_sent ch_alert_received
else ifeq ($(TRANSPORT),tcp-nonblocking)
# The same TLS records, driven by a caller that owns the socket. It
# replaces handshake.c, the blocking driver, and keeps everything under
# it: the flight handlers, the record layer and the post-handshake
# messages are the ones TRANSPORT=tcp-blocking compiles. ch_connect goes with
# handshake.c, and ch_read gives way to ch_read_in_place (tcp_read.c), which
# opens each record in the caller's bytes, so cfg.buf serves the handshake
# alone (docs/decisions.md 247). ch_write, ch_write_parts, ch_close and
# ch_fail give way to ch_seal_in_place, ch_close_out and ch_fail_out
# (tcp_seal.c), which seal into the caller's storage, so no call sends
# through cfg.send (docs/decisions.md 248).
TRANSPORT_DEF := -DCH_TRANSPORT_TCP_NONBLOCKING
TRANSPORT_FILTER := src/handshake.c
TRANSPORT_ADD := src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_nonblocking_step.c \
                 src/tcp_read.c src/tcp_seal.c
PUBLIC_TRANSPORT := ch_tcp_init ch_tcp_in ch_tcp_out ch_tcp_state ch_tcp_tls ch_tcp_close \
                    ch_tcp_whole_len ch_tcp_record_len ch_read_in_place ch_seal_in_place ch_writable_len \
                    ch_close_out ch_fail_out ch_close_in ch_seal_len_max ch_ticket_obfuscated_age \
                    ch_alert_sent ch_alert_received
else ifeq ($(TRANSPORT),tcp-blocking)
TRANSPORT_DEF :=
TRANSPORT_FILTER :=
TRANSPORT_ADD :=
PUBLIC_TRANSPORT := ch_connect ch_read ch_write ch_write_parts ch_writable_len ch_close ch_fail ch_ticket_obfuscated_age \
                    ch_alert_sent ch_alert_received
else
$(error TRANSPORT=$(TRANSPORT) is not a transport; use TRANSPORT=tcp-blocking, TRANSPORT=tcp-nonblocking or TRANSPORT=quic-nonblocking)
endif
# Role: ROLE=client (default) builds the TLS 1.3 client this tree has
# always built; ROLE=server builds a TLS 1.3 server from the same
# primitives, the same record layer and the same key schedule
# (docs/server.md). ROLE=client and ROLE=server each carry one role, and
# a device wants that: it carries one role for the life of the
# deployment, so the flash the other one costs buys it nothing.
#
# ROLE=both is the host-side value and carries the two together. The
# firmware argument does not reach a host library, and two objects are
# not a substitute: each holds the shared half, so linking them into one
# program makes ld report ch_read, ch_write, ch_close and ch_drbg_seed
# defined twice. The roles share ch_tls and every post-handshake call
# (srv.h), so the combined object needs no dispatch and no second name --
# it exports ch_connect and ch_srv_accept beside the calls they share.
#
# This block sits here and not higher because every assignment in it is
# immediate: ROLE_FILTER reads CLIENT_REPLACED, the client arm reads
# PUBLIC_TRANSPORT from the TRANSPORT block above, the server arm
# rewrites the PIN variables the PIN block above set, and LIB_DEF and
# LIB_SRCS below read the result.
ROLE ?= client
ifeq ($(ROLE),server)
# A server proves its own identity, never judges a peer's certificate,
# and carries both verifiers because ch_srv_check verifies both
# provisioned identities at boot. So TRUST names nothing here: neither a
# parser to add nor an algorithm to keep, and every value but the
# default is refused rather than ignored.
#
# A server names TRUST=none and nothing else. Taking the client default
# instead would describe this object with a value naming one algorithm,
# where it holds both; it would also let a recursion that forgets to
# name its trust value inherit one and either build the wrong object or
# stop here, which is what `make check TRUST=raw-ecdsa` did.
#
# The test is the value and not $(origin TRUST): lint-trust-separation's
# recursions inherit every command-line variable through MAKEFLAGS, so an
# origin test would make `make check TRUST=webpki` die in a row that
# names its own value rather than in a build anyone asked for.
ifneq ($(TRUST),none)
$(error ROLE=server judges no peer certificate, so it has no trust mode to choose; use TRUST=none)
endif
ROLE_DEF    := -DCH_ROLE_SERVER
ROLE_FILTER := $(CLIENT_REPLACED)
# The server's own sources and the two signers srv_auth.c calls:
# rsa_sign.c for rsa_pss_rsae_sha256 and p256_sign.c for
# ecdsa_secp256r1_sha256, with the constant-time arithmetic p256_sign.c
# computes over and p256.c does not carry, and p256_ecdh.c over the same
# arithmetic for srv_kex.c's secp256r1 key exchange (docs/decisions.md
# 63). docs/server.md's ROLE_ADD also names aes.c and gcm.c; those two
# do not exist, so this object has no AES and the build offers
# TLS_CHACHA20_POLY1305_SHA256 alone. Each lane adds its own name here
# when it lands.
#
# rsa_sign.c brings the deepest call chain in the object: rsa_pss_sign
# calls rsa_sp1 calls mont_mul, and a device's stack holds all three at
# once. lint-stack passes at the 2,560-byte budget because
# -Wframe-larger-than measures one frame at a time, and docs/server.md
# measures the sum a deployment has to size its stack from.
#
# The PEM readers and files are ch_chain_from_pem's and
# ch_p256_key_from_pem's (pem_files.h). TRUST=none filters the readers
# out of SRCS with the raw modes, so this adds them back.
ROLE_ADD    := $(SRV_SRCS) src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c $(P256_ECDH_SRCS) $(PEM_READER_SRCS) $(PEM_FILES_SRCS)
# PROFILE=cnsa2's server signs ML-DSA-87 alone and selects ML-KEM-1024
# alone (docs/decisions.md 162). It holds neither signer above nor the
# P-256 key exchange, and it holds ML-DSA-87's signer and verifier, the
# verifier for ch_srv_check's self-test and for the signer's own check.
ifeq ($(PROFILE),cnsa2)
ROLE_ADD    := $(filter-out src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c $(P256_ECDH_SRCS),$(ROLE_ADD)) $(MLDSA_SRCS) \
               $(MLDSA_SIGN_SRCS)
endif
ifeq ($(TRANSPORT),quic-nonblocking)
# The server's driver replaces the client's, source for source:
# srv_quic.c is the step table quic_step.c is for a client, and
# srv_handshake.c drives the TLS records this transport does not have.
# quic.c stays, because the packet calls in it read no side and a server
# needs every one; its own client driver is guarded out there. The
# server adds quic_token.c, which mints and checks the Retry token and
# which no client calls.
TRANSPORT_ADD := $(filter-out src/quic_step.c,$(TRANSPORT_ADD))
ROLE_ADD    := $(filter-out src/srv_handshake.c,$(ROLE_ADD)) src/srv_quic.c src/quic_token.c
# What this object exports: the server's five calls, the boot check, the
# packet calls quic.h declares for either role, and alert.h's two calls,
# which every object exports. Not ch_quic_init, ch_quic_crypto_in,
# ch_quic_crypto_out or ch_quic_switch_version, which are the client's
# driver; not ch_read, ch_write or ch_close, which are record-layer calls
# RFC 9001 section 4.1.3 removes with the record layer.
PUBLIC_ROLE := ch_srv_quic_init ch_srv_quic_crypto_in ch_srv_quic_retry_tag \
               ch_srv_quic_token_mint ch_srv_quic_token_check ch_srv_check \
               ch_quic_initial_keys ch_quic_negotiated_version \
               ch_quic_seal ch_quic_seal_close ch_quic_open ch_quic_retry_ok \
               ch_quic_key_update ch_quic_key_phase ch_quic_drop_previous_keys \
               ch_quic_discard ch_quic_state ch_quic_tls ch_quic_levels_ready ch_quic_alert \
               ch_quic_error_code ch_quic_close \
               ch_alert_sent ch_alert_received
else ifeq ($(TRANSPORT),tcp-nonblocking)
# The server's driver replaces the client's, source for source:
# srv_tcp_nonblocking.c is the step table tcp_nonblocking_step.c is for
# a client, and srv_handshake.c is the blocking driver this transport
# exists to avoid. tcp_nonblocking.c stays, because ch_tcp_state and
# ch_tcp_close read no side; its own client driver is guarded out
# there. tcp_nonblocking_frame.c stays for the same reason: one inbound
# record reads the same from either side, and a failure's alert record
# is sealed the same way on either side.
TRANSPORT_ADD := $(filter-out src/tcp_nonblocking_step.c,$(TRANSPORT_ADD))
ROLE_ADD    := $(filter-out src/srv_handshake.c,$(ROLE_ADD)) src/srv_tcp_nonblocking.c
# What this object exports: the server's two driver calls, the boot check,
# the two session calls either role uses, the record framing call either
# role uses, the record-layer calls a connected session needs, and
# alert.h's two calls. Not
# ch_tcp_init, ch_tcp_in or ch_tcp_out, which are the client's
# driver, not ch_ticket_obfuscated_age, which only a client presents, and
# not ch_srv_accept, which is the blocking one.
PUBLIC_ROLE := ch_srv_tcp_init ch_srv_tcp_in ch_srv_check \
               ch_tcp_state ch_tcp_tls ch_tcp_close ch_tcp_whole_len ch_tcp_record_len \
               ch_read_in_place ch_seal_in_place ch_writable_len ch_close_out ch_fail_out ch_close_in \
               ch_seal_len_max ch_alert_sent ch_alert_received
else
PUBLIC_ROLE := ch_srv_accept ch_srv_check ch_read ch_write ch_write_parts ch_writable_len ch_close ch_fail \
               ch_alert_sent ch_alert_received
endif
# PIN_DEF and PIN_FILTER are already empty: the TRUST=none arm this
# block requires sets them, and an empty PIN_FILTER keeps every verifier
# because LIB_SRCS filters out what the filter names. This object wants
# exactly that -- it holds two signing identities and ch_srv_check
# verifies both at boot, so it needs p256_ecdsa_verify and rsa_pss_verify
# in one object. rsa_pkcs1.c is the one verifier a server never needs,
# and no filter has to name it: it reaches a build only through
# TRUST_ADD, which TRUST=none never sets.
#
# A PROFILE=cnsa2 server holds one identity, ML-DSA-87's, so it filters
# out the RSA and P-256 verifiers. LIB_DEF takes CH_SIGN_MLDSA, the define
# of the object that signs ML-DSA-87 (pem_files.h).
ifeq ($(PROFILE),cnsa2)
PIN_FILTER  := src/rsa.c src/rsa_mont.c src/p256.c
ROLE_DEF    += -DCH_SIGN_MLDSA
endif
else ifeq ($(ROLE),both)
# One object that answers and dials. A host-side consumer is often both
# -- colibri serves HTTP/2 and HTTP/3 and also fetches over them -- and
# two objects cannot be linked into one program: each carries the shared
# half, so ld reports ch_read, ch_write, ch_close and ch_drbg_seed
# defined twice. This arm is the client arm plus the server's sources,
# and it is not for a device: CLAUDE.md's one-role-per-object rule is a
# firmware argument (a device carries one role for the life of the
# deployment), and it stands for ROLE=client and ROLE=server.
#
# The client half needs a trust mode, so TRUST=none is refused here and
# every other value is allowed. srv_cfg.h admits CH_TRUST_* under
# CH_ROLE_BOTH for the same reason.
ifeq ($(TRUST),none)
$(error ROLE=both carries a client, which judges a peer certificate; TRUST=none is ROLE=server only, so use TRUST=raw-rsa, TRUST=raw-ecdsa, TRUST=ca-rsa, TRUST=ca-ecdsa or TRUST=webpki)
endif
# An ML-DSA-87 pin builds a raw or ca client alone (docs/decisions.md 295).
# PROFILE=cnsa2 refuses ROLE=both below, with its own words.
ifneq ($(PROFILE),cnsa2)
ifneq ($(filter raw-mldsa ca-mldsa,$(TRUST)),)
$(error ROLE=both TRUST=$(TRUST): an ML-DSA-87 pin builds a raw or ca client alone, so drop ROLE=both (docs/decisions.md 295))
endif
endif
# CH_ROLE_SERVER compiles the srv_*.c files and the server arms inside the
# shared sources; CH_ROLE_BOTH keeps the four guards that would otherwise
# drop the client half with it (tls.h, tls.c and quic.c twice).
ROLE_DEF    := -DCH_ROLE_SERVER -DCH_ROLE_BOTH
# Nothing is replaced: ROLE=server filters $(CLIENT_REPLACED) because its
# srv_*.c files stand in for those drivers, and here both sets compile.
ROLE_FILTER :=
ROLE_ADD    := $(SRV_SRCS) src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c $(P256_ECDH_SRCS) $(PEM_READER_SRCS) $(PEM_FILES_SRCS)
ifeq ($(TRANSPORT),quic-nonblocking)
ROLE_ADD    := $(filter-out src/srv_handshake.c,$(ROLE_ADD)) src/srv_quic.c src/quic_token.c
PUBLIC_ROLE := $(PUBLIC_TRANSPORT) ch_srv_quic_init ch_srv_quic_crypto_in \
               ch_srv_quic_retry_tag ch_srv_quic_token_mint ch_srv_quic_token_check \
               ch_srv_check
else ifeq ($(TRANSPORT),tcp-nonblocking)
# The server's blocking driver goes and its tcp-nonblocking driver takes the
# place, the same swap the quic arm above makes. tcp_nonblocking_step.c
# stays, unlike the ROLE=server arm: this object keeps the client half, so
# both step tables compile and each driver calls its own.
ROLE_ADD    := $(filter-out src/srv_handshake.c,$(ROLE_ADD)) src/srv_tcp_nonblocking.c
PUBLIC_ROLE := $(PUBLIC_TRANSPORT) ch_srv_tcp_init ch_srv_tcp_in ch_srv_check
else
PUBLIC_ROLE := $(PUBLIC_TRANSPORT) ch_srv_accept ch_srv_check
endif
# Both verifiers, as ROLE=server has: ch_srv_check verifies both
# provisioned identities at boot whatever the client half pins.
PIN_FILTER  :=
else ifeq ($(ROLE),client)
# TRUST=none says "judges no peer certificate", which is the one thing a
# client must do.
ifeq ($(TRUST),none)
$(error TRUST=none is the ROLE=server value; a client judges a peer certificate, so use TRUST=raw-rsa, TRUST=raw-ecdsa, TRUST=ca-rsa, TRUST=ca-ecdsa or TRUST=webpki)
endif
ROLE_DEF    :=
ROLE_FILTER :=
ROLE_ADD    :=
PUBLIC_ROLE := $(PUBLIC_TRANSPORT)
else
$(error ROLE=$(ROLE) is not a role; use ROLE=client, ROLE=server or ROLE=both)
endif
# The product picks the object on a host target (docs/decisions.md 89).
# A device client, ROLE=client with a raw or ca TRUST, builds the
# portable object on every target, so the default `make lib` and the
# examples stay the device object. TRUST=webpki, ROLE=server and
# ROLE=both build the host object where HOST_TARGET above passed. A check
# that packages a server's device object on a development machine sets
# HOST_TARGET empty on its command line: that is the host test's result
# for a device target, and the build then passes no define.
DEVICE_CLIENT := $(filter client-raw-rsa client-raw-ecdsa client-ca-rsa client-ca-ecdsa client-raw-mldsa \
                   client-ca-mldsa,$(ROLE)-$(TRUST))
CPU_RUNTIME_DEF := $(if $(HOST_TARGET),$(if $(DEVICE_CLIENT),,-DCH_CPU_RUNTIME))
# A host object takes no AES value: it holds the AES instructions and,
# over QUIC, the table for public keys. The test is $(origin AES), which
# tells the default from a value the command line or the environment
# set, as KEX's below is.
ifneq ($(CPU_RUNTIME_DEF),)
ifneq ($(origin AES),file)
$(error AES=$(AES) chooses a device object's AES, and TRUST=$(TRUST) ROLE=$(ROLE) on this compiler builds a host object, which holds the AES instructions and picks them per session from ch_cfg.cpu (docs/decisions.md 89): drop AES, or set HOST_TARGET empty for the device object)
endif
endif
# The AES implementation the object holds, where it carries AES: over
# QUIC, and under SUITE=aesgcm. A host object holds the instructions,
# and over QUIC the table beside them; a device object holds AES_IMPL.
AES_CARRIED := $(if $(filter quic-nonblocking,$(TRANSPORT)),yes,$(SUITE_DEF))
AES_ADD := $(if $(AES_CARRIED),$(if $(CPU_RUNTIME_DEF),$(AES_HW_SRCS) \
             $(if $(filter quic-nonblocking,$(TRANSPORT)),src/quic_aes_soft.c),$(AES_IMPL)))
LIB_DEF := $(strip $(PIN_DEF) $(TRUST_DEF) $(TRANSPORT_DEF) $(AES_DEF) $(SUITE_DEF) $(ROLE_DEF) \
             $(CPU_RUNTIME_DEF))
# The one assignment. Every axis above filters or names the sources
# only its value adds; nothing below rewrites. A ROLE=both TRUST=webpki
# object gets the P-256 arithmetic and the PEM files from both its trust
# mode and its role. A ROLE=both object of a ca or webpki mode keeps the
# PEM readers from SRCS. So the role's copy of a name that SRCS kept or
# the trust mode added is dropped. ld -r would otherwise see each of
# those objects twice.
LIB_KEPT := $(filter-out $(PIN_FILTER) $(TRUST_FILTER) $(TRANSPORT_FILTER) $(ROLE_FILTER),$(SRCS))
LIB_SRCS := $(LIB_KEPT) $(TRUST_ADD) $(TRANSPORT_ADD) $(filter-out $(LIB_KEPT) $(TRUST_ADD),$(ROLE_ADD)) \
            $(filter-out $(TRUST_ADD) $(TRANSPORT_ADD) $(ROLE_ADD),$(SUITE_ADD)) $(AES_ADD)
# Key exchange: KEX=pq (default, -DCH_KEX_PQ), the X25519MLKEM768
# hybrid, or KEX=x25519. KEX chooses the one group of a raw or ca device
# client and nothing else. The ML-KEM and SHA-3 modules join the packaged
# object under KEX=pq and in every TRUST=webpki object. The default is
# the hybrid because a recorded x25519 session stays open to a later
# quantum computer, and a device that cannot spare the hybrid's RAM asks
# for KEX=x25519 by name (docs/decisions.md 291).
#
# Every other build's key exchange is fixed, so a KEX value on its build
# line asks for something it will not get, and it is refused, as
# decision 40 refused a stale PIN. A TRUST=webpki client offers both
# groups in every build, a key share for each, and cfg.h defines what that
# needs from CH_TRUST_WEBPKI alone (docs/decisions.md 53): KEX=x25519
# would ask for an x25519-only hello, and KEX=pq for the one-group hybrid
# hello, which ch_cfg.require_pq gives at run time. A server role's key
# exchange is not a build choice either: it holds X25519MLKEM768 and
# x25519 in every build, prefers the hybrid, and so carries ML-KEM
# whatever KEX says (docs/decisions.md 54). The test is
# $(origin KEX), which tells the default below from a value the command
# line or the environment set, because the default is the one KEX those
# builds can build under.
KEX ?= pq
ifeq ($(filter x25519 pq,$(KEX)),)
$(error KEX=$(KEX) is not a key exchange; use KEX=pq or KEX=x25519)
endif
KEX_HYBRID_SRCS := src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c
ifeq ($(PROFILE),cnsa2)
# The profile's one group, which LIB_VARIANT records in KEX's place. Its
# object holds ML-KEM-1024 and no X25519 field, which it never runs.
KEX_VARIANT := mlkem1024
LIB_DEF += -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024
LIB_SRCS := $(filter-out src/x25519.c,$(LIB_SRCS)) $(KEX_HYBRID_SRCS)
else ifeq ($(ROLE)-$(filter raw-rsa raw-ecdsa ca-rsa ca-ecdsa raw-mldsa ca-mldsa,$(TRUST)),client-$(TRUST))
# An ML-DSA-87 pin outside the profile runs the hybrid alone: a client that
# checks its server with a post-quantum signature also agrees its keys with
# a post-quantum group (docs/decisions.md 295).
ifeq ($(KEX)-$(filter raw-mldsa ca-mldsa,$(TRUST)),x25519-$(TRUST))
$(error KEX=x25519 TRUST=$(TRUST): an ML-DSA-87 pin runs the X25519MLKEM768 hybrid alone, so drop KEX=x25519 (docs/decisions.md 295))
endif
KEX_VARIANT := $(KEX)
else
ifneq ($(origin KEX),file)
$(error KEX=$(KEX) chooses the group of a raw or ca client, and TRUST=$(TRUST) ROLE=$(ROLE) is not one: a TRUST=webpki client offers X25519MLKEM768 and x25519 in every build, and a server role holds both in every build (docs/decisions.md 53 and 54). Drop KEX, and set ch_cfg.require_pq for the hybrid alone)
endif
# What LIB_VARIANT records for a key exchange KEX does not choose: every
# such build carries both groups, a webpki client because it offers both
# and a server role because it holds both.
KEX_VARIANT := both
endif
# KEX_VARIANT, not KEX, because KEX takes its default in every build and
# chooses the group of a raw or ca client alone.
ifeq ($(KEX_VARIANT),pq)
LIB_DEF += -DCH_KEX_PQ
# A KEX=pq raw or ca client builds its hello around ML-KEM's 2,400-byte
# decapsulation key, which hsf_build_client_hello holds while it writes
# the encapsulation key into the share: measured 2,640 bytes (clang 23
# -O2, arm64). 3 kB covers it and still catches a new buffer.
STACK_BUDGET := 3072
endif
# A TRUST=ca-mldsa client outside PROFILE=cnsa2 keeps the verified leaf's
# 2,592-byte ML-DSA-87 key in handshake_state.leaf, on ch_handshake's
# frame (docs/decisions.md 295): measured 3,264 bytes with Apple clang 21
# -O2 on arm64, 3,376 with gcc 15.2 -O2 on x86-64, and 3,272 with Arm GNU
# gcc 15.3 -Os on Cortex-M3. 3.5 kB keeps a margin of about 6%. The
# profile's own ceiling above covers its TRUST=ca-mldsa client.
ifeq ($(PROFILE)-$(TRUST),general-ca-mldsa)
STACK_BUDGET := 3584
endif
ifneq ($(filter pq-% %-webpki,$(KEX_VARIANT)-$(TRUST))$(filter server both,$(ROLE)),)
# The profile's line above added them already.
ifneq ($(PROFILE),cnsa2)
LIB_SRCS += $(KEX_HYBRID_SRCS)
endif
endif
# The X25519 field, which both KEX values run. Every object holds
# x25519.c's 16 words of 16 bits, whose products are 32x32 multiplies that
# ct.h can build from 16x16 pieces on any core. A host object also holds
# x25519_wide.c, five words of 51 bits whose products are 64x64->128
# multiplies, and widemul.h runs it for a session whose ch_cfg.cpu holds
# CH_CPU_CONSTANT_TIME_MULTIPLY (docs/decisions.md 52 and 89), and
# x25519_adx.c, four words of 64 bits on MULX, ADCX and ADOX, whose body
# compiles on x86-64 alone and which widemul.h runs for a shared secret
# where the session's ch_cfg.cpu holds CH_CPU_BMI2_ADX beside the multiply
# bit (docs/decisions.md 165). The host test requires unsigned __int128, the type of those products, which no
# 32-bit target here has.
#
# No variable chooses the field. X25519=wide chose it for a whole object
# until the field moved under the bit, and a build that still passes the
# variable would get the 16-word field with nothing said, so any value of
# it stops the build here.
ifneq ($(origin X25519),undefined)
$(error X25519=$(X25519) is gone: on arm64 and x86-64 a TRUST=webpki client, ROLE=server and ROLE=both hold the wide X25519 field and run it for a session whose ch_cfg.cpu holds CH_CPU_CONSTANT_TIME_MULTIPLY, and every other object runs the 16-word field (docs/decisions.md 89))
endif
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter cnsa2,$(PROFILE)),,src/x25519_wide.c src/x25519_adx.c)
endif
# P-256, which a TRUST=webpki client and every server role run. Every
# object that carries it holds p256_field.c, p256_scalar.c and
# p256_point.c, eight words of 32 bits whose products ct.h can build from
# 16x16 pieces on any core. A host object also holds the wide files
# (P256_WIDE_SRCS), four words of 64 bits whose products are 64x64->128
# multiplies, and widemul.h runs them for a session whose ch_cfg.cpu holds
# CH_CPU_CONSTANT_TIME_MULTIPLY (docs/decisions.md 89 and 94). They are
# P-256's second copy there, as x25519_wide.c is X25519's, so neither
# p256_field.c nor p256_scalar.c has a native copy.
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/p256_point.c,$(LIB_SRCS)),$(P256_WIDE_SRCS))
endif
# secp521r1's key exchange joins a host object whose role holds the
# server's key exchange, srv_kex.c, outside PROFILE=cnsa2, where cfg.h
# sets CH_SRV_P521 (docs/decisions.md 261).
ifneq ($(CPU_RUNTIME_DEF),)
ifneq ($(PROFILE),cnsa2)
LIB_SRCS += $(if $(filter src/srv_kex.c,$(LIB_SRCS)),$(P521_ECDH_SRCS))
endif
endif
# RSA's public operation, rsa_vp1, which the two RSA verifiers call. A
# device object runs it on rsa_mont.c's 32-bit words. In a host object
# rsa_mont.c compiles to a call into rsa_mont64.c, the same exponentiation
# on 64-bit words whose products are 64x64->128 multiplies, and every
# session runs it: a modulus and a signature are public, so no bit states
# the multiply's timing for them (docs/decisions.md 95). The file joins
# every host object that holds rsa_mont.c, and so does rsa_mont64_blocks.c,
# its multiplication and square in blocks of four words, which compiles
# to nothing outside a clang build for arm64 (docs/decisions.md 118), and
# rsa_mont64_addcarry.c, the two in rows whose carries go down
# _addcarry_u64 chains, which compiles to nothing outside a gcc build for
# x86-64 (docs/decisions.md 122). So does rsa_ifma.c, the public operation on AVX-512 IFMA, which rsa_mont.c's
# rsa_vp1_cpu calls on x86-64 for a session whose ch_cfg.cpu holds
# CH_CPU_AVX512_IFMA, and rsa_avx2.c, the same on AVX2, which it calls for
# a session whose value holds CH_CPU_AVX2 (docs/decisions.md 122). Each
# holds nothing on arm64, as chacha20_avx2.c does.
RSA_MONT64_SRCS := src/rsa_mont64.c src/rsa_mont64_blocks.c src/rsa_mont64_addcarry.c src/rsa_ifma.c src/rsa_avx2.c \
                   src/rsa_mont64_exp.c
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/rsa_mont.c,$(LIB_SRCS)),$(RSA_MONT64_SRCS))
endif
# ECDSA P-384, which a TRUST=webpki client checks a chain's signatures
# with. A device object runs p384.c's 32-bit arm over p384_field.c. In a
# host object p384.c compiles to a call into p384_wide_verify.c, the same
# equation on six 64-bit words over p384_wide_point.c and
# p384_wide_field.c, and p384_field.c compiles to nothing. Every session
# runs it: a key, a hash and a signature are public, so no bit states the
# multiply's timing for them (docs/decisions.md 97). The three files join
# every host object that holds p384.c.
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/p384.c,$(LIB_SRCS)),$(P384_WIDE_SRCS))
endif
# SHA-512 and SHA-384, which a TRUST=webpki client hashes a chain's
# signed bytes with and a SUITE=aesgcm object runs its key schedule and
# its transcript on. A device object runs sha512.c's second arm, whose
# loops move one byte at a time, over sha512_compress.c. In a host object
# sha512.c compiles to its first arm, which copies with memcpy and wipes
# the stack below each compression call, over sha512_compress_blocks.c,
# the compression function over whole blocks in plain C. Every session
# runs it, and so does every call that takes no ch_cfg.cpu: the file is
# adds, rotates, shifts and logic on 64-bit words, so no bit states
# anything for it (docs/decisions.md 127). The file takes
# sha512_compress.c's place in every host object that holds sha512.c.
# sha512_host_of is $(1) as a host object holds it, and host_srcs below
# calls it for the test binaries.
sha512_host_of = $(filter-out $(if $(filter src/sha512.c,$(1)),src/sha512_compress.c),$(1)) \
                 $(if $(filter src/sha512.c,$(1)),src/sha512_compress_blocks.c)
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS := $(call sha512_host_of,$(LIB_SRCS))
endif
# RSA-PSS signing, which a server role runs. A device object signs with
# rsa_sign.c's ladder on 32-bit words. A host object holds that ladder for
# a session that does not state its multiply, and beside it rsa_sign64.c,
# the Chinese remainder theorem on rsa_mont64.c's words with each
# signature checked before it returns, which widemul.h runs for a session
# that does (docs/decisions.md 95). The file joins every host object that
# holds rsa_sign.c, and every such object holds rsa_mont.c for
# ch_srv_check's verifier, so rsa_mont64.c is there for it. So does
# rsa_ifma_sign.c, the signer's two exponentiations on AVX-512 IFMA, which
# rsa_sign64.c runs on x86-64 for a session whose ch_cfg.cpu holds
# CH_CPU_AVX512_IFMA beside the multiply bit (docs/decisions.md 120). It
# holds nothing on arm64, as rsa_ifma.c does, and the wipe of the vector
# registers it needs is in every x86-64 host object (AVX512_WIPE_SRCS).
# So does rsa_mont64_adx.c, the window's multiplication and square on MULX,
# ADCX and ADOX, which rsa_sign64.c runs on x86-64 for a session whose
# ch_cfg.cpu holds CH_CPU_BMI2_ADX beside the multiply bit and not the IFMA
# path's bits (docs/decisions.md 183). It holds nothing on arm64.
RSA_SIGN64_SRCS := src/rsa_sign64.c src/rsa_sign64_wipe.c src/rsa_ifma_sign.c src/rsa_mont64_adx.c
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/rsa_sign.c,$(LIB_SRCS)),$(RSA_SIGN64_SRCS))
endif
# ML-KEM's NTT. A device object runs mlkem_poly.c's loops. A host object
# also holds mlkem_vector.c, the same transforms on eight 16-bit lanes,
# NEON on arm64 and SSE2 on x86-64, which mlkem.c runs in every session
# (docs/decisions.md 101).
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/mlkem.c,$(LIB_SRCS)),src/mlkem_vector.c)
endif
# ML-DSA-87's signer in every host server object (docs/decisions.md 180):
# the mldsa87 slot of ch_srv_cfg beside the ECDSA and RSA ones, the
# signer's five files, and the verifier that the signer's own check and
# ch_srv_check run. A device server holds none of it, because the
# signer's frames do not fit a device's stack. The profile's server added
# them with its role above.
ifneq ($(CPU_RUNTIME_DEF),)
ifneq ($(filter server both,$(ROLE)),)
ifneq ($(PROFILE),cnsa2)
LIB_DEF += -DCH_SIGN_MLDSA
LIB_SRCS += $(filter-out $(LIB_SRCS),$(MLDSA_SRCS) $(MLDSA_SIGN_SRCS))
endif
endif
endif
# ML-DSA-87's NTT. A device object runs mldsa_poly.c's and
# mldsa_sign_poly.c's loops. A host object also holds mldsa_vector.c, the
# same transforms and products on 32-bit lanes, NEON's four on arm64 and
# AVX2's eight on x86-64. On arm64 mldsa.c runs it in every session, and
# on x86-64 in a session whose ch_cfg.cpu holds CH_CPU_AVX2. The signer
# runs it for a session whose value holds the multiply bit, and on x86-64
# CH_CPU_AVX2 beside it (docs/decisions.md 172 and 174).
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/mldsa.c,$(LIB_SRCS)),src/mldsa_vector.c)
endif
# ML-KEM's matrix. An x86-64 host object also holds keccak_avx2.c, Keccak
# on four states at once in AVX2, keccak_avx512.c, the same permutation on
# AVX-512VL, which keccak_avx2.c's entries run where the session's
# ch_cfg.cpu holds CH_CPU_AVX512 (docs/decisions.md 311), and
# mlkem_avx2.c, mlkem.c compiled once more with each row's three entries
# sampled side by side on it, which a session runs where its ch_cfg.cpu
# holds CH_CPU_AVX2 (docs/decisions.md 107). Every host object lists the
# three, and on arm64 they hold nothing, as chacha20_avx2.c does.
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/mlkem.c,$(LIB_SRCS)),src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c)
endif
# ML-DSA-87's matrix. An x86-64 host object also holds mldsa_avx2.c,
# which samples up to four entries of a row of A at once on keccak_avx2.c,
# for a session whose ch_cfg.cpu holds CH_CPU_AVX2 (docs/decisions.md
# 178). An object without ML-KEM takes keccak_avx2.c and keccak_avx512.c
# here. On arm64 the three hold nothing.
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/mldsa.c,$(LIB_SRCS)),$(filter-out $(LIB_SRCS),src/keccak_avx2.c src/keccak_avx512.c) \
              src/mldsa_avx2.c)
endif
# The same matrices on arm64. An arm64 host object also holds keccak_neon.c,
# Keccak on two states at once in NEON, mlkem_neon.c, which samples two
# entries of a row of ML-KEM's matrix at once on it, and mldsa_neon.c, which
# does the same for ML-DSA-87's A. Every session runs them
# (docs/decisions.md 198). On x86-64 the three hold nothing.
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(if $(filter src/mlkem.c src/mldsa.c,$(LIB_SRCS)),src/keccak_neon.c)
LIB_SRCS += $(if $(filter src/mlkem.c,$(LIB_SRCS)),src/mlkem_neon.c)
LIB_SRCS += $(if $(filter src/mldsa.c,$(LIB_SRCS)),src/mldsa_neon.c)
endif
# The ChaCha20 keystream, which every build runs
# (https://github.com/c4milo/chapulin/issues/181). A device object runs
# chacha20.c's loop, one 64-byte block at a time in 32-bit words. A host
# object also holds chacha20_vector.c, nine blocks a pass on NEON on
# arm64 and four on SSE2 on x86-64, in 128-bit vectors, which every
# session runs in place of the loop, and chacha20_avx2.c, an AVX2 kernel
# of eight blocks a pass, which a session whose ch_cfg.cpu holds
# CH_CPU_AVX2 runs for its records and packets. The kernel compiles to
# nothing on arm64. docs/decisions.md entries 82, 86, 89 and 90 say why.
#
# No bit turns the 128-bit path off: every arm64 core has NEON and every
# x86-64 core SSE2, and the host test requires one of the two on a
# little-endian core. The path asks for no timing statement of its own,
# where the wide X25519 field asks for the multiply bit: it runs the
# operations chacha20.c runs, adds, exclusive-ors, shifts and lane moves,
# with no multiply, no table and no division, so it rests on what the
# portable loop rests on. The vector Poly1305 does multiply, so a host
# object holds it in Poly1305's native copy alone, which the multiply bit
# picks (below the WIDEMUL axis).
#
# No variable chooses the keystream. CHACHA=vector chose it for a whole
# object until the choice moved to the host test, and a build that still
# passes the variable would get an object it did not name, so any value
# of it stops the build here.
ifneq ($(origin CHACHA),undefined)
$(error CHACHA=$(CHACHA) is gone: on arm64 and x86-64 a TRUST=webpki client, ROLE=server and ROLE=both run the vector ChaCha20 in every session, and every other object runs src/chacha20.c's loop (docs/decisions.md 89))
endif
# Whether the compiler targets x86-64, whose host object holds the x86-64
# kernels below.
X86_KERNEL_PROBE := $(shell $(CC) -dM -E -x c /dev/null 2>/dev/null | grep -qw '__x86_64__' && echo yes)
# Whether the compiler is gcc and targets x86-64: the probe above passed,
# and the compiler defines __GNUC__ and not __clang__, which clang defines
# beside it. Where it holds, sha512_avx2.c compiles with one flag more
# (SHA512_AVX2_GCC_CFLAGS below). A command line may set it, as it sets
# X86_64_TARGET, so that make lint-schedule-order reads the commands a gcc
# build for x86-64 runs on every compiler.
GCC_X86_64_TARGET := $(if $(X86_KERNEL_PROBE),$(shell macros=$$($(CC) -dM -E -x c /dev/null 2>/dev/null); \
  printf '%s\n' "$$macros" | grep -qw '__GNUC__' && ! printf '%s\n' "$$macros" | grep -qw '__clang__' && echo yes))
# The wipe of the vector registers a kernel calls after it ran secrets
# through 512-bit registers: avx512_wipe.c, one block of assembly that
# zeros zmm0 to zmm31 and k1 to k7. A host object holds it where the
# compiler targets x86-64, which X86_64_TARGET says: the probe above sets
# it, and a command line may set it as it sets HOST_TARGET, so that a lint
# reads the same lists on every compiler. Elsewhere the file declares
# nothing, and -Wpedantic refuses a translation unit with no declaration,
# so no other object lists it. build.zig adds it under the same two
# conditions.
X86_64_TARGET := $(X86_KERNEL_PROBE)
AVX512_WIPE_SRCS := $(if $(X86_64_TARGET),src/avx512_wipe.c)
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(AVX512_WIPE_SRCS)
endif
# The vector sources, named once for the object and for the test binaries
# that build a host object's ChaCha20: the 128-bit path, its SVE2 copy,
# which a session whose ch_cfg.cpu holds CH_CPU_SVE2 runs, the AVX2 kernel
# and the AVX-512 kernel, which a session whose ch_cfg.cpu holds
# CH_CPU_AVX512_IFMA runs for its records and packets, sixteen blocks a
# pass. Both kernels compile to nothing on arm64, and the copy compiles to
# nothing on x86-64.
CHACHA_VECTOR_SRCS := src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(CHACHA_VECTOR_SRCS)
endif
# Where the compiler targets x86-64 (X86_KERNEL_PROBE above), the host
# object holds the AVX2 and AVX-512 ChaCha20 kernels, the VAES AES-GCM
# kernels (docs/decisions.md 90), the 512-bit AES-GCM kernel (130) and
# RSA's public operation on AVX-512 IFMA and on AVX2 (decisions 119 and
# 122), X25519's field on MULX and ADX (165) and P-256's copy on them
# (171). There the host binaries that
# take a ch_cfg.cpu value also run under the values below, which name the
# kernels, and bin/x86_kernels_test counts which calls the library sends
# to a kernel under each value. A binary run under a value that names
# instructions its CPU lacks skips, and fails instead under
# CH_REQUIRE_X86_KERNELS=1, or for AVX-512 IFMA under
# CH_REQUIRE_AVX512_IFMA=1 (test/test_cpu.h). The unit suite, the two
# RSA verifiers' vector binaries and the P-256 key exchange's and
# signer's run under the first three, and the Wycheproof host binary
# under the last five. RSA verification runs on
# the AVX2 kernel under 0xd, 0xf and 0x1f, and on the IFMA kernel under
# the values with CH_CPU_AVX512_IFMA. AES-GCM runs on the 512-bit kernel
# under 0x31f alone, and on a CPU without what CH_CPU_AVX512 names a run
# under it skips, and fails instead under CH_REQUIRE_AVX512=1. An X25519
# shared secret runs on x25519_adx.c under 0x40d and 0x41f alone, and so
# does P-256 on p256_adx.h's copy, its verification included. A run
# under them on a CPU without BMI2 or ADX skips, and fails instead under
# CH_REQUIRE_BMI2_ADX=1. Under 0xc0d and 0xc1f the same runs, and SHA-3
# and SHAKE take sha3_hw.c's x86-64 copy on ANDN and RORX, so the ML-DSA-87
# signer's vectors and the Wycheproof suites run on it (docs/decisions.md
# 217). A run under them on a CPU without BMI1 skips, and fails instead
# under CH_REQUIRE_BMI1=1.
#   0xd    the probe's bit, the multiply bit and CH_CPU_AVX2
#   0x10d  those and CH_CPU_AVX512_IFMA
#   0x40d  0xd's bits and CH_CPU_BMI2_ADX
#   0xc0d  those and CH_CPU_BMI1
#   0xf    0xd's bits and the AES bit
#   0x1f   those and CH_CPU_VAES
#   0x11f  those and CH_CPU_AVX512_IFMA
#   0x31f  those and CH_CPU_AVX512
#   0x41f  0x1f's bits and CH_CPU_BMI2_ADX
#   0xc1f  those and CH_CPU_BMI1
X86_KERNEL_BINS := $(if $(X86_KERNEL_PROBE),$(if $(HOST_TARGET),bin/x86_kernels_test))
X86_UNIT_CPU := $(if $(X86_KERNEL_PROBE),0xd 0x10d 0x40d 0xc0d)
X86_WYCHEPROOF_CPU := $(if $(X86_KERNEL_PROBE),0xf 0x1f 0x11f 0x31f 0x41f 0xc1f)
# The values under which the host binaries that take a ch_cfg.cpu value run
# their hashes on the CPU's hash instructions (docs/decisions.md 93). The
# unit suite runs FIPS 180-4's, RFC 4231's and RFC 5869's vectors and keys
# every record direction under the first, and the Wycheproof host binary
# runs its HMAC and HKDF suites under the second. On arm64 two more values
# add the SHA-512 bit, which an x86-64 object refuses. The two SHA-512
# vector binaries run under the third: FIPS 180-4's SHA-384 and SHA-512
# vectors, RFC 4231's and the TLS_AES_256_GCM_SHA384 key schedule on the
# SHA-512 instructions. The Wycheproof host binary runs once more under
# the fourth, its HMAC-SHA-384 and HKDF-SHA-384 suites on them. The
# SHA-512 values are apart from the SHA-256 ones because a binary run
# under a value that names instructions its CPU lacks skips, and an arm64
# CPU may have FEAT_SHA256 without FEAT_SHA512. Under
# CH_REQUIRE_HASH_INSTRUCTIONS=1 such a binary fails instead
# (test/test_cpu.h). On x86-64 no bit names SHA-512 instructions:
# CH_CPU_AVX2 picks sha512_avx2.c's kernel (docs/decisions.md 128), so the
# two SHA-512 vector binaries run those vectors on it under 0xd, and the
# Wycheproof host binary its two SHA-384 suites under X86_WYCHEPROOF_CPU's
# three values. On a CPU without AVX2 a run under 0xd skips, or fails
# under CH_REQUIRE_X86_KERNELS=1.
#   0x25  the probe's bit, the multiply bit and CH_CPU_CONSTANT_TIME_SHA256
#   0x27  those and the AES bit
#   0x65  the first with CH_CPU_CONSTANT_TIME_SHA512, on arm64
#   0x67  the second with it, on arm64
#   0xd   the probe's bit, the multiply bit and CH_CPU_AVX2, on x86-64
HASH_UNIT_CPU := 0x25
HASH_WYCHEPROOF_CPU := 0x27 $(if $(X86_KERNEL_PROBE),,0x67)
HASH512_UNIT_CPU := $(if $(X86_KERNEL_PROBE),0xd,0x65)
# The value under which an arm64 host binary runs ChaCha20 on
# chacha20_sve2.c's copy of the 128-bit path (docs/decisions.md 242): the
# unit suite's RFC 8439 vectors, and the Wycheproof host binary's
# ChaCha20-Poly1305 suite. A run under it on a CPU without SVE2 skips, and
# fails instead under CH_REQUIRE_SVE2=1, which CI's arm64 job sets on its
# Neoverse N2. An x86-64 object refuses the bit.
#   0x1005  the probe's bit, the multiply bit and CH_CPU_SVE2, on arm64
SVE2_UNIT_CPU := $(if $(X86_KERNEL_PROBE),,0x1005)
# The exporter of RFC 9846 section 7.5, off by default. EXPORTER=on adds
# ch_export to the public API and 32 bytes to ch_tls, so a device build
# that exports nothing pays neither: docs/performance.md's SRAM numbers
# leave the exporter off, and this axis leaves them alone.
#
# It raises HKDF_LABEL_MAX with it, because the exporter's label is the
# caller's and RFC 9266's is 24 bytes against the 12 TLS 1.3 itself
# writes. hkdf.h states why that is a build parameter rather than a
# second serializer, and tls.c asserts the public cap and hkdf's agree.
# The two defines a build with the exporter carries. Named once, here,
# so the axis, the test binaries and the lint passes that read the
# exporter's sources all pass the same pair.
EXPORTER_DEF := -DCH_EXPORTER -DHKDF_LABEL_MAX=32
EXPORTER ?= off
ifeq ($(EXPORTER),on)
# ch_export lives in tls.c, which a QUIC object does not compile
# (QUIC_REPLACED), so that object could list the call and never define
# it. RFC 9001 keys QUIC from the handshake secrets directly and uses no
# TLS exporter, and the h2 caller this axis exists for runs over
# records; a QUIC exporter is a separate change with its own entry in
# quic.h, not a symbol this axis can promise. keysched.h refuses the
# same pair for a firmware tree that builds these sources its own way.
ifeq ($(TRANSPORT),quic-nonblocking)
$(error EXPORTER=on has no QUIC entry point: ch_export is a record-layer call, so use TRANSPORT=tcp-blocking or TRANSPORT=tcp-nonblocking)
endif
LIB_DEF += $(EXPORTER_DEF)
PUBLIC_EXPORT := ch_export
else ifeq ($(EXPORTER),off)
PUBLIC_EXPORT :=
else
$(error EXPORTER=$(EXPORTER) is not a setting; use EXPORTER=on or EXPORTER=off)
endif
# The DNSSEC signature checks (dnssec.h,
# https://github.com/c4milo/chapulin/issues/189), off by default.
# DNSSEC=on adds five calls to the object: a hash of the signed data, a
# plain SHA-1, SHA-256 or SHA-384 for NSEC3 and DS digests, and a check of
# an RRSIG's signature for algorithms 8, 10, 13, 14 and 15. The checks
# run on rsa_pkcs1.c, rsa_mont64.c and p256.c, which a host TRUST=webpki
# object alone packages, so the axis refuses every other build. Each call
# carries the transport in its symbol name, so the tcp-nonblocking and QUIC
# objects of one image both take the axis.
DNSSEC ?= off
ifeq ($(DNSSEC),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error DNSSEC=on needs a host object: the RSA check runs on src/rsa_mont64.c, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error DNSSEC=on needs TRUST=webpki, whose object packages the PKCS#1 v1.5 verifier the RSA check shares)
endif
LIB_DEF += -DCH_DNSSEC
PUBLIC_DNSSEC := ch_dnssec_hash_init ch_dnssec_digest_init ch_dnssec_hash_update ch_dnssec_hash_final \
                 ch_dnssec_verify
else ifeq ($(DNSSEC),off)
PUBLIC_DNSSEC :=
else
$(error DNSSEC=$(DNSSEC) is not a setting; use DNSSEC=on or DNSSEC=off)
endif
# The JSON Web Signature check (jws.h, docs/decisions.md 221), off by
# default. JWS=on adds three calls to the object: a check of a JWS
# signature under RS256, ES256 or EdDSA, and base64url's encoder and
# decoder. The check runs on rsa_pkcs1.c, rsa_mont64.c, p256.c and
# x25519_wide.c, as DNSSEC=on's does, so the axis refuses the builds that
# axis refuses. Each call carries the transport in its symbol name.
JWS ?= off
ifeq ($(JWS),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error JWS=on needs a host object: the RS256 check runs on src/rsa_mont64.c, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error JWS=on needs TRUST=webpki, whose object packages the PKCS#1 v1.5 verifier the RS256 check shares)
endif
LIB_DEF += -DCH_JWS
# ch_jws_sign is an object's with a server role alone, ROLE=both under this
# axis: the RSA and P-256 signers it calls are a server's
# (docs/decisions.md 223).
PUBLIC_JWS := ch_base64url_encode ch_base64url_decode ch_jws_verify $(if $(filter both,$(ROLE)),ch_jws_sign)
else ifeq ($(JWS),off)
PUBLIC_JWS :=
else
$(error JWS=$(JWS) is not a setting; use JWS=on or JWS=off)
endif
# The parts of SCRAM-SHA-256 that hash.h does not hold (scram.h,
# docs/decisions.md 222), off by default. SCRAM=on adds five calls to the
# object: PBKDF2-HMAC-SHA-256, a compare in constant time, base64's
# encoder and decoder, and the tls-server-end-point channel binding. The
# binding hashes a certificate with SHA-256, SHA-384 or SHA-512 and reads
# it through x509_der.c, which a TRUST=webpki object packages. The axis
# takes a host object alone, as DNSSEC=on and JWS=on do: no device object
# has a measured stack or size budget for these calls. Each call carries
# the transport in its symbol name. The axis builds only beside HASH=on,
# which the lines after the HASH axis hold.
SCRAM ?= off
ifeq ($(SCRAM),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error SCRAM=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error SCRAM=on needs TRUST=webpki, whose object packages SHA-384, SHA-512 and the DER reader the channel binding reads a certificate with)
endif
LIB_DEF += -DCH_SCRAM
PUBLIC_SCRAM := ch_pbkdf2_hmac_sha256 ch_ct_compare ch_base64_encode ch_base64_decode ch_tls_server_end_point
else ifeq ($(SCRAM),off)
PUBLIC_SCRAM :=
else
$(error SCRAM=$(SCRAM) is not a setting; use SCRAM=on or SCRAM=off)
endif
# The hashes, HMAC and HKDF as public calls (hash.h, docs/decisions.md
# 246), off by default. HASH=on adds 28 calls to the object: SHA-256,
# SHA-384, SHA-512 and SHA-512/256 (docs/decisions.md 278) as a stream and
# over a whole input, SHA3-256 and SHA3-512 over a whole input, SHAKE128
# and SHAKE256 as a stream and over a whole input, HMAC and HKDF's two
# steps over SHA-256, SHA-384 and SHA-512.
# Each takes a description of the CPU and runs a hash where a session
# would run it, on the sha512_hw.c and sha512_avx2.c that every host
# TRUST=webpki object holds (docs/decisions.md 334). The axis takes a host
# TRUST=webpki object alone, as SCRAM=on does, and each call carries the
# transport in its symbol name.
# SCRAM=on beside it adds its five.
HASH ?= off
ifeq ($(HASH),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error HASH=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error HASH=on needs TRUST=webpki, whose object packages SHA-384, SHA-512 and SHA-3)
endif
LIB_DEF += -DCH_HASH
PUBLIC_HASH := ch_sha256_init ch_sha256_update ch_sha256_final ch_sha256_hash \
               ch_sha384_init ch_sha384_update ch_sha384_final ch_sha384_hash \
               ch_sha512_init ch_sha512_update ch_sha512_final ch_sha512_hash \
               ch_sha512_256_init ch_sha512_256_update ch_sha512_256_final ch_sha512_256_hash \
               ch_sha3_256_hash ch_sha3_512_hash \
               ch_shake128_init ch_shake256_init ch_shake_absorb ch_shake_squeeze ch_shake_wipe \
               ch_shake128_hash ch_shake256_hash ch_hmac ch_hkdf_extract ch_hkdf_expand
else ifeq ($(HASH),off)
PUBLIC_HASH :=
else
$(error HASH=$(HASH) is not a setting; use HASH=on or HASH=off)
endif
# SCRAM's H() and HMAC() are hash.h's ch_sha256_hash and ch_hmac, and
# scram.h's two calls that hash take the caller's cpu value as those do
# (docs/decisions.md 330). So a SCRAM=on object is a HASH=on object, whose
# sha512_hw.c and sha512_avx2.c run the channel binding's SHA-384 and
# SHA-512 too.
ifeq ($(SCRAM)-$(HASH),on-off)
$(error SCRAM=on needs HASH=on: SCRAM's H() and HMAC() are hash.h's ch_sha256_hash and ch_hmac)
endif
# The readers of a certificate's fields (x509_fields.h, docs/decisions.md
# 259), off by default. X509_FIELDS=on adds eight calls to the object: one
# reads a certificate's fields as ranges inside the caller's bytes, one
# opens a SEQUENCE, and four each take one item off a list: a Name's
# RelativeDistinguishedNames, their attributes, the extensions and a
# subjectAltName's GeneralNames. The seventh reads an INTEGER, such as a
# serial number, as a sign and an absolute value, and the eighth takes
# one character off a string. They read through
# x509_der.c, which a TRUST=webpki object packages, and that object's
# ch_peer_certificate gives the certificates. The axis takes a host
# object alone, as SCRAM=on does, and each call carries the transport in
# its symbol name.
X509_FIELDS ?= off
ifeq ($(X509_FIELDS),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error X509_FIELDS=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error X509_FIELDS=on needs TRUST=webpki, whose object packages the DER reader and gives the certificates)
endif
LIB_DEF += -DCH_X509_FIELDS
PUBLIC_X509_FIELDS := ch_x509_fields_read ch_x509_sequence_open ch_x509_name_next ch_x509_attribute_next \
                      ch_x509_extension_next ch_x509_general_name_next ch_x509_integer_read \
                      ch_x509_character_next ch_x509_object_next ch_x509_basic_constraints_read \
                      ch_x509_key_usage_read ch_x509_public_key_read ch_x509_subject_key_identifier_read \
                      ch_x509_authority_key_identifier_read ch_x509_extension_value_check \
                      ch_x509_public_key_check ch_x509_rsa_public_key_read ch_x509_time_read \
                      ch_x509_object_arcs_read
else ifeq ($(X509_FIELDS),off)
PUBLIC_X509_FIELDS :=
else
$(error X509_FIELDS=$(X509_FIELDS) is not a setting; use X509_FIELDS=on or X509_FIELDS=off)
endif
# XChaCha20-Poly1305 for data a program stores (xchacha20.h,
# docs/decisions.md 362), off by default. XCHACHA20=on adds four calls to
# the object, a seal and an open under a 24-byte nonce, and the same two of
# ChaCha20-Poly1305 for a key that seals one message, over the aead.c
# every object holds. Each takes a description of the CPU, as HASH=on's
# calls do. The axis takes a host TRUST=webpki object alone, as HASH=on
# does, and each call carries the transport in its symbol name.
XCHACHA20 ?= off
ifeq ($(XCHACHA20),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error XCHACHA20=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error XCHACHA20=on needs TRUST=webpki, the object every other axis of calls builds on)
endif
LIB_DEF += -DCH_XCHACHA20
PUBLIC_XCHACHA20 := ch_xchacha20_poly1305_seal ch_xchacha20_poly1305_open \
                    ch_chacha20_poly1305_seal ch_chacha20_poly1305_open
else ifeq ($(XCHACHA20),off)
PUBLIC_XCHACHA20 :=
else
$(error XCHACHA20=$(XCHACHA20) is not a setting; use XCHACHA20=on or XCHACHA20=off)
endif
# X-Wing, the hybrid of ML-KEM-768 and X25519, as a key encapsulation
# mechanism (xwing.h, docs/decisions.md 370), off by default. XWING=on adds
# three calls to the object, over the mlkem.c, x25519.c and sha3.c a
# TRUST=webpki object holds. The axis takes a host TRUST=webpki object
# alone, as XCHACHA20=on does, and each call carries the transport in its
# symbol name.
XWING ?= off
ifeq ($(XWING),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error XWING=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error XWING=on needs TRUST=webpki, the object every other axis of calls builds on)
endif
LIB_DEF += -DCH_XWING
PUBLIC_XWING := ch_xwing_encapsulation_key ch_xwing_encapsulate ch_xwing_decapsulate
else ifeq ($(XWING),off)
PUBLIC_XWING :=
else
$(error XWING=$(XWING) is not a setting; use XWING=on or XWING=off)
endif
# AES-256-GCM under a 32-byte nonce, for data a program stores
# (aes256_gcm.h, docs/decisions.md 371), off by default. AES256_GCM=on adds
# two calls to the object, a seal and an open. The key is secret, so the
# axis also needs SUITE=aesgcm, whose object runs a secret key on the AES
# instructions alone.
AES256_GCM ?= off
ifeq ($(AES256_GCM),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error AES256_GCM=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error AES256_GCM=on needs TRUST=webpki, the object every other axis of calls builds on)
endif
ifneq ($(SUITE),aesgcm)
$(error AES256_GCM=on needs SUITE=aesgcm, whose object runs a secret key on the AES instructions)
endif
LIB_DEF += -DCH_AES256_GCM
PUBLIC_AES256_GCM := ch_aes256_gcm_seal ch_aes256_gcm_open
else ifeq ($(AES256_GCM),off)
PUBLIC_AES256_GCM :=
else
$(error AES256_GCM=$(AES256_GCM) is not a setting; use AES256_GCM=on or AES256_GCM=off)
endif
# What a program needs to ask for a P-256 certificate
# (certificate_request.h, docs/decisions.md 363), and to be a private
# authority itself (docs/decisions.md 364 and 369), off by default.
# CERTIFICATE_REQUEST=on adds five calls to the object: a new key pair,
# the PEM file of its private key, a PKCS #10 request, the certificate that
# answers one, and a root's or an intermediate's. The axis takes a
# host TRUST=webpki object alone, whose sources hold the signer, and each
# call carries the transport in its symbol name.
CERTIFICATE_REQUEST ?= off
ifeq ($(CERTIFICATE_REQUEST),on)
ifeq ($(CPU_RUNTIME_DEF),)
$(error CERTIFICATE_REQUEST=on needs a host object: no device object has a measured budget for its calls, so build for arm64 or x86-64 with HOST_TARGET=yes)
endif
ifneq ($(TRUST),webpki)
$(error CERTIFICATE_REQUEST=on needs TRUST=webpki, whose object packages the P-256 signer)
endif
LIB_DEF += -DCH_CERTIFICATE_REQUEST
PUBLIC_CERTIFICATE_REQUEST := ch_p256_key_generate ch_p256_key_to_pem ch_certificate_request_write ch_certificate_sign ch_ca_certificate_sign
else ifeq ($(CERTIFICATE_REQUEST),off)
PUBLIC_CERTIFICATE_REQUEST :=
else
$(error CERTIFICATE_REQUEST=$(CERTIFICATE_REQUEST) is not a setting; use CERTIFICATE_REQUEST=on or CERTIFICATE_REQUEST=off)
endif
# The key log (keylog.h), off by default. KEYLOG=on hands each traffic
# secret to a hook the image defines, which is the one path by which a
# secret leaves chapulin on purpose, so a device client refuses it: a
# raw or ca trust mode under ROLE=client is a pinned firmware image.
# TRUST=webpki, the server's TRUST=none and ROLE=both are admitted,
# because colibri's interop endpoint logs in both roles and over QUIC.
# keylog.h refuses the same device builds for a tree with its own build
# system. The object exports nothing new; it imports ch_keylog, which
# lib-check admits as a hook because no source here defines it.
#
# `make check KEYLOG=on` is refused at the default ROLE=client
# TRUST=raw-rsa by design, the way `make check TRUST=none` is; the axis
# is checked by its own library builds in check instead.
KEYLOG ?= off
ifeq ($(KEYLOG),on)
ifeq ($(ROLE),client)
ifneq ($(TRUST),webpki)
$(error KEYLOG=on is refused for a device client: use TRUST=webpki, ROLE=server or ROLE=both)
endif
endif
LIB_DEF += -DCH_KEYLOG
else ifneq ($(KEYLOG),off)
$(error KEYLOG=$(KEYLOG) is not a setting; use KEYLOG=on or KEYLOG=off)
endif
# SUITE=aesgcm, refused the same way for a device client. A raw or ca
# client pins the endpoint it talks to and offers ChaCha20 alone, so the
# AES suite would sit in its object unused (docs/decisions.md entry 45).
# A TRUST=webpki client offers both suites, and a server role selects one
# in suite.h's order. handshake_message.c refuses
# the define for a tree with its own build system.
ifeq ($(SUITE)-$(ROLE)-$(PROFILE),aesgcm-client-general)
ifneq ($(TRUST),webpki)
$(error SUITE=aesgcm is refused for a device client: use TRUST=webpki, ROLE=server, ROLE=both or PROFILE=cnsa2)
endif
endif
# PROFILE=cnsa2 is a raw or ca client's profile, on a device object's AES:
# ROLE=server takes no external PSK and a TRUST=webpki client refuses one,
# so neither could authenticate before ML-DSA (docs/decisions.md 151). The
# traffic key is AES-256, so the object takes AES=extern, and the build's
# CFLAGS carry CH_AES_EXTERN_CONSTANT_TIME, the statement ct.h asks for.
#
# PROFILE=cnsa2's server is a host object alone (docs/decisions.md 162):
# its sessions run AES-256-GCM on the AES instructions, and every init call
# refuses a session whose ch_cfg.cpu lacks CH_CPU_CONSTANT_TIME_AES. So it
# takes no AES value, and a compiler that fails the host test builds none.
# ROLE=both stays refused.
ifeq ($(PROFILE),cnsa2)
ifeq ($(ROLE)-$(TRUST),server-none)
ifeq ($(CPU_RUNTIME_DEF),)
$(error PROFILE=cnsa2 ROLE=server is a host object: build it where the compiler targets arm64 or x86-64 with HOST_TARGET set (docs/decisions.md 162))
endif
else
ifneq ($(ROLE)-$(filter raw-rsa raw-ecdsa ca-rsa ca-ecdsa raw-mldsa ca-mldsa,$(TRUST)),client-$(TRUST))
$(error PROFILE=cnsa2 is a raw or ca client's profile or a server's: TRUST=$(TRUST) ROLE=$(ROLE) is neither (docs/decisions.md 151 and 162))
endif
ifneq ($(AES),extern)
$(error PROFILE=cnsa2 runs AES-256 on a device object: use AES=extern, with -DCH_AES_EXTERN_CONSTANT_TIME in CFLAGS)
endif
endif
endif
# The widening multiply (ct.h). A host object holds both multiplies, and
# each session's CH_CPU_CONSTANT_TIME_MULTIPLY bit in ch_cfg.cpu picks one
# for every operation built on the multiply (widemul.h, docs/decisions.md
# 87 and 89). Each file built on it that the object carries compiles as a
# WIDEMUL=decomposed device object compiles it. Two of them, and the three
# P-521 files a host server object holds, compile once more as their
# _native.c copies, WIDEMUL_COPIED below; poly1305_vector.c
# and poly1305_avx2.c, whose paths run on the native multiply alone, join
# as their native copies only; and x25519.c, p256_field.c, p256_scalar.c and rsa_sign.c have no
# native copy, because their second copies are the wide files and the
# 64-bit signer above. The builder states nothing about the part, so a
# host object takes no CH_NATIVE_WIDEMUL, and ct.h refuses one beside
# -DCH_CPU_RUNTIME.
#
# A device object takes the WIDEMUL variable. WIDEMUL=decomposed, the
# default, builds every widening product from 16x16 pieces and claims
# nothing about the CPU. WIDEMUL=native defines CH_NATIVE_WIDEMUL in the
# object: the builder states that this part's widening multiply runs in
# constant time, which ct.h says firmware does only with a vendor
# statement. LIB_CFLAGS filters the host test flags out, so no object is
# compiled with them: this is the one supported way to ask for the native
# multiply, and LIB_VARIANT and the object's cc-stamp record the choice.
# A host object takes no WIDEMUL value, as it takes no AES value, and the
# test is $(origin WIDEMUL) for the same reason.
WIDEMUL_COPIED := src/poly1305.c src/mlkem_poly.c $(P521_ECDH_SRCS)
# A native copy preprocesses only under -DCH_CPU_RUNTIME, because ct.h
# refuses one anywhere else, so lint-quic-partition judges each with it.
QUIC_EXTRA_DEFINES += $(foreach f,$(WIDEMUL_COPIED),$(f:.c=_native.c):-DCH_CPU_RUNTIME) \
                      src/poly1305_vector_native.c:-DCH_CPU_RUNTIME src/poly1305_avx2_native.c:-DCH_CPU_RUNTIME \
                      src/poly1305_ifma_native.c:-DCH_CPU_RUNTIME
# The copies on the hash instructions preprocess only under
# -DCH_CPU_RUNTIME too, because hash_hw.h refuses one anywhere else
# (docs/decisions.md 93), and sha256_hw.c holds its body under the define.
QUIC_EXTRA_DEFINES += src/hash_hw.h:-DCH_CPU_RUNTIME src/hkdf_hw.c:-DCH_CPU_RUNTIME src/keysched_hw.c:-DCH_CPU_RUNTIME \
                      src/sha256_hw.c:-DCH_CPU_RUNTIME src/sha512_hw.c:-DCH_CPU_RUNTIME \
                      src/sha512_avx2.c:-DCH_CPU_RUNTIME \
                      src/keccak_hw.h:-DCH_CPU_RUNTIME src/sha3_hw.c:-DCH_CPU_RUNTIME
# So does ML-KEM's copy for the four-way Keccak, whose mlkem_avx2.h refuses
# one anywhere else (docs/decisions.md 107).
QUIC_EXTRA_DEFINES += src/keccak_avx2.c:-DCH_CPU_RUNTIME src/keccak_avx512.c:-DCH_CPU_RUNTIME \
                      src/mlkem_avx2.h:-DCH_CPU_RUNTIME \
                      src/mlkem_avx2.c:-DCH_CPU_RUNTIME
QUIC_EXTRA_DEFINES += src/keccak_neon.c:-DCH_CPU_RUNTIME src/mlkem_neon.c:-DCH_CPU_RUNTIME \
                      src/mldsa_neon.c:-DCH_CPU_RUNTIME
# What a host test binary compiles with, and what it links
# (docs/decisions.md 89). HOST_CFLAGS is the test flags without the host's
# CH_NATIVE_WIDEMUL, which ct.h refuses beside -DCH_CPU_RUNTIME, because a
# host object takes the multiply's timing from each session; each rule
# adds -DCH_CPU_RUNTIME, or HOST_SUITE_DEF, which holds it. host_srcs is
# $(1) and what a host object holds beside each of its files: the native
# copy of each that has one, the wide field beside x25519.c and the wide
# P-256 files beside p256_point.c, which widemul.h's dispatchers call, the
# vector sources beside chacha20.c, the vector Poly1305 and the AVX2
# Poly1305, as their native copies, beside poly1305.c, the 64-bit Montgomery arithmetic beside
# rsa_mont.c, which calls it, the 64-bit signer beside rsa_sign.c, avx512_wipe.c once on
# x86-64 beside either chacha20.c or rsa_sign.c, whose kernels call it, the
# vector NTT and the four-way Keccak's two files beside mlkem.c, the
# hash sources below beside the files they stand beside, and
# sha512_compress_blocks.c in sha512_compress.c's place beside sha512.c
# (sha512_host_of above).
HOST_CFLAGS = $(filter-out $(HOST_WIDEMUL_DEF),$(CFLAGS))
widemul_native_of = $(patsubst %.c,%_native.c,$(filter $(WIDEMUL_COPIED),$(1)))
# What a host object holds beside its hash files (docs/decisions.md 93):
# sha256_hw.c, SHA-256 on the CPU's SHA-256 instructions, beside sha256.c,
# sha512_hw.c, SHA-512 and SHA-384 on arm64's SHA-512 instructions, beside
# sha512.c, and hkdf.c and keysched.c compiled once more over them, as
# hkdf_hw.c and keysched_hw.c. A session's CH_CPU_CONSTANT_TIME_SHA256 and
# CH_CPU_CONSTANT_TIME_SHA512 bits pick them, and a device object holds
# none. No x86-64 CPU this tree targets has SHA-512 instructions. There
# sha512_hw.c is sha512.c's first arm compiled once more over
# sha512_avx2.c, the compression function with its message schedule in
# AVX2 registers, which a session's CH_CPU_AVX2 picks (docs/decisions.md
# 128). sha512_avx2.c stands beside sha512_hw.c in every list, and on
# arm64 it holds nothing, as chacha20_avx2.c does.
# The same for Keccak (docs/decisions.md 99 and 217): sha3_hw.c, SHA-3 and
# SHAKE on arm64's SHA-3 instructions or on x86-64's BMI1 and BMI2, beside
# sha3.c, which a session's value picks. ML-KEM has no copy over it:
# mlkem.c and mlkem_sample.c hand the session's value to sha3.h's _cpu
# calls (docs/decisions.md 339).
SHA512_HW_SRCS := src/sha512_hw.c src/sha512_avx2.c
hash_hw_srcs_of = $(if $(filter src/sha256.c,$(1)),src/sha256_hw.c) $(if $(filter src/sha512.c,$(1)),$(SHA512_HW_SRCS)) \
                  $(if $(filter src/hkdf.c,$(1)),src/hkdf_hw.c) $(if $(filter src/keysched.c,$(1)),src/keysched_hw.c) \
                  $(if $(filter src/sha3.c,$(1)),src/sha3_hw.c)
# sha512_avx2.c's kernel runs a quarter of a schedule step after each
# round (docs/decisions.md 128, INV-51). clang writes the instructions in
# that order. gcc's second scheduling pass, which runs after gcc has
# picked registers, moves each step's vector instructions in among those
# of one or two rounds and leaves the rounds after them with none, and
# the kernel then takes longer than with the pass off. So wherever gcc
# compiles the file for x86-64 it gets -fno-schedule-insns2, which turns
# that pass off, and no other file gets it. The flag is here and not in a
# pragma of the source by Camilo's ruling of 2026-10-11. clang refuses
# the flag, and build.zig compiles the object with clang, so neither
# takes it.
#
# A command that names several sources gives a flag to all of them, so
# sha512_avx2.c is compiled apart, on every compiler, and three commands
# of this Makefile compile it with $(CC): the packaged object's rule
# below, which adds unit_cflags of the source it compiles; the rule
# here, which compiles the file once for every test binary of a host
# object; and lint-stack-run, which compiles each source alone and adds
# unit_cflags of this one, as bench/stack.py does with the flags
# print-unit-cflags prints. hash_hw_of names the object of the rule here,
# SHA512_AVX2_UNIT, in the source's place, so no list of a test binary
# holds the source, and sha512_avx2_named names the source again for a
# list a script reads. The object holds nothing where the compiler does
# not target x86-64, as the source does. A script that links the kernel
# asks for the object with `make sha512-avx2-unit CC=<its compiler>
# SHA512_AVX2_UNIT_DIR=<its directory>`, which builds it there and prints
# its path, and san-check asks the same way with its own flags in
# SHA512_AVX2_UNIT_CFLAGS.
SHA512_AVX2_GCC_CFLAGS := $(if $(GCC_X86_64_TARGET),-fno-schedule-insns2)
unit_cflags = $(if $(filter src/sha512_avx2.c,$(1)),$(SHA512_AVX2_GCC_CFLAGS))
SHA512_AVX2_UNIT_DIR := bin/obj/host-tests
SHA512_AVX2_UNIT := $(SHA512_AVX2_UNIT_DIR)/sha512_avx2.o
SHA512_AVX2_UNIT_CFLAGS = $(HOST_CFLAGS)
# The rule's compile line without its output, which make
# lint-schedule-order runs with -S in place of -c, so the lint reads the
# code the rule's command writes.
SHA512_AVX2_UNIT_CC = $(CC) $(SHA512_AVX2_UNIT_CFLAGS) -DCH_CPU_RUNTIME $(call unit_cflags,src/sha512_avx2.c) -Isrc -Iinclude/chapulin -Iinclude -I.
sha512_avx2_apart = $(patsubst src/sha512_avx2.c,$(SHA512_AVX2_UNIT),$(1))
sha512_avx2_named = $(patsubst $(SHA512_AVX2_UNIT),src/sha512_avx2.c,$(1))
# The object is one file that many binaries link, so it must be the
# object of this build's command. The rule records the command beside the
# object, and a record that differs from this build's command forces the
# compile, whatever the clocks say, as PIN_STAMP_FORCE does for the
# packaged object's link. The compiler writes to a name of its own and
# the recipe renames the result, so a second make that builds the same
# object at the same time, or links it, never reads half of one.
SHA512_AVX2_UNIT_RECORD := $(SHA512_AVX2_UNIT_DIR)/sha512_avx2.command
SHA512_AVX2_UNIT_FORCE :=
ifneq ($(strip $(shell cat $(SHA512_AVX2_UNIT_RECORD) 2>/dev/null)),$(strip $(SHA512_AVX2_UNIT_CC)))
SHA512_AVX2_UNIT_FORCE := FORCE
endif
$(SHA512_AVX2_UNIT): src/sha512_avx2.c $(HDRS) $(SHA512_AVX2_UNIT_FORCE)
	@mkdir -p $(SHA512_AVX2_UNIT_DIR)
	$(SHA512_AVX2_UNIT_CC) -c src/sha512_avx2.c -o $@.$$$$ && mv -f $@.$$$$ $@
	@echo "$(strip $(SHA512_AVX2_UNIT_CC))" > $(SHA512_AVX2_UNIT_RECORD)
.PHONY: sha512-avx2-unit
sha512-avx2-unit: $(SHA512_AVX2_UNIT)
	@echo $(SHA512_AVX2_UNIT)
# bench/stack.py compiles each source of a build alone, as the packaged
# object's rule does, and reads here the flags a source takes and no
# other does: one source a line, and after it its flags.
.PHONY: print-unit-cflags
print-unit-cflags:
	@echo src/sha512_avx2.c $(call unit_cflags,src/sha512_avx2.c)
hash_hw_of = $(call sha512_avx2_apart,$(call hash_hw_srcs_of,$(1)))
host_srcs = $(call sha512_host_of,$(1)) $(call widemul_native_of,$(1)) \
            $(if $(filter src/srv_kex.c,$(1)),$(filter-out $(1),$(P521_ECDH_SRCS)) \
              $(filter-out $(call widemul_native_of,$(1)),$(P521_ECDH_SRCS:.c=_native.c))) \
            $(if $(filter src/x25519.c,$(1)),src/x25519_wide.c src/x25519_adx.c) \
            $(if $(filter src/p256_point.c src/p256.c,$(1)),$(P256_WIDE_SRCS)) \
            $(if $(filter src/p256.c,$(1)),$(filter-out $(1),src/p256_scalar.c src/ct_wipe.c)) \
            $(if $(filter src/p384.c,$(1)),$(P384_WIDE_SRCS)) \
            $(if $(filter src/chacha20.c,$(1)),$(CHACHA_VECTOR_SRCS)) \
            $(if $(filter src/chacha20.c src/poly1305.c src/rsa_sign.c src/gcm.c src/mlkem.c src/mldsa.c,$(1)),$(AVX512_WIPE_SRCS)) \
            $(if $(filter src/poly1305.c,$(1)),src/poly1305_vector_native.c src/poly1305_avx2_native.c \
              src/poly1305_ifma_native.c) \
            $(if $(filter src/aead.c,$(1)),src/aead_avx2.c src/aead_avx512.c) \
            $(if $(filter src/rsa_mont.c,$(1)),$(RSA_MONT64_SRCS)) \
            $(if $(filter src/rsa_sign.c,$(1)),$(RSA_SIGN64_SRCS)) \
            $(if $(filter src/mlkem.c,$(1)),src/mlkem_vector.c src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c) \
            $(if $(filter src/mldsa.c,$(1)),src/mldsa_vector.c src/mldsa_avx2.c \
              $(if $(filter src/mlkem.c,$(1)),,src/keccak_avx2.c src/keccak_avx512.c)) \
            $(if $(filter src/mlkem.c src/mldsa.c,$(1)),src/keccak_neon.c) \
            $(if $(filter src/mlkem.c,$(1)),src/mlkem_neon.c) \
            $(if $(filter src/mldsa.c,$(1)),src/mldsa_neon.c) \
            $(call hash_hw_of,$(1))
WIDEMUL ?= decomposed
ifneq ($(CPU_RUNTIME_DEF),)
ifneq ($(origin WIDEMUL),file)
$(error WIDEMUL=$(WIDEMUL) chooses a device object's multiply, and TRUST=$(TRUST) ROLE=$(ROLE) on this compiler builds a host object, which holds both multiplies and picks one per session from ch_cfg.cpu (docs/decisions.md 89): drop WIDEMUL, or set HOST_TARGET empty for the device object)
endif
LIB_SRCS += $(patsubst %.c,%_native.c,$(filter $(WIDEMUL_COPIED),$(LIB_SRCS)))
else ifeq ($(WIDEMUL),native)
LIB_DEF += -DCH_NATIVE_WIDEMUL
else ifneq ($(WIDEMUL),decomposed)
$(error WIDEMUL=$(WIDEMUL) is not a multiply; use WIDEMUL=decomposed or WIDEMUL=native)
endif
# A host object holds Poly1305's block loop four blocks at a time on the
# vector widening multiply, as poly1305_vector_native.c, which
# poly1305_native.c's loop calls, so a session with the multiply bit runs
# it and no other does. An x86-64 host object holds the AVX2 kernel beside
# it, eight blocks at a time, as poly1305_avx2_native.c, which a session
# with the multiply bit and CH_CPU_AVX2 runs; the file has no body on
# arm64. It holds the AVX-512 IFMA kernel the same way, sixteen blocks at
# a time, as poly1305_ifma_native.c, which a session with the multiply bit
# and CH_CPU_AVX512_IFMA runs. A device object holds poly1305.c's loop
# alone, on the multiply WIDEMUL names: poly1305_vector.h turns the path on
# in a host object's native copy and nowhere else. docs/decisions.md
# entries 83, 89 and 110 say why.
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += src/poly1305_vector_native.c src/poly1305_avx2_native.c src/poly1305_ifma_native.c
endif
# An x86-64 host object holds the one-pass ChaCha20-Poly1305 seal and open
# beside the two-pass AEAD, which a session with the multiply bit and
# CH_CPU_AVX2 runs; the file has no body on arm64 (docs/decisions.md 199).
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += src/aead_avx2.c src/aead_avx512.c
endif
# A host object holds SHA-256 on the CPU's instructions and the two copies
# over it (hash_hw_of above); a session's hash bit picks them, and a device
# object holds the portable hash alone. Beside sha512.c it holds
# sha512_hw.c and sha512_avx2.c: a TRUST=webpki object hashes each
# certificate's signed bytes under the session's value, and SUITE=aesgcm,
# HASH=on, JWS=on and DNSSEC=on hash with SHA-384 or SHA-512 under a value
# too (docs/decisions.md 246, 330 and 334).
ifneq ($(CPU_RUNTIME_DEF),)
LIB_SRCS += $(call hash_hw_srcs_of,$(LIB_SRCS))
endif
# The most plaintext one outgoing TLS record carries, cfg.h's CH_TX_PT.
# Empty, the default, leaves cfg.h's 512, which keeps a device's ch_tls
# small. TX_RECORD=N writes -DCH_TX_PT=N into the object, for a host that
# sends bulk data: a 5 MiB upload takes 10,240 records at 512 and 320 at
# 16384. N is a decimal integer from 512 to 16384, the most plaintext RFC
# 9846 section 5.1 lets one record carry, and session.h grows ch_tls.tx to
# hold one sealed record of N bytes (docs/decisions.md 71). A QUIC object
# seals no TLS record, so it refuses the variable, the way the EXPORTER
# axis refuses that transport. cfg.h and session.h refuse the same values
# for a firmware tree that builds these sources its own way, and
# test/tx-record-builds.sh checks all three places at each edge.
TX_RECORD ?=
ifneq ($(TX_RECORD),)
ifeq ($(TRANSPORT),quic-nonblocking)
$(error TX_RECORD=$(TX_RECORD) sizes a TLS record, and TRANSPORT=quic-nonblocking seals none: drop TX_RECORD, or use TRANSPORT=tcp-blocking or TRANSPORT=tcp-nonblocking)
endif
ifneq ($(shell echo '$(TX_RECORD)' | awk '/^[1-9][0-9]*$$/ && $$1 >= 512 && $$1 <= 16384'),$(TX_RECORD))
$(error TX_RECORD=$(TX_RECORD) is not a record size; use a decimal integer from 512 to 16384, or leave TX_RECORD empty for 512)
endif
LIB_DEF += -DCH_TX_PT=$(TX_RECORD)
endif
# Entropy pattern, and the one build variable with no default: RAND=extern
# leaves ch_rand_bytes undefined for the image to supply, RAND=drbg packages
# the reference generator and exports ch_drbg_seed so the image seeds it at
# boot, and ch_rand_bytes so the image can draw the output docs/entropy.md's
# seed file and reseed recipes need (docs/decisions.md 67), and
# RAND=session gives each session a source of its own in ch_cfg.rand_bytes
# and ch_cfg.rand_io, so the object neither defines nor imports
# ch_rand_bytes and packages no drbg.c (docs/decisions.md 77). None is a
# default because the choice is the point
# (https://github.com/c4milo/chapulin/issues/41): a weak generator completes
# the handshake and reports success, so the only thing a build can enforce is
# that somebody wrote the choice down. Naming none reaches cfg.h's #error,
# which is where a firmware tree compiling these sources with its own build
# system meets the same demand.
ifeq ($(RAND),drbg)
LIB_DEF += -DCH_RAND_DRBG
LIB_SRCS += src/drbg.c
PUBLIC_RAND := ch_drbg_seed ch_rand_bytes
else ifeq ($(RAND),extern)
LIB_DEF += -DCH_RAND_EXTERN
PUBLIC_RAND :=
else ifeq ($(RAND),session)
LIB_DEF += -DCH_RAND_SESSION
PUBLIC_RAND :=
else ifneq ($(RAND),)
$(error RAND=$(RAND) is not an entropy pattern; use RAND=extern, RAND=drbg or RAND=session)
endif
# CBMC intrinsics don't compile under clang-tidy/cppcheck; harnesses get
# clang-format only. Fuzzers include .c files for statics, same deal.
PROOF_C := $(wildcard proof/*.c) $(wildcard proof/*.h)
FUZZ_C := $(wildcard fuzz/*.c)
# The insn benches' shared driver and vectors: formatted, but outside
# LINT_C -- the drivers compile freestanding for two cross targets, not
# with host flags (the proof-harness precedent). bench/supercop's adapters
# compile inside SUPERCOP's tree, under its flags.
BENCH_C := $(wildcard bench/*.c bench/*.h bench/supercop/*.[ch] bench/supercop/stand-in/*.[ch] \
  bench/supercop/crypto_*/*/*/*.[ch])
# The QEMU and FreeRTOS smoke sources. LINT_C's host flags cannot parse
# a freestanding image, so clang-tidy runs them in separate invocations:
# lint-tidy carries a target-flag pass for the test/qemu files, and
# freertos-check lints its two programs against the fetched kernel
# headers. lint-format and lint-cppcheck take the list whole.
QEMU_SMOKE_C := $(wildcard test/qemu/*.c test/qemu/*.h test/freertos/*.c test/freertos/*.h)
# The objects test/localize-check.sh localizes: formatted, and outside
# LINT_C, because zig compiles them for eleven targets rather than with the
# host flags, and entry.c defines _start.
LOCALIZE_C := $(wildcard test/localize/*.c)

# Firmware links bin/chapulin.o: one relocatable object exposing exactly
# the symbols PUBLIC names: its calls, four under TRANSPORT=tcp-blocking, sixteen
# under TRANSPORT=quic-nonblocking and five under ROLE=server, and in every variant
# one data symbol, the build record, named for the transport:
# ch_build_info_tcp_blocking, ch_build_info_tcp_nonblocking or ch_build_info_quic_nonblocking. Partial linking merges
# the modules; nmedit (macOS) or objcopy (everything else) localizes
# every other symbol, so the library cannot collide with application
# names, and test/lib-pair-check.sh links two objects of different
# transports into one image (docs/decisions.md 61). lib-check enforces
# the export list as part of check. Objects live under the variant that
# built them, so switching PIN, TRUST, KEX, RAND, TRANSPORT or ROLE
# never reuses a stale object. TRANSPORT belongs here for a reason the other
# four share and it sharpens: the two transports link different object
# lists into chapulin.o, so without it a TRANSPORT=tcp-blocking chapulin.o and a
# TRANSPORT=quic-nonblocking one write to the same path, make 3.81 compares mtimes
# to the second, and the second link reuses the first object -- the
# failure the paragraph below records for RAND.
# SUITE belongs here for the same reason: -DCH_SUITE_AES_GCM changes
# record.o and adds three objects, so the two suites must not share a
# directory.
# TX_RECORD belongs here because -DCH_TX_PT can change sizeof(ch_tls) and
# so every object that reads it. It is added only when set, so the default
# object keeps the directory it had.
# The host test's result belongs here because -DCH_CPU_RUNTIME changes
# ch_cfg and every object that reads it, and a check can build a server's
# device object beside its host object. It is added only for a host
# object, for TX_RECORD's reason.
LIB_VARIANT := $(TRUST)-$(KEX_VARIANT)-$(RAND)-$(TRANSPORT)-$(AES)-$(SUITE)-$(ROLE)-$(EXPORTER)-$(KEYLOG)-$(WIDEMUL)$(if $(TX_RECORD),-tx$(TX_RECORD))$(if $(CPU_RUNTIME_DEF),-host)$(if $(PUBLIC_DNSSEC),-dnssec)$(if $(PUBLIC_JWS),-jws)$(if $(PUBLIC_SCRAM),-scram)$(if $(PUBLIC_HASH),-hash)$(if $(PUBLIC_X509_FIELDS),-x509fields)$(if $(PUBLIC_XCHACHA20),-xchacha20)$(if $(PUBLIC_XWING),-xwing)$(if $(PUBLIC_AES256_GCM),-aes256gcm)$(if $(PUBLIC_CERTIFICATE_REQUEST),-certreq)
LIB_OBJS := $(LIB_SRCS:%.c=bin/obj/$(LIB_VARIANT)/%.o)

# bench/device-ram.sh sizes the same modules the build packages. It asks
# here rather than keeping its own list, which is how that list fell four
# modules behind the handshake split.
.PHONY: print-lib-srcs
print-lib-srcs:
	@echo $(LIB_SRCS)
# bench/inplace.sh links its two builds against these objects, which make
# compiles from LIB_SRCS with each source's own flags, before the
# packaged link makes the internal names local.
.PHONY: print-lib-objs
print-lib-objs:
	@echo $(LIB_OBJS)
.PHONY: print-lib-def
print-lib-def:
	@echo $(LIB_DEF)
# Both lines from one target, sources first, so one recursive make answers
# lint-trust-separation's row in a fixed order even under -j.
.PHONY: print-lib-lists
print-lib-lists:
	@echo $(LIB_SRCS)
	@echo $(LIB_DEF)
# test/zig-build-check.sh builds make's object under a CFLAGS of its own when
# a configuration states a hardware claim, and starts from these flags, as
# check's lib-check builds start from $(CFLAGS). It and the bench scripts
# ask for the host test's result for the reason check's targets read it:
# yes when this compiler builds a host object, and empty when it does not.
.PHONY: print-lib-cflags print-host-target
print-lib-cflags:
	@echo $(LIB_CFLAGS)
print-host-target:
	@echo $(HOST_TARGET)
# bench/aead.sh and bench/record.sh link the AES instructions' sources from
# here rather than from a list of their own: bench/aead.sh's list once
# lacked gcm_hw.c, and bench.yml's aead job failed to link.
.PHONY: print-aes-hw-srcs
print-aes-hw-srcs:
	@echo $(AES_HW_SRCS)
# bench/primitives.sh builds its handshake program from the sources
# bin/tcp_nonblocking_loop_test links, and asks here rather than
# keeping its own list, for the reason bench/device-ram.sh does.
.PHONY: print-tcp-nonblocking-loop-srcs
print-tcp-nonblocking-loop-srcs:
	@echo $(TCP_NONBLOCKING_LOOP_SRCS)
# The primitives program links each module it times and what that module
# calls, and nothing else. bench/primitives.sh times it and
# bench/insn-host.sh counts its instructions, and both read this list, so
# the two programs hold the same sources.
BENCH_PRIMITIVE_SRCS := bench/primitives.c bench/primitives_symmetric.c bench/primitives_public_key.c \
  src/drbg.c src/ct.c src/ct_wipe.c src/buf.c src/sha256.c src/sha512.c src/sha512_compress.c \
  src/sha3.c src/hkdf.c src/chacha20.c src/poly1305.c src/aead.c src/x25519.c src/mlkem.c \
  src/mlkem_poly.c src/mlkem_sample.c src/p256.c src/p384.c src/p384_field.c src/rsa.c src/rsa_mont.c src/rsa_pkcs1.c \
  src/rsa_sign.c src/rsa_pss_encode.c src/p256_ecdh.c src/p256_sign.c src/p256_scalar.c src/p256_point.c \
  src/p256_field.c src/mldsa.c src/mldsa_poly.c src/mldsa_signer.c src/mldsa_sign_round.c \
  src/mldsa_sign_steps.c src/mldsa_sign_poly.c src/mldsa_sign_pack.c
.PHONY: print-bench-primitive-srcs
print-bench-primitive-srcs:
	@echo $(BENCH_PRIMITIVE_SRCS)
# bench/primitives.sh builds its host object programs from HOST_SRCS_OF, a
# list it passes, as a host object holds those sources: with the native
# copy of each file that has one and the wide X25519 field (host_srcs).
.PHONY: print-host-srcs
print-host-srcs:
	@echo $(call sha512_avx2_named,$(call host_srcs,$(HOST_SRCS_OF)))
# test/aes-runtime-qemu.sh builds its binaries for x86-64 and for arm64
# from the sources their rules here link, one list per line:
# bin/quic_loop_aes, bin/webpki_loop_aes, bin/aes_runtime_test beside its
# three test files, bin/quic_test_hw beside test/quic_vectors.c,
# bin/x86_kernels_test beside its two, bin/sha2_equiv_test beside its one,
# the two lists bin/hash_runtime_test links beside its one, of which
# bin/hash_runtime_exporter_test links the first, bin/p256_equiv_test
# beside its one, bin/sha3_hw_equiv_test and bin/mlkem_hw_equiv_test
# beside theirs, bin/mlkem_vector_equiv_test and
# bin/mlkem_avx2_equiv_test beside their one each,
# bin/poly1305_equiv_test beside its one, bin/tcp_blocking_loop_host
# and bin/webpki_auth_host beside theirs, bin/aes_equiv_test beside its
# one, bin/rsa_addcarry_equiv_test's units and sources,
# bin/rsa_sign_equiv_test beside its one, bin/rsa_avx2_equiv_test's
# units and sources, bin/sha512_test_host and bin/hkdf384_test_host
# beside their one each, bin/chacha20_equiv_test and
# bin/ghash_equiv_test beside their one each, bin/x25519_adx_equiv_test's
# units and sources, bin/widemul_runtime_test's, the sources
# bin/p256_adx_verify_equiv_test links beside its one, and
# bin/mldsa_vector_equiv_test's, bin/mldsa_runtime_test's and
# bin/mldsa_avx2_equiv_test's, bin/rsa_mont64_adx_test's,
# bin/keccak_neon_equiv_test's, bin/aead_avx2_equiv_test's and
# bin/mldsa_signer_test_host's, and the server's sources that
# bin/hash_runtime_exporter_test links beside the first list of the two.
# Each list names sha512_avx2.c where its rule here links the file's
# object (sha512_avx2_named): the script compiles for two architectures
# under compilers of its own, and asks for each one's object with make
# sha512-avx2-unit.
.PHONY: print-aes-runtime-qemu-srcs
print-aes-runtime-qemu-srcs:
	@echo $(call sha512_avx2_named,$(call host_srcs,$(QUIC_LOOP_AES_SRCS)))
	@echo $(call sha512_avx2_named,$(WEBPKI_LOOP_AES_SRCS))
	@echo $(call sha512_avx2_named,$(AES_RUNTIME_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(QUIC_TEST_HW_SRCS))
	@echo $(call sha512_avx2_named,$(X86_KERNELS_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(SHA2_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(HASH_RUNTIME_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(HASH_RUNTIME_QUIC_SRCS))
	@echo $(call sha512_avx2_named,$(P256_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(SHA3_HW_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(MLKEM_HW_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(MLKEM_VECTOR_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(MLKEM_AVX2_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(POLY1305_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(call widemul_counted,$(TCP_BLOCKING_LOOP_SRCS)))
	@echo $(call sha512_avx2_named,$(call widemul_counted,$(WEBPKI_TEST_SRCS)))
	@echo $(call sha512_avx2_named,$(AES_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(RSA_BLOCKS_EQUIV_TEST_UNITS) $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c)
	@echo $(call sha512_avx2_named,$(RSA_SIGN_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(RSA_AVX2_EQUIV_TEST_UNITS) src/rsa_mont.c $(RSA_AVX2_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(call host_srcs,$(SHA512_TEST_SRCS)))
	@echo $(call sha512_avx2_named,$(call host_srcs,$(HKDF384_SRCS)))
	@echo $(call sha512_avx2_named,$(CHACHA20_EQUIV_TEST_SRCS))
	@echo $(call sha512_avx2_named,$(GHASH_EQUIV_TEST_SRCS))
	@echo $(X25519_ADX_EQUIV_SRCS)
	@echo $(call sha512_avx2_named,$(WIDEMUL_RUNTIME_TEST_SRCS))
	@echo $(call sha512_avx2_named,test/p256_verify_portable.c $(P256_VERIFY_EQUIV_TEST_SRCS))
	@echo $(MLDSA_VECTOR_EQUIV_TEST_SRCS)
	@echo $(MLDSA_RUNTIME_TEST_SRCS)
	@echo $(MLDSA_AVX2_EQUIV_TEST_SRCS)
	@echo $(RSA_MONT64_ADX_TEST_SRCS)
	@echo $(KECCAK_NEON_EQUIV_TEST_SRCS)
	@echo $(AEAD_AVX2_EQUIV_TEST_SRCS)
	@echo $(call host_srcs,$(MLDSA_SIGNER_TEST_SRCS))
	@echo $(HASH_RUNTIME_SRV_SRCS)

# The mode partition, checked from the build variables rather than
# assumed from the ifeq chain above. Each axis value names the sources
# its packaged object must carry and the sources it must not, and the
# defines likewise. A value whose filter stops matching a renamed file,
# or a new value that forgets its filter, fails here rather than in a
# consumer's link. The check reads print-lib-srcs and print-lib-def
# through a recursive make per axis value, so it costs no build; the
# command-line value overrides whatever the outer make was given. The
# The KEX rows name TRUST as well, because `make check TRUST=webpki`
# would otherwise hand that value to their recursions and measure a
# different object than the row names. A TRUST=webpki object carries the
# ML-KEM sources whatever KEX says and never defines CH_KEX_PQ, and the
# last KEX rows require the Makefile to refuse either KEX value for a
# build whose key exchange KEX does not choose: a webpki client, ROLE=both
# and ROLE=server (docs/decisions.md 53). The first TRUST=raw-rsa row
# names no KEX, so it holds the default, KEX=pq: the ML-KEM sources and
# CH_KEX_PQ (docs/decisions.md 291).
# The recursions pass --no-print-directory: GNU make 4 turns on -w for
# a sub-make, and `make ci` runs this lint from one, so its captured
# output would otherwise start with an "Entering directory" line and
# the last name on a list would sit before a newline, not the space the
# match below wants. `make -w lint-trust-separation` reproduces that.
#
# The transport rows read their file list the same way, from git's
# quic*.c in src/, so a QUIC_SRCS that loses a file fails here
# instead of leaving that file out of the object. The AES and GCM
# sources a SUITE=aesgcm build compiles carry no quic prefix, because
# that build compiles them over TCP too, so the rows read a second list
# from git's aes*.c, gcm*.c and ghash*.c in src/: the TCP row, which
# builds the default ChaCha20 suite, bans every file on both lists, and
# the QUIC rows require aes.c and gcm.c, what remains of the second list
# once the instructions' six sources and aes_extern.c come out.
# aes256_gcm.c is not on the list: TRUST=webpki packages it on every
# transport, so the TRUST rows hold it. The three
# AES implementations, quic_aes_soft.c, aes_hw.c and aes_extern.c, come
# out of the two lists and get rows of their own. A device object holds
# exactly one of the table and aes_extern.c, because the two define the
# same entries and a second one would not link, the way the PIN rows hold
# the pinned algorithm to one. A host object holds aes_hw.c, with
# ghash_hw.c, gcm_hw.c, gcm_vaes.c, gcm_avx512.c and gcm_avx512_kernel.c,
# and in a QUIC object the table beside it under names of its own, the
# one pair docs/decisions.md 81 and 89 admit; its rows require them, ban
# aes_extern.c and require -DCH_CPU_RUNTIME, and every device row bans
# the six and that define, because a device object runs gcm.c's portable
# GHASH and one-block counter loop and no second one. A TCP host object
# without the suite holds no AES at all. gcm_vaes.c's 256-bit kernels and
# the 512-bit kernel sit beside gcm_hw.c in every object that holds it,
# and compile to nothing outside x86-64 (docs/decisions.md 90 and 130).
# A build that names AES=hw or AES=runtime, the
# values that chose the instructions at build time, must be refused, and
# so must a host object that names an AES value. They name TRANSPORT
# explicitly on both sides, because a `make check TRANSPORT=quic-nonblocking` hands
# its value to every recursion below, and the TRANSPORT=tcp-blocking row must
# read the transport it names. The quic rows name EXPORTER=off for the
# same reason in the other direction: the EXPORTER axis refuses
# TRANSPORT=quic-nonblocking by name, so a `make check EXPORTER=on` that handed its
# value to those recursions would die in a row rather than in a build
# anyone asked for.
#
# Two quic*.c files belong to one role. quic_step.c is the client's step
# table, so the QUIC server row bans it. quic_token.c mints and checks
# the Retry token, which only a server does, so it leaves the transport
# rows' list with the AES implementations: the client row bans it and the
# QUIC server row requires it.
#
# The role rows read their file list the same way, from git's srv*.c at
# the root, and they name TRUST and TRANSPORT on both sides because the
# ROLE=server arm stops the build on any other value of the two, and a
# recursion inherits whatever the outer make was given: without
# TRUST=raw-rsa here, `make check TRUST=webpki` would reach that error
# arm. This is
# the check that fails on an axis whose ROLE_FILTER, ROLE_ADD or
# ROLE_DEF never reached LIB_SRCS or LIB_DEF; a partition tool that
# preprocessed the sources could not do it, because a source list is not
# text in a file.
#
# Three of git's srv*.c files are drivers, one per transport:
# srv_handshake.c for TRANSPORT=tcp-blocking, srv_quic.c for TRANSPORT=quic-nonblocking and
# srv_tcp_nonblocking.c for TRANSPORT=tcp-nonblocking. A server object
# carries exactly one of the three, so each role row names its own and
# bans the other two, and srv_shared holds what every server object
# carries whatever the transport. The rows subtracted one driver name
# from the whole git list instead until srv_tcp_nonblocking.c landed and
# made the third: subtraction says which driver a row skips, and a row
# has to say which one it wants.
# srv_shared keeps the property that shape had -- a new srv*.c file that
# is not a driver lands there, so every role row requires it and an arm
# that forgot to add it fails here. Every server row also requires the
# ML-KEM-768 and SHA-3 sources and bans -DCH_KEX_PQ, because a server
# role holds the hybrid in every build and KEX chooses nothing for it
# (docs/decisions.md 54).
#
# The webpki rows read their file lists from nowhere the build reads
# them: the chain verifiers are written out, and the webpki*.c files are
# the ones git tracks in src/. A filter that loses a webpki file
# then fails here instead of passing against its own mistake. The same
# git list is what the TRUST=webpki rows require, so a root webpki*.c
# file that git tracks and WEBPKI_SRCS leaves out fails those rows
# instead of being left out of the object. The lint also fails when git
# names no webpki file at all.
#
# The raw and ca rows hold each client to the signer of its TRUST value's
# algorithm, and out of the other's: rsa_sign.c under raw-rsa and ca-rsa,
# and p256_sign.c with P-256's key exchange files, on which it computes
# k*G, under raw-ecdsa and ca-ecdsa. A TRUST=webpki client holds both
# (docs/decisions.md 257).
# The SUITE=aesgcm rows hold a suite object to a cipher with no table for
# its traffic keys and to SHA-384, for the host object and for a device
# object on AES=extern, over TCP and over QUIC. The host rows require
# aes_hw.c, ghash_hw.c, gcm_hw.c, gcm_vaes.c, gcm_avx512.c and
# gcm_avx512_kernel.c and -DCH_CPU_RUNTIME, and
# ban aes_extern.c; the TCP one bans the table too, and the QUIC one holds
# it for the public keys alone (aes_schedule.h). The AES=extern rows set
# HOST_TARGET empty, the result a compiler for a device gives, require
# aes_extern.c and ban the table and the instructions' six sources,
# because that object runs gcm.c's portable GHASH and counter loop. Every
# suite row requires the two SHA-512 files and bans -DCH_AES_256_TEST, the
# define that compiles the software AES-256 for the tests and proofs; the
# QUIC rows ban that define too. A packaged object that carried it would
# hold a software AES-256 no secret key may reach. Every suite row also
# bans -DCH_AES_EXTERN_CONSTANT_TIME: the Makefile never writes it,
# because it is the firmware author's claim about a part
# (docs/decisions.md 68). A host object's claim is the caller's
# CH_CPU_CONSTANT_TIME_AES, made at run time (docs/decisions.md 89).
#
# test/violations/inv05-webpki-source-in-raw.violation drops the webpki
# files from TRUST=raw-rsa's filter, and
# test/violations/inv05-webpki-source-unlisted.violation drops one file
# from WEBPKI_SRCS; each requires this lint to fail.
#
# Every row requires build.c too, because every object exports the build
# record it defines (docs/decisions.md 56), so a filter that drops it
# from one variant fails here rather than in that variant's link.
#
# The ChaCha20 rows hold chacha20_vector.c, chacha20_avx2.c and
# chacha20_avx512.c to the host object, so a device object carries the
# portable loop alone, and require
# every value of the CHACHA variable to stop the build, which is gone
# (docs/decisions.md 89). Every row bans -DCH_CHACHA_VECTOR, which no
# source reads. The same rows hold avx512_wipe.c, the wipe of the AVX-512
# registers, to the x86-64 host object, and out of every device object and
# of a host object for any other target. Each row sets X86_64_TARGET on
# its own command line, as it sets HOST_TARGET.
#
# The hash rows hold sha256_hw.c, hkdf_hw.c and keysched_hw.c to the host
# object, over TCP and over QUIC, beside the three files they stand
# beside, so a device object carries the portable hash alone. They hold
# sha512_hw.c, and sha512_avx2.c, the kernel its x86-64 arm compresses on,
# to the host object beside sha512.c: a TRUST=webpki object hashes its
# certificates under the session's value (docs/decisions.md 93, 128 and
# 334). The SHA-512 rows hold sha512_compress_blocks.c,
# the compression function a host object runs in every session, to the
# host object beside sha512.c, and sha512_compress.c, the reference, to
# the device object beside it, so no object packages both and none
# packages sha512.c without one (docs/decisions.md 127). The Keccak rows
# hold sha3_hw.c to the host object beside sha3.c, mlkem.c, mlkem_poly.c
# and mlkem_sample.c, so a KEX=pq device object carries the portable
# Keccak alone (docs/decisions.md 99 and 339). The same rows hold
# mlkem_vector.c, the vector
# NTT, to the host object, so a device object carries mlkem_poly.c's loops
# alone (docs/decisions.md 101), and keccak_avx2.c and mlkem_avx2.c, the
# four-way Keccak and ML-KEM's copy over it, so a device object samples its
# matrix on sha3.c alone (docs/decisions.md 107).
#
# The WIDEMUL rows hold -DCH_NATIVE_WIDEMUL to the device object that
# asks for it, and every native copy to the host object: a host row
# requires each copied file beside its _native.c copy, and the vector
# Poly1305, the AVX2 Poly1305 and the AVX-512 IFMA Poly1305 as their
# native copies alone, and every device row bans the copies. rsa_sign.c
# has no native copy, and the RSA rows hold its second copy. No row
# packages poly1305_vector.c, poly1305_avx2.c or poly1305_ifma.c under its
# own name. A host
# object takes no WIDEMUL value, and WIDEMUL=runtime is gone
# (docs/decisions.md 87 and 89).
#
# The X25519 rows hold x25519.c to every object and x25519_wide.c to the
# host object, with no native copy of x25519.c in any, and require every
# value of the X25519 variable to stop the build, which is gone
# (docs/decisions.md 89).
#
# The P-256 rows hold p256_field.c, p256_scalar.c and p256_point.c to
# every object that carries the curve and the wide files to the host
# object, with no native copy of the field or the scalar in any
# (docs/decisions.md 94).
# The RSA rows hold rsa_mont64.c, the 64-bit arithmetic rsa_mont.c calls
# in a host object, with its blocks and rsa_ifma.c, the public operation
# on AVX-512 IFMA, to the host object beside rsa_mont.c, and out of every
# device object, and rsa_sign64.c, the signer on those words, with
# rsa_ifma_sign.c, its exponentiations on AVX-512 IFMA, to the host
# object that holds rsa_sign.c (docs/decisions.md 95 and 120).
#
# The TRUST and ROLE rows also hold the PEM files. They hold
# PEM_READER_SRCS to the ca modes, TRUST=webpki and every server role.
# They hold PEM_FILES_SRCS to TRUST=webpki, every server role and the
# profile's ML-DSA-87 clients alone. So a raw client of another algorithm
# packages no PEM text reader, and a ca client of another algorithm
# packages no PEM call beyond ch_pubkey_from_pem (docs/decisions.md 131).
# An ML-DSA-87 client holds ch_mldsa_key_from_pem for the key of the
# certificate it presents, and the signer's files, and the profile's PSK
# client holds neither (docs/decisions.md 257).
#
# The RAND rows hold each entropy pattern to its one define, and drbg.c,
# the reference generator, to the RAND=drbg object alone: a RAND=session
# object packages no generator, because each session names its own source
# (docs/decisions.md 77).
#
# The host rows set the host test's result on their own command line,
# HOST_TARGET=yes or empty, so they read the same on every compiler. On a
# host target the four device clients define no -DCH_CPU_RUNTIME, and a
# TRUST=webpki client, ROLE=server and ROLE=both, raw client half and all,
# define it; on any other target none of the three does
# (docs/decisions.md 89). Each row names ROLE and TRUST, because a
# recursion inherits the outer make's values.
#
# Each row runs as its own background job and prints into a file of its
# own, and the files print in row order once every row has ended, so the
# rows run at once and their lines never interleave. A row prints only
# its failures, so a file that is not empty is a row that failed. Each
# row asks one recursive make for both lists.
#
# The lint reads the Makefile, the files it includes and git's list of
# files, never a file's content, so its stamp covers those files and the
# names git lists (tools/stamp.py). A Makefile change that makes a source
# list depend on what a file holds must add that file to the stamp.
.PHONY: lint-trust-separation lint-trust-separation-run
lint-trust-separation:
	@python3 tools/stamp.py lint-trust-separation --names . $(STAMP_MAKEFILES) \
	  --output '$(CC) --version' \
	  -- $(MAKE) --no-print-directory lint-trust-separation-run
lint-trust-separation-run:
	@rc=0; rows=$$(mktemp -d); n=0; \
	row() { \
	  axis=$$1; want="$$2 src/build.c"; ban=$$3; wantdef=$$4; bandef=$$5; \
	  lists=$$($(MAKE) -s --no-print-directory -f $(firstword $(MAKEFILE_LIST)) print-lib-lists $$axis); \
	  srcs=" $$(printf '%s\n' "$$lists" | sed -n 1p) "; \
	  defs=" $$(printf '%s\n' "$$lists" | sed -n 2p) "; \
	  for f in $$want; do case "$$srcs" in *" $$f "*) ;; *) echo "lint-trust-separation: $$axis must package $$f";; esac; done; \
	  for f in $$ban; do case "$$srcs" in *" $$f "*) echo "lint-trust-separation: $$axis must not package $$f";; esac; done; \
	  for d in $$wantdef; do case "$$defs" in *" $$d "*) ;; *) echo "lint-trust-separation: $$axis must define $$d";; esac; done; \
	  for d in $$bandef; do case "$$defs" in *" $$d "*) echo "lint-trust-separation: $$axis must not define $$d";; esac; done; \
	}; \
	refused() { \
	  if $(MAKE) -s --no-print-directory -f $(firstword $(MAKEFILE_LIST)) print-lib-def $$1 KEX=$$2 >/dev/null 2>&1; then \
	    echo "lint-trust-separation: $$1 KEX=$$2 must be refused, because KEX does not choose that build's key exchange"; \
	  fi; \
	}; \
	refused_build() { \
	  if $(MAKE) -s --no-print-directory -f $(firstword $(MAKEFILE_LIST)) print-lib-def $$1 >/dev/null 2>&1; then \
	    echo "lint-trust-separation: $$1 must be refused, because $$2"; \
	  fi; \
	}; \
	check() { n=$$((n + 1)); row "$$@" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & }; \
	webpki_files=$$(git ls-files 'src/webpki*.c' | tr '\n' ' '); \
	[ -n "$$webpki_files" ] || { echo "lint-trust-separation: git tracks no webpki*.c file in src/, so the webpki rows would check nothing"; rc=1; }; \
	webpki_only="src/sha512.c src/sha512_compress_blocks.c src/p384.c src/p384_field.c src/p384_wide_field.c src/p384_wide_point.c src/p384_wide_verify.c src/rsa_pkcs1.c src/handshake_groups.c src/xwing.c src/aes256_gcm.c $$webpki_files"; \
	pem_readers="$(PEM_READER_SRCS)"; pem_files="$(PEM_FILES_SRCS)"; \
	sign_rsa="$(CLIENT_SIGN_RSA_SRCS)"; sign_ecdsa="$(CLIENT_SIGN_ECDSA_SRCS)"; \
	check "TRUST=raw-rsa" "src/rsa.c src/rsa_mont.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $$sign_rsa" "src/p256.c src/x509.c src/x509_ca.c $(MLDSA_SRCS) $$pem_readers $$pem_files $$webpki_only $$sign_ecdsa" "-DCH_KEX_PQ" "-DCH_TRUST_CA -DCH_TRUST_WEBPKI -DCH_PIN_ECDSA -DCH_PIN_MLDSA"; \
	check "TRUST=raw-ecdsa" "src/p256.c $$sign_ecdsa" "src/rsa.c src/rsa_mont.c src/x509.c src/x509_ca.c $$pem_readers $$pem_files $$webpki_only $$sign_rsa" "-DCH_PIN_ECDSA" "-DCH_TRUST_CA -DCH_TRUST_WEBPKI"; \
	check "TRUST=ca-rsa" "src/x509.c src/x509_ca.c src/rsa.c src/rsa_mont.c $$pem_readers $$sign_rsa" "src/p256.c $$pem_files $$webpki_only $$sign_ecdsa" "-DCH_TRUST_CA" "-DCH_TRUST_WEBPKI -DCH_PIN_ECDSA"; \
	check "TRUST=ca-ecdsa" "src/x509.c src/x509_ca.c src/p256.c $$pem_readers $$sign_ecdsa" "src/rsa.c src/rsa_mont.c $$pem_files $$webpki_only $$sign_rsa" "-DCH_TRUST_CA -DCH_PIN_ECDSA" "-DCH_TRUST_WEBPKI"; \
	check "TRUST=webpki" "src/rsa.c src/rsa_mont.c src/p256.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $$pem_readers $$pem_files $$webpki_only $$sign_rsa $$sign_ecdsa" "src/x509.c src/x509_ca.c $(MLDSA_SRCS)" "-DCH_TRUST_WEBPKI" "-DCH_TRUST_CA -DCH_PIN_ECDSA -DCH_PIN_MLDSA -DCH_KEX_PQ"; \
	check "ROLE=server TRUST=none" "$$pem_readers $$pem_files" "src/x509.c src/x509_ca.c $$webpki_files" "-DCH_ROLE_SERVER" "-DCH_TRUST_CA -DCH_TRUST_WEBPKI"; \
	check "ROLE=both TRUST=raw-rsa" "$$pem_readers $$pem_files" "src/x509.c src/x509_ca.c $$webpki_files" "-DCH_ROLE_SERVER -DCH_ROLE_BOTH" "-DCH_TRUST_CA -DCH_TRUST_WEBPKI"; \
	check "ROLE=both TRUST=ca-ecdsa" "src/x509.c src/x509_ca.c $$pem_readers $$pem_files" "$$webpki_files" "-DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_CA" "-DCH_TRUST_WEBPKI"; \
	check "TRUST=raw-rsa KEX=x25519" "src/x25519.c" "src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "" "-DCH_KEX_PQ"; \
	check "TRUST=raw-rsa KEX=pq" "src/x25519.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "" "-DCH_KEX_PQ" ""; \
	cnsa2_want="src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/aes.c src/aes_extern.c src/gcm.c src/sha512.c src/sha512_compress.c"; \
	cnsa2_def="-DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_AES_EXTERN"; \
	check "PROFILE=cnsa2 TRUST=raw-rsa AES=extern" "$$cnsa2_want src/rsa.c" "src/x25519.c src/quic_aes_soft.c $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) $$pem_files" "$$cnsa2_def" "-DCH_KEX_PQ -DCH_PIN_MLDSA -DCH_SIGN_MLDSA"; \
	check "PROFILE=cnsa2 TRUST=ca-ecdsa AES=extern" "$$cnsa2_want src/x509.c src/p256.c" "src/x25519.c src/quic_aes_soft.c" \
	  "$$cnsa2_def -DCH_TRUST_CA" "-DCH_KEX_PQ"; \
	check "PROFILE=cnsa2 TRUST=raw-rsa AES=extern TRANSPORT=quic-nonblocking" "$$cnsa2_want src/quic.c src/quic_entry.c src/session_report.c" \
	  "src/x25519.c src/quic_aes_soft.c" "$$cnsa2_def -DCH_TRANSPORT_QUIC_NONBLOCKING" "-DCH_KEX_PQ"; \
	check "PROFILE=cnsa2 TRUST=raw-mldsa AES=extern" "$$cnsa2_want $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) $$pem_readers $$pem_files" \
	  "src/rsa.c src/rsa_mont.c src/p256.c src/x509.c src/x509_ca.c src/x25519.c src/quic_aes_soft.c src/mldsa_vector.c $$sign_rsa $$sign_ecdsa" \
	  "$$cnsa2_def -DCH_PIN_MLDSA -DCH_SIGN_MLDSA" "-DCH_TRUST_CA -DCH_PIN_ECDSA -DCH_KEX_PQ"; \
	check "PROFILE=cnsa2 TRUST=ca-mldsa AES=extern" "$$cnsa2_want $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) src/x509.c src/x509_ca.c $$pem_readers $$pem_files" \
	  "src/rsa.c src/rsa_mont.c src/p256.c src/x25519.c src/quic_aes_soft.c $$sign_rsa $$sign_ecdsa" "$$cnsa2_def -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_SIGN_MLDSA" \
	  "-DCH_TRUST_WEBPKI -DCH_PIN_ECDSA -DCH_KEX_PQ"; \
	check "PROFILE=cnsa2 TRUST=ca-mldsa AES=extern TRANSPORT=quic-nonblocking" "$$cnsa2_want $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) $$pem_files src/quic.c src/quic_entry.c src/session_report.c src/x509.c" \
	  "src/rsa.c src/p256.c src/x25519.c src/quic_aes_soft.c" "$$cnsa2_def -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_SIGN_MLDSA -DCH_TRANSPORT_QUIC_NONBLOCKING" \
	  "-DCH_PIN_ECDSA -DCH_KEX_PQ"; \
	mldsa_ban="src/rsa.c src/rsa_mont.c src/p256.c src/mldsa_vector.c src/sha512.c src/sha512_compress.c $$sign_rsa $$sign_ecdsa $$webpki_only"; \
	mldsa_bandef="-DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_PIN_ECDSA -DCH_TRUST_WEBPKI -DCH_CPU_RUNTIME"; \
	check "TRUST=raw-mldsa" "src/x25519.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) $$pem_readers $$pem_files" \
	  "$$mldsa_ban src/x509.c src/x509_ca.c src/aes.c src/gcm.c" "-DCH_KEX_PQ -DCH_PIN_MLDSA -DCH_SIGN_MLDSA" "$$mldsa_bandef -DCH_TRUST_CA"; \
	check "TRUST=ca-mldsa" "src/x25519.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) src/x509.c src/x509_ca.c $$pem_readers $$pem_files" \
	  "$$mldsa_ban src/aes.c src/gcm.c" "-DCH_KEX_PQ -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_SIGN_MLDSA" "$$mldsa_bandef"; \
	check "TRUST=raw-mldsa TRANSPORT=tcp-nonblocking" "src/x25519.c src/mlkem.c $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) src/tcp_nonblocking.c" \
	  "$$mldsa_ban src/x509.c" "-DCH_KEX_PQ -DCH_PIN_MLDSA -DCH_SIGN_MLDSA -DCH_TRANSPORT_TCP_NONBLOCKING" "$$mldsa_bandef -DCH_TRUST_CA"; \
	check "TRUST=ca-mldsa TRANSPORT=quic-nonblocking" "src/x25519.c src/mlkem.c $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) src/x509.c src/quic.c src/quic_aes_soft.c" \
	  "$$mldsa_ban" "-DCH_KEX_PQ -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_SIGN_MLDSA -DCH_TRANSPORT_QUIC_NONBLOCKING" "$$mldsa_bandef"; \
	n=$$((n + 1)); refused_build "TRUST=raw-mldsa KEX=x25519" "an ML-DSA-87 pin runs the X25519MLKEM768 hybrid alone" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "TRUST=ca-mldsa KEX=x25519 TRANSPORT=quic-nonblocking" "an ML-DSA-87 pin runs the X25519MLKEM768 hybrid alone" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "ROLE=both TRUST=raw-mldsa" "an ML-DSA-87 pin builds a raw or ca client alone" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "ROLE=both TRUST=ca-mldsa" "an ML-DSA-87 pin builds a raw or ca client alone" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "PROFILE=cnsa2 ROLE=both TRUST=raw-mldsa AES=extern" "the profile is a raw or ca client's" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "PROFILE=cnsa2 TRUST=webpki AES=extern" "the profile is a raw or ca client's" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "PROFILE=cnsa2 ROLE=server TRUST=none AES=extern HOST_TARGET=yes" "the profile's server is a host object, which takes no AES value" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "PROFILE=cnsa2 ROLE=server TRUST=none AES=extern HOST_TARGET=" "the profile's server is a host object alone" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	cnsa2_srv_want="$(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) src/mldsa_vector.c src/srv_mldsa.c src/x509_client_mldsa.c src/srv_client_auth.c src/srv_client_auth_mldsa.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/aes.c src/gcm.c $(AES_HW_SRCS) $$pem_readers $$pem_files"; \
	cnsa2_srv_ban="src/rsa.c src/rsa_mont.c src/rsa_sign.c src/rsa_pss_encode.c src/p256.c src/p256_sign.c src/p256_ecdh.c src/p256_point.c src/x25519.c src/x25519_wide.c src/x25519_adx.c src/quic_aes_soft.c src/aes_extern.c src/x509.c src/x509_ca.c"; \
	cnsa2_srv_def="-DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 -DCH_SUITE_AES_GCM -DCH_ROLE_SERVER -DCH_SIGN_MLDSA -DCH_CPU_RUNTIME"; \
	check "PROFILE=cnsa2 ROLE=server TRUST=none HOST_TARGET=yes" "$$cnsa2_srv_want src/srv_handshake.c" "$$cnsa2_srv_ban" \
	  "$$cnsa2_srv_def" "-DCH_ROLE_BOTH -DCH_AES_EXTERN -DCH_KEX_PQ -DCH_PIN_MLDSA"; \
	check "PROFILE=cnsa2 ROLE=server TRUST=none HOST_TARGET=yes TRANSPORT=quic-nonblocking" "$$cnsa2_srv_want src/srv_quic.c" \
	  "src/rsa.c src/rsa_sign.c src/rsa_pss_encode.c src/p256.c src/p256_sign.c src/x25519.c src/aes_extern.c" "$$cnsa2_srv_def -DCH_TRANSPORT_QUIC_NONBLOCKING" "-DCH_ROLE_BOTH"; \
	n=$$((n + 1)); refused_build "PROFILE=cnsa2 TRUST=raw-rsa" "the profile runs AES-256 on AES=extern alone" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "PROFILE=cnsa2 TRUST=raw-rsa AES=extern KEX=pq" "the profile fixes the key exchange" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "PROFILE=cnsa2 TRUST=raw-rsa AES=extern SUITE=aesgcm" "the profile fixes the cipher suite" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	n=$$((n + 1)); refused_build "PROFILE=fips TRUST=raw-rsa AES=extern" "fips is not a profile" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	check "TRUST=raw-rsa" "src/x25519.c" "src/x25519_wide.c src/x25519_adx.c x25519_native.c" "" "-DCH_X25519_WIDE -DCH_NATIVE_MUL128"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "src/x25519.c src/x25519_wide.c src/x25519_adx.c" "x25519_native.c" "-DCH_CPU_RUNTIME" \
	  "-DCH_X25519_WIDE -DCH_NATIVE_MUL128"; \
	check "ROLE=server TRUST=none HOST_TARGET=yes" "src/x25519.c src/x25519_wide.c src/x25519_adx.c" "x25519_native.c" "-DCH_CPU_RUNTIME" \
	  "-DCH_X25519_WIDE -DCH_NATIVE_MUL128"; \
	check "ROLE=server TRUST=none HOST_TARGET=" "src/x25519.c" "src/x25519_wide.c src/x25519_adx.c x25519_native.c" "" \
	  "-DCH_X25519_WIDE -DCH_NATIVE_MUL128 -DCH_CPU_RUNTIME"; \
	for value in portable wide; do \
	  for axis in "TRUST=raw-rsa" "ROLE=client TRUST=webpki HOST_TARGET=yes" "ROLE=server TRUST=none HOST_TARGET="; do \
	    n=$$((n + 1)); refused_build "$$axis X25519=$$value" "X25519 is gone: a host object holds the wide field and each session's ch_cfg.cpu picks it" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	  done; \
	done; \
	p256_portable="src/p256_field.c src/p256_scalar.c src/p256_point.c"; \
	p256_gone="p256_field_native.c p256_scalar_native.c"; \
	check "TRUST=raw-rsa" "" "$$p256_portable $(P256_WIDE_SRCS) $$p256_gone" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "$$p256_portable $(P256_WIDE_SRCS)" "$$p256_gone" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none HOST_TARGET=yes" "$$p256_portable $(P256_WIDE_SRCS)" "$$p256_gone" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none HOST_TARGET=" "$$p256_portable" "$(P256_WIDE_SRCS) $$p256_gone" "" "-DCH_CPU_RUNTIME"; \
	check "TRUST=raw-rsa" "src/rsa_mont.c" "$(RSA_MONT64_SRCS)" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "src/p384.c src/p384_field.c $(P384_WIDE_SRCS)" "" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=client TRUST=webpki HOST_TARGET=" "src/p384.c src/p384_field.c" "$(P384_WIDE_SRCS)" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "src/rsa_mont.c $(RSA_MONT64_SRCS) src/rsa_sign.c src/rsa_pss_encode.c $(RSA_SIGN64_SRCS) src/p256_sign.c" "" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none HOST_TARGET=yes" "src/rsa_mont.c $(RSA_MONT64_SRCS) src/rsa_sign.c src/rsa_pss_encode.c $(RSA_SIGN64_SRCS)" "" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=client TRUST=webpki HOST_TARGET=" "src/rsa_mont.c src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c" "$(RSA_MONT64_SRCS) $(RSA_SIGN64_SRCS)" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=server TRUST=none HOST_TARGET=" "src/rsa_mont.c src/rsa_sign.c src/rsa_pss_encode.c" "$(RSA_MONT64_SRCS) $(RSA_SIGN64_SRCS)" "" "-DCH_CPU_RUNTIME"; \
	check "TRUST=raw-rsa X86_64_TARGET=yes" "src/chacha20.c" \
	  "src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c src/poly1305_vector.c src/poly1305_avx2.c src/avx512_wipe.c" "" \
	  "-DCH_CHACHA_VECTOR"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes X86_64_TARGET=yes" \
	  "src/chacha20.c src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c src/avx512_wipe.c" \
	  "src/poly1305_vector.c src/poly1305_avx2.c" "-DCH_CPU_RUNTIME" "-DCH_CHACHA_VECTOR"; \
	check "ROLE=server TRUST=none HOST_TARGET=yes X86_64_TARGET=yes" \
	  "src/chacha20.c src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c src/avx512_wipe.c" \
	  "src/poly1305_vector.c src/poly1305_avx2.c" "-DCH_CPU_RUNTIME" "-DCH_CHACHA_VECTOR"; \
	check "ROLE=server TRUST=none HOST_TARGET=yes X86_64_TARGET=" \
	  "src/chacha20.c src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c" "src/avx512_wipe.c" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none HOST_TARGET= X86_64_TARGET=yes" "src/chacha20.c" \
	  "src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c src/poly1305_vector.c src/poly1305_avx2.c src/avx512_wipe.c" "" \
	  "-DCH_CHACHA_VECTOR -DCH_CPU_RUNTIME"; \
	for value in portable vector; do \
	  for axis in "TRUST=raw-rsa" "ROLE=client TRUST=webpki HOST_TARGET=yes" "ROLE=server TRUST=none HOST_TARGET="; do \
	    n=$$((n + 1)); refused_build "$$axis CHACHA=$$value" "CHACHA is gone: a host object runs the vector ChaCha20 in every session, and a device object the portable loop" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	  done; \
	done; \
	hash_hw="src/sha256_hw.c src/hkdf_hw.c src/keysched_hw.c"; \
	sha512_hw="src/sha512_hw.c src/sha512_avx2.c"; \
	check "TRUST=raw-rsa" "src/sha256.c src/hkdf.c src/keysched.c" "$$hash_hw $$sha512_hw" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "src/sha256.c src/hkdf.c src/keysched.c src/sha512.c $$hash_hw $$sha512_hw" "" \
	  "-DCH_CPU_RUNTIME" "-DCH_SUITE_AES_GCM"; \
	check "ROLE=server TRUST=none HOST_TARGET=yes" "src/sha256.c src/hkdf.c src/keysched.c $$hash_hw" "$$sha512_hw" "-DCH_CPU_RUNTIME" ""; \
	check "TRANSPORT=quic-nonblocking ROLE=both TRUST=webpki EXPORTER=off HOST_TARGET=yes" \
	  "src/sha256.c src/hkdf.c src/keysched.c src/sha512.c $$hash_hw $$sha512_hw" "" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none HOST_TARGET=" "src/sha256.c src/hkdf.c src/keysched.c" "$$hash_hw $$sha512_hw" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=server TRUST=none SUITE=aesgcm HOST_TARGET=yes" "src/sha512.c $$sha512_hw $$hash_hw" "" \
	  "-DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM" ""; \
	check "TRANSPORT=quic-nonblocking ROLE=both TRUST=webpki SUITE=aesgcm EXPORTER=off HOST_TARGET=yes" \
	  "src/sha512.c $$sha512_hw $$hash_hw" "" "-DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM" ""; \
	check "ROLE=server TRUST=none SUITE=aesgcm AES=extern HOST_TARGET=" "src/sha512.c" "$$sha512_hw $$hash_hw" \
	  "-DCH_SUITE_AES_GCM" "-DCH_CPU_RUNTIME"; \
	check "TRANSPORT=quic-nonblocking TRUST=webpki HASH=on EXPORTER=off HOST_TARGET=yes" \
	  "src/sha512.c src/hash.c $$sha512_hw $$hash_hw" "" "-DCH_CPU_RUNTIME -DCH_HASH" "-DCH_SUITE_AES_GCM"; \
	check "TRANSPORT=quic-nonblocking TRUST=webpki JWS=on EXPORTER=off HOST_TARGET=yes" \
	  "src/sha512.c src/jws.c $$sha512_hw $$hash_hw" "" "-DCH_CPU_RUNTIME -DCH_JWS" "-DCH_SUITE_AES_GCM"; \
	check "TRANSPORT=quic-nonblocking TRUST=webpki DNSSEC=on EXPORTER=off HOST_TARGET=yes" \
	  "src/sha512.c src/dnssec.c $$sha512_hw $$hash_hw" "" "-DCH_CPU_RUNTIME -DCH_DNSSEC" "-DCH_SUITE_AES_GCM"; \
	sha512_both="src/sha512_compress.c src/sha512_compress_blocks.c"; \
	check "TRUST=raw-rsa" "" "src/sha512.c $$sha512_both" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "src/sha512.c src/sha512_compress_blocks.c" "src/sha512_compress.c" \
	  "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=client TRUST=webpki HOST_TARGET=" "src/sha512.c src/sha512_compress.c" "src/sha512_compress_blocks.c" "" \
	  "-DCH_CPU_RUNTIME"; \
	check "ROLE=server TRUST=none HOST_TARGET=yes" "" "src/sha512.c $$sha512_both" "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none SUITE=aesgcm HOST_TARGET=yes" "src/sha512.c src/sha512_compress_blocks.c" \
	  "src/sha512_compress.c" "-DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM" ""; \
	check "TRANSPORT=quic-nonblocking ROLE=both TRUST=webpki SUITE=aesgcm EXPORTER=off HOST_TARGET=yes" \
	  "src/sha512.c src/sha512_compress_blocks.c" "src/sha512_compress.c" "-DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM" ""; \
	check "ROLE=server TRUST=none SUITE=aesgcm AES=extern HOST_TARGET=" "src/sha512.c src/sha512_compress.c" \
	  "src/sha512_compress_blocks.c" "-DCH_SUITE_AES_GCM" "-DCH_CPU_RUNTIME"; \
	keccak_hw="src/sha3_hw.c src/mlkem_vector.c src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c src/keccak_neon.c src/mlkem_neon.c"; \
	check "TRUST=raw-rsa KEX=pq" "src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "$$keccak_hw" "" "-DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $$keccak_hw" "" \
	  "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none HOST_TARGET=yes" "src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $$keccak_hw" "" \
	  "-DCH_CPU_RUNTIME" ""; \
	check "ROLE=server TRUST=none HOST_TARGET=" "src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "$$keccak_hw" "" \
	  "-DCH_CPU_RUNTIME"; \
	native_files=$$(git ls-files 'src/*_native.c' | tr '\n' ' '); \
	[ -n "$$native_files" ] || { echo "lint-trust-separation: git tracks no *_native.c file in src/, so the WIDEMUL rows would check nothing"; rc=1; }; \
	check "TRUST=raw-rsa WIDEMUL=decomposed" "src/poly1305.c" \
	  "src/poly1305_vector.c src/poly1305_avx2.c src/poly1305_ifma.c $$native_files" "" \
	  "-DCH_NATIVE_WIDEMUL -DCH_CPU_RUNTIME"; \
	check "TRUST=raw-rsa WIDEMUL=native" "src/poly1305.c" \
	  "src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/poly1305_vector.c src/poly1305_avx2.c src/poly1305_ifma.c $$native_files" \
	  "-DCH_NATIVE_WIDEMUL" \
	  "-DCH_CHACHA_VECTOR -DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki HOST_TARGET=yes" "src/poly1305.c src/poly1305_native.c src/poly1305_vector_native.c \
	  src/poly1305_avx2_native.c src/poly1305_ifma_native.c src/mlkem_poly.c src/mlkem_poly_native.c" \
	  "src/poly1305_vector.c src/poly1305_avx2.c src/poly1305_ifma.c" "-DCH_CPU_RUNTIME" \
	  "-DCH_NATIVE_WIDEMUL"; \
	check "ROLE=server TRUST=none HOST_TARGET=yes" "src/poly1305.c src/poly1305_native.c src/poly1305_vector_native.c \
	  src/poly1305_avx2_native.c src/poly1305_ifma_native.c src/mlkem_poly.c src/mlkem_poly_native.c \
	  src/rsa_sign.c" "src/poly1305_vector.c src/poly1305_avx2.c src/poly1305_ifma.c" "-DCH_CPU_RUNTIME" \
	  "-DCH_NATIVE_WIDEMUL"; \
	check "ROLE=server TRUST=none HOST_TARGET=" "src/poly1305.c src/mlkem_poly.c src/rsa_sign.c" \
	  "src/poly1305_vector.c src/poly1305_avx2.c src/poly1305_ifma.c $$native_files" "" \
	  "-DCH_NATIVE_WIDEMUL -DCH_CPU_RUNTIME"; \
	check "ROLE=server TRUST=none WIDEMUL=native HOST_TARGET=" "src/poly1305.c src/rsa_sign.c" \
	  "src/poly1305_vector.c src/poly1305_avx2.c src/poly1305_ifma.c $$native_files" "-DCH_NATIVE_WIDEMUL" \
	  "-DCH_CPU_RUNTIME"; \
	for value in decomposed native; do \
	  n=$$((n + 1)); refused_build "ROLE=server TRUST=none HOST_TARGET=yes WIDEMUL=$$value" "a host object holds both multiplies and takes no WIDEMUL value" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	done; \
	n=$$((n + 1)); refused_build "TRUST=raw-rsa WIDEMUL=runtime" \
	  "WIDEMUL=runtime put both multiplies in an object, and a host object holds them now and picks one per session from ch_cfg.cpu (docs/decisions.md 89)" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	check "TRUST=raw-rsa RAND=extern" "" "src/drbg.c" "-DCH_RAND_EXTERN" "-DCH_RAND_DRBG -DCH_RAND_SESSION"; \
	check "TRUST=raw-rsa RAND=drbg" "src/drbg.c" "" "-DCH_RAND_DRBG" "-DCH_RAND_EXTERN -DCH_RAND_SESSION"; \
	check "TRUST=raw-rsa RAND=session" "" "src/drbg.c" "-DCH_RAND_SESSION" "-DCH_RAND_EXTERN -DCH_RAND_DRBG"; \
	for axis in "ROLE=client TRUST=raw-rsa" "ROLE=client TRUST=raw-ecdsa" "ROLE=client TRUST=ca-rsa" "ROLE=client TRUST=ca-ecdsa"; do \
	  check "$$axis HOST_TARGET=yes" "" "" "" "-DCH_CPU_RUNTIME"; \
	done; \
	for axis in "ROLE=client TRUST=webpki" "ROLE=server TRUST=none" "ROLE=both TRUST=raw-rsa" "ROLE=both TRUST=webpki"; do \
	  check "$$axis HOST_TARGET=yes" "" "" "-DCH_CPU_RUNTIME" ""; \
	  check "$$axis HOST_TARGET=" "" "" "" "-DCH_CPU_RUNTIME"; \
	done; \
	for axis in "TRUST=webpki ROLE=client" "TRUST=webpki ROLE=both" "TRUST=none ROLE=server"; do \
	  for k in x25519 pq; do \
	    n=$$((n + 1)); refused "$$axis" $$k > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	  done; \
	done; \
	quic_files=$$(git ls-files 'src/quic*.c' | tr '\n' ' '); \
	[ -n "$$quic_files" ] || { echo "lint-trust-separation: git tracks no quic*.c file in src/, so the transport rows would check nothing"; rc=1; }; \
	quic_always=$$(printf '%s\n' $$quic_files | grep -vxF -e src/quic_aes_soft.c -e src/quic_token.c | tr '\n' ' '); \
	aes_files=$$(git ls-files 'src/aes*.c' 'src/gcm*.c' 'src/ghash*.c' ':!src/aes256_gcm.c' | tr '\n' ' '); \
	[ -n "$$aes_files" ] || { echo "lint-trust-separation: git tracks no aes*.c, gcm*.c or ghash*.c file in src/, so the AES rows would check nothing"; rc=1; }; \
	instructions="src/aes_hw.c src/ghash_hw.c src/gcm_hw.c src/gcm_vaes.c src/gcm_avx512.c src/gcm_avx512_kernel.c src/gcm_arm64.c src/gcm_arm64_eor3.c"; \
	aes_always=$$(printf '%s\n' $$aes_files | grep -vxF -e src/aes_hw.c -e src/ghash_hw.c -e src/gcm_hw.c -e src/gcm_vaes.c \
	  -e src/gcm_avx512.c -e src/gcm_avx512_kernel.c -e src/gcm_arm64.c -e src/gcm_arm64_eor3.c -e src/aes_extern.c | tr '\n' ' '); \
	check "TRANSPORT=tcp-blocking" "src/io.c src/record.c src/session.c src/handshake.c src/tls.c src/tls_entry.c src/session_report.c src/tls_write.c" "$$quic_files $$aes_files" "" "-DCH_TRANSPORT_QUIC_NONBLOCKING"; \
	check "TRANSPORT=quic-nonblocking EXPORTER=off" "$$quic_always $$aes_always src/quic_aes_soft.c" "src/io.c src/record.c src/session.c src/handshake.c src/tls.c src/tls_entry.c src/tls_write.c $$instructions src/aes_extern.c src/quic_token.c" "-DCH_TRANSPORT_QUIC_NONBLOCKING" "-DCH_AES_EXTERN -DCH_CPU_RUNTIME -DCH_AES_256_TEST"; \
	check "TRANSPORT=quic-nonblocking AES=soft EXPORTER=off" "src/quic_aes_soft.c" "$$instructions src/aes_extern.c" "" "-DCH_AES_EXTERN -DCH_CPU_RUNTIME"; \
	check "TRANSPORT=quic-nonblocking AES=extern EXPORTER=off" "src/aes_extern.c" "src/quic_aes_soft.c $$instructions" "-DCH_AES_EXTERN" "-DCH_CPU_RUNTIME"; \
	check "ROLE=client TRUST=webpki TRANSPORT=quic-nonblocking EXPORTER=off HOST_TARGET=yes" "$$quic_always $$aes_always $$instructions src/quic_aes_soft.c" "src/aes_extern.c src/quic_token.c" "-DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME" "-DCH_AES_EXTERN -DCH_AES_256_TEST"; \
	check "ROLE=client TRUST=webpki TRANSPORT=tcp-nonblocking HOST_TARGET=yes" "" "$$quic_files $$aes_files" "-DCH_CPU_RUNTIME" "-DCH_SUITE_AES_GCM -DCH_AES_EXTERN"; \
	for value in hw runtime; do \
	  n=$$((n + 1)); refused_build "TRUST=raw-rsa AES=$$value" "AES=$$value chose the AES instructions when the object was built, and each session picks them from ch_cfg.cpu now (docs/decisions.md 89)" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	done; \
	for value in soft extern; do \
	  n=$$((n + 1)); refused_build "ROLE=server TRUST=none HOST_TARGET=yes AES=$$value" "a host object holds the AES instructions and takes no AES value" > "$$rows/$$(printf '%03d' $$n)" 2>&1 & \
	done; \
	srv_files=$$(git ls-files 'src/srv*.c' | tr '\n' ' '); \
	[ -n "$$srv_files" ] || { echo "lint-trust-separation: git tracks no srv*.c file in src/, so the role rows would check nothing"; rc=1; }; \
	client_only="src/handshake.c src/handshake_auth.c src/handshake_auth_content.c src/handshake_parser.c src/handshake_parser_ee.c src/handshake_message.c"; \
	role_crypto="src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c src/p256_ecdh.c src/p256_scalar.c src/p256_point.c src/p256_field.c"; \
	srv_shared=$$(printf '%s\n' $$srv_files | grep -vxF -e src/srv_handshake.c -e src/srv_quic.c -e src/srv_tcp_nonblocking.c | tr '\n' ' '); \
	check "ROLE=client TRUST=raw-rsa TRANSPORT=tcp-blocking" "$$client_only src/tls.c src/tls_entry.c src/session_report.c src/tls_write.c src/rsa_sign.c src/rsa_pss_encode.c" "$$srv_files $(CLIENT_SIGN_ECDSA_SRCS)" "" "-DCH_ROLE_SERVER"; \
	check "ROLE=both TRUST=webpki TRANSPORT=tcp-blocking" "$$srv_shared src/srv_handshake.c $$role_crypto src/tls.c src/tls_entry.c src/session_report.c src/tls_write.c src/handshake.c src/handshake_groups.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "src/srv_quic.c src/srv_tcp_nonblocking.c" "-DCH_ROLE_SERVER -DCH_ROLE_BOTH" "-DCH_KEX_PQ"; \
	check "ROLE=server TRUST=none TRANSPORT=tcp-blocking" "$$srv_shared src/srv_handshake.c $$role_crypto src/tls.c src/tls_entry.c src/session_report.c src/tls_write.c src/rsa.c src/rsa_mont.c src/p256.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "$$client_only src/srv_quic.c src/srv_tcp_nonblocking.c" "-DCH_ROLE_SERVER" "-DCH_PIN_ECDSA -DCH_KEX_PQ"; \
	quic_srv=$$(printf '%s\n' $$quic_always | grep -vxF -e src/quic_step.c | tr '\n' ' '); \
	check "ROLE=server TRUST=none TRANSPORT=quic-nonblocking EXPORTER=off" "$$srv_shared src/srv_quic.c src/quic_token.c $$role_crypto $$quic_srv $$aes_always src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "$$client_only src/srv_handshake.c src/srv_tcp_nonblocking.c src/quic_step.c src/record.c" "-DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING" "-DCH_PIN_ECDSA -DCH_KEX_PQ"; \
	check "ROLE=server TRUST=none TRANSPORT=tcp-nonblocking" "$$srv_shared src/srv_tcp_nonblocking.c $$role_crypto src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/record.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c" "$$client_only src/srv_handshake.c src/srv_quic.c src/tcp_nonblocking_step.c" "-DCH_ROLE_SERVER -DCH_TRANSPORT_TCP_NONBLOCKING" "-DCH_PIN_ECDSA -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_KEX_PQ"; \
	check "ROLE=server TRUST=none TRANSPORT=tcp-blocking SUITE=aesgcm HOST_TARGET=yes" "src/aes.c $$instructions src/gcm.c src/sha512.c src/sha512_compress_blocks.c" "src/quic_aes_soft.c src/aes_extern.c" "-DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME" "-DCH_AES_EXTERN -DCH_AES_256_TEST -DCH_AES_EXTERN_CONSTANT_TIME"; \
	check "ROLE=server TRUST=none TRANSPORT=quic-nonblocking SUITE=aesgcm EXPORTER=off HOST_TARGET=yes" "src/aes.c $$instructions src/quic_aes_soft.c src/gcm.c src/quic_packet.c src/sha512.c src/sha512_compress_blocks.c" "src/aes_extern.c src/record.c" "-DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_TRANSPORT_QUIC_NONBLOCKING" "-DCH_AES_EXTERN -DCH_AES_256_TEST -DCH_AES_EXTERN_CONSTANT_TIME"; \
	check "ROLE=server TRUST=none TRANSPORT=tcp-blocking SUITE=aesgcm AES=extern HOST_TARGET=" "src/aes.c src/aes_extern.c src/gcm.c src/sha512.c src/sha512_compress.c" "src/quic_aes_soft.c $$instructions" "-DCH_SUITE_AES_GCM -DCH_AES_EXTERN" "-DCH_CPU_RUNTIME -DCH_AES_256_TEST -DCH_AES_EXTERN_CONSTANT_TIME"; \
	check "ROLE=server TRUST=none TRANSPORT=quic-nonblocking SUITE=aesgcm AES=extern EXPORTER=off HOST_TARGET=" "src/aes.c src/aes_extern.c src/gcm.c src/quic_packet.c src/sha512.c src/sha512_compress.c" "src/quic_aes_soft.c $$instructions src/record.c" "-DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING" "-DCH_CPU_RUNTIME -DCH_AES_256_TEST -DCH_AES_EXTERN_CONSTANT_TIME"; \
	wait; \
	for f in "$$rows"/*; do [ -s "$$f" ] && { cat "$$f"; rc=1; }; done; \
	rm -rf "$$rows"; \
	[ $$rc = 0 ] && echo "lint-trust-separation: every axis value packages exactly its own sources and defines"; \
	exit $$rc
# bench/device-ram.sh builds with CLANG_RV, the clang the codegen lints
# use. It asks here for the same reason: a copy of the candidate order
# above would drift, and the numbers it publishes are the compiler's
# (https://github.com/c4milo/chapulin/issues/111).
.PHONY: print-clang-rv
print-clang-rv:
	@echo $(CLANG_RV)
# test/quic-builds.sh compiles gcm_avx512_kernel.c under the ceiling
# lint-stack holds it to, and asks here for it.
.PHONY: print-stack-budget-gcm-avx512
print-stack-budget-gcm-avx512:
	@echo $(STACK_BUDGET_GCM_AVX512)
# test/localize-check.sh reads objects with the pinned llvm-nm and the
# tools beside it, and asks here when test/violations.py runs it on its own.
.PHONY: print-llvm-nm
print-llvm-nm:
	@echo $(LLVM_NM)
# RAND=drbg packages the generator, so ch_drbg_seed becomes part of the
# API the image calls and lib-check covers it like the role's own calls.
# PUBLIC_ROLE is one role's set and replaces the other role's rather
# than adding to it: lib-check diffs the object's exports against this
# list for exact equality, so a term carrying both sets fails every
# build (docs/decisions.md 28). A ROLE=client build sets it from
# PUBLIC_TRANSPORT, so the two transports' lists still reach here
# unchanged.
#
# PUBLIC_BUILD is the one export that is data rather than a call: the
# build record build.c defines in every object, which a consumer compares
# against its own headers (build.h, docs/decisions.md 56). No axis
# changes it, so every variant's list names it.
PUBLIC_BUILD := ch_build
# session_report.h's read calls, each declared under the defines of the field it reads
# (docs/decisions.md 185).
PUBLIC_REPORT = ch_state ch_group ch_suite ch_psk_selected ch_pin_slot ch_epoch ch_epoch_seen \
                ch_epoch_status ch_epoch_store_failed \
                $(if $(filter -DCH_TRUST_WEBPKI -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_ROLE_SERVER,$(LIB_DEF)),ch_alpn_selected) \
                $(if $(filter -DCH_TRUST_WEBPKI,$(LIB_DEF)),ch_server_cert_type ch_peer_certificate ch_peer_scheme) \
                $(if $(filter -DCH_ROLE_SERVER,$(LIB_DEF)),ch_client_auth ch_sni_len) \
                $(if $(filter -DCH_TRANSPORT_QUIC_NONBLOCKING,$(LIB_DEF)),,ch_read_closed ch_peer_limit)
# The PEM calls (pem_files.h). Every object with a server role exports
# the chain and the key calls, and every TRUST=webpki object the CA
# bundle call. So a ROLE=both TRUST=webpki object exports all three
# (docs/decisions.md 131). An object with both a server role and
# TRUST=webpki exports the CRL call too (docs/decisions.md 262). A
# TRUST=webpki client exports the chain and the key calls as well: they
# decode the identity it presents when a server asks (docs/decisions.md
# 257).
# A PROFILE=cnsa2 server holds no P-256 or RSA identity, so it exports
# the ML-DSA-87 key call in place of the P-256 and RSA ones
# (docs/decisions.md 162 and 184). Every other server exports the P-256
# and RSA key calls, and every other host server the ML-DSA-87 one too
# (docs/decisions.md 180). The TRUST=raw-mldsa and TRUST=ca-mldsa clients,
# in the profile and outside it, export the ML-DSA-87 key call alone: it
# decodes the key of the certificate they present (docs/decisions.md 257
# and 295).
PUBLIC_PEM := $(if $(or $(filter -DCH_ROLE_SERVER,$(ROLE_DEF)),$(filter webpki,$(TRUST))),ch_chain_from_pem \
                $(if $(filter cnsa2,$(PROFILE)),,ch_p256_key_from_pem ch_rsa_key_from_pem)) \
              $(if $(filter -DCH_SIGN_MLDSA,$(ROLE_DEF) $(LIB_DEF)),ch_mldsa_key_from_pem) \
              $(if $(filter webpki,$(TRUST)),ch_anchors_from_pem) \
              $(if $(and $(filter webpki,$(TRUST)),$(filter -DCH_ROLE_SERVER,$(ROLE_DEF))),ch_crls_from_pem)
# The lists above name each export as its header declares it. Nine of
# those names belong to exports that objects of more than one transport
# carry: the build record, the server's boot check, the CA provisioning
# call, the three PEM calls, the client's ticket age call and the two
# alert calls. One image may link one object of each transport. So each
# of the nine puts the object's transport in its symbol name, and so does
# each of session_report.h's read calls, which every object exports. Seven
# headers map the declared name to that symbol name under the consumer's
# own defines. They are build.h, srv.h, x509_ca.h, pem_files.h, ticket.h,
# alert.h and session_report.h (docs/decisions.md 61, 72, 75, 131 and
# 185). ch_writable_len needs no such name: the two TCP transports export
# it beside ch_write, and decision 61 refuses an image of those two
# objects for ch_read, ch_write and ch_close already.
# PUBLIC holds symbol names, because those are what the link keeps and
# what lib-check reads.
TRANSPORT_NAMED := ch_build ch_srv_check ch_pubkey_from_pem ch_chain_from_pem ch_p256_key_from_pem ch_rsa_key_from_pem \
                   ch_mldsa_key_from_pem \
                   ch_anchors_from_pem ch_crls_from_pem ch_ticket_obfuscated_age ch_alert_sent ch_alert_received $(PUBLIC_DNSSEC) $(PUBLIC_JWS) $(PUBLIC_SCRAM) \
                   $(PUBLIC_HASH) $(PUBLIC_X509_FIELDS) $(PUBLIC_XCHACHA20) $(PUBLIC_XWING) $(PUBLIC_AES256_GCM) $(PUBLIC_CERTIFICATE_REQUEST) ch_state ch_group ch_suite ch_psk_selected ch_pin_slot ch_epoch ch_epoch_seen \
                   ch_epoch_status ch_epoch_store_failed ch_alpn_selected ch_server_cert_type ch_peer_certificate \
                   ch_peer_scheme ch_client_auth ch_sni_len ch_read_closed ch_peer_limit
# A symbol name takes no hyphen, so the suffix is the TRANSPORT value
# with underscores, and the build record's symbol is named for its type,
# ch_build_info: ch_build_info_tcp_blocking, ch_srv_check_tcp_blocking.
TRANSPORT_SUFFIX := $(subst -,_,$(TRANSPORT))
transport_symbol = $(if $(filter ch_build,$(1)),ch_build_info,$(1))_$(TRANSPORT_SUFFIX)
PUBLIC := $(foreach s,$(PUBLIC_ROLE) $(PUBLIC_RAND) $(PUBLIC_CA) $(PUBLIC_PEM) $(PUBLIC_EXPORT) $(PUBLIC_BUILD) \
            $(PUBLIC_DNSSEC) $(PUBLIC_JWS) $(PUBLIC_SCRAM) $(PUBLIC_HASH) $(PUBLIC_X509_FIELDS) $(PUBLIC_XCHACHA20) $(PUBLIC_XWING) $(PUBLIC_AES256_GCM) $(PUBLIC_CERTIFICATE_REQUEST) $(PUBLIC_REPORT), \
            $(if $(filter $(s),$(TRANSPORT_NAMED)),$(call transport_symbol,$(s)),$(s)))

# The hooks the object imports, which the image defines (docs/porting.md):
# the names lib-check admits as undefined, as build.zig's plan lists them.
LIB_HOOKS = ch_assert_fail $(if $(filter extern,$(RAND)),ch_rand_bytes) \
            $(if $(filter -DCH_KEYLOG,$(LIB_DEF)),ch_keylog) \
            $(if $(filter src/aes_extern.c,$(LIB_SRCS)),ch_aes_block)
# The public headers of the object: each header that declares a name the
# object exports or imports, in the order of build.zig's declarations, so
# both builds name the same headers (lint-zig-build). DECLARES_<header>
# lists the names one header declares, under their declared names.
DECLARES_tls.h := ch_connect ch_read ch_write ch_write_parts ch_writable_len ch_close ch_fail ch_export
DECLARES_tcp_nonblocking.h := ch_tcp_init ch_tcp_in ch_tcp_out ch_tcp_state ch_tcp_tls \
                              ch_tcp_close ch_tcp_whole_len ch_tcp_record_len ch_read_in_place \
                              ch_seal_in_place ch_close_out ch_fail_out ch_close_in ch_seal_len_max
DECLARES_quic.h := ch_quic_init ch_quic_initial_keys ch_quic_crypto_in ch_quic_crypto_out \
                   ch_quic_switch_version ch_quic_negotiated_version ch_quic_seal \
                   ch_quic_seal_close ch_quic_open ch_quic_retry_ok ch_quic_key_update \
                   ch_quic_key_phase ch_quic_drop_previous_keys ch_quic_discard ch_quic_state \
                   ch_quic_tls ch_quic_levels_ready ch_quic_alert ch_quic_error_code ch_quic_close
DECLARES_srv.h := ch_srv_accept ch_srv_check
DECLARES_srv_tcp_nonblocking.h := ch_srv_tcp_init ch_srv_tcp_in
DECLARES_srv_quic.h := ch_srv_quic_init ch_srv_quic_crypto_in ch_srv_quic_retry_tag
DECLARES_quic_token.h := ch_srv_quic_token_mint ch_srv_quic_token_check
DECLARES_x509_ca.h := ch_pubkey_from_pem
DECLARES_pem_files.h := ch_chain_from_pem ch_p256_key_from_pem ch_rsa_key_from_pem ch_mldsa_key_from_pem \
                        ch_anchors_from_pem ch_crls_from_pem
DECLARES_ticket.h := ch_ticket_obfuscated_age
DECLARES_alert.h := ch_alert_sent ch_alert_received
DECLARES_session_report.h := ch_state ch_group ch_suite ch_psk_selected ch_pin_slot ch_epoch ch_epoch_seen \
                             ch_epoch_status ch_epoch_store_failed ch_alpn_selected ch_server_cert_type ch_peer_certificate \
                             ch_peer_scheme ch_client_auth ch_sni_len ch_read_closed ch_peer_limit
DECLARES_dnssec.h := ch_dnssec_hash_init ch_dnssec_digest_init ch_dnssec_hash_update ch_dnssec_hash_final \
                     ch_dnssec_verify
DECLARES_jws.h := ch_base64url_encode ch_base64url_decode ch_jws_verify ch_jws_sign
DECLARES_scram.h := ch_pbkdf2_hmac_sha256 ch_ct_compare ch_base64_encode ch_base64_decode ch_tls_server_end_point
DECLARES_hash.h := ch_sha256_init ch_sha256_update ch_sha256_final ch_sha256_hash \
                   ch_sha384_init ch_sha384_update ch_sha384_final ch_sha384_hash \
                   ch_sha512_init ch_sha512_update ch_sha512_final ch_sha512_hash \
                   ch_sha512_256_init ch_sha512_256_update ch_sha512_256_final \
                   ch_sha512_256_hash \
                   ch_sha3_256_hash ch_sha3_512_hash \
                   ch_shake128_init ch_shake256_init ch_shake_absorb ch_shake_squeeze ch_shake_wipe \
                   ch_shake128_hash ch_shake256_hash ch_hmac ch_hkdf_extract ch_hkdf_expand
DECLARES_x509_fields.h := ch_x509_fields_read ch_x509_sequence_open ch_x509_name_next ch_x509_attribute_next \
                          ch_x509_extension_next ch_x509_general_name_next ch_x509_integer_read \
                          ch_x509_character_next ch_x509_object_next ch_x509_basic_constraints_read \
                          ch_x509_key_usage_read ch_x509_public_key_read ch_x509_subject_key_identifier_read \
                          ch_x509_authority_key_identifier_read ch_x509_extension_value_check \
                          ch_x509_public_key_check ch_x509_rsa_public_key_read ch_x509_time_read \
                          ch_x509_object_arcs_read
DECLARES_xwing.h := ch_xwing_encapsulation_key ch_xwing_encapsulate ch_xwing_decapsulate
DECLARES_aes256_gcm.h := ch_aes256_gcm_seal ch_aes256_gcm_open
DECLARES_xchacha20.h := ch_xchacha20_poly1305_seal ch_xchacha20_poly1305_open \
                        ch_chacha20_poly1305_seal ch_chacha20_poly1305_open
DECLARES_certificate_request.h := ch_p256_key_generate ch_p256_key_to_pem ch_certificate_request_write ch_certificate_sign ch_ca_certificate_sign
DECLARES_drbg.h := ch_drbg_seed
DECLARES_rand.h := ch_rand_bytes
DECLARES_keylog.h := ch_keylog
DECLARES_aes_extern.h := ch_aes_block
DECLARES_ch_assert.h := ch_assert_fail
DECLARES_build.h := ch_build
LIB_HEADER_ORDER := include/chapulin/tls.h include/chapulin/tcp_nonblocking.h include/chapulin/quic.h include/chapulin/srv.h include/chapulin/srv_tcp_nonblocking.h include/chapulin/srv_quic.h \
                    include/chapulin/quic_token.h include/chapulin/x509_ca.h include/chapulin/pem_files.h include/chapulin/ticket.h include/chapulin/alert.h include/chapulin/session_report.h include/chapulin/dnssec.h include/chapulin/jws.h include/chapulin/scram.h include/chapulin/hash.h include/chapulin/x509_fields.h include/chapulin/xchacha20.h include/chapulin/xwing.h include/chapulin/aes256_gcm.h include/chapulin/certificate_request.h include/chapulin/drbg.h include/chapulin/rand.h include/chapulin/keylog.h \
                    include/chapulin/aes_extern.h include/chapulin/ch_assert.h include/chapulin/build.h
# The API headers: the ones above and the headers they include. Together
# they compile with no -Isrc under the object's header, which defines the
# layout the storage types need (LIB_HEADER below), and lib-check compiles
# a consumer against a copy of this set alone (docs/decisions.md 185).
API_HEADERS := $(LIB_HEADER_ORDER) include/chapulin/alpn_cfg.h include/chapulin/cfg.h include/chapulin/cpu_cfg.h include/chapulin/profile_cfg.h include/chapulin/srv_cfg.h include/chapulin/srv_cfg_types.h include/chapulin/result.h \
               include/chapulin/session_storage.h include/chapulin/public_sizes.h include/chapulin/rsa_key.h include/chapulin/webpki_cfg.h include/chapulin/quic_cfg.h
LIB_DECLARED = $(PUBLIC_ROLE) $(PUBLIC_RAND) $(PUBLIC_CA) $(PUBLIC_PEM) $(PUBLIC_EXPORT) \
               $(PUBLIC_BUILD) $(PUBLIC_DNSSEC) $(PUBLIC_JWS) $(PUBLIC_SCRAM) $(PUBLIC_HASH) $(PUBLIC_X509_FIELDS) $(PUBLIC_XCHACHA20) $(PUBLIC_XWING) $(PUBLIC_AES256_GCM) $(PUBLIC_CERTIFICATE_REQUEST) $(PUBLIC_REPORT) \
               $(LIB_HOOKS)
LIB_HEADERS = $(foreach h,$(LIB_HEADER_ORDER),$(if $(filter $(DECLARES_$(notdir $(h))),$(LIB_DECLARED)),$(h)))

# LIB_VARIANT names the build variables that pick the sources and the
# defines, and the compiler is not one of them. So `make CC=<cross> lib`
# writes its objects into the directory the host build uses; a later host
# build finds them newer than their sources, reuses them, and ld -r fails
# with "unknown file type" on an object of the wrong architecture. The
# stamp holds the compile command, so a different one rebuilds the objects
# instead of leaving two architectures in one directory.
#
# It sits under the variant because check builds several variants, and a
# single shared stamp would differ at every switch and rebuild all of
# them each time.
CC_STAMP := bin/obj/$(LIB_VARIANT)/cc-stamp
# The stamp's line: the compile command of every source, and after it the
# flag sha512_avx2.c alone compiles with (unit_cflags above), so a build
# that changes either compiles the objects again.
CC_STAMP_LINE = $(CC) $(LIB_CFLAGS) $(LIB_DEF) $(call unit_cflags,src/sha512_avx2.c)
$(CC_STAMP): FORCE
	@mkdir -p bin/obj/$(LIB_VARIANT)
	@[ "$$(cat $@ 2>/dev/null)" = "$(CC_STAMP_LINE)" ] \
	  || echo "$(CC_STAMP_LINE)" > $@

# unit_cflags is empty for every source but sha512_avx2.c, which gets
# -fno-schedule-insns2 where gcc compiles for x86-64 (SHA512_AVX2_UNIT
# above says why). LIB_UNIT_CC is the compile line of one source without
# its output, which make lint-schedule-order runs with -S for
# sha512_avx2.c.
LIB_UNIT_CC = $(CC) $(LIB_CFLAGS) $(LIB_DEF) $(call unit_cflags,$(1)) -Isrc -Iinclude/chapulin -Iinclude -I.
bin/obj/$(LIB_VARIANT)/%.o: %.c $(HDRS) $(CC_STAMP)
	@mkdir -p $(@D)
	$(call LIB_UNIT_CC,$<) -c $< -o $@

# The stamp holds PUBLIC, because the link decides from that list which
# symbols stay global, and an edit to the list changes no source: without
# it, an object linked before a name left PUBLIC would still export it.
# It sits under the variant, beside the object it guards, for the reason
# CC_STAMP does, and because check links several variants at once: one
# stamp for every variant was rewritten by each of them in turn.
#
# A rewritten stamp reads as newer than the object only a second after
# the object was linked, because make 3.81 compares mtimes to the
# second. test/violations.py edits PUBLIC, links, restores it and links
# again in well under a second, and the second link was skipped: the
# object kept the edited export list under a stamp that held the
# restored one, and every later lib-check failed on a correct tree. So a
# stamp whose line differs from this build's forces the link through
# FORCE, whatever the clocks say.
PIN_STAMP := bin/obj/$(LIB_VARIANT)/pin-stamp
PIN_STAMP_LINE := $(LIB_VARIANT) $(strip $(PUBLIC))
PIN_STAMP_FORCE :=
ifneq ($(shell cat $(PIN_STAMP) 2>/dev/null),$(PIN_STAMP_LINE))
PIN_STAMP_FORCE := FORCE
endif
$(PIN_STAMP): FORCE
	@mkdir -p bin/obj/$(LIB_VARIANT)
	@[ "$$(cat $@ 2>/dev/null)" = "$(PIN_STAMP_LINE)" ] || echo "$(PIN_STAMP_LINE)" > $@
.PHONY: FORCE
FORCE:

# The linked object lives under the variant that built it, like the objects
# it is made of. It used to sit at the fixed bin/chapulin.o, and that path
# cannot be kept honest by timestamps: which bytes are correct depends on
# PIN, TRUST, KEX and RAND, not on any file being newer. check links drbg
# and extern back to back, both landed in the same second, make 3.81
# compares mtimes to the second, and the extern pass relinked nothing --
# so the object kept drbg's ch_drbg_seed export and lib-check failed on a
# tree that was correct.
LIB_OBJ := bin/obj/$(LIB_VARIANT)/chapulin.o

# The consumer lib-check links against the object to read its build
# record, and the defines of two more consumers, each of which disagrees
# with the object on one axis.
#
# The first moves the pinned algorithm's define, BUILD_PIN_MOVED: it adds
# CH_PIN_ECDSA where the object has none and drops it where the object has
# it. profile_cfg.h refuses CH_PIN_ECDSA beside CH_PIN_MLDSA, so an
# ML-DSA-87 object's consumer drops CH_PIN_MLDSA instead, which leaves a
# PROFILE=cnsa2 build of the PSK alone. No header refuses either move,
# and neither changes a hook or a symbol name, so that consumer links and
# reads a record whose axes differ from its headers' in one bit.
#
# The second moves the transport: a TRANSPORT=tcp-blocking object meets a
# tcp-nonblocking consumer, and a tcp-nonblocking or QUIC object meets a
# tcp-blocking one. Its
# headers name another transport's record, which this object does not
# define, so that consumer must fail to link (docs/decisions.md 61).
# BUILD_OTHER_RECORD is the name its link reports missing.
BUILD_TEST := bin/obj/$(LIB_VARIANT)/build_test
ifneq ($(filter -DCH_PIN_MLDSA,$(LIB_DEF)),)
BUILD_PIN_MOVED := CH_PIN_MLDSA
BUILD_PIN_MOVED_DEF := $(filter-out -DCH_PIN_MLDSA,$(LIB_DEF))
else ifneq ($(filter -DCH_PIN_ECDSA,$(LIB_DEF)),)
BUILD_PIN_MOVED := CH_PIN_ECDSA
BUILD_PIN_MOVED_DEF := $(filter-out -DCH_PIN_ECDSA,$(LIB_DEF))
else
BUILD_PIN_MOVED := CH_PIN_ECDSA
BUILD_PIN_MOVED_DEF := $(LIB_DEF) -DCH_PIN_ECDSA
endif
ifeq ($(TRANSPORT),tcp-blocking)
BUILD_TRANSPORT_MOVED_DEF := $(LIB_DEF) -DCH_TRANSPORT_TCP_NONBLOCKING
BUILD_OTHER_RECORD := ch_build_info_tcp_nonblocking
else
BUILD_TRANSPORT_MOVED_DEF := $(filter-out -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRANSPORT_TCP_NONBLOCKING,$(LIB_DEF))
BUILD_OTHER_RECORD := ch_build_info_tcp_blocking
endif
BUILD_HEADER_MOVED_DEF := $(if $(filter -DCH_TRANSPORT_TCP_NONBLOCKING,$(LIB_DEF)), \
                            -DCH_TRANSPORT_QUIC_NONBLOCKING,-DCH_TRANSPORT_TCP_NONBLOCKING)

# nmedit reads its list from a file, which sits beside the object it
# edits, so two variants linked at once never read each other's list:
# test/zig-build-check.sh builds its objects at once.
$(LIB_OBJ): $(LIB_OBJS) $(PIN_STAMP) $(PIN_STAMP_FORCE)
	ld -r -o $@ $(LIB_OBJS)
ifeq ($(shell uname),Darwin)
	printf '_%s\n' $(PUBLIC) > $(@D)/exports.txt
	nmedit -s $(@D)/exports.txt $@
else
	objcopy $(foreach s,$(PUBLIC),-G $(s)) $@
endif

# The header a consumer includes before any other chapulin header, or
# passes to its compiler with -include (docs/building.md, "The object's
# header"). It defines what LIB_DEF defines, as -D defines it, so a
# consumer that also passes those flags meets no conflict. Then it
# includes the object's public headers. A consumer that includes it
# compiles under the object's own defines, so the two agree on every
# layout and bound, and needs no define of its own. LIB_HEADER_AXES are
# the defines that change a layout or a declaration: build.h's axes,
# CH_ROLE_BOTH and the two RAND patterns that take no bit there. For each
# axis the object lacks, the header stops a consumer whose own flags
# define it. Then it defines the layout tools/layout_probe.c measures under
# the object's compiler, flags and defines: the size and alignment of each
# session's storage and CH_TX_STAGE. So the public headers name no internal
# header for them, and a consumer compiles with no -Isrc (docs/decisions.md
# 185). The probe is compiled to assembly alone, so a cross compiler
# measures its own target. The recipe rewrites the file only when its text
# changes, so an unchanged header keeps its time.
LIB_HEADER := bin/obj/$(LIB_VARIANT)/chapulin.h
LIB_LAYOUT := bin/obj/$(LIB_VARIANT)/layout.s
LIB_HEADER_AXES := CH_TRUST_CA CH_TRUST_WEBPKI CH_PIN_ECDSA CH_PIN_MLDSA CH_KEX_PQ CH_TRANSPORT_QUIC_NONBLOCKING \
                   CH_TRANSPORT_TCP_NONBLOCKING CH_SUITE_AES_GCM CH_ROLE_SERVER CH_ROLE_BOTH \
                   CH_EXPORTER CH_KEYLOG CH_RAND_EXTERN CH_RAND_DRBG CH_RAND_SESSION CH_CPU_RUNTIME \
                   CH_PROFILE_CNSA2 CH_MLKEM_1024 CH_DNSSEC CH_JWS CH_SCRAM CH_HASH CH_X509_FIELDS CH_XCHACHA20 CH_XWING CH_AES256_GCM CH_CERTIFICATE_REQUEST
$(LIB_HEADER): FORCE
	@mkdir -p $(@D)
	@$(CC) $(LIB_CFLAGS) $(LIB_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -S tools/layout_probe.c -o $(LIB_LAYOUT)
	@{ printf '%s\n' '// Written by make: the defines of the chapulin object beside this file, and' \
	    '// the public headers of that object. Include it before any other chapulin' \
	    '// header, or pass it to the compiler with -include (docs/building.md).' \
	    '#ifndef CHAPULIN_H' '#define CHAPULIN_H'; \
	  for a in $(filter-out $(patsubst -D%,%,$(LIB_DEF)),$(LIB_HEADER_AXES)); do \
	    printf '#ifdef %s\n#error "the chapulin object was built without %s: drop the define"\n#endif\n' "$$a" "$$a"; \
	  done; \
	  for d in $(patsubst -D%,%,$(LIB_DEF)); do \
	    case "$$d" in *=*) printf '#define %s %s\n' "$${d%%=*}" "$${d#*=}";; \
	    *) printf '#define %s 1\n' "$$d";; esac; \
	  done; \
	  sed -n 's/.*->\([A-Z_0-9]*\) [#$$]*\([0-9][0-9]*\).*/#define \1 \2/p' $(LIB_LAYOUT); \
	  for h in $(notdir $(LIB_HEADERS)); do printf '#include "chapulin/%s"\n' "$$h"; done; \
	  printf '%s\n' '#endif'; } > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv -f $@.tmp $@; fi

.PHONY: lib lib-check cxx-check lib-pair-object print-lib-headers
lib: $(LIB_OBJ) $(LIB_HEADER)
	@cp $(LIB_OBJ) bin/chapulin.o
	@cp $(LIB_HEADER) bin/chapulin.h

# test/zig-build-check.sh compares these names with the lib-headers.txt
# build.zig installs: both builds name the same headers, in one order.
print-lib-headers:
	@echo $(LIB_HEADERS)

# test/lib-pair-check.sh links two packaged objects into one image, so it
# needs each object at a path of its own rather than lib's copy at
# bin/chapulin.o. This builds the object where lib-check builds it and
# prints three lines: its path, the defines a consumer compiles against
# it under, and the flags.
lib-pair-object: $(LIB_OBJ)
	@echo $(LIB_OBJ)
	@echo $(LIB_DEF)
	@echo $(LIB_CFLAGS)

# The optional C++ wrapper (chapulin.hpp) compiles under -fno-exceptions
# -fno-rtti and links against the packaged library object, the way a
# firmware C++ consumer would use it.
CXXFLAGS ?= -std=c++17 -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic -Werror
cxx-check: $(LIB_OBJ) chapulin.hpp test/hpp_test.cpp bin/srv_flight_test
	@command -v $(CXX) >/dev/null || { \
	  [ -n "$$CI" ] && { echo "$(CXX): missing on CI; the gate must not skip"; exit 1; }; \
	  echo "SKIP cxx-check: no C++ compiler"; exit 0; }
	$(CXX) $(CXXFLAGS) $(LIB_DEF) -D_DEFAULT_SOURCE -Isrc -Iinclude/chapulin -Iinclude -I. -c test/hpp_test.cpp -o bin/obj/$(LIB_VARIANT)/hpp_test.o
	$(CXX) -o bin/obj/$(LIB_VARIANT)/hpp_test bin/obj/$(LIB_VARIANT)/hpp_test.o $(LIB_OBJ)
	./bin/obj/$(LIB_VARIANT)/hpp_test

# The OpenSSL API (docs/openssl.md, docs/decisions.md 256): libssl's calls
# on chapulin's, for a program written against OpenSSL 3 or 4. It sits
# on one configuration of the packaged object, OPENSSL_API_AXES below,
# and these targets run in a recursive make with those axes, as cxx-check
# runs with its own. OPENSSL_API picks the line of the API, 3 or 4: the
# headers declare that line's calls and the library holds them.
#
# The library is one relocatable object in an archive: the layer's
# objects and the chapulin object, linked with ld -r, with every symbol
# local but the names OpenSSL's API has. So a program links libssl.a
# alone, sees no ch_ call, and the object imports no hook from it: the
# layer defines ch_assert_fail and names each session's random source.
# libcrypto.a beside it holds the same object, for a build that names
# both libraries, as -lssl -lcrypto does (docs/decisions.md 256). A link
# takes the object from the first archive that defines a call it needs,
# and the second archive then defines nothing the link lacks.
#
# A shared library links the archive too, as PostgreSQL's libpq.so does,
# so every source of the archive compiles with -fPIC. The chapulin sources
# compile into OPENSSL_API_PIC_DIR, and link into OPENSSL_API_PIC_OBJ as
# LIB_OBJ's link does, with the same names global. The packaged object
# keeps the flags the rest of the tree reads. -fPIC changes how the code
# addresses its data and not what it computes, on the two architectures
# the layer runs on (docs/decisions.md 69 and 256).
OPENSSL_API ?= 3
OPENSSL_API_AXES := RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm \
                    EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on
OPENSSL_API_SRCS := openssl/alpn_list.c openssl/bio.c openssl/bio_accept.c openssl/bio_address.c \
                    openssl/bio_file.c openssl/bio_memory.c openssl/bio_method.c openssl/bio_pair.c \
                    openssl/bio_print.c openssl/bio_rest.c openssl/bio_socket.c \
                    openssl/cipher_suites.c openssl/cpu_statement.c openssl/crypto_compare.c \
                    openssl/dh_params.c openssl/error_queue.c openssl/group_list.c openssl/error_text.c openssl/evp_digest.c \
                    openssl/evp_encode.c \
                    openssl/bignum.c openssl/evp_pkey.c openssl/evp_pkey_info.c \
                    openssl/evp_pkey_numbers.c openssl/evp_pkey_type.c openssl/ex_data.c \
                    openssl/hmac.c openssl/host_system.c openssl/issuer_rules.c openssl/key_security.c \
                    openssl/library.c openssl/memory.c \
                    openssl/object_text.c openssl/objects.c openssl/pem_text.c openssl/pem_write.c \
                    openssl/pem_x509.c \
                    openssl/pem_x509_info.c openssl/pkcs12.c openssl/stack.c openssl/x509_crl.c \
                    openssl/x509_d2i.c \
                    openssl/x509_algorithm.c openssl/x509_alt_names.c openssl/x509_extensions.c \
                    openssl/x509_extension_text.c openssl/x509_name.c \
                    openssl/x509_issued.c openssl/x509_key_pair.c openssl/x509_public_key.c \
                    openssl/x509_serial.c \
                    openssl/x509_signature.c openssl/x509_text.c openssl/x509_time.c \
                    openssl/own_identity.c openssl/ssl_alpn.c openssl/ssl_client_ca.c openssl/ssl_config.c openssl/ssl_ctx.c \
                    openssl/ssl_early_data.c openssl/ssl_failure.c openssl/ssl_handshake.c \
                    openssl/ssl_identity.c openssl/ssl_info.c openssl/ssl_object.c \
                    openssl/ssl_peer.c openssl/x509_store.c openssl/x509_store_objects.c \
                    openssl/x509_verify_param.c \
                    openssl/self_signed.c openssl/ssl_read.c openssl/ssl_report.c openssl/ssl_session.c \
                    openssl/ssl_session_bytes.c \
                    openssl/ssl_settings.c openssl/ssl_shutdown.c openssl/ssl_transport.c \
                    openssl/ssl_verify.c openssl/ssl_write.c openssl/trust_roots.c openssl/x509_object.c
OPENSSL_API_HDRS := $(wildcard openssl/*.h openssl/include/openssl/*.h)
OPENSSL_API_TEST_C := test/openssl_api_test.c
# The programs of the tests that test/openssl-api.sh builds against the
# layer and runs against OpenSSL's s_client and s_server: the lints read
# them with the tests, and no make rule links them.
OPENSSL_API_PROGRAM_C := test/openssl_api_client_auth_server.c \
                         test/openssl_api_client_certificate_client.c
# A file openssl-api-check compiles five ways, for the marks of OpenSSL's
# deprecated declarations. clang-format and cppcheck read it with the
# programs above. clang-tidy does not, because at the line's own level the
# compiler warns of the call the file makes, as the check requires.
OPENSSL_API_DEPRECATED_C := test/openssl_api_deprecated.c
# A file openssl-api-check compiles five ways, for the texts that the error
# queue's macros refuse (INV-96). It includes openssl/error_queue.h, so it
# compiles with the flags of a source of the layer.
OPENSSL_API_CONSTANT_C := test/openssl_api_error_constant.c
OPENSSL_API_TESTH := test/openssl_api_test.h test/openssl_api_alpn_tests.h \
                     test/openssl_api_alt_names_tests.h \
                     test/openssl_api_basics_tests.h test/openssl_api_client_auth_tests.h \
                     test/openssl_api_client_certificate_tests.h \
                     test/openssl_api_connect_tests.h test/openssl_api_crl_tests.h \
                     test/openssl_api_dh_tests.h test/openssl_api_issued_tests.h \
                     test/openssl_api_key_tests.h test/openssl_api_key_chain_tests.h \
                     test/openssl_api_cert_and_key_tests.h \
                     test/openssl_api_key_type_tests.h test/openssl_api_time_tests.h \
                     test/openssl_api_key_info_tests.h test/openssl_api_key_numbers_tests.h \
                     test/openssl_api_memory_tests.h \
                     test/openssl_api_peer_signature_tests.h test/openssl_api_ca_list_tests.h \
                     test/openssl_api_stack_tests.h \
                     test/openssl_api_pem_tests.h \
                     test/openssl_api_digest_tests.h test/openssl_api_fetch_tests.h \
                     test/openssl_api_error_text_tests.h test/openssl_api_ex_data_tests.h \
                     test/openssl_api_extension_tests.h \
                     test/openssl_api_groups_tests.h test/openssl_api_info_tests.h \
                     test/openssl_api_session_tests.h test/openssl_api_session_support.h \
                     test/openssl_api_session_import_tests.h \
                     test/openssl_api_names_tests.h test/openssl_api_peer_tests.h \
                     test/openssl_api_program_tests.h \
                     test/openssl_api_refusal_tests.h test/openssl_api_serial_tests.h \
                     test/openssl_api_settings_tests.h test/openssl_api_store_tests.h \
                     test/openssl_api_store_objects_tests.h \
                     test/openssl_api_text_tests.h test/openssl_api_text_forms_tests.h \
                     test/openssl_api_object_text_tests.h test/openssl_api_verify_tests.h \
                     test/openssl_api_parts_tests.h test/openssl_api_parts_text_tests.h
OPENSSL_API_DIR := bin/obj/$(LIB_VARIANT)/openssl-api-$(OPENSSL_API)
OPENSSL_API_OBJS := $(OPENSSL_API_SRCS:openssl/%.c=$(OPENSSL_API_DIR)/%.o)
OPENSSL_API_LIB := $(OPENSSL_API_DIR)/libssl.a
# A program's flags: the API line and the layer's headers. The layer's
# own sources also read the object's header, which make writes beside
# the object, and chapulin's public headers.
OPENSSL_API_PROGRAM_CFLAGS = $(LIB_CFLAGS) -DCH_OPENSSL_API=$(OPENSSL_API) -Iopenssl/include
OPENSSL_API_CFLAGS = $(OPENSSL_API_PROGRAM_CFLAGS) -fPIC -Ibin/obj/$(LIB_VARIANT) -Iinclude -Iopenssl
OPENSSL_API_PIC_DIR := bin/obj/$(LIB_VARIANT)/pic
OPENSSL_API_PIC_OBJS := $(LIB_SRCS:%.c=$(OPENSSL_API_PIC_DIR)/%.o)
OPENSSL_API_PIC_OBJ := $(OPENSSL_API_PIC_DIR)/chapulin.o
# The calls a program may link, one name a line: the list of the API
# line. A new call is a line in the list, and openssl-api-check fails
# when the object and the list differ.
OPENSSL_API_CALLS := openssl/calls_api$(OPENSSL_API).txt

# The stamp holds the layer's compile line, as CC_STAMP holds the
# object's, so a change of a flag compiles the layer's sources again.
OPENSSL_API_STAMP := $(OPENSSL_API_DIR)/cc.stamp
$(OPENSSL_API_STAMP): FORCE
	@mkdir -p $(@D)
	@[ "$$(cat $@ 2>/dev/null)" = "$(CC) $(OPENSSL_API_CFLAGS)" ] \
	  || echo "$(CC) $(OPENSSL_API_CFLAGS)" > $@

# The object's header includes the API headers, and make writes it again
# only when its own text changes. So each source of the layer lists the API
# headers too: a struct that grows a field compiles the layer again.
$(OPENSSL_API_DIR)/%.o: openssl/%.c $(OPENSSL_API_HDRS) $(API_HEADERS) $(LIB_HEADER) $(OPENSSL_API_STAMP)
	@mkdir -p $(@D)
	$(CC) $(OPENSSL_API_CFLAGS) -c $< -o $@

$(OPENSSL_API_PIC_DIR)/%.o: %.c $(HDRS) $(CC_STAMP)
	@mkdir -p $(@D)
	$(call LIB_UNIT_CC,$<) -fPIC -c $< -o $@

$(OPENSSL_API_PIC_OBJ): $(OPENSSL_API_PIC_OBJS) $(PIN_STAMP) $(PIN_STAMP_FORCE)
	ld -r -o $@ $(OPENSSL_API_PIC_OBJS)
ifeq ($(shell uname),Darwin)
	printf '_%s\n' $(PUBLIC) > $(@D)/exports.txt
	nmedit -s $(@D)/exports.txt $@
else
	objcopy $(foreach s,$(PUBLIC),-G $(s)) $@
endif

# ar replaces the one member of an archive that exists, so each build
# leaves an archive that holds this build's object alone.
$(OPENSSL_API_LIB): $(OPENSSL_API_OBJS) $(OPENSSL_API_PIC_OBJ) $(OPENSSL_API_CALLS)
	ld -r -o $(@D)/libssl.o $(OPENSSL_API_OBJS) $(OPENSSL_API_PIC_OBJ)
ifeq ($(shell uname),Darwin)
	sed 's/^/_/' $(OPENSSL_API_CALLS) > $(@D)/exports.txt
	nmedit -s $(@D)/exports.txt $(@D)/libssl.o
else
	objcopy --keep-global-symbols=$(OPENSSL_API_CALLS) $(@D)/libssl.o
endif
	ar rcs $@ $(@D)/libssl.o
	ar rcs $(@D)/libcrypto.a $(@D)/libssl.o

.PHONY: openssl-api openssl-api-check openssl-api-header print-openssl-api-srcs print-openssl-api-axes
openssl-api: $(OPENSSL_API_LIB)
	@echo $(OPENSSL_API_LIB)

# The object's header alone, for the linters, which read the layer's
# sources and build nothing: it prints the directory that holds it.
openssl-api-header: $(LIB_HEADER)
	@echo $(dir $(LIB_HEADER))

# test/zig-build-check.sh compares these names with the list that
# openssl/library.zig compiles, and builds under these axes
# (docs/decisions.md 365).
print-openssl-api-srcs:
	@echo $(notdir $(OPENSSL_API_SRCS))
print-openssl-api-axes:
	@echo $(OPENSSL_API_AXES)

# Builds the library and runs the layer's tests as a program would link
# them: against libssl.a and the layer's headers alone. Then it holds the
# object to its three rules. The names a program can link are the list's,
# no more and no fewer. Each listed name is one that a header of the
# layer declares, so the list cannot export a ch_ call or a function the
# layer keeps to itself. And the object imports no chapulin hook. sort
# orders both sides of each comparison, so no locale changes a verdict.
# It compares the member of libcrypto.a with the member of libssl.a, not
# with libssl.o: macOS's ar pads a member to a multiple of 8 bytes.
# Last, it links the two archives as a configure script's probes link
# them, and on Linux it links libssl.a whole into a shared library, which
# position-independent code alone allows. macOS compiles every object
# position independent.
openssl-api-check: $(OPENSSL_API_LIB) $(OPENSSL_API_TEST_C) $(OPENSSL_API_TESTH) $(OPENSSL_API_DEPRECATED_C) $(OPENSSL_API_CONSTANT_C)
	$(CC) $(OPENSSL_API_PROGRAM_CFLAGS) -o $(OPENSSL_API_DIR)/openssl_api_test $(OPENSSL_API_TEST_C) $(OPENSSL_API_LIB)
	$(OPENSSL_API_DIR)/openssl_api_test test/openssl_api_fixtures
	@for flags in -DOPENSSL_API_COMPAT=0x10101000L "-DOPENSSL_API_COMPAT=0x10101000L -DOPENSSL_NO_DEPRECATED"; do \
	  $(CC) $(OPENSSL_API_PROGRAM_CFLAGS) -Werror $$flags -fsyntax-only $(OPENSSL_API_DEPRECATED_C) || { \
	    echo "openssl-api-check: $(OPENSSL_API_DEPRECATED_C) does not compile with $$flags"; exit 1; }; done
	@for flags in -DOPENSSL_API_COMPAT=$(OPENSSL_API)0000 -DOPENSSL_NO_DEPRECATED \
	  -DOPENSSL_API_COMPAT=0x50000000L; do \
	  if $(CC) $(OPENSSL_API_PROGRAM_CFLAGS) -Werror $$flags -fsyntax-only $(OPENSSL_API_DEPRECATED_C) 2> /dev/null; then \
	    echo "openssl-api-check: $(OPENSSL_API_DEPRECATED_C) compiles with $$flags, as OpenSSL's headers refuse it"; exit 1; fi; done
	@$(CC) $(OPENSSL_API_CFLAGS) -Werror -fsyntax-only $(OPENSSL_API_CONSTANT_C) || { \
	  echo "openssl-api-check: $(OPENSSL_API_CONSTANT_C) does not compile"; exit 1; }
	@for refused in "1 no string literal" "2 no string literal" "3 no string literal" "4 passes ERRQ_DETAIL_CAP"; do \
	  number=$${refused%% *}; \
	  if $(CC) $(OPENSSL_API_CFLAGS) -Werror -DREFUSED_TEXT=$$number -fsyntax-only $(OPENSSL_API_CONSTANT_C) \
	    2> $(OPENSSL_API_DIR)/refused_text.txt; then \
	    echo "openssl-api-check: openssl/error_queue.h takes text $$number of $(OPENSSL_API_CONSTANT_C), which it must refuse"; exit 1; fi; \
	  grep -q "error: static assertion failed.*$${refused#* }" $(OPENSSL_API_DIR)/refused_text.txt || { \
	    cat $(OPENSSL_API_DIR)/refused_text.txt; \
	    echo "openssl-api-check: $(OPENSSL_API_CONSTANT_C) with REFUSED_TEXT=$$number fails for another reason"; exit 1; }; done
	@nm -g $(OPENSSL_API_DIR)/libssl.o | awk '$$2 ~ /^[TDSBR]$$/ {print $$3}' | sed 's/^_//' | sort -u \
	  > $(OPENSSL_API_DIR)/linkable.txt
	@sort -u $(OPENSSL_API_CALLS) > $(OPENSSL_API_DIR)/listed.txt
	@cmp -s $(OPENSSL_API_DIR)/linkable.txt $(OPENSSL_API_DIR)/listed.txt || { \
	  echo "openssl-api-check: the object's calls are not those of $(OPENSSL_API_CALLS):"; \
	  comm -3 $(OPENSSL_API_DIR)/linkable.txt $(OPENSSL_API_DIR)/listed.txt; exit 1; }
	@grep -ohwF -f $(OPENSSL_API_CALLS) openssl/include/openssl/*.h | sort -u > $(OPENSSL_API_DIR)/declared.txt
	@cmp -s $(OPENSSL_API_DIR)/declared.txt $(OPENSSL_API_DIR)/listed.txt || { \
	  echo "openssl-api-check: $(OPENSSL_API_CALLS) lists a name that no header of the layer declares:"; \
	  comm -13 $(OPENSSL_API_DIR)/declared.txt $(OPENSSL_API_DIR)/listed.txt; exit 1; }
	@if nm -u $(OPENSSL_API_DIR)/libssl.o | awk '{print $$NF}' | sed 's/^_//' | grep -E '^ch_'; then \
	  echo "openssl-api-check: the object imports a chapulin hook from its program"; exit 1; fi
	@ar p $(OPENSSL_API_DIR)/libssl.a libssl.o > $(OPENSSL_API_DIR)/libssl_member.o
	@ar p $(OPENSSL_API_DIR)/libcrypto.a libssl.o | cmp -s - $(OPENSSL_API_DIR)/libssl_member.o || { \
	  echo "openssl-api-check: libcrypto.a does not hold the object libssl.a holds"; exit 1; }
	@for probe in "CRYPTO_new_ex_data -lcrypto" "SSL_new -lssl -lcrypto" "SSL_new -lcrypto -lssl"; do \
	  set -- $$probe; printf 'char %s(void);\nint main(void) { return %s(); }\n' $$1 $$1 \
	    > $(OPENSSL_API_DIR)/link_probe.c; shift; \
	  $(CC) -o $(OPENSSL_API_DIR)/link_probe $(OPENSSL_API_DIR)/link_probe.c -L$(OPENSSL_API_DIR) $$@ || { \
	    echo "openssl-api-check: a configure probe of $$probe does not link"; exit 1; }; done
ifneq ($(shell uname),Darwin)
	@$(CC) -shared -o $(OPENSSL_API_DIR)/link_probe.so \
	  -Wl,--whole-archive $(OPENSSL_API_LIB) -Wl,--no-whole-archive || { \
	  echo "openssl-api-check: a shared library cannot link libssl.a"; exit 1; }
endif
	@echo "openssl-api-check: API $(OPENSSL_API), $$(wc -l < $(OPENSSL_API_CALLS) | tr -d ' ') calls exported"

# nm names a defined symbol by the section it sits in, and the letters
# differ by platform: T for code, D and B for data, S for any other
# section on Mach-O, where the build record's const data sits in __TEXT,__const,
# and R for read-only data on ELF, where it sits in .rodata.
#
# check runs lib-check for several variants at once, so every file it
# writes sits under the variant, and the copy to bin/chapulin.o lands by
# rename: that path holds whole the object of whichever variant finished
# last.
LIB_CHECK_DIR := bin/obj/$(LIB_VARIANT)
lib-check: $(LIB_OBJ) $(LIB_HEADER)
	@cp $(LIB_OBJ) bin/chapulin.o.$$$$ && mv -f bin/chapulin.o.$$$$ bin/chapulin.o
	@cp $(LIB_HEADER) bin/chapulin.h.$$$$ && mv -f bin/chapulin.h.$$$$ bin/chapulin.h
	@nm -g $(LIB_OBJ) | awk '$$2 ~ /^[TDSBR]$$/ {print $$3}' | sed 's/^_//' | sort > $(LIB_CHECK_DIR)/exported.txt
	@printf '%s\n' $(PUBLIC) | sort > $(LIB_CHECK_DIR)/expected.txt
	@diff -u $(LIB_CHECK_DIR)/expected.txt $(LIB_CHECK_DIR)/exported.txt || { \
	  echo "lib-check: exported symbols differ from the public API"; exit 1; }
	@echo "lib-check: $$(wc -l < $(LIB_CHECK_DIR)/exported.txt | tr -d ' ') exported symbols, all public API"
	@case " $(LIB_CFLAGS) " in *" -fno-strict-aliasing "*) ;; *) \
	  echo "lib-check: the object compiles without -fno-strict-aliasing, and its calls read a caller's storage as another type (docs/decisions.md 185)"; exit 1 ;; esac
# https://github.com/c4milo/chapulin/issues/41 calls the undefined import
# chapulin's strongest randomness property: an image that never wired a
# generator does not link. RAND=drbg trades it away deliberately, and
# RAND=session moves the source into each session's ch_cfg, so assert
# whichever one this build promised rather than leaving the difference to a
# reader of the Makefile.
ifeq ($(RAND),drbg)
	@if nm -u $(LIB_OBJ) | awk '{print $$NF}' | sed 's/^_//' | grep -qx ch_rand_bytes; then \
	  echo "lib-check: RAND=drbg packages the generator, so ch_rand_bytes must be defined here, not imported"; exit 1; fi
	@echo "lib-check: ch_rand_bytes is defined and exported by the object; the image seeds it with ch_drbg_seed at boot"
# docs/entropy.md's boot-seed recipe, compiled the way an image compiles
# it and linked against this object. The page once told an integrator to
# call sha256_of, which the object keeps local, and nothing compiled the
# page's code, so the link error went unnoticed
# (https://github.com/c4milo/chapulin/issues/164). The program starts a
# TCP-blocking client and defines no hook but ch_assert_fail, so it runs
# on the objects that carry that client and import no other hook.
ifeq ($(TRANSPORT)-$(ROLE)-$(KEYLOG),tcp-blocking-client-off)
	@$(CC) $(LIB_CFLAGS) $(LIB_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/obj/$(LIB_VARIANT)/entropy_recipe test/entropy_recipe.c $(LIB_OBJ)
	@bin/obj/$(LIB_VARIANT)/entropy_recipe || { \
	  echo "lib-check: docs/entropy.md's boot-seed recipe links against this object but does not run"; exit 1; }
	@echo "lib-check: docs/entropy.md's boot-seed recipe links against this object, and the handshake it starts draws from the seeded generator"
endif
else ifeq ($(RAND),session)
# The RAND=extern check's counterpart. Every draw calls the session's
# cfg.rand_bytes (rand.h), so the object names neither generator symbol,
# defined, local or imported, and a program that links only RAND=session
# objects defines no entropy hook. build_test.c below is such a program:
# under CH_RAND_SESSION it defines no ch_rand_bytes, so its link fails
# when the object imports one (docs/decisions.md 77).
	@if nm $(LIB_OBJ) | awk '{print $$NF}' | sed 's/^_//' | grep -qxE 'ch_rand_bytes|ch_drbg_seed'; then \
	  echo "lib-check: RAND=session must neither define nor import ch_rand_bytes or ch_drbg_seed, so a program that links only such objects defines no entropy hook"; exit 1; fi
	@echo "lib-check: the object names no ch_rand_bytes and no ch_drbg_seed; every draw calls the session's own source"
else
	@if ! nm -u $(LIB_OBJ) | awk '{print $$NF}' | sed 's/^_//' | grep -qx ch_rand_bytes; then \
	  echo "lib-check: RAND=extern must leave ch_rand_bytes undefined, so an image that forgets the hook fails to link"; exit 1; fi
	@echo "lib-check: ch_rand_bytes is undefined in the object; a forgotten hook is a link error"
endif
# The export list above says what an image may call. This says what the
# object still asks the image for. An undefined symbol that some source in
# this tree defines is not a hook: it is a module this variant left out
# while keeping a caller of it, so the object builds, lib-check passed, and
# the image fails to link. ROLE=server did exactly that, compiling
# ch_connect with no handshake.c under it, and nothing here noticed until a
# consumer tried the link.
#
# ch_rand_bytes is the one hook this tree also defines, in drbg.c, so a
# RAND=extern object imports it on purpose and it is named below. A
# RAND=drbg object defines it, and a RAND=session object must not import
# it, so neither admits it.
# ch_assert_fail and ch_aes_block need no entry: no source here defines
# either, so the rule passes them without being told.
	@set -e; \
	allow=""; \
	[ "$(RAND)" != "extern" ] || allow="ch_rand_bytes"; \
	bad=""; \
	for s in $$(nm -u $(LIB_OBJ) | awk '{print $$NF}' | sed 's/^_//' | sort -u); do \
	  case " $$allow " in *" $$s "*) continue;; esac; \
	  if grep -qE "^[A-Za-z_][A-Za-z0-9_ ]*\**$$s\(" *.c 2>/dev/null; then bad="$$bad $$s"; fi; \
	done; \
	[ -z "$$bad" ] || { echo "lib-check: the object imports$$bad, which this tree defines in a source this variant does not compile"; exit 1; }
	@echo "lib-check: every undefined symbol is a libc call or a caller-supplied hook"
# The build record (build.h, docs/decisions.md 56 and 61), read the way
# a consumer reads it: test/build_test.c compiles against the headers
# and links this object. Compiled under the object's own defines, it
# must read a record equal to what its headers compute and exit 0.
# Compiled with BUILD_PIN_MOVED moved, it must read a difference and exit
# 1. It exits 2 when its own header view disagrees with the defines it
# was given, and that fails either run. Compiled with the transport
# moved, it must compile and then fail to link, and the link must name
# the other transport's record. A build.h that gave two transports one
# record name would let that consumer link and read this object's
# record. The three builds add about 0.3 s to each lib-check run.
	@$(CC) $(LIB_CFLAGS) $(LIB_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $(BUILD_TEST) test/build_test.c $(LIB_OBJ)
	@$(BUILD_TEST) || { echo "lib-check: the build record disagrees with the headers compiled under this object's own defines"; exit 1; }
	@$(CC) $(LIB_CFLAGS) $(BUILD_PIN_MOVED_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $(BUILD_TEST)_pin test/build_test.c $(LIB_OBJ)
	@rc=0; $(BUILD_TEST)_pin > /dev/null || rc=$$?; \
	[ $$rc -eq 1 ] || { echo "lib-check: a consumer compiled with $(BUILD_PIN_MOVED) moved must read a different build record, and it exited $$rc"; exit 1; }
	@$(CC) $(LIB_CFLAGS) $(BUILD_TRANSPORT_MOVED_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -c test/build_test.c -o $(BUILD_TEST)_transport.o
	@if $(CC) -o $(BUILD_TEST)_transport $(BUILD_TEST)_transport.o $(LIB_OBJ) 2> $(BUILD_TEST)_transport.err; then \
	  echo "lib-check: a consumer compiled for another transport linked against this object; include/chapulin/build.h must give each transport's record its own name"; exit 1; fi
	@grep -q "$(BUILD_OTHER_RECORD)" $(BUILD_TEST)_transport.err || { cat $(BUILD_TEST)_transport.err; \
	  echo "lib-check: a consumer compiled for another transport failed to link without naming $(BUILD_OTHER_RECORD)"; exit 1; }
	@echo "lib-check: the build record matches this object's defines, differs from a consumer's with $(BUILD_PIN_MOVED) moved, and is not the record a consumer of another transport names"
# The object's header (LIB_HEADER above), read the way a consumer reads
# it. test/build_test.c compiled under the header alone, with no define
# of its own, must read the record its headers compute and exit 0. The
# same program with a transport define the object lacks must stop at the
# header's own #error. BUILD_HEADER_MOVED_DEF is that define.
	@$(CC) $(LIB_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -include $(LIB_HEADER) -o $(BUILD_TEST)_header test/build_test.c $(LIB_OBJ)
	@$(BUILD_TEST)_header || { echo "lib-check: a consumer compiled under $(LIB_HEADER) alone reads a build record its headers do not compute"; exit 1; }
	@if $(CC) $(LIB_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -include $(LIB_HEADER) $(BUILD_HEADER_MOVED_DEF) -fsyntax-only test/build_test.c \
	  2> $(BUILD_TEST)_header.err; then \
	  echo "lib-check: a consumer with $(BUILD_HEADER_MOVED_DEF) compiled under $(LIB_HEADER), which this object lacks"; exit 1; fi
	@grep -q 'was built without' $(BUILD_TEST)_header.err || { cat $(BUILD_TEST)_header.err; \
	  echo "lib-check: a consumer with $(BUILD_HEADER_MOVED_DEF) failed under $(LIB_HEADER), but not at its #error"; exit 1; }
	@echo "lib-check: a consumer under $(LIB_HEADER) alone reads this object's build record, and one with a transport define the object lacks stops at the header"
# The same consumer as a program outside the tree compiles it: -Iinclude
# alone, which holds the API headers and nothing else, and no -Isrc. The
# first line holds include/chapulin to API_HEADERS, file for file. A
# public header that includes an internal one fails here with the name of
# the file it did not find. The build record holds the object's own
# sizeof of each session struct and its CH_TX_STAGE, so the run also holds
# the layout the header states to the object's (docs/decisions.md 185).
	@[ "$$(printf '%s\n' $(API_HEADERS) | sort)" = "$$(ls include/chapulin/*.h | sort)" ] || { \
	  echo "lib-check: include/chapulin holds other headers than the Makefile's API_HEADERS"; exit 1; }
	@$(CC) $(LIB_CFLAGS) -Iinclude -include $(LIB_HEADER) -o $(BUILD_TEST)_api test/build_test.c $(LIB_OBJ) || { \
	  echo "lib-check: a consumer under $(LIB_HEADER) does not compile against the API headers alone"; exit 1; }
	@$(BUILD_TEST)_api || { echo "lib-check: the layout $(LIB_HEADER) states differs from the object's build record"; exit 1; }
	@echo "lib-check: a consumer compiles against the $(words $(API_HEADERS)) API headers alone, with no -Isrc, and the layout its header states is the object's"

# The declaration in cfg.h is the whole feature, so check that it fires.
# tls.c is enough to drive it: it includes cfg.h, where the guard lives.
# LIB_CFLAGS is the flag set with the host declaration filtered out, so
# the "none" arm really names none. Every pair and all three together
# must fail, and each define alone must compile.
.PHONY: rand-check
rand-check:
	@set -e; \
	for d in "" "-DCH_RAND_EXTERN -DCH_RAND_DRBG" "-DCH_RAND_EXTERN -DCH_RAND_SESSION" \
	  "-DCH_RAND_DRBG -DCH_RAND_SESSION" "-DCH_RAND_EXTERN -DCH_RAND_DRBG -DCH_RAND_SESSION"; do \
	  if $(CC) $(LIB_CFLAGS) $$d -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only src/tls.c src/tls_entry.c 2>/dev/null; then \
	    echo "rand-check: src/tls.c src/tls_entry.c src/session_report.c compiled with [$$d]; the include/chapulin/cfg.h guard did not fire"; exit 1; \
	  fi; \
	done; \
	for d in -DCH_RAND_EXTERN -DCH_RAND_DRBG -DCH_RAND_SESSION; do \
	  $(CC) $(LIB_CFLAGS) $$d -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only src/tls.c src/tls_entry.c || { \
	    echo "rand-check: src/tls.c src/tls_entry.c src/session_report.c must compile with $$d alone"; exit 1; }; \
	done; \
	echo "rand-check: include/chapulin/cfg.h admits exactly one of CH_RAND_EXTERN, CH_RAND_DRBG and CH_RAND_SESSION"

# The reference generator's own vectors. It builds here whatever RAND
# says, because the module is the subject of the test rather than the
# image's choice — so this recipe declares CH_RAND_DRBG on its own, and
# the sanitizer, cross and coverage builds of the same test do too.
# Whether the packaged object also carries drbg.c is RAND's business,
# not this binary's.
#
# The sources a test binary links sit in a variable when another recipe
# builds the same test: san-check, cross-check, m3-check, coverage, the
# CH_CT_WIDEMUL builds and the host object's builds read the variable
# this rule reads, so a source the test comes to need fails check, which
# builds this rule, before it fails one of those recipes.
DRBG_TEST_SRCS := src/drbg.c src/chacha20.c src/sha256.c src/ct.c src/ct_wipe.c
bin/drbg_test: test/drbg_test.c $(DRBG_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(LIB_CFLAGS) -DCH_RAND_DRBG -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/drbg_test.c $(DRBG_TEST_SRCS)

# softmul.c only compiles where there is no hardware multiplier, so the
# test forces it on and includes the unit. The host has a multiplier,
# which is what makes the compiler's own `*` an independent oracle.
bin/softmul_test: test/softmul_test.c src/softmul.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/softmul_test.c

# RSA-PSS verify vectors; its own binary like drbg_test, so the module
# stays testable without the rest of the stack. Built with rsa.h's
# CH_RSA_MODULUS_MAX at 512, the value TRUST=webpki gives it, as
# rsa_pkcs1_test and wycheproof_test are, so the RSA-4096 vectors
# verify; the test adapts to the bound, and bin/unit, which links rsa.c
# at the device bound of 384, checks that the same vectors are refused
# there. The define names the bound rather than the mode: -DCH_TRUST_WEBPKI
# also selects the web PKI ClientHello, EncryptedExtensions and
# CertificateVerify rules, and bin/diff must keep diffing the pinned
# ones (diff-webpki diffs the others).
RSA_WIDE_DEF := -DCH_RSA_MODULUS_MAX=512
RSA_TEST_SRCS := src/rsa.c src/rsa_mont.c src/sha256.c src/ct.c src/ct_wipe.c
bin/rsa_test: test/rsa_test.c $(RSA_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/rsa_test.c $(RSA_TEST_SRCS)

# RSA-PSS signing: the known answers, the round trip through the verifier
# and the refusals. Its own binary like bin/rsa_test, at the same
# 512-byte bound so the RSA-4096 vector signs, which is wider than the
# 384-byte bound the ROLE=server object that now packages rsa_sign.c
# builds it at. It links rsa.c for the verifier the round trip checks
# against, which is the same pairing bin/rsa_pkcs1_test uses.
RSA_SIGN_TEST_SRCS := src/rsa_sign.c src/rsa_pss_encode.c src/rsa.c src/rsa_mont.c src/sha256.c src/ct.c src/ct_wipe.c
# bin/rsa_sign_test alone takes -DCH_RSA_SIGN_TEST, which declares the
# ladder's test entry, so its run_exponent reads the blinded exponent
# (docs/decisions.md 186). Every other build of the file skips that check.
bin/rsa_sign_test: test/rsa_sign_test.c $(RSA_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -DCH_RSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/rsa_sign_test.c \
	  $(RSA_SIGN_TEST_SRCS)

# SHA-3 vectors and the SHAKE streaming contract. Its own binary: sha3.c stays
# out of the packaged object until the ML-KEM build calls it
# (https://github.com/c4milo/chapulin/issues/21).
SHA3_TEST_SRCS := src/sha3.c src/ct.c src/ct_wipe.c
bin/sha3_test: test/sha3_test.c $(SHA3_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/sha3_test.c $(SHA3_TEST_SRCS)
# sha3.c against FIPS 202 as the standard writes it, proof/sha3_reference.h:
# the permutation, both digests, and both XOFs through split calls
# (docs/decisions.md 98). The test includes sha3.c itself, to call the
# permutation that file keeps static, so the line links no second copy.
# It then searches the stack each SHA-3 call leaves (test/sha3_residue.h),
# and in an object that wipes the stack below each entry it measures the
# depth the wipe has to cover (docs/decisions.md 219). This is a device
# object's build, and the cross-check lines and the qemu lane's
# sha3-device part build it for the targets of their own compilers.
SHA3_EQUIV_SRCS := test/sha3_equiv_test.c test/stack_residue.c src/ct.c src/ct_wipe.c
bin/sha3_equiv_test: $(SHA3_EQUIV_SRCS) src/sha3.c test/sha3_residue.h test/sha3_residue_depth.h \
                     proof/sha3_reference.h $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(SHA3_EQUIV_SRCS)
# What hkdf.c's portable HMAC-SHA-256 leaves on the stack for a key longer
# than a block: sha256_of wipes the context it hashes the key in, so
# neither SHA-256(key) nor the key's tail stays below its caller.
HMAC_WIPE_SRCS := test/hmac_wipe_test.c test/stack_residue.c src/hkdf.c src/sha256.c src/ct.c \
                  src/ct_wipe.c
bin/hmac_wipe_test: $(HMAC_WIPE_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(HMAC_WIPE_SRCS)
# What sha256.c's portable entries leave on the stack: the depth of each
# body under its entry, inside SHA256_BELOW_LEN, and no block's message
# schedule and no state after a block below sha256_update, sha256_final,
# sha256_of and hmac_sha256 after the wipe below them (docs/decisions.md
# 268). The test includes sha256.c itself, to call the bodies that file
# keeps static, so the line links no second copy. This is a device
# object's build, and the cross-check lines and m3-check build it for the
# targets of their own compilers.
SHA256_WIPE_SRCS := test/sha256_wipe_test.c test/stack_residue.c src/hkdf.c src/ct.c src/ct_wipe.c
bin/sha256_wipe_test: $(SHA256_WIPE_SRCS) src/sha256.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(SHA256_WIPE_SRCS)
# The same test with no tail call. At -O2 the wipe below is the last call
# of sha256_of once its context's wipe is gone, so the compiler makes it a
# tail call, and its 768-byte array then covers sha256_of's frame and the
# context in it. gcc at -O0, -O1 and -Og and clang at -O0 make no tail
# call and leave the context above the array. This build does the same, so
# it finds the context that inv17-sha256-of-context-kept leaves.
bin/sha256_wipe_test_no_tail: $(SHA256_WIPE_SRCS) src/sha256.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -fno-optimize-sibling-calls -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  $(SHA256_WIPE_SRCS)
# The differential residue check (docs/decisions.md 269): each row's call
# runs twice from the same code, with two secrets and the same public
# inputs, and no byte of the dead stack below its caller may differ between
# the two runs (test/residue_diff.h). bin/residue_diff_test is a device
# object's build, with SHA-384 as a CNSA 2.0 device's, and the cross-check
# lines and m3-check build it for the targets of their own compilers.
# bin/residue_diff_host is a host object's, which runs each row under each
# ch_cfg.cpu value that test/residue_diff_test.c's residue_cpu_values gives.
# tools/residue-cover.py requires a row, or a line of
# test/residue_exempt.txt, for each function of the headers it reads.
RESIDUE_DIFF_SRCS := test/residue_diff_test.c test/residue_diff.c test/residue_diff_rows_hash.c \
                     test/residue_diff_rows_aead.c test/residue_diff_rows_kex.c test/residue_mlkem_keygen.c \
                     test/residue_mlkem_keygen_avx2.c test/stack_residue.c
RESIDUE_DIFF_LIB := src/sha256.c src/sha512.c src/sha512_compress.c src/sha3.c src/hkdf.c \
                    src/keysched.c src/chacha20.c src/poly1305.c src/aead.c src/record.c src/buf.c \
                    src/x25519.c $(P256_ECDH_SRCS) src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/ct.c src/ct_wipe.c
RESIDUE_DIFF_HOST_LIB := $(RESIDUE_DIFF_LIB) src/gcm.c src/aes.c $(AES_HW_SRCS) $(P521_ECDH_SRCS) \
                         src/scram.c src/pbkdf2.c src/base64_codec.c src/base64.c src/xchacha20.c src/xwing.c src/aes256_gcm.c src/p256_key_pem.c
RESIDUE_DIFF_DEF := -DCH_HASH_SHA384 -DCH_MLKEM_TWO_RANKS $(EXPORTER_DEF)
# A host object alone holds the calls of SCRAM=on, XCHACHA20=on, XWING=on,
# AES256_GCM=on and CERTIFICATE_REQUEST=on.
RESIDUE_DIFF_HOST_DEF := -DCH_MLKEM_TWO_RANKS $(EXPORTER_DEF) -DCH_SCRAM -DCH_XCHACHA20 -DCH_XWING -DCH_AES256_GCM -DCH_CERTIFICATE_REQUEST -DCH_TRUST_WEBPKI
bin/residue_diff_test: $(RESIDUE_DIFF_SRCS) $(RESIDUE_DIFF_LIB) test/residue_diff.h $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RESIDUE_DIFF_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  $(RESIDUE_DIFF_SRCS) $(RESIDUE_DIFF_LIB)
bin/residue_diff_host: $(RESIDUE_DIFF_SRCS) $(call host_srcs,$(RESIDUE_DIFF_HOST_LIB)) test/residue_diff.h \
                       $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(HOST_SUITE_DEF) $(RESIDUE_DIFF_HOST_DEF) -Isrc \
	  -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(RESIDUE_DIFF_SRCS) \
	  $(call host_srcs,$(RESIDUE_DIFF_HOST_LIB))
# The same two checks at -Os, the level of a firmware build that counts its
# bytes (docs/decisions.md 375). There gcc keeps a small function apart that
# -O2 inlines, so a value that stays in registers at -O2 goes through a
# frame. The last -O on the line is the one that counts.
bin/residue_diff_test_os: $(RESIDUE_DIFF_SRCS) $(RESIDUE_DIFF_LIB) test/residue_diff.h $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RESIDUE_DIFF_DEF) -Os -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  $(RESIDUE_DIFF_SRCS) $(RESIDUE_DIFF_LIB)
bin/residue_diff_host_os: $(RESIDUE_DIFF_SRCS) $(call host_srcs,$(RESIDUE_DIFF_HOST_LIB)) test/residue_diff.h \
                          $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(HOST_SUITE_DEF) $(RESIDUE_DIFF_HOST_DEF) -Os -Isrc \
	  -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(RESIDUE_DIFF_SRCS) \
	  $(call host_srcs,$(RESIDUE_DIFF_HOST_LIB))
# What chacha20.c's portable entries leave on the stack: the depth of each
# body under its entry, inside CHACHA20_BELOW_LEN, and no key and no
# block's rounds below chacha20_block and a device object's chacha20_xor
# after the wipe below them (docs/decisions.md 229). The test includes
# chacha20.c itself, to call the bodies that file keeps static. This is a
# device object's build, and the cross-check lines and m3-check build it
# for the targets of their own compilers.
CHACHA20_WIPE_SRCS := test/chacha20_wipe_test.c test/stack_residue.c src/ct.c src/ct_wipe.c
bin/chacha20_wipe_test: $(CHACHA20_WIPE_SRCS) src/chacha20.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(CHACHA20_WIPE_SRCS)
# The same for poly1305.c: a device object's poly1305_update and
# poly1305_final wipe POLY1305_BELOW_LEN bytes of the stack below their
# bodies (docs/decisions.md 288). The binary measures how deep the bodies
# write on the 16x16 decomposition, whatever the test flags assert, and
# requires that inside the length. A host object's copy under its own names
# compiles to the same code (test/widemul-builds.sh), so this measures it
# too. Each lane that runs bin/residue_diff_test runs it.
POLY1305_WIPE_SRCS := test/poly1305_wipe_test.c test/stack_residue.c src/ct.c src/ct_wipe.c
bin/poly1305_wipe_test: $(POLY1305_WIPE_SRCS) src/poly1305.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(POLY1305_WIPE_SRCS)
# The same for x25519.c: x25519 and x25519_base wipe the stack below
# clamp_and_ladder (docs/decisions.md 289). The binary measures how deep the
# 16-word field's ladder writes, and requires that inside X25519_BELOW_LEN.
# A host object's copy under its own names compiles to the same code
# (test/widemul-builds.sh). Built as a host object, it measures the wide
# field's ladder and its table's scan against X25519_WIDE_BELOW_LEN. Each
# lane that runs bin/residue_diff_test runs the device build, and check
# runs the host build.
X25519_WIPE_SRCS := test/x25519_wipe_test.c test/stack_residue.c src/ct.c src/ct_wipe.c
bin/x25519_wipe_test: $(X25519_WIPE_SRCS) src/x25519.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(X25519_WIPE_SRCS)
X25519_WIPE_HOST_FLAGS = $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.
bin/x25519_wipe_test_host: $(X25519_WIPE_SRCS) src/x25519.c src/x25519_wide.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(X25519_WIPE_HOST_FLAGS) -o $@ $(X25519_WIPE_SRCS)
# The same for p256_ecdh.c: p256_ecdh_keygen_cpu and p256_ecdh_cpu wipe
# the stack below their bodies (docs/decisions.md 289). The binary measures
# how deep the bodies write on the 32-bit field, and requires that inside
# P256_ECDH_BELOW_LEN, as a device object and as a host object builds it.
# Each lane that runs bin/residue_diff_test runs the device build, and
# check runs the host build.
P256_ECDH_WIPE_SRCS := test/p256_ecdh_wipe_test.c test/stack_residue.c src/p256_point.c src/p256_scalar.c \
                       src/p256_field.c src/ct.c src/ct_wipe.c
bin/p256_ecdh_wipe_test: $(P256_ECDH_WIPE_SRCS) src/p256_ecdh.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(P256_ECDH_WIPE_SRCS)
bin/p256_ecdh_wipe_test_host: $(P256_ECDH_WIPE_SRCS) $(P256_WIDE_SRCS) src/p256_ecdh.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(P256_ECDH_WIPE_SRCS) \
	  $(P256_WIDE_SRCS)
# The same test as a host object builds it. test/rosetta-check.sh builds
# it for x86-64 on an Apple silicon Mac. test/aes-runtime-qemu.sh's
# sha3-stack part builds it with the frame pointer. Both read the lists
# print-sha3-host-lists prints.
SHA3_EQUIV_HOST_SRCS := $(SHA3_EQUIV_SRCS)
SHA3_HOST_FLAGS = $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest
bin/sha3_equiv_test_host: $(SHA3_EQUIV_HOST_SRCS) src/sha3.c test/sha3_residue.h test/sha3_residue_depth.h \
                          proof/sha3_reference.h \
                          $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(SHA3_HOST_FLAGS) -o $@ $(SHA3_EQUIV_HOST_SRCS)
# One a line: the flags of a host object's SHA-3 test, the sources of
# bin/sha3_equiv_test_host, and the sources of bin/sha3_hw_equiv_test.
.PHONY: print-sha3-host-lists
print-sha3-host-lists:
	@echo '$(SHA3_HOST_FLAGS)'
	@echo '$(SHA3_EQUIV_HOST_SRCS)'
	@echo 'test/sha3_hw_equiv_test.c $(SHA3_HW_EQUIV_TEST_SRCS)'

# The binaries test/march-check.sh builds for each instruction set level,
# one a line: its name, its flags and its sources, apart by |, as the
# rules above build each of them.
.PHONY: print-march-lists
print-march-lists:
	@echo 'chacha20_wipe_test|$(CFLAGS)|$(CHACHA20_WIPE_SRCS)'
	@echo 'poly1305_wipe_test|$(CFLAGS)|$(POLY1305_WIPE_SRCS)'
	@echo 'x25519_wipe_test|$(CFLAGS)|$(X25519_WIPE_SRCS)'
	@echo 'p256_ecdh_wipe_test|$(CFLAGS)|$(P256_ECDH_WIPE_SRCS)'
	@echo 'x25519_wipe_test_host|$(HOST_CFLAGS) -DCH_CPU_RUNTIME|$(X25519_WIPE_SRCS)'
	@echo 'p256_ecdh_wipe_test_host|$(HOST_CFLAGS) -DCH_CPU_RUNTIME|$(P256_ECDH_WIPE_SRCS) $(P256_WIDE_SRCS)'
	@echo 'sha256_wipe_test|$(CFLAGS)|$(SHA256_WIPE_SRCS)'
	@echo 'sha3_equiv_test|$(CFLAGS)|$(SHA3_EQUIV_SRCS)'
	@echo 'residue_diff_test|$(CFLAGS) $(RESIDUE_DIFF_DEF) -Itest|$(RESIDUE_DIFF_SRCS) $(RESIDUE_DIFF_LIB)'
	@echo 'residue_diff_host|$(HOST_CFLAGS) -DCH_CPU_RUNTIME $(HOST_SUITE_DEF) $(RESIDUE_DIFF_HOST_DEF) -Itest|$(RESIDUE_DIFF_SRCS) $(call host_srcs,$(RESIDUE_DIFF_HOST_LIB))'
	@echo 'sha2_equiv_test|$(HOST_CFLAGS) $(SHA2_EQUIV_TEST_DEFS) -Itest|test/sha2_equiv_test.c $(SHA2_EQUIV_TEST_SRCS)'
	@echo 'chacha20_equiv_test|$(HOST_CFLAGS)|test/chacha20_equiv_test.c $(CHACHA20_EQUIV_TEST_SRCS)'
	@echo 'poly1305_equiv_test|$(HOST_CFLAGS) -Itest|test/poly1305_equiv_test.c $(POLY1305_EQUIV_TEST_SRCS)'
	@echo 'aead_avx2_equiv_test|$(HOST_CFLAGS) -DCH_CPU_RUNTIME -Itest|test/aead_avx2_equiv_test.c $(AEAD_AVX2_EQUIV_TEST_SRCS)'
	@echo 'aead_avx512_equiv_test|$(HOST_CFLAGS) -DCH_CPU_RUNTIME -Itest|test/aead_avx512_equiv_test.c $(AEAD_AVX512_EQUIV_TEST_SRCS)'

# ML-KEM-768 known answers, the CCTV decaps anchors, and the input checks. Its
# own binary, out of the packaged object like sha3
# (https://github.com/c4milo/chapulin/issues/21).
MLKEM_TEST_SRCS := src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/sha3.c src/ct.c src/ct_wipe.c
bin/mlkem_test: test/mlkem_test.c $(MLKEM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/mlkem_test.c $(MLKEM_TEST_SRCS)
# The same file under -DCH_MLKEM_1024, ML-KEM-1024's checks that need no
# vector (docs/decisions.md 150). One object holds one parameter set, so
# each set takes a binary of its own; bin/wycheproof_mlkem1024_test holds
# its known answers.
bin/mlkem_test_1024: test/mlkem_test.c $(MLKEM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/mlkem_test.c $(MLKEM_TEST_SRCS)
# The same file twice more under -DCH_MLKEM_TWO_RANKS, an object that runs
# both ranks (docs/decisions.md 177): its own rank 3 and then its own rank
# 4, so each set's tests above run on the code that takes the rank at run
# time, and each binary adds the tests of the other rank.
bin/mlkem_test_two_ranks: test/mlkem_test.c $(MLKEM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_MLKEM_TWO_RANKS -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/mlkem_test.c $(MLKEM_TEST_SRCS)
bin/mlkem_test_two_ranks_1024: test/mlkem_test.c $(MLKEM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_MLKEM_TWO_RANKS -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/mlkem_test.c $(MLKEM_TEST_SRCS)
# ML-DSA-87 verification against answers the test computes from FIPS 204:
# the arithmetic, every Decompose and UseHint input, and whole signatures
# under a key whose t1 is 0 (docs/decisions.md 154). Its own binary, out
# of every packaged object until a TRUST value runs it.
MLDSA_TEST_SRCS := src/mldsa.c src/mldsa_poly.c src/sha3.c src/ct.c src/ct_wipe.c
bin/mldsa_test: test/mldsa_test.c $(MLDSA_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/mldsa_test.c $(MLDSA_TEST_SRCS)
# ML-DSA-87 signing, mldsa_signer.c, against the test-only signer, FIPS
# 204's rounding at every input, the verifier's SampleInBall and each
# refusal at its boundary (docs/decisions.md 159). The second binary runs
# the same test over ct.h's 16x16 decomposition, the multiply a host
# object runs for a session without CH_CPU_CONSTANT_TIME_MULTIPLY, and on
# the padded form of RejBoundedPoly's passes that a host object compiles
# (-DMLDS_ETA_PADDED=1, docs/decisions.md 200). Both take
# -DCH_MLDSA_SIGN_TEST, which declares the signer's test entries; no
# library object takes it.
MLDSA_SIGNER_TEST_SRCS := $(MLDSA_SIGN_SRCS) test/mldsa_sign.c src/mldsa.c src/mldsa_poly.c src/sha3.c src/ct.c src/ct_wipe.c \
                          test/stack_residue.c test/mldsa_signer_frames.c
bin/mldsa_signer_test: test/mldsa_signer_test.c $(MLDSA_SIGNER_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/mldsa_signer_test.c $(MLDSA_SIGNER_TEST_SRCS)
bin/mldsa_signer_test_ct_widemul: test/mldsa_signer_test.c $(MLDSA_SIGNER_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CT_WIDEMUL_CFLAGS) -DCH_MLDSA_SIGN_TEST -DMLDS_ETA_PADDED=1 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/mldsa_signer_test.c $(MLDSA_SIGNER_TEST_SRCS)
# The TRANSPORT=quic-nonblocking driver through its sixteen public entries: the
# configuration rules, the staged ClientHello, a ServerHello delivered
# over CRYPTO bytes, the level rules RFC 9001 §4.1.3 states, and the one
# CONNECTION_CLOSE per level a failed session seals. Its own
# binary over the whole QUIC object's sources under -DCH_TRANSPORT_QUIC_NONBLOCKING,
# the shape bin/sha3_test uses for a mode's own sources: bin/unit
# compiles no QUIC source, because it includes tls.h and calls rec_seal,
# which a -DCH_TRANSPORT_QUIC_NONBLOCKING build does not compile. It is also the
# build that compiles quic.c for test/quic-builds.sh, the catch target
# of the INV-26 mutants the compiler refuses. It links both of a raw
# client's signers, as CLIENT_SRCS does.
QUIC_DRIVER_SRCS := $(QUIC_SRCS) src/session_report.c src/handshake_message.c src/handshake_parser.c src/handshake_parser_ee.c \
                    src/handshake_record.c src/handshake_auth.c src/handshake_auth_content.c src/handshake_client_auth.c src/handshake_post.c src/handshake_flight.c \
                    src/handshake_flight_last.c src/keysched.c src/x25519.c \
                    src/rsa.c src/rsa_mont.c src/hkdf.c src/sha256.c src/chacha20.c src/poly1305.c src/aead.c src/buf.c src/ct.c src/ct_wipe.c \
                    $(CLIENT_SIGN_SRCS)
bin/quic_driver_test: test/quic_driver_test.c $(QUIC_DRIVER_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/quic_driver_test.c $(QUIC_DRIVER_SRCS)
# The mode against its published vectors: FIPS 197 for the AES-128 and
# AES-256 forward ciphers, SP 800-38D for both AEADs, and RFC 9001
# Appendix A for the Initial keys, the header protection masks and the
# Retry key. AES_256_TEST_DEF turns on the AES-256 rows, which a library
# object has only under SUITE=aesgcm. Same shape and same reason as
# bin/quic_driver_test above, and docs/quic.md, "Verification pending", names
# both the file and this binary. aes.c and the AES implementation this
# build picked are both on the line: the cipher moved out of aes.c into
# the three sources the AES axis chooses among, and test/quic_vectors.c reaches
# it through aes_block.h's two entries, which take plain bytes rather than
# a key object. A later lane that adds a vector section for another quic source
# links that source here.
bin/quic_test: test/quic_vectors.c src/aes.c $(AES_IMPL) src/gcm.c src/quic_keys.c src/quic_retry.c src/quic_initial.c src/quic_packet.c \
               src/hkdf.c src/sha256.c src/chacha20.c src/poly1305.c src/aead.c src/buf.c src/ct.c src/ct_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(AES_DEF) $(AES_256_TEST_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/quic_vectors.c src/aes.c \
	  $(AES_IMPL) src/gcm.c src/quic_keys.c src/quic_retry.c src/quic_initial.c src/quic_packet.c src/hkdf.c src/sha256.c src/chacha20.c src/poly1305.c src/aead.c src/buf.c src/ct.c src/ct_wipe.c
# The same vectors in a QUIC host object (docs/decisions.md 89), which
# holds aes_hw.c's AES instructions and quic_aes_soft.c's table beside
# them. test/quic_vectors.c runs every vector twice there: with
# test_initial_cpu stating the instructions, and with the probe's bit
# alone, which puts the Initial keys on the table (test/initial_cpu.h).
# CBMC cannot read an intrinsic, so the published standards are how the
# instruction path answers for itself: FIPS 197 for the cipher, RFC 9001
# Appendix A for the Initial keys and the header protection masks, SP
# 800-38D for the AEAD, whose GHASH runs on the carry-less multiply under a
# schedule on the instructions. bin/aes_equiv_test and bin/ghash_equiv_test
# are the other half, comparing each instruction path with its software
# twin directly.
#
# Every host test binary compiles as a host object does, with
# -DCH_CPU_RUNTIME and no instruction flag: each function in AES_HW_SRCS
# turns the instructions on for itself. HOST_BINS below names them only
# where HOST_TARGET found a host compiler, and they run where the CPU has
# the AES instructions, as every CI runner's does; test/aes-runtime-qemu.sh
# runs the rows without the AES bit on a CPU that lacks them.
# TLS_AES_128_GCM_SHA256 in the record layer, against RFC 8448's printed
# record, in the TCP host object that carries the suite.
# The server's suite selection, in a build that has two suites to choose
# between. Same cases as bin/srv_flight_test plus the four the second
# suite adds, and test_flight_without_aes, whose server states no AES
# instructions, so one source covers both builds.
# The flight handlers and what they call in the role, without the parser,
# which both flight binaries replace with test/srv_flight_tests.h's own.
SRV_FLIGHT_SRCS := src/srv_flight.c src/session_report.c src/srv_out.c src/srv_message.c src/srv_cookie.c src/srv_auth.c src/srv_ticket.c \
                   src/srv_resume.c src/srv_kex.c src/srv_alpn.c $(SRV_CLIENT_AUTH_ARM_SRCS) $(X509_CLIENT_SRCS) \
                   src/x509_der.c src/x509_pem.c
SRV_FLIGHT_AES_SRCS = $(call host_srcs,$(SRV_FLIGHT_SRCS) $(SRV_FLIGHT_DEPS) $(SRV_SIGNERS) src/gcm.c src/aes.c \
                        $(AES_HW_SRCS) src/sha512.c src/sha512_compress.c)
bin/srv_flight_test_aes: test/srv_flight_test.c $(SRV_FLIGHT_AES_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_ROLE_SERVER $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/srv_flight_test.c \
	  $(SRV_FLIGHT_AES_SRCS)

AES_SUITE_TEST_SRCS := $(call host_srcs,src/record.c src/gcm.c src/aes.c $(AES_HW_SRCS) src/aead.c src/chacha20.c src/poly1305.c \
                         src/hkdf.c src/sha256.c src/sha512.c src/sha512_compress.c src/ct.c src/ct_wipe.c src/buf.c)
# test/ghash_powers_tests.h searches the stack gcm_traffic_key_store leaves,
# through test/stack_residue.c (docs/decisions.md 234).
bin/aes_suite_test: test/aes_suite_test.c test/stack_residue.c $(AES_SUITE_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/aes_suite_test.c \
	  test/stack_residue.c $(AES_SUITE_TEST_SRCS)
# Every AEAD path opens a record in place, the shape ch_read_in_place opens
# in, under each ch_cfg.cpu value this CPU holds (INV-73, docs/decisions.md
# 247).
bin/record_in_place_test: test/record_in_place_test.c $(AES_SUITE_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/record_in_place_test.c $(AES_SUITE_TEST_SRCS)

# test/aes-runtime-qemu.sh links QUIC_TEST_HW_SRCS too, for x86-64.
QUIC_TEST_HW_SRCS := $(call host_srcs,src/aes.c $(AES_HW_SRCS) src/quic_aes_soft.c src/gcm.c src/quic_keys.c src/quic_retry.c \
                       src/quic_initial.c src/quic_packet.c src/hkdf.c src/sha256.c src/chacha20.c src/poly1305.c src/aead.c src/buf.c src/ct.c \
                       src/ct_wipe.c)
bin/quic_test_hw: test/quic_vectors.c $(QUIC_TEST_HW_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME $(AES_256_TEST_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/quic_vectors.c $(QUIC_TEST_HW_SRCS)
# The AES instructions against the table over the same inputs, the check
# that holds the instruction path where a proof cannot reach. Both
# implementations are in one binary under two names, which a library
# object may never do and a test binary may, the way the test binaries
# compile both pinned algorithms. test/aes_equiv_soft.c and
# test/aes_equiv_hw.c compile the two sources in under those names, so
# neither is on the line twice; the second defines the host object's
# CH_CPU_RUNTIME itself, so the first compiles quic_aes_soft.c under
# aes_block.h's own names.
# ct_wipe.c is on the line because aes_hw.c wipes its cipher state, and
# on arm64 its key-schedule word, through ct_wipe; quic_aes_soft.c wipes
# nothing and links nothing, for the reason its file comment gives.
# test/aes_equiv_vaes.c compiles gcm_vaes.c's kernels, which the counter
# cases run as well on an x86-64 CPU with VAES and VPCLMULQDQ, and which
# gcm_hw.c's entries name on x86-64. test/stack_residue.c copies the stack
# a key expansion left, for the check that no word of the schedule is
# still there (test/aes_equiv_residue.h).
# The line takes HOST_CFLAGS because two of its units define
# CH_CPU_RUNTIME, and ct.h refuses the test flags' CH_NATIVE_WIDEMUL
# beside it. No unit on the line multiplies.
AES_EQUIV_TEST_SRCS := test/aes_equiv_soft.c test/aes_equiv_hw.c test/aes_equiv_vaes.c \
                       test/aes_equiv_arm64.c test/aes_equiv_arm64_eor3.c test/stack_residue.c src/ct.c \
                       src/ct_wipe.c
bin/aes_equiv_test: test/aes_equiv_test.c $(AES_EQUIV_TEST_SRCS) src/quic_aes_soft.c src/aes_hw.c src/gcm_hw.c \
                    src/gcm_arm64.c src/gcm_arm64_eor3.c src/gcm_vaes.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/aes_equiv_test.c \
	  $(AES_EQUIV_TEST_SRCS)
# GHASH on the carry-less multiply against gcm.c's portable GHASH, the
# same check for ghash_hw.c: the multiply, the loop over data and the
# whole AEAD. The binary is a QUIC host object, so gcm.c holds both GHASH
# bodies and runs the one a schedule names; test/ghash_equiv_soft.c
# compiles gcm.c a second time under renamed entries, which reach the
# portable multiply and data loop the proofs cover, and the AEAD cases run
# one copy under a schedule on the instructions and the other under one on
# the table. aes.c calls hkdf.c for the Initial key constructor, which is
# why hkdf.c and sha256.c link. test/stack_residue.c copies the stack a
# call left, for the check that the powers of H and a pass's sums are gone
# (test/ghash_equiv_residue.h).
# The wide X25519 field against the 16-word one, both in one binary under
# the names the library gives them, as a host object holds them: x25519.c
# on ct.h's 16x16 decomposition and x25519_wide.c, which compiles x25519.c
# once more for its clamp and all-zero check. The binary is a host
# object's, so HOST_BINS names it. bin/unit_host runs RFC 7748's vectors
# and the unit suite's handshakes on the wide field, with the multiply bit,
# and on the 16-word one, without it.
X25519_EQUIV_TEST_SRCS := src/x25519.c src/x25519_wide.c src/x25519_adx.c src/ct.c src/ct_wipe.c
bin/x25519_equiv_test: test/x25519_equiv_test.c $(X25519_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/x25519_equiv_test.c $(X25519_EQUIV_TEST_SRCS)
# x25519_adx.c over its model, test/x25519_adx_model.h, against the 16-word
# field on every host, and its assembly against the model on an x86-64 CPU
# with BMI2 and ADX, where the second binary also runs the model test's
# cases on the assembly (docs/decisions.md 165). Elsewhere the second
# prints SKIP, and CH_REQUIRE_BMI2_ADX=1 makes a missing CPU fail it.
# Each defines CH_X25519_ADX_TEST for the field's test entries, which no
# library object holds.
X25519_ADX_TEST_SRCS := test/x25519_adx_model.c src/x25519.c src/x25519_wide.c src/ct.c src/ct_wipe.c
X25519_ADX_EQUIV_SRCS := test/x25519_adx_equiv_test.c src/x25519_adx.c $(X25519_ADX_TEST_SRCS)
bin/x25519_adx_model_test: test/x25519_adx_model_test.c test/x25519_equiv_test.c src/x25519_adx.c \
                           $(X25519_ADX_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_X25519_ADX_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/x25519_adx_model_test.c $(X25519_ADX_TEST_SRCS)
bin/x25519_adx_equiv_test: test/x25519_adx_equiv_test.c test/x25519_equiv_test.c src/x25519_adx.c \
                           $(X25519_ADX_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_X25519_ADX_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(X25519_ADX_EQUIV_SRCS)
# rsa_mont64_adx.c's multiplication and square against rsa_mont64.c's, word
# for word, at every word count from 2 to the 512-byte bound: the model
# build on every host, and the assembly build too on an x86-64 CPU with BMI2
# and ADX, where CH_REQUIRE_BMI2_ADX=1 makes a missing CPU fail it
# (docs/decisions.md 183).
RSA_MONT64_ADX_TEST_SRCS := test/rsa_mont64_adx_test.c test/rsa_mont64_adx_model.c src/rsa_mont64_adx.c \
                            src/rsa_mont64.c src/rsa_mont64_blocks.c src/rsa_mont64_addcarry.c src/ct.c src/ct_wipe.c
bin/rsa_mont64_adx_test: $(RSA_MONT64_ADX_TEST_SRCS) test/rsa_mont64_adx_model.h src/rsa_mont64_adx_asm.h \
                         $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=512 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  $(RSA_MONT64_ADX_TEST_SRCS)
# The wide P-256 files against p256_field.c, p256_scalar.c and
# p256_point.c, all in one binary under the names the library gives them,
# as a host object holds them: the files under their own names on ct.h's
# 16x16 decomposition, and the wide files on the 64x64->128 multiply.
# The signer and the key exchange link so that a signature, a key pair and
# a shared secret run under both answers, p256.c's 32-bit arm so that the
# independent verifier reads each signature, and p256.c's host arm so that
# the host verifier reads it too. test/stack_residue.c copies
# the stack a call left, for the check that a scalar's words are gone
# (test/p256_equiv_residue.h), and the copies on the SHA-256 instructions
# link so that one signature's nonce runs on them, as a server's does under
# the SHA-256 bit (p256_sign_cpu). The binary is a host object's, so
# HOST_BINS names it. bin/p256_sign_test_host and bin/p256_ecdh_test_host
# run RFC 6979's vectors and Python's on the wide files, with the multiply
# bit, and on the files under their own names, without it.
P256_EQUIV_TEST_SRCS := src/p256.c src/p256_sign.c src/p256_ecdh.c src/p256_point.c src/p256_scalar.c src/p256_field.c \
                        $(P256_WIDE_SRCS) test/p256_verify_portable.c src/sha256.c src/hkdf.c $(call hash_hw_of,src/sha256.c src/hkdf.c) \
                        src/buf.c src/ct.c src/ct_wipe.c test/stack_residue.c
bin/p256_equiv_test: test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS)
# The x86-64 field's copy of the wide files (P256_ADX_SRCS) under the
# same cases. bin/p256_adx_model_test and bin/p256_adx_verify_model_test
# compile every unit under CH_P256_ADX_MODEL, so the copy's product and
# square are test/p256_adx_model.h's portable C and widemul.h and p256.c
# dispatch to the copy on every host. bin/p256_adx_equiv_test and
# bin/p256_adx_verify_equiv_test compile the copy as the object does, on
# the assembly, and run on an x86-64 CPU with BMI2 and ADX: the first
# compares the assembly with the model word for word before the cases
# (docs/decisions.md 171).
bin/p256_adx_model_test: test/p256_adx_model_test.c test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS) \
                         $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_P256_ADX_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/p256_adx_model_test.c $(P256_EQUIV_TEST_SRCS)
bin/p256_adx_equiv_test: test/p256_adx_equiv_test.c test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS) \
                         $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/p256_adx_equiv_test.c \
	  $(P256_EQUIV_TEST_SRCS)
# The arm64 field's copy of the wide files (P256_ARM64_SRCS) under the same
# cases, in the same four binaries. bin/p256_arm64_model_test and
# bin/p256_arm64_verify_model_test compile every unit under
# CH_P256_ARM64_MODEL, so the copy's product and square are
# test/p256_arm64_model.h's portable C and widemul.h and p256.c dispatch to
# the copy on every host. bin/p256_arm64_equiv_test and
# bin/p256_arm64_verify_equiv_test compile the copy as the object does, on
# the assembly, and run on arm64: the first compares the assembly with the
# model word for word before the cases (docs/decisions.md 215).
bin/p256_arm64_model_test: test/p256_arm64_model_test.c test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS) \
                           $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_P256_ARM64_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/p256_arm64_model_test.c $(P256_EQUIV_TEST_SRCS)
bin/p256_arm64_equiv_test: test/p256_arm64_equiv_test.c test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS) \
                           $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/p256_arm64_equiv_test.c \
	  $(P256_EQUIV_TEST_SRCS)
# The same binary on the 128-bit sums, the form of p256_wide_word.h's two
# carry steps that gcc compiles for a machine other than x86-64. The
# binary above runs the form its compiler picks: the builtins under clang
# and the intrinsics under gcc for x86-64. check runs on no machine whose
# compiler picks the sums, so this rule names them (docs/decisions.md 94).
bin/p256_equiv_test_sum: test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DP256_WIDE_CARRY=P256_WIDE_CARRY_SUM -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS)
# A host object's ECDSA P-256 verifier against the portable one
# (docs/decisions.md 96). The binary compiles as a host object compiles
# its sources, so p256.c is the arm that calls p256_wide_verify.c, and
# test/p256_verify_portable.c compiles the same file's 32-bit arm, a
# device object's, under a second name beside it. The signer and the
# 32-bit point and scalar files link so that the test computes its own
# signatures on an arithmetic that is neither verifier's.
P256_VERIFY_EQUIV_TEST_SRCS := src/p256.c src/p256_sign.c src/p256_point.c src/p256_scalar.c src/p256_field.c $(P256_WIDE_SRCS) \
                               src/sha256.c src/hkdf.c $(call hash_hw_of,src/sha256.c src/hkdf.c) src/buf.c src/ct.c src/ct_wipe.c
P256_VERIFY_EQUIV_TEST_UNITS := test/p256_verify_equiv_test.c test/p256_verify_portable.c
bin/p256_verify_equiv_test: $(P256_VERIFY_EQUIV_TEST_UNITS) $(P256_VERIFY_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(P256_VERIFY_EQUIV_TEST_UNITS) \
	  $(P256_VERIFY_EQUIV_TEST_SRCS)
bin/p256_adx_verify_model_test: test/p256_adx_verify_model_test.c $(P256_VERIFY_EQUIV_TEST_UNITS) \
                                $(P256_VERIFY_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_P256_ADX_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/p256_adx_verify_model_test.c test/p256_verify_portable.c $(P256_VERIFY_EQUIV_TEST_SRCS)
bin/p256_adx_verify_equiv_test: test/p256_adx_verify_equiv_test.c $(P256_VERIFY_EQUIV_TEST_UNITS) \
                                $(P256_VERIFY_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/p256_adx_verify_equiv_test.c \
	  test/p256_verify_portable.c $(P256_VERIFY_EQUIV_TEST_SRCS)
bin/p256_arm64_verify_model_test: test/p256_arm64_verify_model_test.c $(P256_VERIFY_EQUIV_TEST_UNITS) \
                                  $(P256_VERIFY_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_P256_ARM64_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/p256_arm64_verify_model_test.c test/p256_verify_portable.c $(P256_VERIFY_EQUIV_TEST_SRCS)
bin/p256_arm64_verify_equiv_test: test/p256_arm64_verify_equiv_test.c $(P256_VERIFY_EQUIV_TEST_UNITS) \
                                  $(P256_VERIFY_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/p256_arm64_verify_equiv_test.c test/p256_verify_portable.c $(P256_VERIFY_EQUIV_TEST_SRCS)
# The same binary on the overflow builtins, the form clang compiles. CI's
# check job and test/docker-check.sh compile with gcc for x86-64, which
# picks the intrinsics, so this rule names the builtins and a machine
# whose compiler is gcc runs them too (docs/decisions.md 94).
bin/p256_equiv_test_builtin: test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DP256_WIDE_CARRY=P256_WIDE_CARRY_BUILTIN -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/p256_equiv_test.c $(P256_EQUIV_TEST_SRCS)
# A host object's RSA arithmetic against the portable code
# (docs/decisions.md 95). The binary compiles as a host object compiles
# its sources, so rsa_mont.c is the arm that calls rsa_mont64.c's 64-bit
# words, and test/rsa_equiv_portable.c compiles the same file's 32-bit
# arm, a device object's, under a second name beside it. It builds at the
# 512-byte bound, so RSA-4096 runs on both.
RSA_EQUIV_TEST_SRCS := src/rsa_mont.c $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c
RSA_EQUIV_TEST_UNITS := test/rsa_equiv_test.c test/rsa_equiv_portable.c
bin/rsa_equiv_test: $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS)
# rsa_mont64_exp.c, the DNSSEC public operation with the key's own
# exponent (https://github.com/c4milo/chapulin/issues/189), against
# Python's pow (test/gen_rsa_exp_vectors.py) and against rsa_mont64_public
# at 65537. It builds as a host object with CH_DNSSEC at the 512-byte bound.
# dnssec.c's check against OpenSSL's keys and signatures
# (test/gen_dnssec_vectors.py) and at every refusal dnssec.h states, with
# SHA-256 and SHA-512 on the hash instructions, which a cpu value picks
# (docs/decisions.md 330).
DNSSEC_TEST_SRCS := src/dnssec.c src/rsa_pkcs1.c src/rsa.c $(RSA_EQUIV_TEST_SRCS) src/p256.c $(P256_WIDE_SRCS) \
                    src/p256_scalar.c src/p256_field.c src/p256_point.c src/buf.c src/sha256.c src/sha512.c \
                    src/sha512_compress_blocks.c src/x25519_wide.c src/p384.c src/p384_field.c $(P384_WIDE_SRCS) src/sha1.c \
                    $(call hash_hw_of,src/sha256.c src/sha512.c)
bin/dnssec_test: test/dnssec_test.c test/dnssec_vectors.h test/dnssec_rfc_vectors.h test/ed25519_mixed_order_vectors.h \
                 $(DNSSEC_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_DNSSEC -DCH_TRUST_WEBPKI $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/dnssec_test.c $(sort $(DNSSEC_TEST_SRCS))
# jws.c's check against tokens OpenSSL signed (test/gen_jws_vectors.py),
# against the examples RFC 7515 and RFC 8037 print
# (test/gen_jws_rfc_vectors.py), and at every refusal jws.h states, with base64_codec.c's base64url
# against RFC 4648's vectors (docs/decisions.md 221). It builds as a host
# object with CH_JWS at the 512-byte bound, on the verifiers
# bin/dnssec_test holds, and with SHA-256 and SHA-512 on the hash
# instructions, which a cpu value picks
# (https://github.com/c4milo/chapulin/issues/237, docs/decisions.md 330).
JWS_TEST_SRCS := src/jws.c src/base64.c src/base64_codec.c src/rsa_pkcs1.c src/rsa.c $(RSA_EQUIV_TEST_SRCS) \
                 src/p256.c $(P256_WIDE_SRCS) src/p256_scalar.c src/p256_field.c src/p256_point.c src/buf.c \
                 src/sha256.c src/sha512.c src/sha512_compress_blocks.c src/x25519_wide.c \
                 $(call hash_hw_of,src/sha256.c src/sha512.c)
bin/jws_test: test/jws_test.c test/jws_vectors.h test/jws_rfc_vectors.h test/ed25519_mixed_order_vectors.h \
              $(JWS_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_JWS -DCH_TRUST_WEBPKI $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/jws_test.c $(sort $(JWS_TEST_SRCS))
# jws_sign.c's signer with the private keys RFC 7515 prints, under each
# ch_cfg.cpu value that picks another signer, and at every refusal jws.h
# states (docs/decisions.md 223). It builds as a host object with CH_JWS
# and a server role, on the signers a server runs.
JWS_SIGN_TEST_SRCS := $(JWS_TEST_SRCS) src/jws_sign.c src/p256_sign.c src/hkdf.c $(call hash_hw_of,src/sha256.c src/hkdf.c) \
                      src/rsa_sign.c src/rsa_pss_encode.c $(RSA_SIGN64_SRCS) $(AVX512_WIPE_SRCS)
bin/jws_sign_test: test/jws_sign_test.c test/jws_rfc_vectors.h test/jws_vectors.h $(JWS_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_JWS -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/jws_sign_test.c $(sort $(JWS_SIGN_TEST_SRCS))
# x509_fields.c's calls (docs/decisions.md 259) against certificates OpenSSL
# minted, whose fields the Python package cryptography read
# (test/gen_x509_fields_vectors.py), against the least certificate of each
# version, and at every refusal x509_fields.h states. It builds as a host
# object with CH_X509_FIELDS. ch_x509_public_key_check holds a key of
# secp521r1 in a host server object alone (docs/decisions.md 266), so the
# binary builds as one of ROLE=both, with P-521's files, and as
# bin/x509_fields_test_client, a client's, without them.
X509_FIELDS_TEST_SRCS := $(WEBPKI_VALUES_SRCS) src/webpki_values.c src/x509_der.c \
                         src/buf.c src/ct.c src/ct_wipe.c src/x509_public_key_check.c \
                         src/x509_fields_time.c src/webpki_time.c src/x509_fields_arcs.c \
                         $(P256_ECDH_SRCS) $(P256_WIDE_SRCS) $(P384_WIDE_SRCS)
X509_FIELDS_SERVER_DEF := -DCH_ROLE_SERVER -DCH_ROLE_BOTH
bin/x509_fields_test: test/x509_fields_test.c test/x509_fields_vectors.h test/x509_fields_webpki_values.h $(X509_FIELDS_TEST_SRCS) $(P521_ECDH_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI $(X509_FIELDS_SERVER_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/x509_fields_test.c $(X509_FIELDS_TEST_SRCS) $(P521_ECDH_SRCS)
bin/x509_fields_test_client: test/x509_fields_test.c test/x509_fields_vectors.h test/x509_fields_webpki_values.h $(X509_FIELDS_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/x509_fields_test.c $(X509_FIELDS_TEST_SRCS)
# hash.c's calls against the vectors RFC 6234, RFC 4231 and RFC 5869 print
# and hashlib's SHA-3 and SHAKE (test/gen_hash_vectors.py), under
# CH_CPU_PROBED and under the bits this CPU has of the hash instructions
# and kernels, and at every refusal hash.h states (docs/decisions.md 246).
# It builds as a host object with CH_HASH, over the files a HASH=on object
# holds for its hashes: the portable ones, the copies on the instructions
# and the kernel's object, as host_srcs names them.
HASH_TEST_SRCS := src/hash.c $(call host_srcs,src/sha256.c src/hkdf.c src/sha512.c src/sha3.c) src/ct.c src/ct_wipe.c
bin/hash_test: test/hash_test.c test/hash_vectors.h $(HASH_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_HASH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/hash_test.c $(HASH_TEST_SRCS)
# xchacha20.c's calls against the draft's vector, at each length up to one
# past where aead.c changes its path, under CH_CPU_PROBED and under the
# bits this CPU has, and at every refusal xchacha20.h states
# (docs/decisions.md 362). It builds as a host object with CH_XCHACHA20.
XCHACHA20_TEST_SRCS := src/xchacha20.c $(call host_srcs,src/aead.c src/chacha20.c src/poly1305.c src/ct.c src/ct_wipe.c)
bin/xchacha20_test: test/xchacha20_test.c $(XCHACHA20_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_XCHACHA20 -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/xchacha20_test.c $(XCHACHA20_TEST_SRCS)
# xwing.c's calls against the vectors of draft-connolly-cfrg-xwing-kem,
# under CH_CPU_PROBED and under the bits this CPU has, at every refusal
# xwing.h states, and with a search of the dead stack for each secret
# (docs/decisions.md 370). It builds as a host object with CH_XWING.
XWING_TEST_SRCS := test/stack_residue.c src/xwing.c $(call host_srcs,src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/x25519.c src/sha3.c) src/ct.c src/ct_wipe.c
bin/xwing_test: test/xwing_test.c $(XWING_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_XWING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/xwing_test.c $(XWING_TEST_SRCS)
# aes256_gcm.c's calls against vectors with a 32-byte nonce, at each length
# to 65 bytes, at each changed byte and at every refusal aes256_gcm.h
# states (docs/decisions.md 371). It builds as a host object with
# CH_AES256_GCM and the AES-GCM suites.
AES256_GCM_TEST_SRCS := src/aes256_gcm.c src/aes.c $(AES_HW_SRCS) $(AVX512_WIPE_SRCS) src/ct.c src/ct_wipe.c
bin/aes256_gcm_test: test/aes256_gcm_test.c $(AES256_GCM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(HOST_SUITE_DEF) -DCH_AES256_GCM -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/aes256_gcm_test.c $(AES256_GCM_TEST_SRCS)
# scram.c's calls, with hash.c's for SCRAM's H() and HMAC(), against the
# vectors RFC 4231, RFC 7914 and RFC 7677 print and against certificates
# OpenSSL minted (test/gen_scram_vectors.py), under CH_CPU_PROBED and
# under the bits this CPU has, and at every refusal scram.h states
# (docs/decisions.md 222 and 330). It builds as a host object with
# CH_SCRAM and CH_HASH, over bin/hash_test's sources.
SCRAM_TEST_SRCS := src/scram.c src/pbkdf2.c src/x509_end_point.c src/x509_der.c src/base64.c src/base64_codec.c \
                   src/buf.c $(HASH_TEST_SRCS)
bin/scram_test: test/scram_test.c test/scram_vectors.h $(SCRAM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_SCRAM -DCH_HASH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/scram_test.c $(sort $(SCRAM_TEST_SRCS))
# Which path each of hash.h's calls takes under the value it was given:
# the counting stand-ins of bin/hash_runtime_test in place of sha256.c,
# sha512.c, sha3.c and their copies on the instructions, so no hash
# instruction runs and the binary gives one verdict on every CPU
# (test/hash_dispatch_test.c). hkdf_hw.c is the real copy over the counted
# entries.
HASH_DISPATCH_TEST_SRCS := src/hash.c src/hkdf.c src/hkdf_hw.c src/ct.c src/ct_wipe.c test/hash_runtime_count.c \
                           test/hash_runtime_compress_count.c test/hash_runtime_sha3_count.c
bin/hash_dispatch_test: test/hash_dispatch_test.c $(HASH_DISPATCH_TEST_SRCS) src/sha256.c src/sha512.c \
                        src/sha512_compress_blocks.c src/sha3.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_HASH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/hash_dispatch_test.c $(HASH_DISPATCH_TEST_SRCS)
bin/rsa_exp_test: test/rsa_exp_test.c test/rsa_exp_vectors.h $(RSA_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_DNSSEC $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/rsa_exp_test.c $(RSA_EQUIV_TEST_SRCS)
# The same binary on each form of rsa_mont64.h's step: the binary above
# runs the form its compiler picks, the compare form under clang and the
# sum form under gcc, and check runs on clang on a Mac and on gcc in CI, so
# these two rules name each form and every machine runs both
# (docs/decisions.md 117). Both turn rsa_mont64_blocks.c's blocks and
# rsa_mont64_addcarry.c's rows off, so the loops run at every word count,
# where a clang build for arm64 runs the blocks at a multiple of 4
# (docs/decisions.md 118) and a gcc build for x86-64 runs the rows
# (docs/decisions.md 122).
bin/rsa_equiv_test_compare: $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_STEP=RSA_MONT64_STEP_COMPARE -DRSA_MONT64_BLOCKS=0 \
	  -DRSA_MONT64_ADDCARRY=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS)
bin/rsa_equiv_test_sum: $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_STEP=RSA_MONT64_STEP_SUM -DRSA_MONT64_BLOCKS=0 \
	  -DRSA_MONT64_ADDCARRY=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS)
# The same binary with the blocks on, whatever the compiler:
# rsa_mont_division.h's long division then runs each step in blocks of four words at a word
# count that is a multiple of 4, which only a clang build for arm64 does
# unless a build names it (docs/decisions.md 208). So CI's gcc check job
# holds that step to the 32-bit arm too.
bin/rsa_equiv_test_blocks: $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_BLOCKS=1 -DRSA_MONT64_ADDCARRY=0 $(RSA_WIDE_DEF) \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS)
# rsa_mont64_blocks.c's blocks against rsa_mont64.c's loops, word for word
# (docs/decisions.md 118). Every unit compiles with the blocks on, whatever
# the compiler, so every machine runs them, and test/rsa_mont64_loops.c
# compiles rsa_mont64.c once more with them off, under second names. The
# rows are off, which a gcc build for x86-64 would otherwise turn on.
RSA_BLOCKS_EQUIV_TEST_UNITS := test/rsa_blocks_equiv_test.c test/rsa_mont64_loops.c
bin/rsa_blocks_equiv_test: $(RSA_BLOCKS_EQUIV_TEST_UNITS) $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_BLOCKS=1 -DRSA_MONT64_ADDCARRY=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o $@ $(RSA_BLOCKS_EQUIV_TEST_UNITS) $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c
# rsa_mont64_addcarry.c's rows against the same loops, word for word
# (docs/decisions.md 122): the same two units with the rows on, whatever
# the compiler, so every machine runs them. Each machine runs the form of
# the add with carry it picks, _addcarry_u64 on x86-64 and a 128-bit sum
# elsewhere, so CI's gcc check job runs the form a gcc build for x86-64
# ships.
bin/rsa_addcarry_equiv_test: $(RSA_BLOCKS_EQUIV_TEST_UNITS) $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_ADDCARRY=1 -DRSA_MONT64_BLOCKS=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o $@ $(RSA_BLOCKS_EQUIV_TEST_UNITS) $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c
# rsa_ifma.c's kernel over a model of each AVX-512 instruction in portable
# C, against rsa_mont64.c, on every machine. test/rsa_ifma_model.c
# compiles rsa_mont.c and rsa_ifma.c under CH_RSA_IFMA_MODEL and second
# names, and finds test/rsa_ifma_model_lanes.h through -Itest. The binary
# builds at the 512-byte bound, so every register count the kernel has a
# copy for runs. bin/rsa_ifma_model_test_384 is the same binary at the
# 384-byte bound, which every host object but a TRUST=webpki one compiles,
# a ROLE=server TRUST=none object among them: the kernel's register counts
# stop at 8 there, and its arrays and switch take a layout the 512-byte
# build does not compile.
RSA_IFMA_MODEL_TEST_UNITS := test/rsa_ifma_model_test.c test/rsa_ifma_model.c
RSA_IFMA_TEST_SRCS := $(filter-out src/rsa_ifma.c,$(RSA_MONT64_SRCS)) src/ct.c src/ct_wipe.c
bin/rsa_ifma_model_test: $(RSA_IFMA_MODEL_TEST_UNITS) src/rsa_mont.c src/rsa_ifma.c $(RSA_IFMA_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_IFMA_MODEL_TEST_UNITS) $(RSA_IFMA_TEST_SRCS)
bin/rsa_ifma_model_test_384: $(RSA_IFMA_MODEL_TEST_UNITS) src/rsa_mont.c src/rsa_ifma.c $(RSA_IFMA_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=384 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_IFMA_MODEL_TEST_UNITS) $(RSA_IFMA_TEST_SRCS)
# The same kernel on the instructions against the model: each lane
# operation, normalize_digits, the products and rsa_ifma_public, and
# rsa_vp1_cpu against rsa_vp1. test/rsa_ifma_instructions.c compiles
# rsa_ifma.c in place of the library's unit, with entries into its static
# functions. The binary has a body on x86-64 alone, and on a CPU without
# AVX-512 IFMA it skips unless CH_REQUIRE_AVX512_IFMA is 1.
RSA_IFMA_EQUIV_TEST_UNITS := test/rsa_ifma_equiv_test.c test/rsa_ifma_model.c test/rsa_ifma_instructions.c
bin/rsa_ifma_equiv_test: $(RSA_IFMA_EQUIV_TEST_UNITS) src/rsa_mont.c src/rsa_ifma.c $(RSA_IFMA_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_IFMA_EQUIV_TEST_UNITS) src/rsa_mont.c $(RSA_IFMA_TEST_SRCS)
# rsa_avx2.c's kernel over a model of each AVX2 instruction in portable C,
# against rsa_mont64.c, on every machine (docs/decisions.md 122), as the
# two rules above build rsa_ifma.c's: test/rsa_avx2_model.c compiles
# rsa_mont.c and rsa_avx2.c under CH_RSA_AVX2_MODEL and second names. The
# binary builds at the 512-byte bound, where the kernel holds its copies
# for digits of 28 and of 27 bits, and bin/rsa_avx2_model_test_384 at the
# 384-byte bound, where it holds those for 28 alone and its arrays take
# another layout. bin/rsa_avx2_equiv_test holds the instructions to the
# model on x86-64; every runner CI draws has AVX2, and on a CPU without it
# the binary skips unless CH_REQUIRE_X86_KERNELS is 1.
RSA_AVX2_MODEL_TEST_UNITS := test/rsa_avx2_model_test.c test/rsa_avx2_model.c
RSA_AVX2_TEST_SRCS := $(filter-out src/rsa_avx2.c,$(RSA_MONT64_SRCS)) src/ct.c src/ct_wipe.c
bin/rsa_avx2_model_test: $(RSA_AVX2_MODEL_TEST_UNITS) src/rsa_mont.c src/rsa_avx2.c $(RSA_AVX2_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_AVX2_MODEL_TEST_UNITS) $(RSA_AVX2_TEST_SRCS)
bin/rsa_avx2_model_test_384: $(RSA_AVX2_MODEL_TEST_UNITS) src/rsa_mont.c src/rsa_avx2.c $(RSA_AVX2_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=384 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_AVX2_MODEL_TEST_UNITS) $(RSA_AVX2_TEST_SRCS)
RSA_AVX2_EQUIV_TEST_UNITS := test/rsa_avx2_equiv_test.c test/rsa_avx2_model.c test/rsa_avx2_instructions.c
bin/rsa_avx2_equiv_test: $(RSA_AVX2_EQUIV_TEST_UNITS) src/rsa_mont.c src/rsa_avx2.c $(RSA_AVX2_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_AVX2_EQUIV_TEST_UNITS) src/rsa_mont.c $(RSA_AVX2_TEST_SRCS)
# avx512_wipe.c's call on the instructions: every vector register and k1
# to k7 set, the call, and each of them read back as zero
# (test/avx512_wipe_test.c). The file is in an x86-64 host object alone,
# so the binary compiles it on x86-64 alone; elsewhere the test's main
# prints SKIP. On a CPU without AVX-512F it skips unless
# CH_REQUIRE_AVX512_IFMA is 1.
bin/avx512_wipe_test: test/avx512_wipe_test.c src/avx512_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/avx512_wipe_test.c \
	  $(AVX512_WIPE_SRCS)
# The same for the signer: rsa_sign.c is the ladder a host object holds
# for a session that does not state its multiply, the code a device object
# runs, and rsa_sign64.c is the CRT signer on 64-bit words beside it. The
# two link under their own names, as a host object holds them, with
# rsa_ifma_sign.c and the wipe of the vector registers, which the signer
# runs on x86-64 for a value that names AVX-512 IFMA, and rsa_mont.c, whose
# rsa_vp1_cpu runs its check there (docs/decisions.md 120).
# test/stack_residue.c copies the stack a call left, for the check that
# its wipes cover what it held, and test/rsa_sign_equiv_pieces.c compiles
# rsa_sign64.c once more under second names, so that the check can call
# that file's static reduction and recombination on their own.
RSA_SIGN_EQUIV_TEST_SRCS := test/rsa_sign_equiv_pieces.c test/stack_residue.c src/rsa_sign.c src/rsa_pss_encode.c \
                            $(RSA_SIGN64_SRCS) $(AVX512_WIPE_SRCS) src/rsa_mont.c $(RSA_MONT64_SRCS) src/sha256.c \
                            $(call hash_hw_of,src/sha256.c) src/ct.c src/ct_wipe.c
bin/rsa_sign_equiv_test: test/rsa_sign_equiv_test.c $(RSA_SIGN_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/rsa_sign_equiv_test.c $(RSA_SIGN_EQUIV_TEST_SRCS)
# The same check with rsa_mont64.c's loops wherever a build would take the
# _addcarry_u64 rows, as bin/rsa_equiv_test_sum holds the loops' words
# (docs/decisions.md 122): gcc's x86-64 build of the signer runs the rows,
# so without this build no x86-64 run reads the loops' wipes.
bin/rsa_sign_equiv_test_loops: test/rsa_sign_equiv_test.c $(RSA_SIGN_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_ADDCARRY=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/rsa_sign_equiv_test.c $(RSA_SIGN_EQUIV_TEST_SRCS)
# rsa_ifma_sign.c's exponentiations against rsa_sign64.c's window, and
# rsa_sign64_sp1 on AVX-512 IFMA against the same call on the window
# (docs/decisions.md 120). test/rsa_ifma_sign_entries.c compiles
# rsa_ifma_sign.c in place of the library's unit, with a count of its
# calls and an entry into its end. bin/rsa_ifma_sign_model_test compiles
# every unit under CH_RSA_IFMA_MODEL, over the lane model, so every
# machine runs the kernel's own text, at the 512-byte bound, where the
# kernel has copies for three to five registers, and its _384 twin at the
# 384-byte bound, where it has three and four.
# bin/rsa_ifma_sign_equiv_test and its twin run the same comparisons on
# the instructions: they have a body on x86-64 alone, and on a CPU
# without AVX-512 IFMA they skip unless CH_REQUIRE_AVX512_IFMA is 1.
RSA_IFMA_SIGN_TEST_UNITS := test/rsa_ifma_sign_test.c test/rsa_ifma_sign_entries.c
RSA_IFMA_SIGN_TEST_SRCS := src/rsa_sign64.c src/rsa_sign64_wipe.c src/rsa_mont64_adx.c src/rsa_sign.c src/rsa_pss_encode.c src/rsa_mont.c $(RSA_MONT64_SRCS) src/sha256.c \
                           $(call hash_hw_of,src/sha256.c) src/ct.c src/ct_wipe.c
bin/rsa_ifma_sign_model_test: $(RSA_IFMA_SIGN_TEST_UNITS) src/rsa_ifma_sign.c $(RSA_IFMA_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_IFMA_SIGN_TEST_UNITS) $(RSA_IFMA_SIGN_TEST_SRCS)
bin/rsa_ifma_sign_model_test_384: $(RSA_IFMA_SIGN_TEST_UNITS) src/rsa_ifma_sign.c $(RSA_IFMA_SIGN_TEST_SRCS) $(HDRS) \
                                  $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL -DCH_RSA_MODULUS_MAX=384 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_IFMA_SIGN_TEST_UNITS) $(RSA_IFMA_SIGN_TEST_SRCS)
bin/rsa_ifma_sign_equiv_test: $(RSA_IFMA_SIGN_TEST_UNITS) src/rsa_ifma_sign.c $(RSA_IFMA_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_IFMA_SIGN_TEST_UNITS) $(RSA_IFMA_SIGN_TEST_SRCS) $(AVX512_WIPE_SRCS)
bin/rsa_ifma_sign_equiv_test_384: $(RSA_IFMA_SIGN_TEST_UNITS) src/rsa_ifma_sign.c $(RSA_IFMA_SIGN_TEST_SRCS) $(HDRS) \
                                  $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=384 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(RSA_IFMA_SIGN_TEST_UNITS) $(RSA_IFMA_SIGN_TEST_SRCS) $(AVX512_WIPE_SRCS)
# What the kernel calls leave on the stack and in the vector registers,
# with the two wipes after each and without them, how far below their
# caller they write, and the stack two secrets leave, on the instructions
# (test/rsa_ifma_sign_residue_test.c). It links the library's units under
# their own names, at each bound, and has a body on x86-64 alone.
RSA_IFMA_SIGN_RESIDUE_SRCS := test/stack_residue.c src/rsa_ifma_sign.c $(RSA_IFMA_SIGN_TEST_SRCS) \
                              $(AVX512_WIPE_SRCS)
bin/rsa_ifma_sign_residue_test: test/rsa_ifma_sign_residue_test.c $(RSA_IFMA_SIGN_RESIDUE_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ test/rsa_ifma_sign_residue_test.c $(RSA_IFMA_SIGN_RESIDUE_SRCS)
bin/rsa_ifma_sign_residue_test_384: test/rsa_ifma_sign_residue_test.c $(RSA_IFMA_SIGN_RESIDUE_SRCS) $(HDRS) \
                                    $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=384 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ test/rsa_ifma_sign_residue_test.c $(RSA_IFMA_SIGN_RESIDUE_SRCS)
# The RSA-PSS verifier's vectors on a host object's public operation:
# bin/rsa_test's main, built as a host object builds its sources. It takes
# the ch_cfg.cpu value it runs under as its argument and calls the
# verifier's entry that takes one, rsa_pss_verify_cpu. check runs it as a
# vector binary (HOST_VECTOR_TESTS): under X86_UNIT_CPU's 0x10d on x86-64
# its vectors run on rsa_ifma.c, which CH_CPU_AVX512_IFMA picks, where the
# CPU has AVX-512 IFMA, and under every other value on rsa_mont64.c.
# bin/x86_kernels_test counts which calls run rsa_ifma.c.
# bin/rsa_pkcs1_test_host is the same for the PKCS#1 v1.5 verifier,
# beside bin/rsa_pkcs1_test.
bin/rsa_test_host: test/rsa_test.c $(call host_srcs,$(RSA_TEST_SRCS)) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/rsa_test.c $(call host_srcs,$(RSA_TEST_SRCS))
# A host object's ChaCha20 against chacha20.c's loop, the paths in one
# binary under their own names: chacha20.c compiles here without
# -DCH_CPU_RUNTIME, so chacha20_xor is the portable loop, as a device
# object runs it, and test/chacha20_equiv_vector.c compiles
# chacha20_vector.c under the define beside it,
# test/chacha20_equiv_sve2.c its SVE2 copy, whose cases run on an arm64
# CPU with SVE2, test/chacha20_equiv_avx2.c the AVX2 kernel, whose cases run on an
# x86-64 CPU with AVX2, and test/chacha20_equiv_avx512.c the AVX-512
# kernel with avx512_wipe.c, whose cases run on one with AVX-512F.
# ct_wipe.c is the wipe of the buffer a vector path's last bytes pass
# through. The line takes HOST_CFLAGS for bin/aes_equiv_test's reason.
CHACHA20_EQUIV_TEST_SRCS := test/chacha20_equiv_vector.c test/chacha20_equiv_sve2.c \
                            test/chacha20_equiv_avx2.c test/chacha20_equiv_avx512.c src/chacha20.c \
                            src/ct.c src/ct_wipe.c test/stack_residue.c
# The one-pass ChaCha20-Poly1305 of an x86-64 host object against the
# two-pass AEAD of the same object, both through aead_seal_cpu and
# aead_open_cpu under two ch_cfg.cpu values (docs/decisions.md 199). Its
# cases run on a CPU with AVX2; on arm64 it compiles to a skip.
AEAD_AVX2_EQUIV_TEST_SRCS := $(call host_srcs,src/aead.c src/chacha20.c src/poly1305.c src/ct.c \
                             src/ct_wipe.c) test/stack_residue.c
bin/aead_avx2_equiv_test: test/aead_avx2_equiv_test.c \
                          $(AEAD_AVX2_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/aead_avx2_equiv_test.c $(AEAD_AVX2_EQUIV_TEST_SRCS)
# The defines under which aead_avx512.c and chacha20_avx512.c compile over
# their lane models, for the tidy pass that reads that build.
AEAD_AVX512_MODEL_DEFS := -DCH_AEAD_AVX512_MODEL -DCH_CHACHA20_AVX512_MODEL -DCH_POLY1305_IFMA_MODEL
# The AVX-512 one pass against the two-pass AEAD of the same object, its own
# text over the lane models on every host in both layouts of a pass's
# groups (test/aead_avx512_model.c and test/aead_avx512_model_halves.c,
# docs/decisions.md 238), and the instructions through aead_seal_cpu and
# aead_open_cpu on a CPU with AVX-512 IFMA (docs/decisions.md 226).
AEAD_AVX512_EQUIV_TEST_SRCS := $(call host_srcs,src/aead.c src/chacha20.c src/poly1305.c src/ct.c \
                               src/ct_wipe.c) test/aead_avx512_model.c \
                               test/aead_avx512_model_halves.c test/stack_residue.c
bin/aead_avx512_equiv_test: test/aead_avx512_equiv_test.c \
                            $(AEAD_AVX512_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/aead_avx512_equiv_test.c $(AEAD_AVX512_EQUIV_TEST_SRCS)
bin/chacha20_equiv_test: test/chacha20_equiv_test.c $(CHACHA20_EQUIV_TEST_SRCS) $(CHACHA_VECTOR_SRCS) \
                         src/avx512_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/chacha20_equiv_test.c $(CHACHA20_EQUIV_TEST_SRCS)
# The four binaries that measure how deep a path of ChaCha20, Poly1305 or
# the one-pass AEAD writes, at -Os. There gcc compiles functions out of line
# that -O2 inlines, so a path can be deeper than the length that its entry
# wipes at -Os alone (docs/decisions.md 377). The compiler takes the last -O
# on the line.
bin/chacha20_equiv_test_os: test/chacha20_equiv_test.c $(CHACHA20_EQUIV_TEST_SRCS) $(CHACHA_VECTOR_SRCS) \
                            src/avx512_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -Os -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/chacha20_equiv_test.c \
	  $(CHACHA20_EQUIV_TEST_SRCS)
bin/aead_avx2_equiv_test_os: test/aead_avx2_equiv_test.c $(AEAD_AVX2_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Os -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/aead_avx2_equiv_test.c $(AEAD_AVX2_EQUIV_TEST_SRCS)
bin/aead_avx512_equiv_test_os: test/aead_avx512_equiv_test.c $(AEAD_AVX512_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Os -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/aead_avx512_equiv_test.c $(AEAD_AVX512_EQUIV_TEST_SRCS)
# The vector Poly1305 against poly1305.c's loop, both in one binary:
# poly1305.c compiles here without -DCH_CPU_RUNTIME, the loop alone on the
# 16x16 decomposition, as a device object runs it, and
# test/poly1305_equiv_vector.c compiles a host object's native copy
# beside it, poly1305_native.c with poly1305_vector_native.c, under the
# define. test/poly1305_equiv_avx2.c compiles poly1305_avx2_native.c, the
# AVX2 kernel the copy holds on x86-64, which the binary runs on a CPU
# with AVX2 (docs/decisions.md 110). test/stack_residue.c copies the
# stack a call left, for the check that the powers of r are gone
# (test/poly1305_equiv_residue.h).
POLY1305_EQUIV_TEST_SRCS := test/poly1305_equiv_vector.c test/poly1305_equiv_avx2.c \
                            test/poly1305_equiv_ifma.c test/poly1305_ifma_model.c test/stack_residue.c \
                            src/poly1305.c src/ct.c src/ct_wipe.c
# The files that the test's units include.
POLY1305_EQUIV_TEST_INCLUDED := src/poly1305_native.c src/poly1305_vector_native.c src/poly1305_vector.c \
                                src/poly1305_avx2_native.c src/poly1305_avx2.c src/poly1305_ifma_native.c \
                                src/poly1305_ifma.c src/avx512_wipe.c
bin/poly1305_equiv_test: test/poly1305_equiv_test.c $(POLY1305_EQUIV_TEST_SRCS) $(POLY1305_EQUIV_TEST_INCLUDED) \
                         $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/poly1305_equiv_test.c $(POLY1305_EQUIV_TEST_SRCS)
bin/poly1305_equiv_test_os: test/poly1305_equiv_test.c $(POLY1305_EQUIV_TEST_SRCS) $(POLY1305_EQUIV_TEST_INCLUDED) \
                            $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -Os -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/poly1305_equiv_test.c $(POLY1305_EQUIV_TEST_SRCS)
# A host object's SHA-256 on the CPU's instructions against sha256.c, and
# the copies of hkdf.c and keysched.c over it against the files under
# their own names, all in one binary under the names the library gives
# them, as a host object holds them (docs/decisions.md 93). It defines
# CH_HASH_SHA384 and the exporter so that every call of the two copied
# files compiles. test/stack_residue.c copies the stack a call left, for
# the check that no value the call computed from a block is still there
# (test/sha2_equiv_residue.h). On a CPU without the instructions the
# binary skips those cases.
# It holds a host object's SHA-512 too (docs/decisions.md 127): sha512.c
# compiles here to its first arm over sha512_compress_blocks.c, the plain
# C every session runs, and test/sha512_portable.c compiles the same
# file's second arm, a device object's, under second names beside it, over
# sha512_compress.c. Those cases run on every CPU.
SHA2_EQUIV_TEST_DEFS := -DCH_CPU_RUNTIME -DCH_HASH_SHA384 $(EXPORTER_DEF)
SHA2_EQUIV_TEST_SRCS := test/stack_residue.c test/sha512_portable.c \
                        $(call host_srcs,src/sha256.c src/hkdf.c src/keysched.c src/sha512.c) src/sha512_compress.c src/ct.c src/ct_wipe.c
bin/sha2_equiv_test: test/sha2_equiv_test.c $(SHA2_EQUIV_TEST_SRCS) src/hkdf.c src/keysched.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(SHA2_EQUIV_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/sha2_equiv_test.c $(SHA2_EQUIV_TEST_SRCS)
# A host object's Keccak on arm64's SHA-3 instructions against sha3.c, the
# portable code CBMC proves (docs/decisions.md 99). test/stack_residue.c
# copies the stack a call left, for the check that no lane the call
# computed is still there (test/sha3_residue.h). In an object
# that holds no such path, and on a CPU without the instructions, the
# binary says so and passes.
SHA3_HW_EQUIV_TEST_SRCS := test/stack_residue.c $(call host_srcs,src/sha3.c) src/ct.c src/ct_wipe.c
bin/sha3_hw_equiv_test: test/sha3_hw_equiv_test.c test/sha3_residue.h \
                        $(SHA3_HW_EQUIV_TEST_SRCS) proof/sha3_reference.h $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/sha3_hw_equiv_test.c $(SHA3_HW_EQUIV_TEST_SRCS)
# ML-KEM's SHA-3 and SHAKE calls on sha3_hw.c against the same calls on
# sha3.c, the code CBMC proves (docs/decisions.md 99, 217 and 339): the
# same keys, ciphertexts and secrets under each value, and each call on the
# path its value names. test/sha3_route_count.c and
# test/sha3_hw_route_count.c count the calls of sha3.c's and sha3_hw.c's
# own code, in place of the two files. test/stack_residue.c copies the
# stack below each call for the search of test/mlkem_noise_residue.h.
# On arm64 it links test/keccak_neon_count.c in keccak_neon.c's place, and
# requires the matrix on the three Keccak states where the value names
# them (docs/decisions.md 343).
MLKEM_HW_EQUIV_TEST_SRCS := test/sha3_route_count.c test/sha3_hw_route_count.c test/stack_residue.c \
                            $(filter-out src/keccak_neon.c src/sha3.c src/sha3_hw.c,$(call host_srcs,src/mlkem.c src/mlkem_poly.c \
                            src/mlkem_sample.c)) test/keccak_neon_count.c src/ct.c src/ct_wipe.c
bin/mlkem_hw_equiv_test: test/mlkem_hw_equiv_test.c $(MLKEM_HW_EQUIV_TEST_SRCS) src/sha3.c src/sha3_hw.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/mlkem_hw_equiv_test.c $(MLKEM_HW_EQUIV_TEST_SRCS)
bin/mlkem_hw_equiv_test_1024: test/mlkem_hw_equiv_test.c $(MLKEM_HW_EQUIV_TEST_SRCS) src/sha3.c src/sha3_hw.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/mlkem_hw_equiv_test.c \
	  $(MLKEM_HW_EQUIV_TEST_SRCS)
# The vector NTT against mlkem_poly.c's loops, the code CBMC proves
# (docs/decisions.md 101). mlkem_poly.c compiles to the same code in a host
# object as in a device object, so the binary links it under its own names.
MLKEM_VECTOR_EQUIV_TEST_SRCS := src/mlkem_poly.c src/mlkem_sample.c src/mlkem_vector.c $(call host_srcs,src/sha3.c) src/ct.c \
                                src/ct_wipe.c
bin/mlkem_vector_equiv_test: test/mlkem_vector_equiv_test.c $(MLKEM_VECTOR_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/mlkem_vector_equiv_test.c \
	  $(MLKEM_VECTOR_EQUIV_TEST_SRCS)
# ML-DSA-87's lanes against the verifier's and the signer's loops, the code
# CBMC proves (docs/decisions.md 172 and 174). On x86-64 the lanes are
# AVX2's, and on a CPU without AVX2 the binary compares the two loops
# alone, unless CH_REQUIRE_X86_KERNELS is 1.
MLDSA_VECTOR_EQUIV_TEST_SRCS := src/mldsa_poly.c src/mldsa_sign_poly.c src/mldsa_vector.c $(call host_srcs,src/sha3.c) \
                                src/ct.c src/ct_wipe.c src/mldsa_sign_pack.c $(AVX512_WIPE_SRCS)
bin/mldsa_vector_equiv_test: test/mldsa_vector_equiv_test.c $(MLDSA_VECTOR_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/mldsa_vector_equiv_test.c \
	  $(MLDSA_VECTOR_EQUIV_TEST_SRCS)
# The calls into mldsa_vector.c that the signer and the verifier make
# under each ch_cfg.cpu value (test/mldsa_runtime_test.c). The binary links
# test/mldsa_vector_count.c in mldsa_vector.c's place, which counts each
# call and runs the loops, and test/mldsa_sha3_count.c in sha3.c's and
# sha3_hw.c's, which counts each SHAKE call on each path and runs sha3.c,
# and test/mldsa_avx2_count.c in mldsa_avx2.c's and keccak_avx2.c's, which
# counts each call into the four-way sampler of A and runs mld_sample_ntt,
# so it gives the same verdict on every host. On arm64 it links
# mldsa_neon.c, and test/keccak_neon_count.c in keccak_neon.c's place,
# which counts the threes of streams of A, the calls for the signer's
# secret streams and each form's permutations, and runs the plain form
# (docs/decisions.md 198 and 343).
MLDSA_RUNTIME_TEST_SRCS := $(MLDSA_SIGN_SRCS) src/mldsa.c src/mldsa_poly.c src/ct.c src/ct_wipe.c \
                           test/mldsa_vector_count.c test/mldsa_sha3_count.c test/mldsa_avx2_count.c \
                           src/mldsa_neon.c test/keccak_neon_count.c
bin/mldsa_runtime_test: test/mldsa_runtime_test.c $(MLDSA_RUNTIME_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/mldsa_runtime_test.c $(MLDSA_RUNTIME_TEST_SRCS)
# ML-DSA-87's four-way sampler of A against mld_sample_ntt, and the
# signer's and the verifier's calls with it against the calls that take no
# value (docs/decisions.md 178). It has a body on x86-64 alone; on another
# target the binary says so and passes.
MLDSA_AVX2_EQUIV_TEST_SRCS := $(call host_srcs,$(MLDSA_SIGN_SRCS) src/mldsa.c src/mldsa_poly.c src/sha3.c) \
                              src/ct.c src/ct_wipe.c test/stack_residue.c
bin/mldsa_avx2_equiv_test: test/mldsa_avx2_equiv_test.c $(MLDSA_AVX2_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/mldsa_avx2_equiv_test.c $(MLDSA_AVX2_EQUIV_TEST_SRCS)
# The two-way Keccak against sha3.c, in each of its two forms, and the
# three states and the samplers over them against sha3.c, mlk_sample_ntt
# and mld_sample_ntt (docs/decisions.md 198 and 343). It has a body on arm64 alone; on another target
# the binary says so and passes.
KECCAK_NEON_EQUIV_TEST_SRCS := $(call host_srcs,src/sha3.c src/mlkem_poly.c src/mlkem_sample.c) src/mldsa_poly.c src/keccak_neon.c \
                               src/mlkem_neon.c src/mldsa_neon.c src/ct.c src/ct_wipe.c test/stack_residue.c
bin/keccak_neon_equiv_test: test/keccak_neon_equiv_test.c $(KECCAK_NEON_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/keccak_neon_equiv_test.c \
	  $(KECCAK_NEON_EQUIV_TEST_SRCS)
# The four-way Keccak against sha3.c, and ML-KEM's copy over it against
# mlkem.c (docs/decisions.md 107). Both have a body on x86-64 alone; on
# another target the binary says so and passes.
MLKEM_AVX2_EQUIV_TEST_SRCS := $(call host_srcs,src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c) src/ct.c src/ct_wipe.c \
                              test/stack_residue.c
bin/mlkem_avx2_equiv_test: test/mlkem_avx2_equiv_test.c $(MLKEM_AVX2_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/mlkem_avx2_equiv_test.c \
	  $(MLKEM_AVX2_EQUIV_TEST_SRCS)
# At K = 4 the row sampler runs one entry on each of the four states.
bin/mlkem_avx2_equiv_test_1024: test/mlkem_avx2_equiv_test.c $(MLKEM_AVX2_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/mlkem_avx2_equiv_test.c \
	  $(MLKEM_AVX2_EQUIV_TEST_SRCS)
# Which SHA-256, which SHA-512 and which SHA-3 a host object's hash calls
# run under each ch_cfg.cpu value (docs/decisions.md 93, 99 and 217).
# test/hash_runtime_sha3_count.c defines sha3.c's four calls that run the
# permutation and the same calls of sha3_hw.c, each as a count and a call
# to sha3.c's code, and the binary links no sha3_hw.c. test/hash_runtime_count.c
# defines sha256.c's three calls that hash, sha512.c's five and the same
# calls of sha256_hw.c and sha512_hw.c, each as a count and a call to
# sha256.c's or sha512.c's code, and the binary links it in place of the
# four files. So no hash instruction runs, the binary gives one verdict on
# every CPU, and its counts say which path the library chose.
# test/hash_runtime_compress_count.c defines sha512_compress_blocks and
# sha512_compress the same way, in place of sha512_compress_blocks.c, and
# its counts say which compression function sha512.c's code then called
# (docs/decisions.md 127). The first binary is a QUIC TRUST=webpki
# object with the suites. Its rows hold a record direction, a QUIC
# level's keys and webpki_ticket.h's three calls (docs/decisions.md 132).
# The second is a TCP server object with the suites and the
# exporter, which a QUIC object does not hold, so the two exporter entries
# have a row. It links srv_auth.c, whose signed content's SHA-256 follows
# the SHA-256 bit, srv_parser.c, whose ClientHello digest follows it too,
# and srv_cookie.c, whose MAC follows it, and x509_client.c with its
# copies, whose certificate hashes follow it (test/hash_runtime_srv.h,
# docs/decisions.md 334). Both link the P-256 signer,
# whose nonce's HMACs follow the SHA-256 bit (p256_sign_cpu). The first
# is a JWS=on object too, and links x25519_wide.c for ed25519_sign, whose
# three hashes follow the SHA-512 bit (docs/decisions.md 330). It links
# rsa.c, rsa_sign.c and rsa_pss_encode.c with the host object's RSA files
# too: the hashes of an RSA-PSS decode and of an encoding follow the
# SHA-256 bit (test/hash_runtime_rsa.h, docs/decisions.md 334). It links
# webpki_sigalg.c with the verifiers it calls, whose hash of a
# certificate's signed bytes follows the bit of its hash, and
# handshake_auth_content.c, whose digest of a CertificateVerify's content
# follows it too (test/hash_runtime_webpki.h). It links ML-KEM-768, whose
# SHA-3 and SHAKE calls follow the value's SHA-3 path
# (test/hash_runtime_mlkem.h, docs/decisions.md 339).
HASH_RUNTIME_COUNTED := src/sha256.c src/sha256_hw.c src/sha512.c $(call sha512_avx2_apart,$(SHA512_HW_SRCS)) \
                        src/sha512_compress_blocks.c
HASH_RUNTIME_TEST_SRCS := test/hash_runtime_count.c test/hash_runtime_compress_count.c test/hash_runtime_sha3_count.c \
                          $(filter-out $(HASH_RUNTIME_COUNTED),$(call host_srcs,src/record.c src/aes.c $(AES_HW_SRCS) \
                          src/gcm.c src/aead.c src/chacha20.c src/poly1305.c src/hkdf.c src/keysched.c src/sha256.c src/sha512.c \
                          src/sha512_compress.c src/p256_sign.c src/p256_scalar.c src/p256_point.c src/p256_field.c \
                          src/buf.c src/ct.c src/ct_wipe.c))
# ML-KEM-768's files for the QUIC TRUST=webpki binary's row, without the
# AVX2 copy, whose calls test/hash_runtime_mlkem.h stands in for, and with
# test/keccak_neon_count.c in keccak_neon.c's place, whose count runs the
# plain form (docs/decisions.md 339).
HASH_RUNTIME_MLKEM_SRCS := src/mlkem.c src/mlkem_poly.c src/mlkem_poly_native.c src/mlkem_sample.c src/mlkem_vector.c \
                           src/mlkem_neon.c test/keccak_neon_count.c
HASH_RUNTIME_QUIC_SRCS := src/quic_packet.c src/quic_keys.c src/quic_initial.c src/quic_aes_soft.c src/webpki_ticket.c \
                          src/x25519_wide.c src/webpki_sigalg.c src/x509_der.c src/handshake_auth_content.c \
                          $(filter-out $(HASH_RUNTIME_TEST_SRCS),$(call host_srcs,src/rsa.c src/rsa_mont.c src/rsa_sign.c src/rsa_pss_encode.c \
                          src/rsa_pkcs1.c src/p256.c src/p384.c src/p384_field.c)) \
                          $(HASH_RUNTIME_MLKEM_SRCS)
bin/hash_runtime_test: test/hash_runtime_test.c $(HASH_RUNTIME_TEST_SRCS) $(HASH_RUNTIME_QUIC_SRCS) src/sha256.c \
                       src/sha512.c src/sha512_compress_blocks.c src/sha3.c src/hkdf.c src/keysched.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI -DCH_JWS $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/hash_runtime_test.c $(HASH_RUNTIME_TEST_SRCS) $(HASH_RUNTIME_QUIC_SRCS)
HASH_RUNTIME_SRV_SRCS := src/srv_auth.c src/srv_cookie.c src/srv_parser.c src/srv_parser_ext.c \
                         src/x509_client.c src/x509_client_ecdsa.c src/x509_client_rsa.c src/x509_der.c src/x509_pem.c
bin/hash_runtime_exporter_test: test/hash_runtime_test.c $(HASH_RUNTIME_TEST_SRCS) src/sha256.c src/sha512.c \
                                src/sha512_compress_blocks.c src/sha3.c src/hkdf.c src/keysched.c $(HASH_RUNTIME_SRV_SRCS) \
                                $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(HOST_SUITE_DEF) $(EXPORTER_DEF) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/hash_runtime_test.c $(HASH_RUNTIME_TEST_SRCS) $(HASH_RUNTIME_SRV_SRCS)
# Which calls an x86-64 host object sends to its kernels under each
# ch_cfg.cpu value (docs/decisions.md 89, 90, 107, 110 and 119 to 122):
# chacha20_avx2.c's AVX2 ChaCha20 and mlkem_avx2.c's copy of ML-KEM, which
# CH_CPU_AVX2 picks, chacha20_avx512.c's AVX-512 ChaCha20, which
# CH_CPU_AVX512_IFMA picks, poly1305_avx2.c's AVX2 Poly1305 and
# poly1305_ifma.c's AVX-512 IFMA Poly1305, which those two bits pick beside
# CH_CPU_CONSTANT_TIME_MULTIPLY, gcm_vaes.c's three VAES entries, which
# CH_CPU_VAES picks beside CH_CPU_CONSTANT_TIME_AES, RSA's public
# operation on rsa_ifma.c, which CH_CPU_AVX512_IFMA picks, and on
# rsa_avx2.c, which CH_CPU_AVX2 picks without it, for the two RSA
# verifiers' entries that take a value, and rsa_ifma_sign.c's
# exponentiations, which CH_CPU_AVX512_IFMA picks beside the multiply bit.
# test/x86_kernels_count.c defines the first ten entries and
# sha512_avx2.c's compression function, which CH_CPU_AVX2 picks for
# SHA-512 and SHA-384 (docs/decisions.md 128),
# test/rsa_ifma_count.c and test/rsa_avx2_count.c the two RSA public
# operations' and test/rsa_ifma_sign_count.c the signer's, each as a count
# and, where the entry computes, a call to the code it stands beside, and
# the binary links the four in place of the kernel sources. It links
# test/hash_runtime_compress_count.c in place of sha512_compress_blocks.c,
# so that function's count is every SHA-512 compression call, on either
# path. So no instruction of a kernel runs, the binary
# runs on every x86-64 CPU, and its counts say which path the library
# chose. It holds a TCP object's record layer and a QUIC object's
# packet calls, so it compiles both under the QUIC and suite defines. What
# the kernels compute is held by the equivalence binaries and by the
# vectors the host binaries run under the kernels' bits.
X86_KERNELS_TEST_SRCS := $(filter-out src/chacha20_avx2.c src/chacha20_avx512.c src/gcm_vaes.c src/gcm_avx512_kernel.c src/keccak_avx2.c \
                           src/keccak_avx512.c \
                           src/mlkem_avx2.c src/sha3_hw.c \
                           src/poly1305_avx2_native.c src/poly1305_ifma_native.c src/rsa_ifma.c src/rsa_avx2.c src/rsa_ifma_sign.c \
                           src/rsa_mont64_adx.c src/avx512_wipe.c $(SHA512_AVX2_UNIT) src/sha512_compress_blocks.c \
                           src/aead_avx2.c src/aead_avx512.c, \
                           $(call host_srcs,src/record.c \
                           src/quic_packet.c src/quic_keys.c src/quic_initial.c src/aes.c $(AES_HW_SRCS) src/quic_aes_soft.c src/gcm.c src/aead.c \
                           src/chacha20.c src/poly1305.c src/hkdf.c src/sha256.c src/sha512.c src/sha512_compress.c src/buf.c src/ct.c src/ct_wipe.c \
                           src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/sha3.c src/rsa.c src/rsa_pkcs1.c src/rsa_mont.c src/rsa_sign.c src/rsa_pss_encode.c)) \
                         test/rsa_ifma_count.c test/rsa_ifma_sign_count.c test/rsa_avx2_count.c \
                         test/rsa_mont64_adx_count.c test/hash_runtime_compress_count.c
bin/x86_kernels_test: test/x86_kernels_test.c test/x86_kernels_count.c $(X86_KERNELS_TEST_SRCS) \
                      src/sha512_compress_blocks.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/x86_kernels_test.c test/x86_kernels_count.c $(X86_KERNELS_TEST_SRCS)
GHASH_EQUIV_TEST_SRCS := test/ghash_equiv_soft.c test/stack_residue.c src/gcm.c src/aes.c $(AES_HW_SRCS) src/quic_aes_soft.c \
                         $(call host_srcs,src/hkdf.c src/sha256.c) src/ct.c src/ct_wipe.c $(AVX512_WIPE_SRCS)
bin/ghash_equiv_test: test/ghash_equiv_test.c $(GHASH_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/ghash_equiv_test.c \
	  $(GHASH_EQUIV_TEST_SRCS)
# The 512-bit AES-GCM kernel against gcm.c's path on gcm_hw.c's 128-bit
# loops, byte for byte, its reads and writes at the ends of its buffers,
# the depth of its frames against the wipe's length, and what its entries
# leave on the stack and in the vector and mask registers
# (test/gcm_avx512_equiv_test.c, docs/decisions.md 130). A TCP host object
# with the suite, whose traffic keys take AES-128 and AES-256. The kernel
# has a body on x86-64 alone, and on a CPU without what CH_CPU_AVX512
# names the binary skips unless CH_REQUIRE_AVX512 is 1.
GCM_AVX512_EQUIV_SRCS := test/stack_residue.c $(call host_srcs,src/gcm.c src/aes.c) $(AES_HW_SRCS) src/ct.c src/ct_wipe.c
bin/gcm_avx512_equiv_test: test/gcm_avx512_equiv_test.c $(GCM_AVX512_EQUIV_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/gcm_avx512_equiv_test.c \
	  $(GCM_AVX512_EQUIV_SRCS)
# The same two rules for the ROLE=server mode, over the role's sources under
# -DCH_ROLE_SERVER. Beside the seven srv sources it links what the implemented
# ones call, which is SRV_BELOW: srv_message.c and srv_cookie.c read and write
# through buf.c, srv_cookie.c calls hkdf.c for the cookie MAC, ct.c for the
# comparison and ct_wipe.c for the wipe, srv_auth.c calls sha256.c for the
# CertificateVerify signed content and ct_wipe.c for the wipes after it, srv.c
# compares ALPN names with ct_memeq, srv_handshake.c wipes its handshake_state
# and fails the session through tlsi_fail, and session.c's alert path pulls the record
# layer, the I/O shim and the key derivation record.c runs with it.
# srv_parser.c reads through buf.c, hashes the frozen fields through sha256.c
# and compares ALPN names with ct_memeq. srv_flight.c adds keysched.c for
# the key schedule and handshake_record.c for the messages it reads, and
# srv_kex.c adds the key exchange: x25519.c, p256_ecdh.c over the P-256
# arithmetic SRV_SIGNERS lists, and the ML-KEM-768 and SHA-3 sources
# every server role carries. x509_client_ecdsa.c and x509_client_rsa.c read
# a client's chain through x509_der.c and verify it with the two verifiers
# SRV_SIGNERS lists. No stub is left in the role.
SRV_BELOW := src/buf.c src/ct.c src/ct_wipe.c src/session.c src/session_report.c src/io.c src/record.c src/aead.c src/chacha20.c src/poly1305.c src/hkdf.c src/sha256.c \
             src/keysched.c src/x25519.c src/p256_ecdh.c src/handshake_record.c src/x509_der.c src/x509_pem.c $(KEX_HYBRID_SRCS)
# The two signers srv_auth.c calls, each with the arithmetic it computes
# over, and the two verifiers its boot-time check calls. Every binary
# that links srv_auth.c links these, and so does the ROLE=server object
# through ROLE_ADD.
SRV_SIGNERS := src/rsa_sign.c src/rsa_pss_encode.c src/rsa.c src/rsa_mont.c src/p256_sign.c src/p256_scalar.c src/p256_point.c \
               src/p256_field.c src/p256.c
bin/srv_auth_test: test/srv_auth_test.c $(SRV_SRCS) $(SRV_BELOW) $(SRV_SIGNERS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/srv_auth_test.c $(SRV_SRCS) \
	  $(SRV_BELOW) $(SRV_SIGNERS)
# The e2e server: this tree's ROLE=server object behind a TCP socket,
# which test/e2e.sh drives OpenSSL's s_client and this tree's own client
# against, a full handshake and then a resumed one each.
bin/tlsserver: test/tls_server.c $(SRV_SRCS) $(SRV_BELOW) $(SRV_SIGNERS) src/tls.c src/tls_entry.c src/tls_write.c \
               src/handshake_post.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/tls_server.c $(SRV_SRCS) \
	  $(SRV_BELOW) $(SRV_SIGNERS) src/tls.c src/tls_entry.c src/tls_write.c src/handshake_post.c
# The same server as a ROLE=both TRUST=webpki object, which asks its
# clients for a certificate when CHSRV_CLIENT_CA and CHSRV_CLIENT_AUTH are
# set (docs/decisions.md 257). test/e2e.sh runs OpenSSL's s_client against
# it with a client certificate and without one.
TLSSERVER_CLIENT_AUTH_SRCS = $(sort $(SRV_CLIENT_AUTH_SRCS) src/pem_files.c src/pem.c src/pem_blocks.c src/base64.c src/x509_pem.c)
bin/tlsserver_client_auth: test/tls_server.c $(TLSSERVER_CLIENT_AUTH_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ test/tls_server.c $(TLSSERVER_CLIENT_AUTH_SRCS)
# The same server under -DCH_SUITE_AES_GCM in a host object, whose
# sessions state the AES instructions (test/tls_server.c), which
# test/e2e.sh drives with s_client restricted to one suite at a time. A
# compiler that fails the host test builds none of it, and e2e says so.
# A host server signs ML-DSA-87 as well (docs/decisions.md 180), so the
# binary holds the signer, its verifier and the PEM files that read its key.
# SRV_BELOW and PEM_READER_SRCS both name src/x509_der.c, and $(sort) keeps
# one of each name.
TLSSERVER_AES_SRCS = $(call host_srcs,$(sort $(SRV_SRCS) $(SRV_BELOW) $(SRV_SIGNERS) src/tls.c src/tls_entry.c \
                       src/tls_write.c src/handshake_post.c src/aes.c $(AES_HW_SRCS) src/gcm.c src/sha512.c \
                       src/sha512_compress.c $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS) $(PEM_READER_SRCS) \
                       $(PEM_FILES_SRCS)))
bin/tlsserver_aes: test/tls_server.c $(TLSSERVER_AES_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_ROLE_SERVER -DCH_SIGN_MLDSA $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/tls_server.c \
	  $(TLSSERVER_AES_SRCS)
# The same server on AES=extern, its AES blocks answered by
# test/aes_extern_hook.c. It needs no AES instruction, so e2e runs it on
# every host.
bin/tlsserver_aes_extern: test/tls_server.c $(SRV_SRCS) $(SRV_BELOW) $(SRV_SIGNERS) src/tls.c src/tls_entry.c \
                          src/tls_write.c src/handshake_post.c src/aes.c $(AES_EXTERN_DEPS) src/gcm.c src/sha512.c \
                          src/sha512_compress.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/tls_server.c \
	  $(SRV_SRCS) $(SRV_BELOW) $(SRV_SIGNERS) src/tls.c src/tls_entry.c src/tls_write.c src/handshake_post.c src/aes.c \
	  $(AES_EXTERN_SRCS) src/gcm.c src/sha512.c src/sha512_compress.c
# The PROFILE=cnsa2 server (docs/decisions.md 162), on each transport's
# blocking or record driver: test/tls_server.c over the packaged host
# object, which test/e2e.sh drives with OpenSSL's s_client and this tree's
# own PROFILE=cnsa2 TRUST=raw-mldsa client. The object compiles each source
# under the flags its own build gives it, so the binary links it rather than
# list the sources again. lib-pair-object prints its path and defines.
CNSA2_SERVER_LIB := PROFILE=cnsa2 ROLE=server TRUST=none RAND=extern
bin/tlsserver_cnsa2: test/tls_server.c $(wildcard src/*.c src/*.h include/chapulin/*.h) $(TESTH)
	@mkdir -p bin
	@lines=$$($(MAKE) --no-print-directory -s lib-pair-object $(CNSA2_SERVER_LIB) \
	  TRANSPORT=tcp-blocking | tail -3); \
	obj=$$(printf '%s\n' "$$lines" | sed -n 1p); def=$$(printf '%s\n' "$$lines" | sed -n 2p); \
	echo "$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/tls_server.c $$obj"; \
	$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/tls_server.c $$obj

# The PROFILE=cnsa2 server's rules at their boundaries
# (test/cnsa2_server_test.c, INV-64), over the sources the profile's
# server object packages under the defines it packages them with, both
# read from this Makefile by print-lib-lists.
bin/cnsa2_server_test: test/cnsa2_server_test.c $(wildcard src/*.c src/*.h include/chapulin/*.h) $(TESTH)
	@mkdir -p bin
	@lines=$$($(MAKE) --no-print-directory -s print-lib-lists $(CNSA2_SERVER_LIB) \
	  TRANSPORT=tcp-blocking | tail -2); \
	srcs=$$(printf '%s\n' "$$lines" | sed -n 1p); def=$$(printf '%s\n' "$$lines" | sed -n 2p); \
	echo "$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_server_test.c <the object's sources>"; \
	$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_server_test.c $$srcs

# The profile server's device arm under ML-DSA-87 (test/srv_client_mldsa_test.c,
# docs/decisions.md 257), over the same sources and defines, with the
# test-only signer, which signs the certificates the test builds at run time
# and the client's CertificateVerify. The profile refuses ROLE=both, so the
# test calls the arm itself, and test/e2e.sh runs the flight.
bin/srv_client_mldsa_test: test/srv_client_mldsa_test.c test/mldsa_sign.c test/mldsa_sign.h test/mldsa_cert.h \
                           $(wildcard src/*.c src/*.h include/chapulin/*.h) $(TESTH)
	@mkdir -p bin
	@lines=$$($(MAKE) --no-print-directory -s print-lib-lists $(CNSA2_SERVER_LIB) \
	  TRANSPORT=tcp-blocking | tail -2); \
	srcs=$$(printf '%s\n' "$$lines" | sed -n 1p); def=$$(printf '%s\n' "$$lines" | sed -n 2p); \
	echo "$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/srv_client_mldsa_test.c test/mldsa_sign.c <the object's sources>"; \
	$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/srv_client_mldsa_test.c test/mldsa_sign.c $$srcs

# The device arm of a server of PROFILE=cnsa2 (docs/decisions.md 257):
# srv_client_device_verify_chain against the spec's verifyMldsa, over the
# sources and the defines of the profile's server object, as
# bin/srv_client_mldsa_test builds, with the test-only signer.
bin/diff_srv_client_mldsa: test/diff_srv_client_mldsa_test.c test/diff_srv_client_mldsa_shapes.h test/mldsa_sign.c \
                           test/mldsa_sign.h test/mldsa_cert.h $(wildcard src/*.c src/*.h include/chapulin/*.h) $(TESTH)
	@mkdir -p bin
	@lines=$$($(MAKE) --no-print-directory -s print-lib-lists $(CNSA2_SERVER_LIB) \
	  TRANSPORT=tcp-blocking | tail -2); \
	srcs=$$(printf '%s\n' "$$lines" | sed -n 1p); def=$$(printf '%s\n' "$$lines" | sed -n 2p); \
	echo "$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_srv_client_mldsa_test.c test/mldsa_sign.c <the object's sources>"; \
	$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_srv_client_mldsa_test.c test/mldsa_sign.c $$srcs

# The device arm of a host server whose client holds an ML-DSA-87 key
# (docs/decisions.md 297): srv_client_device_verify_chain against the
# spec's verifyHost, over the sources and the defines of a host server
# object, with the shapes of bin/diff_srv_client_mldsa.
bin/diff_srv_client_mldsa_host: test/diff_srv_client_mldsa_host_test.c test/diff_srv_client_mldsa_shapes.h \
                                test/mldsa_sign.c test/mldsa_sign.h test/mldsa_cert.h \
                                $(wildcard src/*.c src/*.h include/chapulin/*.h) $(TESTH)
	@mkdir -p bin
	@lines=$$($(MAKE) --no-print-directory -s print-lib-lists $(SRV_MLDSA_LIB) \
	  TRANSPORT=tcp-blocking | tail -2); \
	srcs=$$(printf '%s\n' "$$lines" | sed -n 1p); def=$$(printf '%s\n' "$$lines" | sed -n 2p); \
	echo "$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_srv_client_mldsa_host_test.c test/mldsa_sign.c <the object's sources>"; \
	$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_srv_client_mldsa_host_test.c test/mldsa_sign.c $$srcs

# The ML-DSA-87 identity of a host server outside the profile
# (test/srv_mldsa_identity_test.c, docs/decisions.md 180), over the sources
# the host ROLE=server object packages under its defines, read from this
# Makefile by print-lib-lists as bin/cnsa2_server_test reads the profile's.
SRV_MLDSA_LIB := ROLE=server TRUST=none RAND=extern
bin/srv_mldsa_identity_test: test/srv_mldsa_identity_test.c $(wildcard src/*.c src/*.h include/chapulin/*.h) $(TESTH)
	@mkdir -p bin
	@lines=$$($(MAKE) --no-print-directory -s print-lib-lists $(SRV_MLDSA_LIB) \
	  TRANSPORT=tcp-blocking | tail -2); \
	srcs=$$(printf '%s\n' "$$lines" | sed -n 1p); def=$$(printf '%s\n' "$$lines" | sed -n 2p); \
	echo "$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/srv_mldsa_identity_test.c <the object's sources>"; \
	$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/srv_mldsa_identity_test.c $$srcs

# A host server's device arm under a client's ML-DSA-87 key
# (test/srv_client_mldsa_host_test.c, docs/decisions.md 297), over the same
# sources and defines, with the test-only signer, which signs the
# certificates the test builds at run time and the client's
# CertificateVerify.
bin/srv_client_mldsa_host_test: test/srv_client_mldsa_host_test.c test/mldsa_sign.c test/mldsa_sign.h test/mldsa_cert.h \
                                $(wildcard src/*.c src/*.h include/chapulin/*.h) $(TESTH)
	@mkdir -p bin
	@lines=$$($(MAKE) --no-print-directory -s print-lib-lists $(SRV_MLDSA_LIB) \
	  TRANSPORT=tcp-blocking | tail -2); \
	srcs=$$(printf '%s\n' "$$lines" | sed -n 1p); def=$$(printf '%s\n' "$$lines" | sed -n 2p); \
	echo "$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/srv_client_mldsa_host_test.c test/mldsa_sign.c <the object's sources>"; \
	$(CC) $(HOST_CFLAGS) $$def -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/srv_client_mldsa_host_test.c test/mldsa_sign.c $$srcs

# The role's unit vectors: the messages srv_message.c writes, the cookie
# srv_cookie.c mints and opens, and the ClientHello srv_parser.c reads. It
# links those sources and their dependencies alone, not the whole role,
# because the builders, the cookie and the parser are pure functions over
# caller buffers and touch no session.
SRV_DEPS := src/buf.c src/ct.c src/ct_wipe.c src/sha256.c src/hkdf.c src/aead.c src/chacha20.c src/poly1305.c
# The QUIC server driver end to end: this tree's own ClientHello, built by
# handshake_message.c, through srv_quic.c and out as the flight it pushes.
# It links both sides of the connection on purpose, which no packaged
# object does, so the builder and the parser check each other.
SRV_QUIC_SRCS := src/srv_quic.c src/srv_flight.c src/srv_out.c src/srv_message.c src/srv_cookie.c src/srv_auth.c \
                 src/srv_ticket.c src/srv_resume.c src/srv_kex.c src/srv_alpn.c $(SRV_CLIENT_AUTH_ARM_SRCS) src/p256_ecdh.c $(KEX_HYBRID_SRCS) \
                 src/srv_parser.c src/srv_parser_ext.c src/srv.c src/handshake_message.c src/handshake_record.c \
                 src/quic_fail.c src/quic.c src/quic_entry.c src/session_report.c src/quic_keys.c src/quic_packet.c src/quic_initial.c src/quic_retry.c \
                 src/aes.c src/quic_aes_soft.c src/gcm.c src/quic_config.c src/buf.c src/ct.c src/ct_wipe.c src/sha256.c \
                 src/hkdf.c src/keysched.c src/x25519.c src/chacha20.c src/poly1305.c src/aead.c src/rsa_sign.c src/rsa_pss_encode.c \
                 src/p256_sign.c src/p256_scalar.c src/p256_point.c src/p256_field.c src/p256.c src/rsa.c src/rsa_mont.c \
                 src/quic_token.c $(X509_CLIENT_SRCS) src/x509_der.c src/x509_pem.c
bin/srv_quic_test: test/srv_quic_test.c $(SRV_QUIC_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/srv_quic_test.c \
	  $(SRV_QUIC_SRCS)

# The same main over a ROLE=both TRANSPORT=quic-nonblocking object: the server's QUIC
# sources and the client's, in one binary. A session takes its Initial
# labels from the init call that made it, and only this build can show a
# session taking the wrong ones: a one-role object has one side.
SRV_QUIC_BOTH_SRCS := $(sort $(SRV_QUIC_SRCS) $(QUIC_DRIVER_SRCS))
bin/srv_quic_both_test: test/srv_quic_test.c $(SRV_QUIC_BOTH_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/srv_quic_test.c $(SRV_QUIC_BOTH_SRCS)

# Both QUIC drivers against each other in one ROLE=both object, the one
# colibri links, once per trust mode colibri builds: TRUST=raw-ecdsa for its
# runner image and TRUST=webpki for its local checks. Each resumes a ticket
# from this tree's server; the webpki build also links the chain verifier
# its full handshake would run, which the resumed one never calls.
bin/quic_loop_test: test/quic_loop_test.c $(SRV_QUIC_BOTH_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ test/quic_loop_test.c $(SRV_QUIC_BOTH_SRCS)
# The raw build under RAND=session (docs/decisions.md 77): every case
# above with the client's source and the server's apart, and
# test/quic_loop_session.h's checks of what each source handed out.
bin/quic_loop_session: test/quic_loop_test.c $(SRV_QUIC_BOTH_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(SESSION_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PIN_ECDSA \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/quic_loop_test.c $(SRV_QUIC_BOTH_SRCS)
QUIC_LOOP_WEBPKI_SRCS := $(sort $(SRV_QUIC_BOTH_SRCS) $(WEBPKI_SRCS) $(WEBPKI_CHAIN_SRCS) src/x509_der.c \
                                $(KEX_HYBRID_SRCS) $(WEBPKI_KEX_SRCS))
bin/quic_loop_webpki: test/quic_loop_test.c $(QUIC_LOOP_WEBPKI_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -Itest -o $@ test/quic_loop_test.c $(QUIC_LOOP_WEBPKI_SRCS)
# The same loop under -DCH_SUITE_AES_GCM in a host object, the object
# colibri links for a suite build: each of the three suites over QUIC, full
# and resumed, with a key update (test/quic_loop_suites.h), with both ends
# stating the AES instructions, and the rows of test/quic_loop_runtime.h,
# which set each end's ch_cfg.cpu with and without the AES bit. It links
# test/webpki_ticket_count.c in place of webpki_ticket.c, as
# bin/webpki_loop_aes does, for ch_quic_init (docs/decisions.md 132).
QUIC_LOOP_AES_SRCS := $(filter-out $(AES_IMPL_SRCS),$(QUIC_LOOP_WEBPKI_SRCS)) $(AES_HW_SRCS) src/quic_aes_soft.c
bin/quic_loop_aes: test/quic_loop_test.c test/quic_loop_suites.h test/quic_loop_runtime.h \
                   $(call host_srcs,$(QUIC_LOOP_AES_SRCS)) test/webpki_ticket_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI \
	  -DTEST_WEBPKI_TICKET_COUNTED $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/quic_loop_test.c \
	  $(filter-out src/webpki_ticket.c,$(call host_srcs,$(QUIC_LOOP_AES_SRCS))) test/webpki_ticket_count.c
# QUIC packet and header protection under the two AES-GCM suites against
# an independent computation, the key update and the §6.6 count
# (test/quic_suite_test.c), on the AES instructions of a QUIC host object.
# QUIC_SUITE_TEST_DEVICE_SRCS is the list without a host object's native
# copies, which bin/quic_suite_test_extern, a device object, links.
QUIC_SUITE_TEST_DEVICE_SRCS := src/quic_packet.c src/quic_keys.c src/aes.c $(AES_HW_SRCS) src/quic_aes_soft.c src/gcm.c \
                               src/hkdf.c src/sha256.c src/sha512.c src/sha512_compress.c src/chacha20.c src/poly1305.c src/aead.c src/buf.c src/ct.c \
                               src/ct_wipe.c
QUIC_SUITE_TEST_SRCS := $(call host_srcs,$(QUIC_SUITE_TEST_DEVICE_SRCS))
bin/quic_suite_test: test/quic_suite_test.c test/stack_residue.c $(QUIC_SUITE_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/quic_suite_test.c test/stack_residue.c $(QUIC_SUITE_TEST_SRCS)

# The AES=extern binaries. An AES=extern object runs every AES block on the
# image's ch_aes_block, so these binaries link test/aes_extern_hook.c as
# that hook: quic_aes_soft.c's FIPS 197 cipher under second names, for
# 16-byte and 32-byte keys, which aborts on any other key length. The
# library code under test is aes_extern.c and everything above it, and
# the vectors and the loops are the ones the host binaries run. The suite
# binaries state CH_AES_EXTERN_CONSTANT_TIME on their own lines, because
# ct.h refuses the suite without it; the part behind the hook is this
# host, and the keys are test keys.
# No binary here needs an AES instruction, so every compiler builds them
# and check runs them on every host. The hook includes quic_aes_soft.c,
# which is why that file is a prerequisite and not on a compile line.
AES_EXTERN_SRCS := src/aes_extern.c test/aes_extern_hook.c
AES_EXTERN_DEPS := $(AES_EXTERN_SRCS) src/quic_aes_soft.c
AES_EXTERN_BINS := bin/quic_test_extern bin/aes_suite_test_extern bin/quic_suite_test_extern \
                   bin/webpki_loop_aes_extern bin/quic_loop_aes_extern bin/tcp_blocking_key_limit \
                   bin/webpki_session_aes_extern
# FIPS 197, SP 800-38D and RFC 9001 Appendix A through the hook, AES-256
# included, and what aes_extern.c writes into round_keys at the exact
# bound (test_extern_layout).
bin/quic_test_extern: test/quic_vectors.c src/aes.c $(AES_EXTERN_DEPS) src/gcm.c src/quic_keys.c src/quic_retry.c \
                      src/quic_initial.c src/quic_packet.c src/hkdf.c src/sha256.c src/chacha20.c src/poly1305.c src/aead.c src/buf.c \
                      src/ct.c src/ct_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_AES_EXTERN $(AES_256_TEST_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/quic_vectors.c src/aes.c $(AES_EXTERN_SRCS) src/gcm.c src/quic_keys.c src/quic_retry.c src/quic_initial.c \
	  src/quic_packet.c src/hkdf.c src/sha256.c src/chacha20.c src/poly1305.c src/aead.c src/buf.c src/ct.c src/ct_wipe.c
# TLS_AES_128_GCM_SHA256 in the record layer against RFC 8448's printed
# record, as bin/aes_suite_test runs it.
bin/aes_suite_test_extern: test/aes_suite_test.c src/record.c src/gcm.c src/aes.c $(AES_EXTERN_DEPS) src/aead.c \
                           src/chacha20.c src/poly1305.c src/hkdf.c src/sha256.c src/sha512.c src/sha512_compress.c src/ct.c src/ct_wipe.c src/buf.c \
                           $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/aes_suite_test.c src/record.c src/gcm.c src/aes.c \
	  $(AES_EXTERN_SRCS) src/aead.c src/chacha20.c src/poly1305.c src/hkdf.c src/sha256.c src/sha512.c src/sha512_compress.c \
	  src/ct.c src/ct_wipe.c src/buf.c
# QUIC packet and header protection under both AES suites against the
# independent computation bin/quic_suite_test checks, AES-256 included.
bin/quic_suite_test_extern: test/quic_suite_test.c $(filter-out $(AES_IMPL_SRCS),$(QUIC_SUITE_TEST_DEVICE_SRCS)) \
                            $(AES_EXTERN_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/quic_suite_test.c $(filter-out $(AES_IMPL_SRCS),$(QUIC_SUITE_TEST_DEVICE_SRCS)) $(AES_EXTERN_SRCS)
# This tree's client against this tree's server over QUIC, on the
# AES=extern suite object: the rows bin/quic_loop_aes runs, each suite
# full and resumed. Both ends run the same hook, so a loop alone cannot
# tell a wrong cipher from a right one; the vectors above and the
# Wycheproof and e2e tests are what can. The tcp-nonblocking loop on this
# object, bin/webpki_loop_aes_extern, sits below WEBPKI_LOOP_SRCS.
QUIC_LOOP_AES_EXTERN_SRCS := $(filter-out $(AES_IMPL_SRCS),$(QUIC_LOOP_WEBPKI_SRCS)) $(AES_EXTERN_SRCS)
bin/quic_loop_aes_extern: test/quic_loop_test.c test/quic_loop_suites.h $(QUIC_LOOP_AES_EXTERN_SRCS) \
                          src/quic_aes_soft.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI \
	  $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/quic_loop_test.c $(QUIC_LOOP_AES_EXTERN_SRCS)

# bin/aes_runtime_test runs RFC 9001 and RFC 9369 Appendix A with the
# CH_CPU_CONSTANT_TIME_AES bit and without it, in a QUIC host object, and
# counts which cipher ran each call, through test/aes_runtime_soft.c and
# test/aes_runtime_hw.c, which compile quic_aes_soft.c, aes_hw.c and
# ghash_hw.c in under counting entries; so those three are prerequisites
# and not on the line (docs/decisions.md 81 and 89). test/aes-runtime-qemu.sh
# builds it for x86-64 and runs its half without the bit on a CPU model
# without AES-NI and PCLMULQDQ.
AES_RUNTIME_TEST_SRCS := $(call host_srcs,src/aes.c src/gcm.c src/gcm_vaes.c src/gcm_avx512.c src/gcm_avx512_kernel.c src/quic_initial.c \
                           src/quic_retry.c src/quic_packet.c \
                           src/quic_keys.c src/hkdf.c src/sha256.c src/sha512.c src/sha512_compress.c src/chacha20.c src/poly1305.c src/aead.c \
                           src/buf.c src/ct.c src/ct_wipe.c)
bin/aes_runtime_test: test/aes_runtime_test.c test/aes_runtime_soft.c test/aes_runtime_hw.c test/aes_runtime_arm64_eor3.c \
                      $(AES_RUNTIME_TEST_SRCS) $(AES_HW_SRCS) src/quic_aes_soft.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/aes_runtime_test.c test/aes_runtime_soft.c test/aes_runtime_hw.c test/aes_runtime_arm64_eor3.c $(AES_RUNTIME_TEST_SRCS)

# The tcp-nonblocking server driver, over the same flight sources the blocking
# server builds: srv_tcp_nonblocking.c replaces srv_handshake.c and
# tcp_nonblocking_frame.c comes with the transport, and no
# tcp_nonblocking_step.c, which is the client's table.
SRV_TCP_NONBLOCKING_SRCS := $(filter-out src/srv_handshake.c,$(SRV_SRCS)) src/srv_tcp_nonblocking.c src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/handshake_post.c $(KEX_HYBRID_SRCS) \
                src/handshake_message.c src/handshake_record.c src/record.c src/session.c src/buf.c src/ct.c src/ct_wipe.c src/sha256.c src/hkdf.c src/keysched.c \
                src/x25519.c src/chacha20.c src/poly1305.c src/aead.c src/io.c src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c src/p256_ecdh.c \
                src/p256_scalar.c src/p256_point.c src/p256_field.c src/p256.c src/rsa.c src/rsa_mont.c src/x509_der.c src/x509_pem.c
bin/srv_tcp_nonblocking_test: test/srv_tcp_nonblocking_test.c $(SRV_TCP_NONBLOCKING_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/srv_tcp_nonblocking_test.c \
	  $(SRV_TCP_NONBLOCKING_SRCS)

# Both tcp-nonblocking drivers against each other in one process, under the
# defines of the one object that carries both: ROLE=both
# TRANSPORT=tcp-nonblocking. It is the client half's INV-28 test --
# bin/tlsclient_tcp_nonblocking needs a live server and runs in check-slow,
# so that side's claim was checked once a night. The two filters are the
# ones that arm applies, written the same way here. The list is otherwise
# $(SRCS) whole, like every other test binary, so it also links the
# certificate parsers a raw-rsa object filters out and this program never
# reaches.
TCP_NONBLOCKING_LOOP_SRCS := $(filter-out src/handshake.c,$(SRCS)) src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/tcp_nonblocking_step.c \
                 $(filter-out src/srv_handshake.c,$(SRV_SRCS)) src/srv_tcp_nonblocking.c $(KEX_HYBRID_SRCS) \
                 src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c $(P256_ECDH_SRCS) src/x509_pem.c src/pem_blocks.c src/pem_files.c
bin/tcp_nonblocking_loop_test: test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING $(EXPORTER_DEF) -DCH_KEYLOG \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS)
# The same main with the KEX=pq client, which offers X25519MLKEM768 alone,
# so the server's hybrid half runs against this tree's own client for a
# full handshake and a resumed one. The Makefile refuses KEX beside
# ROLE=both for a packaged object, because the server half would ignore it;
# a test binary may set it, because here it chooses only the client's
# group, which is what the case is about.
bin/tcp_nonblocking_loop_pq: test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_KEX_PQ $(EXPORTER_DEF) \
	  -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS)
# The same KEX=pq main under RAND=session, where each session draws from
# the source its ch_cfg names (docs/decisions.md 77). Every case above runs
# with the client's source and the server's apart, and
# test/tcp_nonblocking_session_tests.h checks what each handed out: the
# draws, a replay from two seeds, the refusals of a configuration with no
# source, and the RSA-PSS salt. KEX=pq is the build whose full handshake
# runs the most draw sites: the ML-KEM seed and the encapsulation
# randomness as well as the scalars, the randoms and the salt.
bin/tcp_nonblocking_loop_session: test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS) $(HDRS) \
                                  $(TESTH)
	@mkdir -p bin
	$(CC) $(SESSION_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_KEX_PQ \
	  $(EXPORTER_DEF) -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS)
# Each tcp-blocking driver against the other role's flight handlers, which
# the test calls from inside the driver's recv callback, under the defines
# of the one object that carries both blocking drivers: ROLE=both
# TRANSPORT=tcp-blocking. It holds both drivers to RFC 9846 section 5.1's
# record boundary (INV-39), which bin/tcp_nonblocking_loop_test holds for
# the other transport. The list is $(SRCS) and the server's sources, the
# way that test's list is.
TCP_BLOCKING_LOOP_SRCS := $(SRCS) $(SRV_SRCS) $(KEX_HYBRID_SRCS) src/rsa_sign.c src/rsa_pss_encode.c src/p256_sign.c \
                          $(P256_ECDH_SRCS) src/x509_pem.c
bin/tcp_blocking_loop_test: test/tcp_blocking_loop_test.c $(TCP_BLOCKING_LOOP_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tcp_blocking_loop_test.c \
	  $(TCP_BLOCKING_LOOP_SRCS)
# The same main as a ROLE=both SUITE=aesgcm host object, whose raw client
# half runs tls.c's raw and ca rules: every case above with both ends
# stating the AES instructions, the rows of test/tcp_blocking_loop_cpu.h
# and test/tcp_blocking_loop_runtime.h's row (docs/decisions.md 81 and 89).
TCP_BLOCKING_LOOP_AES_SRCS = $(call host_srcs,$(TCP_BLOCKING_LOOP_SRCS) src/aes.c $(AES_HW_SRCS) src/gcm.c src/sha512.c \
                               src/sha512_compress.c)
bin/tcp_blocking_loop_aes: test/tcp_blocking_loop_test.c test/tcp_blocking_loop_runtime.h \
                           $(TCP_BLOCKING_LOOP_AES_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/tcp_blocking_loop_test.c $(TCP_BLOCKING_LOOP_AES_SRCS)
# The same main under RAND=session (docs/decisions.md 77): every case above
# with the client's source and the server's apart, and
# test/tcp_blocking_session_tests.h's checks of what each source handed out.
bin/tcp_blocking_loop_session: test/tcp_blocking_loop_test.c $(TCP_BLOCKING_LOOP_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(SESSION_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tcp_blocking_loop_test.c \
	  $(TCP_BLOCKING_LOOP_SRCS)
# The AES-GCM key-usage ceiling between the two tcp-blocking sessions of
# the ROLE=both TRUST=webpki SUITE=aesgcm object, on AES=extern so every
# host builds it: ch_connect against the server's flight handlers, then
# test/key_limit_cases.h's writes across the ceiling each way
# (docs/decisions.md 78). bin/webpki_loop_aes runs the same cases over
# tcp-nonblocking.
TCP_BLOCKING_KEY_LIMIT_SRCS := $(sort $(filter-out src/pem.c src/base64.c src/x509.c src/x509_ca.c,$(TCP_BLOCKING_LOOP_SRCS)) \
                                      $(WEBPKI_SRCS) $(WEBPKI_CHAIN_SRCS) $(WEBPKI_KEX_SRCS))
bin/tcp_blocking_key_limit: test/tcp_blocking_key_limit_test.c $(TCP_BLOCKING_KEY_LIMIT_SRCS) src/aes.c \
                            $(AES_EXTERN_DEPS) src/gcm.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o $@ test/tcp_blocking_key_limit_test.c $(TCP_BLOCKING_KEY_LIMIT_SRCS) src/aes.c $(AES_EXTERN_SRCS) \
	  src/gcm.c
# The TRUST=webpki tcp-nonblocking client against this tree's tcp-nonblocking
# server, over
# the ROLE=both TRANSPORT=tcp-nonblocking TRUST=webpki object's sources: the server
# presents the r2 corpus chain with its leaf key, and a server holding
# another ticket key declines the client's ticket (docs/decisions.md 55).
WEBPKI_LOOP_SRCS := $(sort $(filter-out src/pem.c src/base64.c src/x509.c src/x509_ca.c src/pem_blocks.c src/pem_files.c,$(TCP_NONBLOCKING_LOOP_SRCS)) \
                           $(WEBPKI_SRCS) $(WEBPKI_CHAIN_SRCS) $(WEBPKI_KEX_SRCS))
bin/webpki_loop_tcp_nonblocking: test/webpki_loop_test.c $(WEBPKI_LOOP_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_WEBPKI \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_loop_test.c $(WEBPKI_LOOP_SRCS)
# A server that asks its client for a certificate (docs/decisions.md
# 257), over the ROLE=both TRANSPORT=tcp-blocking TRUST=webpki object's
# sources: ch_srv_accept against a client test/srv_client_auth_script.h
# scripts, which presents the r2 corpus chain and signs with its leaf key.
SRV_CLIENT_AUTH_SRCS := $(sort $(filter-out src/pem.c src/base64.c src/x509.c src/x509_ca.c,$(TCP_BLOCKING_LOOP_SRCS)) \
                               $(WEBPKI_SRCS) $(WEBPKI_CHAIN_SRCS) $(WEBPKI_KEX_SRCS))
bin/srv_client_auth_test: test/srv_client_auth_test.c test/srv_client_auth_script.h test/srv_client_auth_crl_tests.h test/webpki_crl_vectors.h $(SRV_CLIENT_AUTH_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/srv_client_auth_test.c $(SRV_CLIENT_AUTH_SRCS)
# A server that asks its client for a certificate on the device arm
# (docs/decisions.md 257), over the ROLE=both TRANSPORT=tcp-blocking
# object's sources with a pinned server key: ch_srv_accept against a
# client test/srv_client_device_script.h scripts, which presents
# test/x509_client_vectors.h's certificates and signs with their leaves'
# keys, read through pem_files.c's key calls.
SRV_CLIENT_DEVICE_SRCS := $(sort $(TCP_BLOCKING_LOOP_SRCS) $(PEM_FILES_SRCS))
bin/srv_client_device_test: test/srv_client_device_test.c $(SRV_CLIENT_DEVICE_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/srv_client_device_test.c $(SRV_CLIENT_DEVICE_SRCS)
# The same main as a ROLE=both SUITE=aesgcm host object, as
# bin/tcp_blocking_loop_aes is: the device arm's verifiers run a host
# object's P-256 and RSA files under the session's ch_cfg.cpu. Its raw
# client offers ChaCha20 alone, so bin/webpki_loop_aes is what runs the
# arm over a SHA-384 transcript. A host object signs ML-DSA-87 and takes a
# client's ML-DSA-87 key (docs/decisions.md 297), so the binary holds the
# signer and its verifier, and the request lists mldsa87 first.
SRV_CLIENT_DEVICE_HOST_SRCS = $(call host_srcs,$(sort $(SRV_CLIENT_DEVICE_SRCS) src/aes.c $(AES_HW_SRCS) src/gcm.c \
                                src/sha512.c src/sha512_compress.c $(MLDSA_SRCS) $(MLDSA_SIGN_SRCS)))
bin/srv_client_device_host: test/srv_client_device_test.c $(SRV_CLIENT_DEVICE_HOST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_SIGN_MLDSA $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin \
	  -Iinclude -I. -o $@ test/srv_client_device_test.c $(SRV_CLIENT_DEVICE_HOST_SRCS)
# The CRLs a server checks its client's chain against (docs/decisions.md
# 262): the reader over test/webpki_crl_vectors.h's rows, and the check of
# the r2 chain's path under each scope.
bin/webpki_crl_test: test/webpki_crl_test.c test/webpki_crl_vectors.h $(SRV_CLIENT_AUTH_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_crl_test.c $(SRV_CLIENT_AUTH_SRCS)
# The same loop at TX_RECORD=16384, the object stompy links: every row
# above, and test/webpki_loop_tx_record.h's application records of
# CH_TX_PT bytes each way (docs/decisions.md 71). The define is written
# here, as the other loop binaries write theirs, so the binary is the
# same whatever this make was given.
bin/webpki_loop_tx_record: test/webpki_loop_test.c test/webpki_loop_tx_record.h $(WEBPKI_LOOP_SRCS) \
                           $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_WEBPKI \
	  -DCH_TX_PT=16384 -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_loop_test.c $(WEBPKI_LOOP_SRCS)
# The TX_RECORD axis in one target, for check-lib-tx-record: the range
# and the refusals of the headers, make and build.zig, then the loop above.
.PHONY: tx-record-check
tx-record-check: bin/webpki_loop_tx_record
	+./test/tx-record-builds.sh
	./bin/webpki_loop_tx_record
# The same loop under -DCH_SUITE_AES_GCM in a host object, with both ends
# stating the AES instructions: each of the three suites through a full
# handshake and a resumption, a SHA-384 ticket passed over by a SHA-256
# suite, h3spec's suite offer through the real parser
# (test/webpki_loop_suites.h), each end writing across its AES-GCM write
# key's ceiling (test/key_limit_cases.h), and test/webpki_loop_runtime.h's
# rows, which set each end's ch_cfg.cpu with and without the AES bit. A
# TCP host object holds no table, so the bit chooses the suites alone.
# It links test/webpki_ticket_count.c in place of webpki_ticket.c
# (docs/decisions.md 132). The rows of test/webpki_ticket_rows.h then
# count the hashes of each ch_tcp_init. The count also records the cpu
# value of each received ticket's binding.
WEBPKI_LOOP_AES_SRCS = $(call host_srcs,$(WEBPKI_LOOP_SRCS) src/aes.c $(AES_HW_SRCS) src/gcm.c)
bin/webpki_loop_aes: test/webpki_loop_test.c test/webpki_loop_suites.h test/webpki_loop_runtime.h \
                     $(WEBPKI_LOOP_AES_SRCS) test/webpki_ticket_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_WEBPKI \
	  -DTEST_WEBPKI_TICKET_COUNTED $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_loop_test.c \
	  $(filter-out src/webpki_ticket.c,$(WEBPKI_LOOP_AES_SRCS)) test/webpki_ticket_count.c
# Whole handshakes under each value that picks a SHA-2 path
# (docs/decisions.md 334): the same pairing in the same host object, with
# test/hash_runtime_count.c and test/hash_runtime_compress_count.c in place
# of the SHA-2 files, as bin/hash_runtime_test links them. A caller that
# hands a session's hash another value than the session's shows as a call
# on the other path (test/hash_runtime_handshake_test.c).
HASH_RUNTIME_HANDSHAKE_SRCS = $(filter-out $(HASH_RUNTIME_COUNTED) src/sha512_compress.c src/sha3.c src/sha3_hw.c,$(WEBPKI_LOOP_AES_SRCS))
bin/hash_runtime_handshake_test: test/hash_runtime_handshake_test.c $(HASH_RUNTIME_HANDSHAKE_SRCS) src/sha3.c \
                                 test/hash_runtime_count.c test/hash_runtime_compress_count.c \
                                 test/hash_runtime_sha3_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_WEBPKI \
	  $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/hash_runtime_handshake_test.c \
	  $(HASH_RUNTIME_HANDSHAKE_SRCS) test/hash_runtime_count.c test/hash_runtime_compress_count.c \
	  test/hash_runtime_sha3_count.c
# The same loop on the AES=extern suite object, the rows bin/webpki_loop_aes
# runs. Both ends run the same hook, so a loop alone cannot tell a wrong
# cipher from a right one; the vectors and the Wycheproof and e2e tests are
# what can. The rule sits below WEBPKI_LOOP_SRCS, because make expands a
# rule's prerequisites where it reads the rule: above it the list was
# empty, and an edit to a library source left this binary as it was.
bin/webpki_loop_aes_extern: test/webpki_loop_test.c test/webpki_loop_suites.h $(WEBPKI_LOOP_SRCS) \
                            src/aes.c $(AES_EXTERN_DEPS) src/gcm.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_WEBPKI \
	  $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_loop_test.c $(WEBPKI_LOOP_SRCS) src/aes.c \
	  $(AES_EXTERN_SRCS) src/gcm.c
bin/srv_test: test/srv_test.c src/srv_message.c src/srv_cookie.c src/srv_ticket.c src/srv_parser.c \
              src/srv_parser_ext.c $(SRV_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/srv_test.c src/srv_message.c src/srv_cookie.c \
	  src/srv_ticket.c src/srv_parser.c src/srv_parser_ext.c $(SRV_DEPS)
# The flight handlers, in their own binary. test/srv_flight_tests.h defines
# srv_parse_client_hello itself, so the flight cases drive every answer the
# parser's contract admits rather than only the ones a real hello produces;
# that definition and srv_parser.c cannot link into one object.
SRV_FLIGHT_DEPS := src/buf.c src/ct.c src/ct_wipe.c src/sha256.c src/hkdf.c src/keysched.c src/x25519.c src/p256_ecdh.c src/handshake_record.c src/io.c $(KEX_HYBRID_SRCS) \
                   src/record.c src/aead.c src/chacha20.c src/poly1305.c
bin/srv_flight_test: test/srv_flight_test.c $(SRV_FLIGHT_SRCS) $(SRV_FLIGHT_DEPS) $(SRV_SIGNERS) \
                     $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/srv_flight_test.c $(SRV_FLIGHT_SRCS) \
	  $(SRV_FLIGHT_DEPS) $(SRV_SIGNERS)
# SHA-512 and SHA-384 vectors and the streaming contract. Its own binary,
# out of the packaged object like sha3: only TRUST=webpki links sha512.c.
# Both arms of sha512.c wipe through ct_wipe (docs/decisions.md 127 and 270).
SHA512_TEST_SRCS := src/sha512.c src/sha512_compress.c src/ct_wipe.c
bin/sha512_test: test/sha512_test.c $(SHA512_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/sha512_test.c $(SHA512_TEST_SRCS)
# HMAC-SHA-384 and the SHA-384 key schedule against RFC 4231 and a
# published TLS_AES_256_GCM_SHA384 trace. -DCH_HASH_SHA384 turns SHA-384
# on in hkdf.c without the AES suite, which needs the AES instructions, so
# this runs on every host.
HKDF384_SRCS := src/hkdf.c src/keysched.c src/sha256.c src/sha512.c src/sha512_compress.c src/ct.c src/ct_wipe.c
bin/hkdf384_test: test/hkdf384_test.c $(HKDF384_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_HASH_SHA384 -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/hkdf384_test.c $(HKDF384_SRCS)
# P-384 ECDSA verification against RFC 6979 A.2.6 and openssl, and PKCS#1
# v1.5 against openssl: their own binaries, out of the packaged object
# like sha3, until TRUST=webpki links them.
P384_TEST_SRCS := src/p384.c src/p384_field.c src/buf.c src/sha512.c src/sha512_compress.c src/ct_wipe.c
bin/p384_test: test/p384_test.c $(P384_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/p384_test.c $(P384_TEST_SRCS)
# The same vectors on a host object's verifier, as bin/rsa_test_host runs
# RSA's: p384.c compiles the arm that calls p384_wide_verify.c
# (docs/decisions.md 97). It takes no ch_cfg.cpu value, because no bit
# picks P-384's verifier. ct_wipe.c links for sha512_hw.c, which host_srcs
# writes beside sha512.c and which wipes its working state.
P384_TEST_HOST_SRCS := $(call host_srcs,$(P384_TEST_SRCS))
bin/p384_test_host: test/p384_test.c $(P384_TEST_HOST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/p384_test.c $(P384_TEST_HOST_SRCS)
# A host object's P-384 against the portable files (docs/decisions.md 97):
# the field routine by routine, and then the verifier's verdicts. The
# binary compiles as a host object compiles its sources, so p384.c is the
# arm that calls p384_wide_verify.c and p384_field.c has no body, and
# test/p384_portable.c compiles what a device object holds beside them,
# the verifier under a second name.
P384_EQUIV_TEST_SRCS := src/p384.c src/p384_field.c $(P384_WIDE_SRCS) src/buf.c
P384_EQUIV_TEST_UNITS := test/p384_equiv_test.c test/p384_equiv_field.c test/p384_equiv_sign.c \
                         test/p384_portable.c
bin/p384_equiv_test: $(P384_EQUIV_TEST_UNITS) $(P384_EQUIV_TEST_SRCS) $(HDRS) $(TESTH) \
                     test/p384_equiv.h test/p384_portable.h
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(P384_EQUIV_TEST_UNITS) \
	  $(P384_EQUIV_TEST_SRCS)
# The constant-time P-256 field arithmetic, against vectors Python
# computed. Its own binary for the same reason: nothing links
# p256_field.c until the P-256 key exchange lands, and the module is
# testable without the rest of the stack. The CH_CT_WIDEMUL binary beside
# ct-widemul-check below runs the same vectors over ct.h's multiply
# decomposition, the form that ships to a target whose widening multiply
# is variable time (https://github.com/c4milo/chapulin/issues/53).
P256_FIELD_TEST_SRCS := src/p256_field.c
bin/p256_field_test: test/p256_field_test.c $(P256_FIELD_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/p256_field_test.c $(P256_FIELD_TEST_SRCS)
# Constant-time P-256 ECDH: key pairs, shared secrets, the points it
# refuses and the scalar boundary. Its own binary, like p384_test,
# because only the server roles and the TRUST=webpki client link
# p256_ecdh.c, and bin/unit builds neither.
P256_ECDH_TEST_SRCS := src/p256_ecdh.c src/p256_point.c src/p256_scalar.c src/p256_field.c src/ct.c src/ct_wipe.c
bin/p256_ecdh_test: test/p256_ecdh_test.c $(P256_ECDH_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/p256_ecdh_test.c $(P256_ECDH_TEST_SRCS)
# ECDSA P-256 signing against Python's integers and RFC 6979 A.2.5, the
# hedged form against the same generator's fixed-noise vectors, and every
# signature checked again by the independent verifier in p256.c. Its own
# binary, out of the packaged object like p384_test: no client links a
# signer, and the module stays testable without the rest of the stack.
# p256.c is on the line as the cross-check, not as a dependency --
# p256_sign.c calls nothing in it, which is the whole point of the file
# (p256_sign.h).
P256_SIGN_SRC := src/p256_sign.c src/p256_scalar.c src/p256_point.c src/p256_field.c src/p256.c src/sha256.c src/hkdf.c src/buf.c src/ct.c src/ct_wipe.c
bin/p256_sign_test: test/p256_sign_test.c $(P256_SIGN_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/p256_sign_test.c $(P256_SIGN_SRC)
# The signer's two checks against injected faults (docs/decisions.md 153):
# test/p256_sign_fault_test.c changes one word of k*G or of s through the
# hooks CH_P256_SIGN_FAULT_TEST compiles into p256_sign.c, and requires
# each entry to refuse and to leave the caller's buffer as it was. No
# library object takes the define. The host twin runs both multiplies,
# so the wide field's check and the 32-bit one each see the faults.
P256_SIGN_FAULT_DEF := -DCH_P256_SIGN_FAULT_TEST
bin/p256_sign_fault_test: test/p256_sign_fault_test.c $(P256_SIGN_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(P256_SIGN_FAULT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/p256_sign_fault_test.c \
	  $(P256_SIGN_SRC)
RSA_PKCS1_TEST_SRCS := src/rsa_pkcs1.c src/rsa.c src/rsa_mont.c src/sha256.c src/sha512.c src/sha512_compress.c src/ct.c src/ct_wipe.c
bin/rsa_pkcs1_test: test/rsa_pkcs1_test.c $(RSA_PKCS1_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/rsa_pkcs1_test.c $(RSA_PKCS1_TEST_SRCS)
# The same vectors on a host object's public operation, through
# rsa_pkcs1_verify_cpu under the value it takes as its argument, as
# bin/rsa_test_host runs the RSA-PSS ones.
bin/rsa_pkcs1_test_host: test/rsa_pkcs1_test.c $(call host_srcs,$(RSA_PKCS1_TEST_SRCS)) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/rsa_pkcs1_test.c $(call host_srcs,$(RSA_PKCS1_TEST_SRCS))
# The TRUST=webpki date reader and hostname matcher at their boundaries:
# their own binaries, out of the raw and ca objects like sha512, each
# over the DER primitives it reads through.
WEBPKI_TIME_SRC := src/webpki_time.c src/x509_der.c src/buf.c src/ct.c src/ct_wipe.c
WEBPKI_NAME_SRC := src/webpki_name.c src/x509_der.c src/buf.c src/ct.c src/ct_wipe.c
bin/webpki_time_test: test/webpki_time_test.c $(WEBPKI_TIME_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_time_test.c $(WEBPKI_TIME_SRC)
bin/webpki_name_test: test/webpki_name_test.c $(WEBPKI_NAME_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_name_test.c $(WEBPKI_NAME_SRC)
# The TRUST=webpki public-key reader and signature dispatch: their own
# binaries, out of the raw and ca objects like sha512. Both build with
# RSA_WIDE_DEF, -DCH_RSA_MODULUS_MAX=512, so the RSA-4096 key is the last
# one the modulus gate admits, as the webpki object will. The dispatch
# binary links every verifier and both hashes it calls.
WEBPKI_SPKI_SRC := src/webpki_spki.c src/x509_der.c src/buf.c src/ct.c src/ct_wipe.c
WEBPKI_SIGALG_SRC := src/webpki_sigalg.c $(WEBPKI_SPKI_SRC) src/sha256.c src/sha512.c src/sha512_compress.c src/p256.c \
                     src/p384.c src/p384_field.c src/rsa_pkcs1.c src/rsa.c src/rsa_mont.c
bin/webpki_spki_test: test/webpki_spki_test.c $(WEBPKI_SPKI_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_spki_test.c $(WEBPKI_SPKI_SRC)
bin/webpki_sigalg_test: test/webpki_sigalg_test.c $(WEBPKI_SIGALG_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_sigalg_test.c $(WEBPKI_SIGALG_SRC)
# The TRUST=webpki certificate parser and extension walk: one binary over
# both files, the chain corpus and the boundary mutants. The parser calls
# webpki_read_sigalg, so the binary links the dispatch's sources too, and
# it builds with RSA_WIDE_DEF so the captured RSA-4096 keys pass the
# modulus gate. The parse holds a chain entry's values to the checks of
# WEBPKI_VALUES_SRCS, which compile only under -DCH_TRUST_WEBPKI, and the
# test compares its answer with webpki_values.c's (docs/decisions.md 265).
WEBPKI_CERT_SRC := src/webpki_cert.c src/webpki_ext.c src/webpki_time.c src/webpki_values.c $(WEBPKI_VALUES_SRCS) \
                   $(WEBPKI_SIGALG_SRC)
bin/webpki_cert_test: test/webpki_cert_test.c $(WEBPKI_CERT_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_cert_test.c \
	  $(WEBPKI_CERT_SRC)
# The TRUST=webpki chain walk: the corpus and the captures through
# webpki_verify_chain, plus the lists that test reframes to reach the
# bounds. It builds with -DCH_TRUST_WEBPKI rather than RSA_WIDE_DEF,
# because ch_cfg declares the anchors, the hostname and the clock only
# there, and that define widens the modulus gate the same way.
WEBPKI_CHAIN_TEST_SRC := src/webpki.c src/webpki_name.c src/peer_chain.c $(WEBPKI_CERT_SRC)
bin/webpki_chain_test: test/webpki_chain_test.c $(WEBPKI_CHAIN_TEST_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_chain_test.c $(WEBPKI_CHAIN_TEST_SRC)

# The PEM calls against real files and at their boundaries
# (test/pem_files_test.c). The test compiles as the ROLE=both
# TRUST=webpki object that exports all three, and as its host object. It
# links the chain walk, so the anchors a bundle decodes to verify the
# chains they anchor. It links test/stack_residue.c, which copies the
# stack the key call leaves. The host binary links the copies that count
# the calls into the files built on the multiply (widemul_counted). So
# its rows read which copy computed a key's point under each cpu value.
# It links the sources those copies call too, PEM_FILES_COUNT_SRCS.
PEM_FILES_TEST_SRCS := $(sort $(PEM_READER_SRCS) $(PEM_FILES_SRCS) $(P256_ECDH_SRCS) \
                         $(WEBPKI_CHAIN_TEST_SRC) src/rsa_sign.c src/rsa_pss_encode.c src/webpki_crl.c)
PEM_FILES_TEST_DEFS := -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI $(RSA_WIDE_DEF)
bin/pem_files_test: test/pem_files_test.c test/stack_residue.c $(PEM_FILES_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/pem_files_test.c \
	  test/stack_residue.c $(PEM_FILES_TEST_SRCS)
PEM_FILES_COUNT_SRCS := src/aead.c src/chacha20.c src/hkdf.c src/sha256.c src/sha3.c src/ct.c src/ct_wipe.c src/buf.c src/record.c \
                        src/p256.c src/p256_sign.c src/rsa.c src/rsa_mont.c
PEM_FILES_HOST_SRCS := $(sort $(PEM_FILES_TEST_SRCS) $(PEM_FILES_COUNT_SRCS))
# ch_mldsa_key_from_pem against OpenSSL 3.5's files (test/pem_files_mldsa_test.c,
# docs/decisions.md 159), as a ROLE=server device object with
# -DCH_SIGN_MLDSA, the define of the object that signs ML-DSA-87. No
# packaged object takes the define yet.
PEM_FILES_MLDSA_TEST_SRCS := $(sort $(PEM_READER_SRCS) $(PEM_FILES_SRCS) $(P256_ECDH_SRCS) \
                               $(MLDSA_SIGN_SRCS) src/mldsa.c src/mldsa_poly.c src/sha3.c src/ct.c src/ct_wipe.c src/buf.c \
                               src/rsa_sign.c src/rsa_pss_encode.c src/rsa.c src/rsa_mont.c src/sha256.c)
bin/pem_files_mldsa_test: test/pem_files_mldsa_test.c test/stack_residue.c $(PEM_FILES_MLDSA_TEST_SRCS) \
                          $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_SIGN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/pem_files_mldsa_test.c \
	  test/stack_residue.c $(PEM_FILES_MLDSA_TEST_SRCS)
# ch_rsa_key_from_pem against OpenSSL's files and keys the test writes
# (test/pem_files_rsa_test.c, docs/decisions.md 184). It builds as a
# ROLE=server device object, whose key holds n and d alone. It builds
# again as a ROLE=both TRUST=webpki host object with CH_RSA_MODULUS_MAX
# 512, whose key holds the five CRT values too, and which signs on
# rsa_sign64.c under the multiply bit.
PEM_FILES_RSA_TEST_SRCS := $(sort $(PEM_READER_SRCS) $(PEM_FILES_SRCS) $(P256_ECDH_SRCS) \
                             src/rsa_sign.c src/rsa_pss_encode.c src/rsa.c src/rsa_mont.c src/sha256.c src/ct.c src/ct_wipe.c src/buf.c)
bin/pem_files_rsa_test: test/pem_files_rsa_test.c test/stack_residue.c $(PEM_FILES_RSA_TEST_SRCS) \
                        $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/pem_files_rsa_test.c \
	  test/stack_residue.c $(PEM_FILES_RSA_TEST_SRCS)
# The host object's pem_files.c holds ch_crls_from_pem, which reads each
# CRL through webpki_crl.c (docs/decisions.md 262), so its build links the
# reader and the certificate files it calls.
PEM_FILES_RSA_HOST_SRCS := $(sort $(PEM_FILES_RSA_TEST_SRCS) $(WEBPKI_CERT_SRC) src/webpki_crl.c)
bin/pem_files_rsa_host: test/pem_files_rsa_test.c test/stack_residue.c \
                        $(call host_srcs,$(PEM_FILES_RSA_HOST_SRCS)) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI \
	  $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/pem_files_rsa_test.c test/stack_residue.c \
	  $(call host_srcs,$(PEM_FILES_RSA_HOST_SRCS))
bin/pem_files_host: $(SHA512_AVX2_UNIT)
bin/pem_files_host: test/pem_files_test.c test/stack_residue.c $(PEM_FILES_HOST_SRCS) $(WIDEMUL_COUNT_UNITS) \
                    test/widemul_runtime_count.c $(RSA_MONT64_SRCS) test/rsa_ifma_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/pem_files_test.c test/stack_residue.c $(call widemul_counted,$(PEM_FILES_HOST_SRCS))
# certificate_request.h's calls (docs/decisions.md 363): a key OpenSSL made,
# whose file must be the bytes OpenSSL writes, each request's fields and
# signature read back, the longest request, each name the rule refuses and
# each other refusal. ch_p256_key_from_pem reads every file back.
CERTIFICATE_REQUEST_TEST_SRCS := $(call host_srcs,$(sort $(PEM_FILES_HOST_SRCS) src/certificate_request.c src/certificate_write.c \
                                 src/p256_key_pem.c src/poly1305.c))
bin/certificate_request_test: $(SHA512_AVX2_UNIT)
bin/certificate_request_test: test/certificate_request_test.c $(CERTIFICATE_REQUEST_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/certificate_request_test.c $(CERTIFICATE_REQUEST_TEST_SRCS)
# ch_certificate_sign (docs/decisions.md 364): the signed part of two
# certificates OpenSSL wrote, byte for byte, both walks over a certificate
# of each purpose, a request and an authority with a byte changed, each length
# of a name, each buffer and each other refusal.
CERTIFICATE_SIGN_TEST_SRCS := $(sort $(CERTIFICATE_REQUEST_TEST_SRCS) $(call host_srcs,$(sort src/certificate_sign.c \
                              src/ca_certificate_sign.c src/tbs_certificate.c src/certificate_sign_read.c $(WEBPKI_CHAIN_TEST_SRC))))
bin/certificate_sign_test: $(SHA512_AVX2_UNIT)
bin/certificate_sign_test: test/certificate_sign_test.c $(CERTIFICATE_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/certificate_sign_test.c $(CERTIFICATE_SIGN_TEST_SRCS)
# ch_ca_certificate_sign (docs/decisions.md 369) on the same sources: the
# signed parts of a root and of an intermediate against OpenSSL's, and the
# walks of webpki.c over paths of two certificates.
bin/ca_certificate_sign_test: $(SHA512_AVX2_UNIT)
bin/ca_certificate_sign_test: test/ca_certificate_sign_test.c $(CERTIFICATE_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/ca_certificate_sign_test.c $(CERTIFICATE_SIGN_TEST_SRCS)

# Parser strictness: drives the ServerHello/EE parsers directly; their
# whole dependency closure is handshake_parser.c, handshake_parser_ee.c
# and buf.c.
HANDSHAKE_STRICT_SRCS := src/handshake_parser.c src/handshake_parser_ee.c src/buf.c
bin/handshake_strict_test: test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS)

# The TRUST=webpki arms of the same parsers: the server_name
# acknowledgement, the ALPN selection and the server_certificate_type in
# EncryptedExtensions, and the three CertificateVerify schemes, with the
# PKCS#1 v1.5 two refused.
bin/handshake_strict_webpki: test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS)

# The TRUST=webpki session surface: ch_connect's config rules, the
# ClientHello bytes and the fail-closed handshake, linked over the
# sources that object packages. It links test/webpki_ticket_count.c in
# place of webpki_ticket.c, and so does bin/webpki_session_host. The rows
# of test/webpki_ticket_rows.h then count the hashes of each ch_connect
# (docs/decisions.md 132). Every webpki client offers the hybrid
# (docs/decisions.md 53), so the ML-KEM and SHA-3 sources are on the list
# and there is one build, not one per KEX value.
WEBPKI_TEST_SRCS := $(sort $(filter-out src/x509.c src/x509_ca.c,$(SRCS)) $(WEBPKI_CHAIN_SRCS) \
                    $(filter-out $(SRCS),$(WEBPKI_SRCS)) $(KEX_HYBRID_SRCS) $(WEBPKI_KEX_SRCS) $(WEBPKI_SIGN_SRCS) \
                    $(PEM_READER_SRCS) $(PEM_FILES_SRCS))
bin/webpki_session_test: test/webpki_session_test.c $(WEBPKI_TEST_SRCS) test/webpki_ticket_count.c $(HDRS) \
                         $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -DTEST_WEBPKI_TICKET_COUNTED -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_session_test.c \
	  $(filter-out src/webpki_ticket.c,$(WEBPKI_TEST_SRCS)) test/webpki_ticket_count.c
# The TRUST=webpki CertificateVerify arm: hsa_server_auth over a corpus
# chain and the signatures test/webpki_auth_vectors.h carries, linked
# over the same sources the session test uses, because the flight runs
# through the record reader and the chain walk to reach that arm.
bin/webpki_auth_test: test/webpki_auth_test.c $(WEBPKI_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_auth_test.c $(WEBPKI_TEST_SRCS)
# A TRUST=webpki client's own certificate (handshake_client_auth.c,
# docs/decisions.md 257): the slot rule, the scheme, the Certificate's
# frame and each slot's CertificateVerify, over the same sources.
bin/handshake_client_auth_test: test/handshake_client_auth_test.c $(WEBPKI_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/handshake_client_auth_test.c $(WEBPKI_TEST_SRCS)
# The TRUST=webpki EncryptedExtensions flight handler: what the
# ClientHello asked for reaches the parser, and the certificate type the
# server selected reaches ch_tls.server_cert_type.
bin/webpki_encrypted_exts_test: test/webpki_encrypted_exts_test.c $(WEBPKI_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_encrypted_exts_test.c $(WEBPKI_TEST_SRCS)

# TRUST=webpki resumption (webpki_ticket.h) over both TCP drivers: the
# blocking one, and TRANSPORT=tcp-nonblocking's, which drops handshake.c for
# tcp_nonblocking.c, tcp_nonblocking_frame.c and tcp_nonblocking_step.c.
# The mock server signs the CertificateVerify of a declined ticket with the
# r2 corpus leaf key. WEBPKI_TEST_SRCS holds the P-256 signer already,
# because a client signs with it when it presents a chain
# (docs/decisions.md 257).
bin/webpki_resume_test: test/webpki_resume_test.c $(WEBPKI_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_resume_test.c $(WEBPKI_TEST_SRCS)
WEBPKI_TCP_NONBLOCKING_SRCS := $(filter-out src/handshake.c,$(WEBPKI_TEST_SRCS)) src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/tcp_nonblocking_step.c
bin/webpki_resume_tcp_nonblocking: test/webpki_resume_test.c $(WEBPKI_TCP_NONBLOCKING_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_resume_test.c \
	  $(WEBPKI_TCP_NONBLOCKING_SRCS)

# The same main in the client that offers all three cipher suites
# (docs/decisions.md entries 45 and 58), so the mock can select either
# AES-GCM suite. The suite define needs a host object, so this binary
# builds only where HOST_TARGET found a host compiler, like
# bin/aes_suite_test. Its client states the AES instructions, so its hello
# lists the AES-first order, and the rows of test/webpki_suite_cases.h
# that clear the bit offer ChaCha20 alone and refuse a list that names an
# AES-GCM suite (docs/decisions.md 81 and 89).
WEBPKI_TEST_AES_SRCS = $(call host_srcs,$(WEBPKI_TEST_SRCS) src/aes.c $(AES_HW_SRCS) src/gcm.c)
bin/webpki_session_aes: test/webpki_session_test.c $(WEBPKI_TEST_AES_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRUST_WEBPKI $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_session_test.c \
	  $(WEBPKI_TEST_AES_SRCS)
# The same main on the AES=extern suite object, through
# test/aes_extern_hook.c, on every host. Its ClientHello lists ChaCha20
# first where bin/webpki_session_aes lists AES-256-GCM first
# (docs/decisions.md 80). The rule sits below WEBPKI_TEST_SRCS for the
# reason bin/webpki_loop_aes_extern's does.
bin/webpki_session_aes_extern: test/webpki_session_test.c $(WEBPKI_TEST_SRCS) src/aes.c $(AES_EXTERN_DEPS) \
                               src/gcm.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/webpki_session_test.c \
	  $(WEBPKI_TEST_SRCS) src/aes.c $(AES_EXTERN_SRCS) src/gcm.c

# Certificate grammar strictness: one binary per PIN, because the
# profile's grammar is the build's grammar.
X509STRICT_SRC := test/x509_strict_test.c src/pem.c src/base64.c src/x509.c src/x509_der.c src/x509_ca.c src/buf.c src/sha256.c src/ct.c \
                  src/ct_wipe.c

# The provisioning tool the e2e suite feeds real openssl armour to.
PEMKEY_SRC := test/pemkey.c src/pem.c src/base64.c src/x509.c src/x509_der.c src/x509_ca.c src/buf.c src/sha256.c src/ct.c src/ct_wipe.c
bin/pemkey: $(PEMKEY_SRC) src/rsa.c src/rsa_mont.c $(HDRS)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(PEMKEY_SRC) src/rsa.c src/rsa_mont.c

bin/pemkey_ecdsa: $(PEMKEY_SRC) src/p256.c $(HDRS)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(PEMKEY_SRC) src/p256.c
X509STRICT_RSA_SRCS := $(X509STRICT_SRC) src/rsa.c src/rsa_mont.c
X509STRICT_ECDSA_SRCS := $(X509STRICT_SRC) src/p256.c
# The ML-DSA-87 profile (docs/decisions.md 157), whose certificates
# test/x509_mldsa_test.c builds and signs at run time with the test-only
# signer.
X509STRICT_MLDSA_SRCS := test/x509_mldsa_test.c src/pem.c src/base64.c src/x509.c src/x509_der.c src/x509_ca.c src/buf.c src/sha256.c \
                         src/ct.c src/ct_wipe.c src/mldsa.c src/mldsa_poly.c src/sha3.c test/mldsa_sign.c
bin/x509strict_mldsa: $(X509STRICT_MLDSA_SRCS) $(HDRS) $(TESTH) test/mldsa_cert.h test/mldsa_sign.h
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 $(AES_EXTERN_SUITE_DEF) -DCH_PIN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(X509STRICT_MLDSA_SRCS)
bin/x509strict: $(X509STRICT_RSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(X509STRICT_RSA_SRCS)

bin/x509strict_ecdsa: $(X509STRICT_ECDSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(X509STRICT_ECDSA_SRCS)

# The chain a client sends to a server (src/x509_client.h, docs/decisions.md
# 257): the two copies of x509.c and the call that picks one. The second
# binary has an ECDSA build's CH_X509_MAX and CH_X509_KEY_MAX, which a copy
# must not read.
X509_CLIENT_TEST_SRCS := test/x509_client_test.c $(X509_CLIENT_SRCS) src/x509_der.c src/x509_pem.c src/buf.c src/sha256.c src/ct.c src/ct_wipe.c \
                         src/p256.c src/rsa.c src/rsa_mont.c
bin/x509_client_test: $(X509_CLIENT_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(X509_CLIENT_TEST_SRCS)

bin/x509_client_test_ecdsa: $(X509_CLIENT_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ $(X509_CLIENT_TEST_SRCS)

# The profile's copy (docs/decisions.md 257): x509_client_mldsa.c, whose
# certificates test/x509_client_mldsa_test.c builds and signs at run time
# with the test-only signer. CH_X509_CLIENT_TEST gives the object the
# verifier a server of the profile holds.
X509_CLIENT_MLDSA_TEST_SRCS := test/x509_client_mldsa_test.c $(X509_CLIENT_SRCS) src/x509_der.c src/x509_pem.c src/buf.c \
                               src/sha256.c src/ct.c src/ct_wipe.c src/mldsa.c src/mldsa_poly.c src/sha3.c test/mldsa_sign.c
bin/x509_client_test_mldsa: $(X509_CLIENT_MLDSA_TEST_SRCS) $(HDRS) $(TESTH) test/mldsa_cert.h test/mldsa_sign.h
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 $(AES_EXTERN_SUITE_DEF) -DCH_X509_CLIENT_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ $(X509_CLIENT_MLDSA_TEST_SRCS)

# Sequence differential: every server message sequence to a bounded depth
# (ENUM_DEPTH overrides; the default sweep is ~466k sequences over both modes) against the
# Lean state machine's verdict. Links the stack minus the pinned
# verifiers, which it stubs — V in a sequence means "signature valid".
# `--shard K/N` checks the sequences whose index is K mod N, and
# test/handshake_sequence_shards.sh runs one shard per core.
HANDSHAKE_SEQUENCE_SRCS = $(filter-out src/p256.c src/rsa.c src/rsa_mont.c,$(CLIENT_SRCS))
bin/handshake_sequence_test: test/handshake_sequence_test.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/handshake_sequence_test.c $(HANDSHAKE_SEQUENCE_SRCS)

bin/unit: test/unit_test.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/unit_test.c $(CLIENT_SRCS)

# The exporter, which no other binary compiles: EXPORTER=off is the
# default, so ks_exporter and ch_export exist only under these defines.
# It links $(SRCS) because ch_export sits in tls.c, and it is the one
# binary that checks the public call's refusals.
bin/exporter_test: test/exporter_test.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(EXPORTER_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/exporter_test.c $(CLIENT_SRCS)

# The CA-build unit: the #ifdef CH_TRUST_CA test arms (floor
# derivation, CA slot validation) only execute here.
bin/unit_ca: test/unit_test.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/unit_test.c $(CLIENT_SRCS)

# The hybrid-build variants, like bin/unit_ca for KEX=pq: the #ifdef
# CH_KEX_PQ test arms (share sizes, the receive-buffer floor, the mock
# server's encapsulation) only execute under -DCH_KEX_PQ, which also
# pulls the ML-KEM modules onto the link line (the same additions
# KEX=pq makes to LIB_SRCS). handshake_strict_pq needs no ML-KEM code: the
# parser only reads lengths.
bin/unit_pq: test/unit_test.c $(CLIENT_SRCS) src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/unit_test.c $(CLIENT_SRCS) src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c

bin/handshake_sequence_pq: test/handshake_sequence_test.c $(CLIENT_SRCS) src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/handshake_sequence_test.c \
	  $(HANDSHAKE_SEQUENCE_SRCS) src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c

bin/handshake_strict_pq: test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS)

# The decomposed-multiply variants: bin/unit and bin/mlkem_test compiled
# with the host's CH_NATIVE_WIDEMUL assertion filtered out and
# CH_CT_WIDEMUL on, so the RFC 7748, RFC 8439 and RFC 8448 vectors and
# the FIPS 203 known answers run over the four 16x16 pieces ct.h ships
# rather than the host's one instruction. Every other host binary asserts
# the native multiply, and test/softmul_test.c compares ct_widemul,
# ct_widemul_opaque, ct_widemul_s and ct_mulsmall against the compiler's
# product on their own. So this is the one build where the decomposition
# as poly1305, x25519 and mlkem_poly inline it is checked against a
# published vector (https://github.com/c4milo/chapulin/issues/92).
# ct-widemul-check runs both, then wycheproof-ct-widemul below;
# ci-slow calls it.
CT_WIDEMUL_CFLAGS = $(filter-out $(HOST_WIDEMUL_DEF),$(CFLAGS)) -DCH_CT_WIDEMUL
bin/unit_ct_widemul: test/unit_test.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CT_WIDEMUL_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/unit_test.c $(CLIENT_SRCS)

bin/mlkem_test_ct_widemul: test/mlkem_test.c $(MLKEM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CT_WIDEMUL_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/mlkem_test.c $(MLKEM_TEST_SRCS)
bin/mlkem_test_1024_ct_widemul: test/mlkem_test.c $(MLKEM_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CT_WIDEMUL_CFLAGS) -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/mlkem_test.c $(MLKEM_TEST_SRCS)
# The signer multiplies through ct_widemul in three files -- the field,
# the scalar arithmetic and, through them, every point addition -- so its
# vectors run over both forms for the reason the two above do.
bin/p256_sign_test_ct_widemul: test/p256_sign_test.c $(P256_SIGN_SRC) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CT_WIDEMUL_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/p256_sign_test.c $(P256_SIGN_SRC)

# p256_field.c multiplies through ct_widemul too, so its vectors run over
# both forms for the reason the two above do.
bin/p256_field_test_ct_widemul: test/p256_field_test.c $(P256_FIELD_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CT_WIDEMUL_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/p256_field_test.c $(P256_FIELD_TEST_SRCS)

.PHONY: ct-widemul-check
ct-widemul-check: bin/unit_ct_widemul bin/mlkem_test_ct_widemul bin/mlkem_test_1024_ct_widemul \
                  bin/p256_field_test_ct_widemul bin/p256_sign_test_ct_widemul
	./bin/unit_ct_widemul
	./bin/mlkem_test_ct_widemul
	./bin/mlkem_test_1024_ct_widemul
	./bin/p256_field_test_ct_widemul
	./bin/p256_sign_test_ct_widemul
	$(MAKE) wycheproof-ct-widemul

# The host object's multiply (docs/decisions.md 87 and 89). Its binaries
# compile as a host object compiles its sources: -DCH_CPU_RUNTIME, without
# the host test flags' CH_NATIVE_WIDEMUL, which ct.h refuses beside it
# (HOST_CFLAGS), and each file built on the multiply the binary links both
# under its own name and as its native copy, with the vector ChaCha20 and
# the vector Poly1305 a host object holds (host_srcs).
#
# The unit, ML-KEM, P-256, RSA signing and RSA verifying vectors, each one
# host binary that takes the ch_cfg.cpu value it runs under as its
# argument (test/test_cpu.h): its main hands the answer that value gives
# to every call built on the multiply and the value to every
# configuration it builds (test/test_widemul.h), and HOST_VECTOR_CPU runs
# it with CH_CPU_CONSTANT_TIME_MULTIPLY and without it, so the same
# vectors run through widemul.h's dispatchers on the native copies and
# then on the decomposition. The host Wycheproof test below does the
# same. bin/widemul_runtime_test counts which copy each operation ran. On
# x86-64 the unit suite runs three times more, under X86_UNIT_CPU, which
# names AVX2, then AVX-512 IFMA beside it, then BMI2 and ADX beside it:
# RFC 8439's vectors and every record the suite seals and opens then run
# ChaCha20 on the AVX2 kernel (test/test_aead.h), and under the third
# value RFC 7748's vectors and every handshake's shared secret run on
# x25519_adx.c. The suite runs no RSA public operation, because its RSA
# rows are refusals at the device bound, so the second value moves
# nothing the first does not. The two RSA verifiers' vector binaries run
# under X86_UNIT_CPU too, and under the second value their public
# operation runs on rsa_ifma.c. On both architectures the unit suite runs
# once more under HASH_UNIT_CPU, which names the SHA-256 instructions:
# FIPS 180-4's, RFC 4231's and RFC 5869's vectors and every record
# direction the suite keys then hash on them (test/test_hash.h).
HOST_VECTOR_CPU := 0x5 0x1
# $(1) the binary's stem, $(2) its main, $(3) the library sources it
# links, $(4) its own flags.
define HOST_VECTOR_BIN
bin/$(1)_host: $(2) $(3) $$(call host_srcs,$(3)) $$(HDRS) $$(TESTH)
	@mkdir -p bin
	$$(CC) $$(HOST_CFLAGS) -DCH_CPU_RUNTIME $(4) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $$@ $(2) $$(call host_srcs,$(3))
endef
HOST_VECTOR_TESTS := unit mlkem_test mlkem_test_1024 mlkem_test_two_ranks mlkem_test_two_ranks_1024 p256_ecdh_test p256_sign_test p256_sign_fault_test rsa_sign_test sha512_test hkdf384_test \
                     rsa_test rsa_pkcs1_test mldsa_signer_test p521_test
$(eval $(call HOST_VECTOR_BIN,unit,test/unit_test.c,$(CLIENT_SRCS),))
$(eval $(call HOST_VECTOR_BIN,mlkem_test,test/mlkem_test.c,$(MLKEM_TEST_SRCS),))
$(eval $(call HOST_VECTOR_BIN,mlkem_test_1024,test/mlkem_test.c,$(MLKEM_TEST_SRCS),-DCH_MLKEM_1024))
$(eval $(call HOST_VECTOR_BIN,mlkem_test_two_ranks,test/mlkem_test.c,$(MLKEM_TEST_SRCS),-DCH_MLKEM_TWO_RANKS))
$(eval $(call HOST_VECTOR_BIN,mlkem_test_two_ranks_1024,test/mlkem_test.c,$(MLKEM_TEST_SRCS),-DCH_MLKEM_TWO_RANKS -DCH_MLKEM_1024))
$(eval $(call HOST_VECTOR_BIN,p256_ecdh_test,test/p256_ecdh_test.c,$(P256_ECDH_TEST_SRCS),))
# P-521's field and key exchange (docs/decisions.md 261), which a host
# server object alone holds, so the binary is a host one alone. Under each
# CPU value the key exchange runs the copy that value's answer names.
P521_TEST_SRCS := $(P521_ECDH_SRCS) src/ct.c src/ct_wipe.c
$(eval $(call HOST_VECTOR_BIN,p521_test,test/p521_test.c,$(P521_TEST_SRCS),))
$(eval $(call HOST_VECTOR_BIN,p256_sign_test,test/p256_sign_test.c,$(P256_SIGN_SRC),))
$(eval $(call HOST_VECTOR_BIN,p256_sign_fault_test,test/p256_sign_fault_test.c,$(P256_SIGN_SRC),$(P256_SIGN_FAULT_DEF)))
$(eval $(call HOST_VECTOR_BIN,rsa_sign_test,test/rsa_sign_test.c,$(RSA_SIGN_TEST_SRCS),$(RSA_WIDE_DEF)))
# The library's ML-DSA-87 signer against the test-only signer, as a host
# object signs: on arm64 the value with the multiply bit runs the signer's
# NTT and products on mldsa_vector.c's lanes (docs/decisions.md 172), and
# on x86-64 the values of X86_UNIT_CPU, which hold CH_CPU_AVX2 beside it,
# run them on the AVX2 lanes (docs/decisions.md 174).
$(eval $(call HOST_VECTOR_BIN,mldsa_signer_test,test/mldsa_signer_test.c,$(MLDSA_SIGNER_TEST_SRCS),-DCH_MLDSA_SIGN_TEST))
# FIPS 180-4's SHA-384 and SHA-512 vectors, RFC 4231's HMAC-SHA-384 and
# the TLS_AES_256_GCM_SHA384 key schedule, as a host object's session runs
# them: under HASH512_UNIT_CPU beside the two values every vector binary
# takes, which on arm64 names the SHA-512 instructions and on x86-64
# CH_CPU_AVX2, whose kernel sha512_hw.c runs there. sha512_hw.c wipes
# what it computes, so the first links ct_wipe.c beside the hash.
$(eval $(call HOST_VECTOR_BIN,sha512_test,test/sha512_test.c,$(SHA512_TEST_SRCS),))
$(eval $(call HOST_VECTOR_BIN,hkdf384_test,test/hkdf384_test.c,$(HKDF384_SRCS),-DCH_HASH_SHA384))
# The counting test: the files whose entries widemul.h dispatches to again
# under the second names of test/widemul_count_names.h, in the
# test/widemul_count_*.c units, in place of the files, their native copies,
# the wide X25519 field, the three wide P-256 files that hold a
# dispatched entry and their x86-64 copies, and the stubs that count each call
# (test/widemul_runtime_count.h). WIDEMUL_COUNTED names what the units
# replace on a link line. p256_field.c, p256_wide_field.c and its x86-64
# copy, the inverse both wide moduli call, the table of multiples of G and
# the verifier's points and their copy hold no dispatched entry, so a counting binary links them as they are
# (WIDEMUL_COUNT_FIELDS). test/rsa_ifma_sign_count.c, one of the units,
# stands in for avx512_wipe.c as well, so no counting binary links
# avx512_wipe.c. test/aead_avx512_count.c, another, stands in for
# chacha20_avx512.c and for poly1305_ifma.c's native copy, each a call to
# the 128-bit path, so no counting binary links either kernel
# (WIDEMUL_COUNT_CHACHA). With test/rsa_ifma_count.c below, the loop and
# session binaries run no AVX-512 instruction on any x86-64 CPU, whatever
# their rows' ch_cfg.cpu values hold.
WIDEMUL_COUNT_UNITS := test/widemul_count_decomposed.c test/widemul_count_decomposed_point.c \
                       test/widemul_count_decomposed_scalar.c test/widemul_count_native.c \
                       test/widemul_count_native_vector.c test/widemul_count_native_avx2.c \
                       test/widemul_count_wide.c test/widemul_count_adx.c \
                       test/widemul_count_wide_p256.c test/widemul_count_adx_p256.c \
                       test/widemul_count_arm64_p256.c \
                       test/widemul_count_sign64.c test/widemul_count_decomposed_p521.c \
                       test/widemul_count_native_p521.c \
                       test/rsa_ifma_sign_count.c test/aead_avx512_count.c test/rsa_mont64_adx_count.c
WIDEMUL_COUNT_CHACHA := $(filter-out src/chacha20_avx512.c,$(CHACHA_VECTOR_SRCS))
WIDEMUL_COUNTED := $(WIDEMUL_COPIED) src/x25519.c src/p256_scalar.c src/p256_point.c src/rsa_sign.c
WIDEMUL_COUNT_FIELDS := src/p256_field.c src/p256_wide_field.c src/p256_wide_inverse.c src/p256_wide_table.c \
                        src/p256_wide_wipe.c src/p256_wide_verify_point.c src/p256_adx_field.c \
                        src/p256_adx_verify_point.c src/p256_arm64_field.c src/p256_arm64_verify_point.c \
                        src/rsa_sign64_wipe.c src/p521_field.c src/p521_point.c src/p521_field_native.c \
                        src/p521_point_native.c
WIDEMUL_COUNT_SRCS := src/aead.c src/chacha20.c $(WIDEMUL_COUNT_CHACHA) src/hkdf.c src/sha256.c \
                      $(call hash_hw_of,src/hkdf.c src/sha256.c src/sha3.c) \
                      src/ct.c src/ct_wipe.c src/buf.c src/record.c src/mlkem.c src/mlkem_sample.c src/mlkem_vector.c \
                      src/keccak_avx2.c \
                      src/keccak_avx512.c src/mlkem_avx2.c \
                      src/keccak_neon.c src/mlkem_neon.c src/sha3.c src/p256.c src/p256_ecdh.c src/p256_sign.c src/rsa.c src/rsa_mont.c $(RSA_MONT64_SRCS) \
                      src/rsa_pss_encode.c $(WIDEMUL_COUNT_FIELDS)
WIDEMUL_RUNTIME_TEST_SRCS := test/widemul_runtime_test.c test/widemul_runtime_count.c $(WIDEMUL_COUNT_UNITS) \
                             $(WIDEMUL_COUNT_SRCS)
bin/widemul_runtime_test: test/widemul_runtime_test.c test/widemul_runtime_count.c $(WIDEMUL_COUNT_UNITS) \
                          $(WIDEMUL_COUNT_SRCS) $(WIDEMUL_COUNTED) src/x25519_wide.c src/poly1305_vector.c src/poly1305_avx2.c \
                          $(P256_WIDE_SRCS) $(RSA_SIGN64_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(WIDEMUL_RUNTIME_TEST_SRCS)
# The host object's loop and session binaries (docs/decisions.md 89), each
# built as a host object builds its sources, on the same counting copies:
# the sources a loop links, with the files built on the multiply replaced by the count
# units and their stubs, and the two vector ChaCha20 sources, the vector
# NTT and the hash sources a host object holds beside its own added,
# sha512_compress_blocks.c in sha512_compress.c's place among them
# (widemul_counted), which each says with
# -DTEST_WIDEMUL_COUNTED, so a whole handshake reads which copy each end
# ran. Every case of each runs with both ends
# describing the CPU as TEST_CPU (test/test_cpu.h), which holds
# CH_CPU_CONSTANT_TIME_MULTIPLY. Its test/*_cpu.h rows hold ch_cfg.cpu's
# refusals at ch_connect, ch_tcp_init, ch_quic_init, ch_srv_accept,
# ch_srv_tcp_init, ch_srv_quic_init and ch_srv_check, and its
# test/*_widemul.h rows set each end's multiply bit. cpu_cfg.h refuses the
# define on a compiler that fails the host test, so the binaries are named
# only where HOST_TARGET found one, and check-skips says when it did not.
# A binary that links rsa_mont.c links test/rsa_ifma_count.c in place of
# rsa_ifma.c, so its test/*_ifma.h rows count the RSA public operations
# each caller sends to AVX-512 IFMA on any x86-64 CPU (test/rsa_ifma_count.h).
# Each links test/aead_avx512_count.c in place of the AVX-512 ChaCha20 and
# Poly1305, so the same rows count the ChaCha20 calls a record makes there
# (test/aead_avx512_count.h).
widemul_counted = $(call sha512_host_of,$(filter-out $(WIDEMUL_COUNTED) $(WIDEMUL_COUNT_FIELDS),$(1))) \
                  $(WIDEMUL_COUNT_FIELDS) \
                  $(WIDEMUL_COUNT_UNITS) test/widemul_runtime_count.c $(WIDEMUL_COUNT_CHACHA) \
                  $(if $(filter src/rsa_mont.c,$(1)),$(filter-out src/rsa_ifma.c,$(RSA_MONT64_SRCS)) test/rsa_ifma_count.c) \
                  $(if $(filter src/p384.c,$(1)),$(P384_WIDE_SRCS)) \
                  $(if $(filter src/mlkem.c,$(1)),src/mlkem_vector.c src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c \
                    src/keccak_neon.c src/mlkem_neon.c) \
                  $(call hash_hw_of,$(1))
# A list that holds sha512.c links sha512_avx2.c's object (hash_hw_of),
# which the five rules below do not name among their prerequisites, so
# each builds it first.
bin/tcp_blocking_loop_host bin/tcp_nonblocking_loop_host bin/quic_loop_host bin/webpki_session_host \
  bin/webpki_auth_host: $(SHA512_AVX2_UNIT)
bin/tcp_blocking_loop_host: test/tcp_blocking_loop_test.c $(TCP_BLOCKING_LOOP_SRCS) $(WIDEMUL_COUNT_UNITS) \
                            test/widemul_runtime_count.c $(RSA_MONT64_SRCS) test/rsa_ifma_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/tcp_blocking_loop_test.c $(call widemul_counted,$(TCP_BLOCKING_LOOP_SRCS))
bin/tcp_nonblocking_loop_host: test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS) \
                               $(WIDEMUL_COUNT_UNITS) test/widemul_runtime_count.c $(RSA_MONT64_SRCS) test/rsa_ifma_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING \
	  $(EXPORTER_DEF) -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/tcp_nonblocking_loop_test.c \
	  $(call widemul_counted,$(TCP_NONBLOCKING_LOOP_SRCS))
bin/quic_loop_host: test/quic_loop_test.c $(QUIC_LOOP_AES_SRCS) $(WIDEMUL_COUNT_UNITS) \
                    test/widemul_runtime_count.c $(RSA_MONT64_SRCS) test/rsa_ifma_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING \
	  -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/quic_loop_test.c $(call widemul_counted,$(QUIC_LOOP_AES_SRCS))
bin/webpki_session_host: test/webpki_session_test.c $(WEBPKI_TEST_SRCS) $(WIDEMUL_COUNT_UNITS) \
                         test/widemul_runtime_count.c $(RSA_MONT64_SRCS) test/rsa_ifma_count.c \
                         test/webpki_ticket_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DTEST_WEBPKI_TICKET_COUNTED -DCH_TRUST_WEBPKI \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/webpki_session_test.c \
	  $(call widemul_counted,$(filter-out src/webpki_ticket.c,$(WEBPKI_TEST_SRCS))) test/webpki_ticket_count.c
# The TRUST=webpki CertificateVerify test as the same host object, on the
# same counting copies. No mock server signs a CertificateVerify over this
# client's random ClientHello, so this is the binary whose flight walks a
# chain with RSA links and verifies an RSA CertificateVerify: its
# test/webpki_auth_ifma.h rows count the public operations each of the
# three callers sends to AVX-512 IFMA.
bin/webpki_auth_host: test/webpki_auth_test.c $(WEBPKI_TEST_SRCS) $(WIDEMUL_COUNT_UNITS) \
                      test/widemul_runtime_count.c $(RSA_MONT64_SRCS) test/rsa_ifma_count.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/webpki_auth_test.c \
	  $(call widemul_counted,$(WEBPKI_TEST_SRCS))
# The binaries of the host object's AES are named here with them: the
# vectors, the two equivalence tests, the two ciphers' counts, and each
# suite's record, QUIC, flight, session and loop tests, whose rows run with
# the CH_CPU_CONSTANT_TIME_AES bit and without it. So are the two
# equivalence tests of the host object's ChaCha20 and its vector Poly1305,
# and the equivalence test and the two counting tests of its SHA-256 on the
# CPU's instructions.
HOST_BINS := $(if $(HOST_TARGET),bin/tcp_blocking_loop_host bin/tcp_nonblocking_loop_host bin/quic_loop_host \
                                 bin/webpki_session_host bin/webpki_auth_host bin/pem_files_host \
                                 bin/pem_files_rsa_host bin/widemul_runtime_test \
                                 bin/x25519_equiv_test bin/x25519_wipe_test_host bin/p256_ecdh_wipe_test_host \
                                 bin/x25519_adx_model_test bin/x25519_adx_equiv_test \
                                 bin/p256_equiv_test bin/p256_equiv_test_sum bin/p256_equiv_test_builtin \
                                 bin/p256_verify_equiv_test bin/p384_equiv_test bin/p384_test_host \
                                 bin/p256_adx_model_test bin/p256_adx_equiv_test \
                                 bin/p256_adx_verify_model_test bin/p256_adx_verify_equiv_test \
                                 bin/p256_arm64_model_test bin/p256_arm64_equiv_test \
                                 bin/p256_arm64_verify_model_test bin/p256_arm64_verify_equiv_test \
                                 bin/chacha20_equiv_test bin/poly1305_equiv_test bin/aead_avx2_equiv_test \
                                 bin/aead_avx512_equiv_test \
                                 bin/chacha20_equiv_test_os bin/poly1305_equiv_test_os \
                                 bin/aead_avx2_equiv_test_os bin/aead_avx512_equiv_test_os \
                                 bin/sha2_equiv_test bin/sha3_hw_equiv_test bin/sha3_equiv_test_host \
                                 bin/residue_diff_host bin/residue_diff_host_os \
                                 bin/mlkem_hw_equiv_test \
                                 bin/mlkem_vector_equiv_test bin/mlkem_avx2_equiv_test bin/hash_runtime_test \
                                 bin/mldsa_vector_equiv_test bin/mldsa_runtime_test \
                                 bin/mldsa_avx2_equiv_test bin/keccak_neon_equiv_test \
                                 bin/mlkem_hw_equiv_test_1024 bin/mlkem_avx2_equiv_test_1024 \
                                 bin/hash_runtime_exporter_test bin/hash_runtime_handshake_test \
                                 bin/rsa_equiv_test bin/rsa_equiv_test_compare bin/rsa_equiv_test_sum \
                                 bin/rsa_equiv_test_blocks \
                                 bin/rsa_mont64_adx_test \
                                 bin/rsa_exp_test bin/dnssec_test bin/jws_test bin/jws_sign_test bin/scram_test \
                                 bin/hash_test bin/hash_dispatch_test bin/xchacha20_test bin/xwing_test bin/aes256_gcm_test bin/certificate_request_test bin/certificate_sign_test bin/ca_certificate_sign_test bin/x509_fields_test bin/x509_fields_test_client \
                                 bin/rsa_blocks_equiv_test bin/rsa_addcarry_equiv_test \
                                 bin/rsa_ifma_model_test bin/rsa_ifma_model_test_384 \
                                 bin/rsa_ifma_equiv_test bin/avx512_wipe_test bin/rsa_avx2_model_test \
                                 bin/rsa_avx2_model_test_384 bin/rsa_avx2_equiv_test \
                                 bin/rsa_sign_equiv_test bin/rsa_sign_equiv_test_loops \
                                 bin/rsa_ifma_sign_model_test bin/rsa_ifma_sign_model_test_384 \
                                 bin/rsa_ifma_sign_equiv_test bin/rsa_ifma_sign_equiv_test_384 \
                                 bin/rsa_ifma_sign_residue_test bin/rsa_ifma_sign_residue_test_384 \
                                 bin/quic_test_hw bin/aes_equiv_test bin/ghash_equiv_test bin/gcm_avx512_equiv_test \
                                 bin/aes_runtime_test bin/aes_suite_test bin/record_in_place_test bin/quic_suite_test bin/srv_flight_test_aes \
                                 bin/webpki_session_aes bin/webpki_loop_aes bin/quic_loop_aes bin/tcp_blocking_loop_aes \
                                 bin/srv_client_device_host)
# The vector binaries, which check runs once for each value of
# HOST_VECTOR_CPU through a check-run- target of their own.
HOST_VECTOR_BINS := $(if $(HOST_TARGET),$(foreach t,$(HOST_VECTOR_TESTS),bin/$(t)_host))

# The TRANSPORT=tcp-nonblocking client, which owns its socket and lets chapulin
# touch none of it. test/e2e.sh runs it against the same PSK server
# bin/tlsclient uses, so the two drivers are compared over one wire.
TCP_NONBLOCKING_SRCS := $(filter-out src/handshake.c,$(CLIENT_SRCS)) src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/tcp_nonblocking_step.c
bin/tlsclient_tcp_nonblocking: test/tcp_nonblocking_client.c $(TCP_NONBLOCKING_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tcp_nonblocking_client.c $(TCP_NONBLOCKING_SRCS)

# The CA build's ticket epoch rule at the two non-blocking client entries,
# ch_tcp_init and ch_quic_init, from one main. No other test binary
# builds either transport under -DCH_TRUST_CA, and bin/unit_ca holds
# ch_connect to the same boundary. The QUIC one adds x509.c and
# x509_der.c, the CA chain verifier handshake_auth.c calls in that mode,
# which QUIC_DRIVER_SRCS leaves out.
bin/ticket_epoch_tcp_nonblocking: test/ticket_epoch_test.c $(TCP_NONBLOCKING_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/ticket_epoch_test.c \
	  $(TCP_NONBLOCKING_SRCS)
bin/ticket_epoch_quic: test/ticket_epoch_test.c $(QUIC_DRIVER_SRCS) src/x509.c src/x509_der.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/ticket_epoch_test.c \
	  $(QUIC_DRIVER_SRCS) src/x509.c src/x509_der.c

bin/tlsclient: test/tls_client.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c $(CLIENT_SRCS)

# The same client compiled for the P-256 pinned mode; e2e runs both
# builds against matching servers.
bin/tlsclient_ecdsa: test/tls_client.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c $(CLIENT_SRCS)

# The CA-trust clients: the same main under -DCH_TRUST_CA, one per PIN,
# so e2e proves certificate verification against real issued chains.
bin/tlsclient_ca: test/tls_client.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c $(CLIENT_SRCS)

bin/tlsclient_ca_ecdsa: test/tls_client.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c $(CLIENT_SRCS)

# The web PKI client: the same main under -DCH_TRUST_WEBPKI, over the
# sources that object packages, so e2e proves the chain walk against a
# chain openssl issued and a root the caller configures as an anchor.
bin/tlsclient_webpki: test/tls_client.c $(WEBPKI_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c $(WEBPKI_TEST_SRCS)

# The hybrid-build client: the same main under -DCH_KEX_PQ, with the
# ML-KEM and SHA-3 sources KEX=pq adds to LIB_SRCS; e2e runs it against
# servers that accept only X25519MLKEM768.
bin/tlsclient_pq: test/tls_client.c $(CLIENT_SRCS) src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c $(CLIENT_SRCS) src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c

# The web PKI client that offers both cipher suites (docs/decisions.md
# entry 45). It is a host object whose sessions state the AES
# instructions (test/tls_client.c), so check builds it only where
# HOST_TARGET found a host compiler, and e2e skips its tests, saying so,
# where it is absent.
bin/tlsclient_webpki_aes: test/tls_client.c $(WEBPKI_TEST_AES_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRUST_WEBPKI $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c \
	  $(WEBPKI_TEST_AES_SRCS)
# The same client on AES=extern, for e2e's tests against OpenSSL, built
# on every host because the hook needs no AES instruction.
bin/tlsclient_webpki_aes_extern: test/tls_client.c $(WEBPKI_TEST_SRCS) src/aes.c $(AES_EXTERN_DEPS) src/gcm.c \
                                 $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_WEBPKI $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c \
	  $(WEBPKI_TEST_SRCS) src/aes.c $(AES_EXTERN_SRCS) src/gcm.c

# The PROFILE=cnsa2 client (docs/decisions.md 151), under the defines that
# PROFILE=cnsa2 puts in a raw or ca object, on the hook
# test/aes_extern_hook.c puts behind ch_aes_block. bin/cnsa2_test runs a
# mock server's two handshakes, one full and one resumed, under raw and
# CA trust and over each TCP transport. bin/cnsa2_quic_test runs them over
# QUIC. e2e runs the two clients against OpenSSL. The profile object holds
# no x25519.c, so the clients link none; the mock tests link SRCS, which
# hold it, and call none of it.
CNSA2_DEF := -DCH_PROFILE_CNSA2 -DCH_MLKEM_1024 $(AES_EXTERN_SUITE_DEF)
CNSA2_SRCS := src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/aes.c src/gcm.c src/sha512.c src/sha512_compress.c $(AES_EXTERN_SRCS)
CNSA2_DEPS := $(CNSA2_SRCS) src/quic_aes_soft.c test/cnsa2_mock.h test/cnsa2_mock_client.h test/cnsa2_cases.h
CNSA2_BINS := bin/cnsa2_test bin/cnsa2_test_ca bin/cnsa2_tcp_nonblocking bin/cnsa2_quic_test \
              bin/cnsa2_test_mldsa bin/cnsa2_test_ca_mldsa bin/cnsa2_tcp_nonblocking_mldsa \
              bin/cnsa2_quic_test_ca_mldsa
# The two ML-DSA-87 trust modes (docs/decisions.md 157). The mock signs
# its CertificateVerify and the CA tests sign their chains with the
# test-only signer, test/mldsa_sign.c, which bin/wycheproof_mldsa_sign_test
# holds to Wycheproof's seeded signing suite. The client signs its own
# CertificateVerify with the library's signer, MLDSA_SIGN_SRCS
# (docs/decisions.md 257).
CNSA2_MLDSA_SRCS := $(CNSA2_SRCS) src/mldsa.c src/mldsa_poly.c test/mldsa_sign.c $(MLDSA_SIGN_SRCS)
CNSA2_MLDSA_DEPS := $(CNSA2_DEPS) src/mldsa.c src/mldsa_poly.c test/mldsa_sign.c test/mldsa_sign.h \
                    test/mldsa_cert.h test/cnsa2_mldsa_cases.h test/cnsa2_mldsa_client_cases.h \
                    test/cnsa2_mldsa_fixture.h $(MLDSA_SIGN_SRCS)
bin/cnsa2_test_mldsa: test/cnsa2_test.c $(SRCS) $(CNSA2_MLDSA_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_PIN_MLDSA $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_test.c $(SRCS) $(CNSA2_MLDSA_SRCS)
bin/cnsa2_test_ca_mldsa: test/cnsa2_test.c $(SRCS) $(CNSA2_MLDSA_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_PIN_MLDSA $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_test.c $(SRCS) \
	  $(CNSA2_MLDSA_SRCS)
bin/cnsa2_tcp_nonblocking_mldsa: test/cnsa2_test.c $(TCP_NONBLOCKING_SRCS) $(CNSA2_MLDSA_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_PIN_MLDSA $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/cnsa2_test.c $(TCP_NONBLOCKING_SRCS) $(CNSA2_MLDSA_SRCS)
bin/cnsa2_quic_test_ca_mldsa: test/cnsa2_quic_test.c $(QUIC_DRIVER_SRCS) $(CNSA2_MLDSA_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_CA -DCH_PIN_MLDSA $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ test/cnsa2_quic_test.c $(filter-out src/quic_aes_soft.c,$(QUIC_DRIVER_SRCS)) \
	  $(filter-out src/aes.c src/gcm.c,$(CNSA2_MLDSA_SRCS)) src/x509.c src/x509_der.c
# The same mock tests for TRUST=raw-mldsa and TRUST=ca-mldsa outside the
# profile, each on each transport (docs/decisions.md 295). The mock then
# runs SHA-256, ChaCha20-Poly1305 and the X25519MLKEM768 hybrid, the one
# group these builds take.
MLDSA_CLIENT_DEF := -DCH_PIN_MLDSA -DCH_KEX_PQ
MLDSA_CLIENT_SRCS := src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/mldsa.c src/mldsa_poly.c test/mldsa_sign.c \
                     $(MLDSA_SIGN_SRCS)
MLDSA_CLIENT_DEPS := $(filter-out $(AES_EXTERN_SRCS) src/aes.c src/gcm.c src/sha512.c src/sha512_compress.c,$(CNSA2_MLDSA_DEPS))
MLDSA_CLIENT_BINS := bin/mldsa_client_test bin/mldsa_client_test_ca bin/mldsa_client_tcp_nonblocking \
                     bin/mldsa_client_tcp_nonblocking_ca bin/mldsa_client_quic_test bin/mldsa_client_quic_test_ca
bin/mldsa_client_test: test/cnsa2_test.c $(SRCS) $(MLDSA_CLIENT_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(MLDSA_CLIENT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_test.c $(SRCS) \
	  $(MLDSA_CLIENT_SRCS)
bin/mldsa_client_test_ca: test/cnsa2_test.c $(SRCS) $(MLDSA_CLIENT_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA $(MLDSA_CLIENT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_test.c \
	  $(SRCS) $(MLDSA_CLIENT_SRCS)
bin/mldsa_client_tcp_nonblocking: test/cnsa2_test.c $(TCP_NONBLOCKING_SRCS) $(MLDSA_CLIENT_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_TCP_NONBLOCKING $(MLDSA_CLIENT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/cnsa2_test.c $(TCP_NONBLOCKING_SRCS) $(MLDSA_CLIENT_SRCS)
bin/mldsa_client_tcp_nonblocking_ca: test/cnsa2_test.c $(TCP_NONBLOCKING_SRCS) $(MLDSA_CLIENT_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_CA $(MLDSA_CLIENT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -Itest -o $@ test/cnsa2_test.c $(TCP_NONBLOCKING_SRCS) $(MLDSA_CLIENT_SRCS)
bin/mldsa_client_quic_test: test/cnsa2_quic_test.c $(QUIC_DRIVER_SRCS) $(MLDSA_CLIENT_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(MLDSA_CLIENT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/cnsa2_quic_test.c $(QUIC_DRIVER_SRCS) $(MLDSA_CLIENT_SRCS) src/x509_der.c
bin/mldsa_client_quic_test_ca: test/cnsa2_quic_test.c $(QUIC_DRIVER_SRCS) $(MLDSA_CLIENT_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_CA $(MLDSA_CLIENT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -Itest -o $@ test/cnsa2_quic_test.c $(QUIC_DRIVER_SRCS) $(MLDSA_CLIENT_SRCS) src/x509.c src/x509_der.c
bin/cnsa2_test: test/cnsa2_test.c $(SRCS) $(CNSA2_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_test.c $(SRCS) $(CNSA2_SRCS)
bin/cnsa2_test_ca: test/cnsa2_test.c $(SRCS) $(CNSA2_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_test.c $(SRCS) $(CNSA2_SRCS)
bin/cnsa2_tcp_nonblocking: test/cnsa2_test.c $(TCP_NONBLOCKING_SRCS) $(CNSA2_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_TCP_NONBLOCKING $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_test.c \
	  $(TCP_NONBLOCKING_SRCS) $(CNSA2_SRCS)
bin/cnsa2_quic_test: test/cnsa2_quic_test.c $(QUIC_DRIVER_SRCS) $(CNSA2_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/cnsa2_quic_test.c \
	  $(filter-out src/quic_aes_soft.c,$(QUIC_DRIVER_SRCS)) $(filter-out src/aes.c src/gcm.c,$(CNSA2_SRCS))
bin/tlsclient_cnsa2: test/tls_client.c $(SRCS) $(CNSA2_DEPS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c $(filter-out src/x25519.c,$(SRCS)) $(CNSA2_SRCS)
bin/tlsclient_cnsa2_tcp_nonblocking: test/tcp_nonblocking_client.c $(TCP_NONBLOCKING_SRCS) $(CNSA2_DEPS) \
                                     $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_TCP_NONBLOCKING $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tcp_nonblocking_client.c \
	  $(filter-out src/x25519.c,$(TCP_NONBLOCKING_SRCS)) $(CNSA2_SRCS)
# The two ML-DSA-87 clients e2e runs against OpenSSL 3.5's ML-DSA-87
# server, each pinning the whole 2592-byte key: the server's own, or its
# CA's. Each also presents a client certificate, whose key file it reads
# with ch_mldsa_key_from_pem, as the library object of its TRUST value
# exports it (CH_SIGN_MLDSA, PEM_FILES_SRCS).
TLSCLIENT_MLDSA_SRCS := src/mldsa.c src/mldsa_poly.c $(MLDSA_SIGN_SRCS) $(PEM_FILES_SRCS)
bin/tlsclient_cnsa2_mldsa: test/tls_client.c $(SRCS) $(CNSA2_DEPS) $(TLSCLIENT_MLDSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_PIN_MLDSA -DCH_SIGN_MLDSA $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c \
	  $(filter-out src/x25519.c,$(SRCS)) $(CNSA2_SRCS) $(TLSCLIENT_MLDSA_SRCS)
bin/tlsclient_cnsa2_ca_mldsa: test/tls_client.c $(SRCS) $(CNSA2_DEPS) $(TLSCLIENT_MLDSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_SIGN_MLDSA $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/tls_client.c $(filter-out src/x25519.c,$(SRCS)) $(CNSA2_SRCS) $(TLSCLIENT_MLDSA_SRCS)
# The same two clients outside the profile, on the X25519MLKEM768 hybrid
# and TLS_CHACHA20_POLY1305_SHA256 (docs/decisions.md 295). test/e2e.sh
# runs them against OpenSSL 3.5 and against this tree's host server.
TLSCLIENT_PQ_SRCS := src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c
bin/tlsclient_mldsa: test/tls_client.c $(SRCS) $(TLSCLIENT_PQ_SRCS) $(TLSCLIENT_MLDSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_PIN_MLDSA -DCH_SIGN_MLDSA -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/tls_client.c \
	  $(SRCS) $(TLSCLIENT_PQ_SRCS) $(TLSCLIENT_MLDSA_SRCS)
bin/tlsclient_ca_mldsa: test/tls_client.c $(SRCS) $(TLSCLIENT_PQ_SRCS) $(TLSCLIENT_MLDSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_SIGN_MLDSA -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/tls_client.c $(SRCS) $(TLSCLIENT_PQ_SRCS) $(TLSCLIENT_MLDSA_SRCS)

# Every differential arm builds with RSA_WIDE_DEF, CH_RSA_MODULUS_MAX at
# 512: test/diff_rsa.h and test/diff_rsa_pkcs1.h sample a 4096-bit
# modulus, which rsa.h admits only at that bound, and the spec verifies
# any modulus, so the define is what keeps the two sides' domains equal.
# test/spec_coverage.py passes the same flag. diff-ecdsa, diff-pq and
# diff-webpki link DIFF_SRCS too, beside what their arm adds, and
# test/spec_coverage.py links it through print-diff-srcs.
# X509_CLIENT_SRCS is the verifier of the chain a client sends
# (docs/decisions.md 257). A server object holds it, and no arm here has
# a server role, so bin/diff and bin/diff_ecdsa define
# CH_X509_CLIENT_TEST: x509_der.h then gives them both key readers and
# that verifier, and the driver's last section holds the two copies of
# x509.c to the spec's x509parse_client. In the other arms the three
# files compile to no code. x509_client.c reads a leaf as far as its key
# through src/x509_pem.c, whose certificate reader compiles in every
# object. bin/diff_x509_client, an object with a server role, holds its
# two readers to the spec's x509client_leaf and x509client_key.
DIFF_X509_CLIENT_DEF := -DCH_X509_CLIENT_TEST
DIFF_SRCS := $(SRCS) $(X509_CLIENT_SRCS) src/x509_pem.c src/sha3.c src/sha512.c src/sha512_compress.c src/p384.c src/p384_field.c src/rsa_pkcs1.c src/webpki_sigalg.c src/webpki_cert.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c
# The sources bin/diff links, which test/spec_coverage.py links too.
.PHONY: print-diff-srcs
print-diff-srcs:
	@echo $(DIFF_SRCS) $(CLIENT_SIGN_SRCS)
bin/diff: test/diff_test.c $(DIFF_SRCS) $(CLIENT_SIGN_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) $(DIFF_X509_CLIENT_DEF) -DCH_HASH_SHA384 -DCH_HASH -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/diff_test.c $(DIFF_SRCS) \
	  $(CLIENT_SIGN_SRCS)

# Build and run one test binary: make run-unit, make run-webpki_time_test.
# check runs every binary on its roster through a check-run- target of
# its own, which holds the output until the run ends; this form prints as
# the binary runs, which suits an inner loop that wants a single binary.
# tools/impact.py emits this form for every binary it selects.
run-%: bin/%
	./bin/$*

.PHONY: check check-slow ci lint lint-tidy lint-format lint-cppcheck lint-docs lint-conflict-markers lint-invariants lint-violation-builds lint-violation-anchors lint-impact lint-stamp lint-standard-terms lint-fuzz-budget lint-codegen-partition lint-runtime-symbols lint-wide-multiply lint-commit-citations lint-issue-links lint-doc-citations lint-rfcs lint-shellcheck lint-bench-numbers lint-stack-walk lint-spec lint-p256-wide lint-x25519-wide lint-mlkem-zetas-lanes lint-residue-cover lint-frame-align lint-schedule-order prove diff fmt clean
# check is the inner loop and holds a one-minute budget, so it runs what
# answers "did I break the build or a contract": the linters, every unit
# and strict-parser binary, the packaged-object export check, the
# Wycheproof vectors, and a build, not a run, of each program a bench or
# platform script compiles from a source list of its own.
#
# Every part of it is a prerequisite: the linters, each library build in
# CHECK_LIBRARY_BUILDS, each test binary's run, the Wycheproof vectors and
# the proof scan. So `make -j check` runs them side by side, and check's
# own recipe runs only once every part has passed. A library build or a
# run holds its output in bin/check/<target>.log and prints it whole when
# it ends, so two of them never interleave their lines, and a failure ends
# with a line that names its target. The linters skip what passed before
# on the same inputs (tools/stamp.py), so on an unchanged tree most of the
# time goes to the library builds and the runs.
#
# check-slow holds everything whose cost is minutes: the proofs, e2e
# against a real server, the spec differential, the sequence enumerations,
# and the invariant violation builds. The nightly runs it. Splitting on
# duration rather than on importance is deliberate -- nothing here is
# optional, and a change is not finished until check-slow passes too.
CHECK_BUILDS := bin/tlsclient bin/tlsclient_ecdsa bin/tlsclient_ca bin/tlsclient_ca_ecdsa bin/tlsclient_webpki \
                $(if $(HOST_TARGET),bin/tlsclient_webpki_aes) bin/tlsclient_pq bin/tlsclient_tcp_nonblocking \
                bin/tlsclient_cnsa2 bin/tlsclient_cnsa2_tcp_nonblocking bin/tlsclient_cnsa2_mldsa \
                bin/tlsclient_cnsa2_ca_mldsa bin/tlsclient_mldsa bin/tlsclient_ca_mldsa bin/tlsserver \
                bin/tlsserver_client_auth
# The binaries check runs. The host object's are named only where the
# host test passed; check-skips says which were left out.
CHECK_RUN_BINS := unit unit_ca unit_pq drbg_test softmul_test rsa_test rsa_sign_test sha3_test sha3_equiv_test \
                  chacha20_wipe_test poly1305_wipe_test x25519_wipe_test p256_ecdh_wipe_test hmac_wipe_test \
                  sha256_wipe_test sha256_wipe_test_no_tail residue_diff_test residue_diff_test_os \
                  sha512_test \
                  hkdf384_test p384_test p256_field_test p256_ecdh_test p256_sign_test p256_sign_fault_test \
                  rsa_pkcs1_test \
                  webpki_time_test webpki_name_test webpki_spki_test webpki_sigalg_test webpki_cert_test \
                  webpki_chain_test webpki_crl_test pem_files_test webpki_auth_test webpki_encrypted_exts_test \
                  handshake_client_auth_test mlkem_test mlkem_test_1024 \
                  mlkem_test_two_ranks mlkem_test_two_ranks_1024 \
                  mldsa_test mldsa_signer_test mldsa_signer_test_ct_widemul pem_files_mldsa_test \
                  pem_files_rsa_test quic_driver_test \
                  quic_test $(patsubst bin/%,%,$(AES_EXTERN_BINS)) \
                  $(patsubst bin/%,%,$(X86_KERNEL_BINS) $(HOST_BINS)) \
                  srv_auth_test srv_test srv_quic_test srv_quic_both_test srv_tcp_nonblocking_test \
                  tcp_nonblocking_loop_test tcp_nonblocking_loop_pq tcp_blocking_loop_test \
                  quic_loop_test quic_loop_webpki tcp_blocking_loop_session tcp_nonblocking_loop_session \
                  quic_loop_session \
                  webpki_loop_tcp_nonblocking srv_client_auth_test srv_client_device_test exporter_test srv_flight_test handshake_strict_test \
                  handshake_strict_pq handshake_strict_webpki webpki_session_test webpki_resume_test \
                  webpki_resume_tcp_nonblocking x509strict x509strict_ecdsa x509strict_mldsa \
                  x509_client_test x509_client_test_ecdsa x509_client_test_mldsa \
                  ticket_epoch_tcp_nonblocking ticket_epoch_quic $(patsubst bin/%,%,$(CNSA2_BINS)) \
                  $(patsubst bin/%,%,$(MLDSA_CLIENT_BINS))
CHECK_LIBRARY_BUILDS := check-lib-drbg check-lib-session check-lib-session-cxx check-lib-extern check-examples check-lib-ca-rsa check-lib-ca-ecdsa \
              check-lib-webpki check-lib-webpki-tcp-nonblocking check-lib-tx-record \
              check-lib-quic check-lib-quic-webpki-both check-lib-server check-lib-server-tcp-nonblocking \
              check-lib-raw-ecdsa-x25519 check-lib-mldsa check-lib-ca-mldsa check-lib-mldsa-tcp-nonblocking check-lib-ca-mldsa-quic \
              check-lib-cnsa2 check-lib-cnsa2-ca check-lib-cnsa2-tcp-nonblocking \
              check-lib-cnsa2-quic check-lib-cnsa2-mldsa check-lib-cnsa2-ca-mldsa \
              check-lib-cnsa2-ca-mldsa-quic check-cnsa2-server check-srv-mldsa check-lib-cnsa2-server \
              check-lib-cnsa2-server-tcp-nonblocking \
              check-openssl-api \
              check-lib-cnsa2-server-quic check-lib-exporter check-lib-dnssec check-lib-dnssec-quic check-lib-jws check-lib-jws-quic check-lib-jws-both check-lib-scram check-lib-scram-quic \
              check-lib-hash check-lib-hash-quic check-lib-x509-fields check-lib-x509-fields-quic check-lib-xchacha20 check-lib-xchacha20-quic \
              check-lib-xwing check-lib-xwing-quic check-lib-aes256-gcm check-lib-aes256-gcm-quic \
              check-lib-certificate-request check-lib-certificate-request-quic \
              check-lib-server-quic-keylog \
              check-lib-server-aes check-lib-server-aes-extern check-lib-quic-aes \
              check-lib-pair \
              check-stack-webpki check-stack-hash check-stack-exporter check-stack-quic check-stack-server check-stack-suite \
              check-stack-ca-mldsa check-stack-cnsa2 check-stack-cnsa2-quic check-stack-cnsa2-ca-mldsa check-stack-cnsa2-server \
              check-stack-cnsa2-server-quic
CHECK_RUN_HOST_VECTOR := $(patsubst bin/%,check-run-%,$(HOST_VECTOR_BINS))
.PHONY: $(CHECK_LIBRARY_BUILDS) $(addprefix check-run-,$(CHECK_RUN_BINS)) $(CHECK_RUN_HOST_VECTOR) \
        check-chacha-builds check-mlkem-builds check-mldsa-builds check-widemul-builds check-host-builds check-hash-builds \
        check-script-builds check-rosetta check-march check-wycheproof check-skips
check: lint rand-check $(CHECK_BUILDS) $(CHECK_LIBRARY_BUILDS) $(addprefix check-run-,$(CHECK_RUN_BINS)) \
       $(CHECK_RUN_HOST_VECTOR) \
       check-chacha-builds check-mlkem-builds check-mldsa-builds check-widemul-builds check-host-builds check-hash-builds \
       check-script-builds check-rosetta check-march check-wycheproof check-skips proof-coverage \
       proof-reach-smoke
	@echo "check: every lint, library build and test run passed"

# A recipe line that runs a script which calls make itself starts with +,
# as a line that names $(MAKE) is treated without one, so make hands the
# script its jobserver. Without it, GNU make 4.3 under make -j gives the
# script's make no jobserver, and that make warns and prints its
# "Entering directory" lines to stdout even with --no-print-directory, so
# a script that reads a value from make reads those lines too. That is
# how test/x25519-builds.sh, which test/widemul-builds.sh has since taken
# over, failed on CI run 36277795480, the first make -j ci. make 3.81
# prints no such lines, so macOS never shows it.
#
# What a library build or a run ends with: its held output, and on a
# failure one line that names the target and its exit status.
CHECK_REPORT = rc=$$?; cat bin/check/$@.log; \
  [ $$rc -eq 0 ] || echo "check: $@ failed with exit $$rc; bin/check/$@.log holds its output"; exit $$rc

# One target per test binary, written out by $(eval) so that every run
# stays a line of the form ./bin/<name> in make's database, which is
# where tools/impact.py reads which binaries check runs.
define CHECK_RUN
check-run-$(1): bin/$(1)
	@mkdir -p bin/check; ./bin/$(1) > bin/check/$$@.log 2>&1; $$(CHECK_REPORT)
endef
$(foreach b,$(CHECK_RUN_BINS),$(eval $(call CHECK_RUN,$(b))))
# A host vector binary runs once for each ch_cfg.cpu value of
# HOST_VECTOR_CPU, which it takes as its argument (test/test_cpu.h), and
# its target fails when any run does. $(2) names the values a binary runs
# under beside those: X86_UNIT_CPU on x86-64 for the unit suite, the
# two RSA verifiers' binaries, the P-256 key exchange's and signer's and
# the ML-DSA-87 signer's,
# HASH_UNIT_CPU and SVE2_UNIT_CPU for the unit suite, and
# HASH512_UNIT_CPU for the two SHA-512 vector binaries.
define CHECK_RUN_HOST_VECTOR_BIN
check-run-$(1): bin/$(1)
	@mkdir -p bin/check; : > bin/check/$$@.log; rc=0; \
	for bits in $$(HOST_VECTOR_CPU) $(2); do ./bin/$(1) $$$$bits >> bin/check/$$@.log 2>&1 || rc=$$$$?; done; \
	(exit $$$$rc); $$(CHECK_REPORT)
endef
HASH_VECTOR_HOST := sha512_test_host hkdf384_test_host
X86_VECTOR_HOST := unit_host rsa_test_host rsa_pkcs1_test_host p256_ecdh_test_host p256_sign_test_host \
                   mldsa_signer_test_host
$(foreach b,$(patsubst bin/%,%,$(HOST_VECTOR_BINS)),$(eval $(call CHECK_RUN_HOST_VECTOR_BIN,$(b),$(if $(filter $(X86_VECTOR_HOST),$(b)),$(X86_UNIT_CPU)) $(if $(filter unit_host,$(b)),$(HASH_UNIT_CPU) $(SVE2_UNIT_CPU)) $(if $(filter $(HASH_VECTOR_HOST),$(b)),$(HASH512_UNIT_CPU)))))

# The host object's AES runs: the published vectors on the instructions
# and on the table, and each instruction path against its software twin
# over the same inputs -- the block cipher in bin/aes_equiv_test, GHASH in
# bin/ghash_equiv_test. CBMC cannot read an intrinsic, so these are what
# hold those paths (docs/quic.md, "What the AES axis proves"). The
# AES=extern runs are the
# same published vectors, the record layer's RFC 8448 record, the QUIC
# suite computation and both loops, on aes_extern.c over
# test/aes_extern_hook.c; they need no instruction, so they never skip.
# The wide X25519 field's runs are bin/unit_host's, with the multiply bit,
# and bin/x25519_equiv_test's, the field against the 16-word one over the
# same inputs. The host object's ChaCha20 runs are the unit suite and
# Wycheproof under each ch_cfg.cpu value, and each vector path against
# the portable loop over the same inputs. A compiler that fails the host
# test builds none of the host object's binaries, and on CI, whose
# runners all pass it, that skip is a failure.
check-skips:
	@[ -n "$(X86_KERNEL_BINS)" ] || echo "SKIP the x86-64 kernels' counts and the runs under their bits: $(CC) does not target x86-64"
ifeq ($(HOST_BINS),)
	$(call REQUIRE_ON_CI,the host test: arm64 or x86-64 with NEON or SSE2 and unsigned __int128)
	@echo "SKIP the host object's binaries: $(CC) fails the host test (docs/decisions.md 89)"
endif

# chacha20_vector.h's two refusals, a host object's calls to the vector
# ChaCha20 and, in Poly1305's native copy alone, to the vector Poly1305,
# and the x86-64 kernels' instructions in their own files.
check-chacha-builds:
	+@mkdir -p bin/check; ./test/chacha-builds.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# A host object's calls to the vector NTT in place of mlkem_poly.c's loops,
# and a device object's calls to the loops (docs/decisions.md 101).
check-mlkem-builds:
	+@mkdir -p bin/check; ./test/mlkem-builds.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# profile_cfg.h's guard that holds an ML-DSA-87 pin outside PROFILE=cnsa2
# to the X25519MLKEM768 hybrid (docs/decisions.md 295).
check-mldsa-builds:
	+@mkdir -p bin/check; ./test/mldsa-builds.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# ct.h's rules for a host object's two multiplies, each file under its
# own names compiled to its decomposed build's code there, the vector
# Poly1305 called from poly1305_native.c alone, the 64x64->128 multiply in
# a host object alone, and the refusals of a WIDEMUL value for a host
# object and of the X25519 variable for every object in make and in
# build.zig (docs/decisions.md 87 and 89).
check-widemul-builds:
	+@mkdir -p bin/check; ZIG='$(ZIG)' ./test/widemul-builds.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# The host test in cpu_cfg.h, the Makefile and build.zig, each against
# this host's compiler and the pinned clang's cross targets that fail one
# probe (docs/decisions.md 89).
check-host-builds:
	+@mkdir -p bin/check; ZIG='$(ZIG)' ./test/host-builds.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# Which object holds a hash on the CPU's instructions and which file holds
# the instructions (docs/decisions.md 93): a device object's hash sources
# call no entry on the instructions, hash_hw.h refuses a copy outside a
# host object, sha256_hw.c compiles for x86-64 and arm64 with no
# instruction flag and holds the SHA-256 instructions, and each copy calls
# the hash on the instructions.
check-hash-builds:
	+@mkdir -p bin/check; ./test/hash-builds.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# The programs the bench and platform scripts compile from source lists of
# their own, built and not run (test/script-builds.sh names them). No
# other part of check builds them, so a call a source gains into a file
# such a list leaves out failed only the script's next run: bench.yml's
# aead job failed to link that way (docs/decisions.md 88). It costs about
# 45 s of CPU and 9 s of wall on an M1 Pro, and it is skipped when it
# passed before on the same inputs: every .c and .h file, the scripts it
# runs, the Makefile, which they read lists and flags from, build.zig and
# the localizer it runs, the compiler's and Zig's versions and the
# system's release (tools/stamp.py).
check-script-builds:
	+@mkdir -p bin/check; python3 tools/stamp.py check-script-builds --content '*.[ch]' \
	  --content 'bench/*.sh' --content test/qemu-m3.sh --content test/script-builds.sh \
	  --content build.zig --content tools/localize_symbols.zig \
	  $(STAMP_MAKEFILES) --output '$(CC) --version' --output '$(ZIG) version' \
	  --output 'uname -srm' -- \
	  env CC='$(CC)' ./test/script-builds.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# An x86-64 host object's SHA-3 on macOS, under Rosetta on an Apple
# silicon Mac: bin/sha3_equiv_test_host and bin/sha3_hw_equiv_test built
# for x86-64, where clang keeps rbp as the frame pointer, and their search
# of the stack each call leaves (docs/decisions.md 218). No CI job builds
# for macOS on x86-64. Every other machine prints SKIP with the reason,
# Linux CI among them. The prerequisites are the sources the script
# compiles, so a change to one of them selects this target
# (tools/impact_select.py).
check-rosetta: $(SHA3_EQUIV_HOST_SRCS) test/sha3_hw_equiv_test.c $(SHA3_HW_EQUIV_TEST_SRCS) \
               src/sha3.c test/sha3_residue.h proof/sha3_reference.h $(HDRS) $(TESTH)
	+@mkdir -p bin/check; CC='$(CC)' ./test/rosetta-check.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# The tests that measure the stack a call leaves, built again for each
# instruction set level beyond the baseline and run where this CPU has
# the level, by test/march-check.sh (docs/decisions.md 272). It is skipped
# when it passed before on the same inputs: every .c and .h file, the
# script, the Makefile, the compiler's version, the system's release and
# this CPU's instructions (tools/stamp.py). sha512_avx2.c's object is
# built once, with the flags of its own that unit_cflags gives it.
check-march: $(call host_srcs,src/sha512_avx2.c)
	+@mkdir -p bin/check; python3 tools/stamp.py check-march --content '*.[ch]' \
	  --content test/march-check.sh $(STAMP_MAKEFILES) --output '$(CC) --version' \
	  --output 'uname -srm' --output 'grep -m1 -E "^(flags|Features)" /proc/cpuinfo || true' -- \
	  env CC='$(CC)' ./test/march-check.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# The Wycheproof tests, then the total docs/verification.md states against
# the vectors they ran. The second is not stamped: an edit to the page
# alone must meet it.
check-wycheproof:
	@mkdir -p bin/check; { $(MAKE) --no-print-directory wycheproof && python3 tools/wycheproof-total.py; } \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)

# The library builds. Each runs lib-check, and some cxx-check, in a
# recursive make for one variant. A variant's objects, its link and every
# file lib-check writes sit under bin/obj/<variant>/, so builds of
# different variants run at once. Two things are shared, and the
# prerequisites below order them: check-lib-extern and check-examples
# build the same variant, which the default configuration of
# test/zig-build-check.sh builds too, so the two wait for lint-zig-build
# and the second waits for the first; and test/lib-pair-check.sh builds
# objects of several of these variants, so it waits for every library
# build. cxx-check needs bin/srv_flight_test, which the builds that run
# it wait for rather than each building it at once.
#
# A lib-check build is skipped when it passed before on the same inputs:
# every file git does not ignore, the C and C++ compilers' versions, the
# system's release, which names the linker and nm, and the make
# variables (tools/stamp.py). check-examples is never skipped, because it
# copies its variant to the fixed paths test/e2e.sh runs, and a skip
# would leave there whatever an earlier build copied.
CHECK_LIBRARY_STAMP = python3 tools/stamp.py $@ --content . --output '$(CC) --version' \
  --output '$(CXX) --version' --output 'ld -v' --output 'uname -srm' --
#
# The packaged object is built once per entropy pattern, because
# lib-check reads a different export list and a different import list in
# each. Only the object is built twice: the examples and hpp_test define
# ch_rand_bytes, so they are extern-pattern programs and build beside the
# RAND=extern object only. The examples compile under the object's defines, so
# against the drbg object they stop at cfg.h, which rejects two entropy
# declarations, instead of linking into a binary whose first draw aborts
# on drbg.c's CH_ASSERT(g_seeded). The order of the builds does not
# matter to the fixed paths e2e runs: the example targets copy the
# variant they built into place on every invocation.
check-lib-drbg:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=drbg > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The pattern where each session names its own source (docs/decisions.md
# 77), on the object that compiles every one of the ten draw sites: a
# client and a server, over the tcp-nonblocking transport colibri's HTTP/2
# side links, with the TRUST=webpki client's P-256 retry. lib-check holds
# it to name no ch_rand_bytes and no ch_drbg_seed, defined or imported,
# and links test/build_test.c, which defines no hook under
# CH_RAND_SESSION. test/lib-check-rand-session.sh runs the same command
# for test/violations/.
check-lib-session:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking \
	  ROLE=both > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# chapulin.hpp's Config::rand_bytes on a RAND=session object.
# test/hpp_test.cpp connects over the tcp-blocking driver alone, so this
# target builds the default configuration, not the tcp-nonblocking one above,
# and lib-check holds this object to the same no-hook rule.
check-lib-session-cxx: bin/srv_flight_test
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check cxx-check RAND=session > bin/check/$@.log 2>&1; \
	  $(CHECK_REPORT)
check-lib-extern: lint-zig-build bin/srv_flight_test
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check cxx-check RAND=extern > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The examples are pinned to TRUST=raw-rsa and TRANSPORT=tcp-blocking, whatever
# this check was given. psk_client and pinned_client are raw-mode TLS
# programs: they call ch_connect, ch_write and ch_read, which a
# TRANSPORT=quic-nonblocking object does not export, and each drives a socket
# through the I/O callbacks that object has no use for. The fixed
# paths bin/example_psk and bin/example_pinned are what test/e2e.sh
# runs: `make check TRUST=webpki` used to leave the webpki-variant
# copies there, and the next e2e run started a PSK server against a
# client built for a mode that refuses a PSK.
check-examples: lint-zig-build check-lib-extern
	@mkdir -p bin/check; $(MAKE) examples-check RAND=extern TRUST=raw-rsa TRANSPORT=tcp-blocking \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The CA arm packages the provisioning reader and its fifth export;
# without this build neither the export list nor the C++ forwarder is
# checked by anything. Both pinned algorithms run, because the
# forwarder reads a certificate and the verifier that reads it is
# what the algorithm half names: with only the rsa build,
# test/hpp_test.cpp asserted an RSA modulus that a P-256 verifier
# refuses, and no build here noticed.
check-lib-ca-rsa: bin/srv_flight_test
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check cxx-check RAND=extern TRUST=ca-rsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-ca-ecdsa: bin/srv_flight_test
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check cxx-check RAND=extern TRUST=ca-ecdsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The webpki arm exports the four calls and no provisioning call, and
# its C++ forwarders are the anchors, hostname and clock setters.
check-lib-webpki: bin/srv_flight_test
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check cxx-check RAND=extern TRUST=webpki > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The same mode over the tcp-nonblocking transport, which is what a public-PKI
# host client on an event loop builds. It is the build that checks the
# tcp-nonblocking export list on the client side at all, and the one that
# catches an unguarded ch_connect: this transport compiles
# ch_tcp_init and no ch_connect, so a trust mode whose ch_connect
# is not guarded imports the ch_handshake nothing compiled
# (https://github.com/c4milo/chapulin/issues/171). It took 2.4 s cold.
check-lib-webpki-tcp-nonblocking:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRUST=webpki TRANSPORT=tcp-nonblocking \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# TX_RECORD at its ceiling, on the ROLE=both object stompy links for
# its uploads (docs/decisions.md 71): the export list and build record
# of an object whose ch_tls.tx holds a sealed record of 16,384 bytes,
# its frames against the webpki budget, the axis's range and refusals,
# and records of 16,384 bytes between the object's two drivers. It took
# 13.7 s cold and 7.2 s with everything built, 4 s of that lint-stack.
check-lib-tx-record:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check lint-stack tx-record-check RAND=extern TRUST=webpki \
	  TRANSPORT=tcp-nonblocking ROLE=both TX_RECORD=16384 > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The QUIC arm exports the sixteen ch_quic_ calls and none of the four
# tcp-blocking ones, so it is the build that holds PUBLIC_TRANSPORT to a
# replacement rather than an addition, and the one that compiles
# chapulin.hpp's Quic class against the object it forwards to.
check-lib-quic: bin/srv_flight_test
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check cxx-check RAND=extern TRANSPORT=quic-nonblocking EXPORTER=off \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The object colibri links for its own QUIC checks: the webpki chain
# walk under both roles and the key log. No test here drives a
# TRUST=webpki QUIC client, so this build is what holds the pair to
# compiling: 756ad91 broke it and nothing here saw it.
check-lib-quic-webpki-both:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRUST=webpki TRANSPORT=quic-nonblocking ROLE=both \
	  KEYLOG=on EXPORTER=off > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The server arm exports ch_srv_accept and ch_srv_check beside
# ch_read, ch_write and ch_close, and no ch_connect, so it is the build
# that holds PUBLIC_ROLE to a replacement rather than an addition. It
# is lib-check alone: chapulin.hpp has no Server type yet, so
# cxx-check joins this line on the commit that adds one
# (docs/server.md). It is also the only build that packages the two
# signers, so it is where a link error in them shows.
# Names TRUST as well as ROLE: the server arm admits one value, and a
# recursion inherits whatever the outer make was given, so without it
# `make check TRUST=raw-ecdsa` dies in this row rather than in a build
# anyone asked for.
check-lib-server:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern ROLE=server TRUST=none > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The server's tcp-nonblocking transport: srv_tcp_nonblocking.c in place of
# srv_handshake.c, tcp_nonblocking.c and tcp_nonblocking_frame.c
# under it, and nine calls rather than five. lint-trust-separation
# reads that source list and this build links it. A variant that keeps
# a caller and drops the module under it builds and passes the
# export list, which is the failure this target's own comment
# records for ROLE=server. It took 2.7 s cold.
check-lib-server-tcp-nonblocking:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern ROLE=server TRUST=none TRANSPORT=tcp-nonblocking \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The classic device client, with the P-256 pin: the one build that
# packages KEX=x25519, because every other raw or ca build takes the
# default, KEX=pq (docs/decisions.md 291), and the one that packages
# TRUST=raw-ecdsa. KEX sets its CH_TX_STAGE and CH_MIN_RXBUF, and
# lib-check reads both from its build record.
check-lib-raw-ecdsa-x25519:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRUST=raw-ecdsa KEX=x25519 > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The two ML-DSA-87 trust modes outside PROFILE=cnsa2, on the
# X25519MLKEM768 hybrid (docs/decisions.md 295): each value, and each
# transport once. Their test, test/hpp_test.cpp, pins an RSA key, so these
# rows run lib-check alone, as the profile's ML-DSA-87 rows do.
check-lib-mldsa:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRUST=raw-mldsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-ca-mldsa:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRUST=ca-mldsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-mldsa-tcp-nonblocking:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRUST=raw-mldsa TRANSPORT=tcp-nonblocking \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-ca-mldsa-quic:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRUST=ca-mldsa TRANSPORT=quic-nonblocking \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# PROFILE=cnsa2 on each transport and on a CA trust mode, each on
# AES=extern with the statement ct.h asks for (docs/decisions.md 151).
CNSA2_LIB := RAND=extern PROFILE=cnsa2 AES=extern CFLAGS='$(CFLAGS) -DCH_AES_EXTERN_CONSTANT_TIME'
check-lib-cnsa2:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check $(CNSA2_LIB) > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-cnsa2-ca:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check $(CNSA2_LIB) TRUST=ca-ecdsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-cnsa2-tcp-nonblocking:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check $(CNSA2_LIB) TRANSPORT=tcp-nonblocking > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-cnsa2-quic:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check $(CNSA2_LIB) TRANSPORT=quic-nonblocking > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The two ML-DSA-87 trust modes (docs/decisions.md 157), and the CA one
# over QUIC, whose ch_quic holds the handshake state with the leaf key.
# Their rows spell the profile's variables out word by word, because
# tools/impact_map.py reads a row's NAME=value words.
check-lib-cnsa2-mldsa:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern PROFILE=cnsa2 AES=extern \
	  CFLAGS='$(CFLAGS) -DCH_AES_EXTERN_CONSTANT_TIME' TRUST=raw-mldsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-cnsa2-ca-mldsa:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern PROFILE=cnsa2 AES=extern \
	  CFLAGS='$(CFLAGS) -DCH_AES_EXTERN_CONSTANT_TIME' TRUST=ca-mldsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-lib-cnsa2-ca-mldsa-quic:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern PROFILE=cnsa2 AES=extern \
	  CFLAGS='$(CFLAGS) -DCH_AES_EXTERN_CONSTANT_TIME' TRUST=ca-mldsa TRANSPORT=quic-nonblocking > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The PROFILE=cnsa2 server on each transport (docs/decisions.md 162). It
# is a host object alone, so a compiler that fails the host test builds
# none, and the rows say so.
check-cnsa2-server: $(if $(HOST_TARGET),bin/cnsa2_server_test bin/srv_client_mldsa_test)
ifeq ($(HOST_TARGET),)
	@echo "SKIP bin/cnsa2_server_test bin/srv_client_mldsa_test: $(CC) fails the host test"
else
	@./bin/cnsa2_server_test
	@./bin/srv_client_mldsa_test
endif
check-srv-mldsa: $(if $(HOST_TARGET),bin/srv_mldsa_identity_test bin/srv_client_mldsa_host_test)
ifeq ($(HOST_TARGET),)
	@echo "SKIP bin/srv_mldsa_identity_test bin/srv_client_mldsa_host_test: $(CC) fails the host test"
else
	@./bin/srv_mldsa_identity_test
	@./bin/srv_client_mldsa_host_test
endif
check-lib-cnsa2-server:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check PROFILE=cnsa2 ROLE=server: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern PROFILE=cnsa2 ROLE=server \
	  TRUST=none > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-cnsa2-server-tcp-nonblocking:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check PROFILE=cnsa2 ROLE=server TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern PROFILE=cnsa2 ROLE=server \
	  TRUST=none TRANSPORT=tcp-nonblocking > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-cnsa2-server-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check PROFILE=cnsa2 ROLE=server TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern PROFILE=cnsa2 ROLE=server \
	  TRUST=none TRANSPORT=quic-nonblocking > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The exporter axis: the one build that verifies PUBLIC_EXPORT against
# a packaged object, since bin/exporter_test links $(SRCS) directly
# and never reads LIB_SRCS or PUBLIC. It is lib-check alone until
# chapulin.hpp forwards ch_export; cxx-check joins it on that commit.
check-lib-exporter:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern EXPORTER=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The OpenSSL API (docs/decisions.md 256), at both lines of the API, on
# the one object it sits on. A host object alone carries the cipher
# suites it needs, so the check runs where the host test passed. The
# recipe writes the axes out, as every library build's does, because
# tools/impact.py reads each build's variables from its recipe. They are
# OPENSSL_API_AXES, and openssl/chapulin_object.h refuses an object of
# any other axes.
check-openssl-api:
ifeq ($(HOST_TARGET),)
	@echo "SKIP openssl-api-check: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) sh -c '$(MAKE) openssl-api-check RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on OPENSSL_API=3 && \
	  $(MAKE) openssl-api-check RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on OPENSSL_API=4' > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The DNSSEC axis (https://github.com/c4milo/chapulin/issues/189), on
# both objects cocuyo reaches through colibri: the tcp-nonblocking client and
# the QUIC one. Each proves the object exports the five DNSSEC calls under
# its transport's names. A host object alone takes the axis.
check-lib-dnssec:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check DNSSEC=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  DNSSEC=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-dnssec-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check DNSSEC=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off DNSSEC=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The JWS axis (docs/decisions.md 221), on the two objects of one image,
# as the DNSSEC jobs are. The tcp-nonblocking job takes DNSSEC=on too,
# the pair colibri's object holds, so the two axes' calls and the
# verifiers they share link in one object. The QUIC job takes JWS=on
# alone, so the verifiers compile under CH_JWS without CH_DNSSEC. Each
# proves the object exports the three JWS calls under its transport's
# names. A host object alone takes the axis.
check-lib-jws:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check JWS=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  DNSSEC=on JWS=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-jws-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check JWS=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off JWS=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The object colibri builds for stompy's proxy: ROLE=both with the three
# axes, and HASH=on, which SCRAM=on needs. It alone exports ch_jws_sign,
# whose signers a server role packages (docs/decisions.md 223).
check-lib-jws-both:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check JWS=on ROLE=both: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  ROLE=both DNSSEC=on JWS=on SCRAM=on HASH=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The SCRAM axis (docs/decisions.md 222), the same way, beside HASH=on,
# which it needs (docs/decisions.md 330). The tcp-nonblocking job takes
# DNSSEC=on and JWS=on too, the three axes colibri's object holds for
# stompy's proxy, so base64_codec.c compiles both of its codecs in one
# object. The QUIC job takes neither, so the codec compiles under CH_SCRAM
# without CH_JWS. Each proves the object exports the five SCRAM calls
# under its transport's names.
check-lib-scram:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check SCRAM=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  DNSSEC=on JWS=on SCRAM=on HASH=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-scram-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check SCRAM=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off SCRAM=on HASH=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The hash axis (docs/decisions.md 246), the same way. The
# tcp-nonblocking job takes SCRAM=on too, as stdx's object does, so the
# object exports both axes' calls. The QUIC job takes
# HASH=on alone, without the suite, so the object holds sha512_hw.c for
# the axis alone. Each proves the object exports the 28 calls under its
# transport's names.
check-lib-hash:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check HASH=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  SCRAM=on HASH=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-hash-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check HASH=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off HASH=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The certificate fields axis (docs/decisions.md 259), the same way. The
# tcp-nonblocking job takes SCRAM=on and HASH=on too, as the OpenSSL API's
# object does, and the QUIC job takes the axis alone. Each proves the
# object exports the eight calls under its transport's names.
check-lib-x509-fields:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check X509_FIELDS=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  SCRAM=on HASH=on X509_FIELDS=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-x509-fields-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check X509_FIELDS=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off X509_FIELDS=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The XChaCha20-Poly1305 axis (docs/decisions.md 362), the same way. The
# tcp-nonblocking job takes the other axes stdx's object takes, and the
# QUIC job takes the axis alone.
check-lib-xchacha20:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check XCHACHA20=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  SCRAM=on HASH=on XCHACHA20=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-xchacha20-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check XCHACHA20=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off XCHACHA20=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The X-Wing axis (docs/decisions.md 370), the same way.
check-lib-xwing:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check XWING=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  SCRAM=on HASH=on XWING=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-xwing-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check XWING=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off XWING=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The AES-256-GCM axis (docs/decisions.md 371). Its tcp-nonblocking job
# takes the X-Wing axis and the XChaCha20-Poly1305 axis too, as one object
# may hold all three.
check-lib-aes256-gcm:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check AES256_GCM=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  SUITE=aesgcm XCHACHA20=on XWING=on AES256_GCM=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-aes256-gcm-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check AES256_GCM=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  SUITE=aesgcm EXPORTER=off AES256_GCM=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The certificate request axis (docs/decisions.md 363), the same way.
check-lib-certificate-request:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check CERTIFICATE_REQUEST=on TRANSPORT=tcp-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=tcp-nonblocking TRUST=webpki \
	  SCRAM=on HASH=on XCHACHA20=on CERTIFICATE_REQUEST=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-lib-certificate-request-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check CERTIFICATE_REQUEST=on TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking TRUST=webpki \
	  EXPORTER=off CERTIFICATE_REQUEST=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The key log axis, on the build colibri's interop endpoint links: a
# QUIC server. It proves the object still exports its nineteen calls
# and imports ch_keylog as a hook. EXPORTER=off is named because that
# axis refuses TRANSPORT=quic-nonblocking and a recursion inherits the outer value.
check-lib-server-quic-keylog:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern ROLE=server TRUST=none TRANSPORT=quic-nonblocking \
	  EXPORTER=off KEYLOG=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The AES suite, on the server that selects it: a host object
# (docs/decisions.md 89), whose sessions run AES-GCM on the AES
# instructions where the caller sets CH_CPU_CONSTANT_TIME_AES. A compiler
# that fails the host test builds no such object, and the target skips there;
# check-skips fails CI on that skip.
check-lib-server-aes:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check ROLE=server SUITE=aesgcm: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern ROLE=server TRUST=none SUITE=aesgcm \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The same server on AES=extern, the device object a part with an AES
# peripheral links. HOST_TARGET is empty on its line, the host test's
# result a compiler for that part gives, so the build packages the device
# object on every host. It states CH_AES_EXTERN_CONSTANT_TIME, which ct.h
# requires and the Makefile never writes, and it needs no AES
# instruction. The object imports ch_aes_block from the image, and
# lib-check's import rule passes it because no source here defines it.
check-lib-server-aes-extern:
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern ROLE=server TRUST=none SUITE=aesgcm AES=extern \
	  HOST_TARGET= CFLAGS='$(CFLAGS) -DCH_AES_EXTERN_CONSTANT_TIME' > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The QUIC object colibri links, the ROLE=both TRUST=webpki one with the
# suite, which holds the AES instructions and the table beside them
# (docs/decisions.md 81 and 89). It links only where HOST_TARGET passed.
check-lib-quic-aes:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lib-check SUITE=aesgcm over QUIC: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(CHECK_LIBRARY_STAMP) $(MAKE) lib-check RAND=extern TRANSPORT=quic-nonblocking ROLE=both TRUST=webpki \
	  SUITE=aesgcm KEYLOG=on EXPORTER=off > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# Two objects of different transports in one image (docs/decisions.md
# 61): four pairs that must link and run, and the two the decision
# refuses, whose link must fail on the names both objects export. It
# reuses the objects the targets above built and builds two more. It took
# 5.2 s with every object built and 8 s with those two to build. It is
# skipped when it passed before on the same tree, compiler and system
# (tools/stamp.py).
check-lib-pair: lint-zig-build $(filter check-lib-%,$(filter-out check-lib-pair,$(CHECK_LIBRARY_BUILDS))) check-examples
	+@mkdir -p bin/check; python3 tools/stamp.py lib-pair-check --content . --output '$(CC) --version' \
	  --output 'ld -v' --output 'uname -srm' -- env CC='$(CC)' ./test/lib-pair-check.sh > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# lint above holds lint-stack at the budget of the build check was
# given, 2,560 B for a plain `make check`, the target CI's check job runs.
# This target compiles the TRUST=webpki object's sources under their own
# defines against that build's 4,096 B budget (INV-19), which nothing
# else in check measures. It took 2.0 to 3.1 s in three timed runs.
check-stack-webpki:
	@mkdir -p bin/check; $(MAKE) lint-stack TRUST=webpki > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The HASH axis raises hkdf_expand's info buffer to CH_HKDF_INFO_LEN_MAX,
# 1,024 bytes, and adds hash.c's frames (docs/decisions.md 246); this
# holds both to the TRUST=webpki object's budget, with SCRAM=on beside it
# as stdx's object takes it, with X509_FIELDS=on, whose frames are
# x509_fields.c's (docs/decisions.md 259), with XCHACHA20=on, whose frames
# are xchacha20.c's (docs/decisions.md 362), with XWING=on and
# AES256_GCM=on, whose frames are xwing.c's and aes256_gcm.c's
# (docs/decisions.md 370 and 371), and with
# CERTIFICATE_REQUEST=on, whose frames are certificate_request.c's,
# certificate_write.c's, certificate_sign.c's, ca_certificate_sign.c's,
# tbs_certificate.c's, certificate_sign_read.c's and p256_key_pem.c's
# (docs/decisions.md 363, 364 and 369).
check-stack-hash:
	@mkdir -p bin/check; $(MAKE) lint-stack TRUST=webpki SUITE=aesgcm HASH=on SCRAM=on X509_FIELDS=on XCHACHA20=on XWING=on AES256_GCM=on CERTIFICATE_REQUEST=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The EXPORTER axis widens hkdf's info buffer by 20 bytes and adds
# ks_exporter's frame; this holds both to the default budget.
check-stack-exporter:
	@mkdir -p bin/check; $(MAKE) lint-stack EXPORTER=on > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The QUIC arm compiles the QUIC_SRCS, which no other frame-budget
# check compiles, against the 2,560 B device budget (INV-19).
check-stack-quic:
	@mkdir -p bin/check; $(MAKE) lint-stack TRANSPORT=quic-nonblocking EXPORTER=off > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The server object carries ML-KEM in every build (docs/decisions.md
# 54). This target holds ML-KEM's sources to their 6,656 B ceiling and
# every server source, srv_kex.c and the signers included, to the
# 2,560 B device budget, so a hybrid-sized buffer on a server frame
# fails here (INV-19).
check-stack-server:
	@mkdir -p bin/check; $(MAKE) lint-stack ROLE=server TRUST=none > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# TRUST=ca-mldsa outside PROFILE=cnsa2, whose blocking driver holds the
# verified leaf's 2,592-byte key in its frame under the build's 3.5 kB
# ceiling (docs/decisions.md 295).
check-stack-ca-mldsa:
	@mkdir -p bin/check; $(MAKE) lint-stack RAND=extern TRUST=ca-mldsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# PROFILE=cnsa2 holds its ML-KEM-1024 frames to their 8 kB ceiling and its
# other library frames to 4 kB, over TCP and over QUIC (docs/decisions.md
# 151).
check-stack-cnsa2:
	@mkdir -p bin/check; $(MAKE) lint-stack $(CNSA2_LIB) > bin/check/$@.log 2>&1; $(CHECK_REPORT)
check-stack-cnsa2-quic:
	@mkdir -p bin/check; $(MAKE) lint-stack $(CNSA2_LIB) TRANSPORT=quic-nonblocking EXPORTER=off \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# TRUST=ca-mldsa, whose blocking driver holds the handshake state with
# the leaf's 2592-byte key on its stack, and whose objects package mldsa.c
# under its own ceiling (docs/decisions.md 157).
check-stack-cnsa2-ca-mldsa:
	@mkdir -p bin/check; $(MAKE) lint-stack RAND=extern PROFILE=cnsa2 AES=extern \
	  CFLAGS='$(CFLAGS) -DCH_AES_EXTERN_CONSTANT_TIME' TRUST=ca-mldsa > bin/check/$@.log 2>&1; $(CHECK_REPORT)
# The PROFILE=cnsa2 server holds srv_mldsa.c and pem_files.c to the
# ceilings their measured frames set, and every other frame to the
# profile's 4 kB, over TCP and over QUIC (docs/decisions.md 162).
check-stack-cnsa2-server:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lint-stack PROFILE=cnsa2 ROLE=server: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(MAKE) lint-stack RAND=extern PROFILE=cnsa2 ROLE=server TRUST=none \
	  > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
check-stack-cnsa2-server-quic:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lint-stack PROFILE=cnsa2 ROLE=server TRANSPORT=quic-nonblocking: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(MAKE) lint-stack RAND=extern PROFILE=cnsa2 ROLE=server TRUST=none \
	  TRANSPORT=quic-nonblocking > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif
# The AES-GCM suites in a host object: aes.c, gcm.c and the AES files
# under them, sha512_hw.c and sha512_avx2.c, which no other frame-budget
# check of this target compiles. sha512_avx2.c's one function has a
# ceiling of its own, STACK_BUDGET_SHA512_AVX2, below the stack
# sha512_hw.c wipes under each call of it, and the file holds nothing
# where the compiler does not target x86-64. So this target reads that
# ceiling in CI's check job and in test/docker-check.sh's amd64 image, and
# the qemu lane's sha512-stack part runs the same lint under its gcc for
# x86-64 on every machine with docker. A compiler that fails the host
# test builds no host object, and the target skips there. It took 6.0 to
# 6.1 s in three timed runs on an M1 Pro.
check-stack-suite:
ifeq ($(HOST_TARGET),)
	@echo "SKIP lint-stack TRUST=webpki SUITE=aesgcm: $(CC) fails the host test"
else
	@mkdir -p bin/check; $(MAKE) lint-stack TRUST=webpki SUITE=aesgcm > bin/check/$@.log 2>&1; $(CHECK_REPORT)
endif

# The gates a change can break, and running them. BASE names the
# revision to compare against (default HEAD); `git diff BASE` compares
# it to the working tree, and the tool adds the untracked files, so a
# dirty tree reports what it holds. docs/impact.md says what the
# selection covers and what it deliberately over-selects; it is an
# inner-loop tool, never a landing gate, and check and check-slow stay
# in force before a commit.
#
# TIER drops the gates no tier below it runs: TIER=check keeps what
# `make check` already runs, TIER=slow adds what check-slow adds, and
# the default keeps the nightly-only lanes too. It narrows the plan, so
# it is never what a change is judged by.
.PHONY: impact impact-run
BASE ?= HEAD
TIER ?= nightly
impact:
	@python3 tools/impact.py --base $(BASE) --max-tier=$(TIER)

impact-run:
	@mkdir -p bin
	@python3 tools/impact.py --base $(BASE) --max-tier=$(TIER) --commands > bin/impact.sh
	@set -e; while read -r cmd; do \
	  echo "== $$cmd"; sh -c "$$cmd"; \
	done < bin/impact.sh; \
	echo "impact-run: every selected gate passed"

# What CI runs. .github/workflows/check.yml gives each of five targets a
# job of its own, so the five run at once on runners of their own, and
# each job runs one target, so the workflow holds no list of steps:
#
#   job      target      events
#   check    check       every one
#   slow     ci-slow     every one but a pull request
#   spec     ci-spec     every one but a pull request
#   mutants  ci-mutants  every one but a pull request
#   prove    ci-prove    every one but a pull request
#
# A pull request gets the one-minute check so review stays fast. A merge to
# main and the nightly get the slow half too, because that is where a
# regression must not survive. The workflow holds that rule, in the `if`
# of the four jobs.
#
# A job starts from a checkout with no bin/ and installs only the tools
# its target reads, so each ci- target builds every binary its steps run
# and none assumes that check ran before it. A step a target gains may
# read a tool the job does not install, so the job's install steps change
# in the same commit.
#
# ci and check-slow run the five one after another in one invocation,
# which is how a development machine runs them.
.PHONY: ci
ci:
	$(MAKE) check-slow

# check, then the slow half: the four ci- targets, one after another.
.PHONY: check-slow ci-slow ci-spec ci-mutants ci-prove
check-slow: check
	$(MAKE) ci-slow
	$(MAKE) ci-spec
	$(MAKE) ci-mutants
	$(MAKE) ci-prove

# The slow job's target: every step of the slow half but the spec's, the
# mutants and the proofs.
#
# The prerequisites are what the steps run and do not build. test/e2e.sh
# runs no make, so its binaries are here: CHECK_BUILDS, the two
# provisioning tools, the two SUITE=aesgcm servers and the AES=extern
# webpki client. Its four examples link the packaged object, and RAND has
# no default, so the recipe builds them through the recursion
# check-examples uses.
#
# check-skips is a prerequisite because test/e2e.sh and the Zig roster
# each leave out the host object's rows under a compiler that fails the
# host test, and on CI that is a failure, here as in check.
#
# ct-widemul-check costs about 7 s, measured, nearly all of it three
# compiles that would come out of check's one-minute budget, so it sits
# here.
ci-slow: check-skips $(CHECK_BUILDS) bin/pemkey bin/pemkey_ecdsa \
         $(if $(HOST_TARGET),bin/tlsserver_aes bin/tlsserver_cnsa2) bin/tlsserver_aes_extern \
         bin/tlsclient_webpki_aes_extern
	$(MAKE) ct-widemul-check
	# check's lint-zig-build holds build.zig to make over the default
	# object, the four colibri links, stompy's and a SUITE=aesgcm
	# tcp-nonblocking object. This holds it over every lib-check build's
	# configuration too, so every value of every axis meets build.zig.
	# It took 29 s with only those seven objects built.
	+ZIG='$(ZIG)' CC='$(CC)' ./test/zig-build-check.sh --roster
	./test/qemu-m3.sh
	$(MAKE) examples-check RAND=extern TRUST=raw-rsa TRANSPORT=tcp-blocking
	+./test/e2e.sh
	+./test/openssl-api.sh
	$(MAKE) ct-binsec

# The spec job's target: the spec differential and the sequence
# enumeration, each against the oracle that lake builds. ci-slow ran
# them until the slow job took 44 of its 45 minutes on 10879812. Of
# those, the Lean build, diff and handshake-sequence took 29.2 minutes,
# and the other steps took 13.1.
#
# bin/handshake_sequence_pq is built and not run: it walks the same
# message ordering as its classic sibling; what pq changes is share sizes
# and secret derivation, which handshake_strict_pq, the differential and
# the e2e pq tests cover, and the nightly runs it.
#
# check-skips is a prerequisite because diff leaves out the host object's
# rows under a compiler that fails the host test. handshake-sequence
# builds the spec's oracle before it runs the enumeration, which compares
# nothing where the oracle is absent.
ci-spec: check-skips bin/handshake_sequence_pq
	$(MAKE) diff
	$(MAKE) handshake-sequence

# The mutants job's target: the fast tier of test/violations/.
ci-mutants: test-invariants-fast

# The prove job's target: the fast tier of the CBMC proofs.
ci-prove: prove

# The ECDSA-arm differential: bin/diff compiles the RSA parser, so
# the P-256 certificate rows run against real C only in this variant. The
# nightly lane runs it; the PR lane keeps one diff build.
.PHONY: diff-ecdsa
diff-ecdsa:
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP diff-ecdsa: lake not on PATH (install elan: https://leanprover.github.io)"
else
	$(call REQUIRE_MATHLIB,diff-ecdsa)
	cd spec/lean && $(LAKE) build
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) $(DIFF_X509_CLIENT_DEF) -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/diff_ecdsa test/diff_test.c $(DIFF_SRCS) \
	  $(CLIENT_SIGN_SRCS)
	./bin/diff_ecdsa
endif

# The hybrid arm: bin/diff compiles the x25519 key_share parser, so the
# 1120-byte hybrid share only meets real C here. Same lane as
# diff-ecdsa — the nightly runs it, the PR lane keeps one diff build.
.PHONY: diff-pq
diff-pq:
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP diff-pq: lake not on PATH (install elan: https://leanprover.github.io)"
else
	$(call REQUIRE_MATHLIB,diff-pq)
	cd spec/lean && $(LAKE) build
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/diff_pq test/diff_test.c $(DIFF_SRCS) \
	  $(CLIENT_SIGN_SRCS)
	./bin/diff_pq
endif

# The web PKI arm: bin/diff compiles the pinned parsers, so the empty
# server_name acknowledgement in EncryptedExtensions and the three
# CertificateVerify schemes run against real C only here. Same lane as
# diff-pq. The webpki client lists two groups and sends a share for each
# (docs/decisions.md entry 53), so a ServerHello selecting either one
# meets the model's two-groups token here and nowhere else. It builds a
# second binary under -DCH_SUITE_AES_GCM, the client that offers two
# suites (entry 45), where the AES instructions exist. That binary also
# takes CH_TX_PT=16384, TX_RECORD's ceiling (entry 71), so
# test/diff_writable_len.h compares ch_writable_len at record limits up to
# 2^14 and across an AES-GCM key's KeyUpdate record. No other row reads
# CH_TX_PT.
# The build links x509.c and x509_ca.c too, which the webpki object does
# not package, because test/diff_x509.h drives them.
# diff-webpki runs both binaries. diff-webpki-portable runs the first and
# diff-webpki-host the second, so the nightly runs them as two jobs. Each
# one alone takes about half an hour on a hosted runner, most of it in
# the spec's ECDSA checks of the chain rows.
.PHONY: diff-webpki diff-webpki-portable diff-webpki-host
diff-webpki:
	$(MAKE) diff-webpki-portable
	$(MAKE) diff-webpki-host

diff-webpki-portable:
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP diff-webpki-portable: lake not on PATH (install elan: https://leanprover.github.io)"
else
	$(call REQUIRE_MATHLIB,diff-webpki-portable)
	cd spec/lean && $(LAKE) build
	@mkdir -p bin
	$(CC) $(CFLAGS) $(RSA_WIDE_DEF) -DCH_TRUST_WEBPKI -DCH_WEBPKI_CLIENT_CHAIN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/diff_webpki test/diff_test.c $(DIFF_SRCS) src/webpki.c src/webpki_values.c $(WEBPKI_VALUES_SRCS) src/webpki_ticket.c src/webpki_pin.c src/webpki_cfg.c src/peer_chain.c $(WEBPKI_SIGN_SRCS) $(WEBPKI_KEX_SRCS)
	./bin/diff_webpki
endif

diff-webpki-host: $(if $(HOST_TARGET),$(SHA512_AVX2_UNIT))
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP diff-webpki-host: lake not on PATH (install elan: https://leanprover.github.io)"
else ifeq ($(HOST_TARGET),)
	@echo "SKIP diff-webpki-host, the SUITE=aesgcm binary: $(CC) fails the host test"
else
	$(call REQUIRE_MATHLIB,diff-webpki-host)
	cd spec/lean && $(LAKE) build
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(RSA_WIDE_DEF) -DCH_TRUST_WEBPKI -DCH_WEBPKI_CLIENT_CHAIN_TEST $(HOST_SUITE_DEF) -DCH_TX_PT=16384 -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/diff_webpki_aes test/diff_test.c $(call host_srcs,$(DIFF_SRCS) src/webpki.c src/webpki_values.c $(WEBPKI_VALUES_SRCS) src/webpki_ticket.c src/webpki_pin.c src/webpki_cfg.c src/peer_chain.c $(WEBPKI_SIGN_SRCS) $(WEBPKI_KEX_SRCS) src/aes.c $(AES_HW_SRCS) src/gcm.c)
	./bin/diff_webpki_aes
endif

# Differential oracle: the Lean spec in spec/lean/ answers over a pipe and
# test/diff_test.c compares every C module against it on random inputs.
diff:
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP diff: lake not on PATH (install elan: https://leanprover.github.io)"
else
	$(call REQUIRE_MATHLIB,diff)
	cd spec/lean && $(LAKE) build
	$(MAKE) bin/diff
	./bin/diff
	$(MAKE) bin/diff_quic
	./bin/diff_quic
ifneq ($(HOST_TARGET),)
	$(MAKE) bin/diff_quic_hw
	./bin/diff_quic_hw
else
	@echo "SKIP diff's host binary: $(CC) fails the host test"
endif
	$(MAKE) bin/diff_quic_extern
	./bin/diff_quic_extern
	$(MAKE) bin/diff_pem_files
	./bin/diff_pem_files
	$(MAKE) bin/diff_x509_client
	./bin/diff_x509_client
	$(MAKE) bin/diff_mlkem1024
	./bin/diff_mlkem1024
	$(MAKE) bin/diff_mlkem_two_ranks
	./bin/diff_mlkem_two_ranks
	$(MAKE) bin/diff_mldsa
	./bin/diff_mldsa
	$(MAKE) bin/diff_x509_mldsa
	./bin/diff_x509_mldsa
ifneq ($(HOST_TARGET),)
	$(MAKE) bin/diff_x25519_wide
	./bin/diff_x25519_wide
	$(MAKE) bin/diff_stored_data
	./bin/diff_stored_data
	$(MAKE) bin/diff_p256_wide
	./bin/diff_p256_wide
	$(MAKE) bin/diff_srv_client_mldsa
	./bin/diff_srv_client_mldsa
	$(MAKE) bin/diff_srv_client_mldsa_host
	./bin/diff_srv_client_mldsa_host
	$(MAKE) bin/diff_p521
	./bin/diff_p521
	$(MAKE) bin/diff_rsa_sign64
	./bin/diff_rsa_sign64
	$(MAKE) bin/diff_rsa_ifma
	./bin/diff_rsa_ifma
	$(MAKE) bin/diff_poly1305_ifma
	./bin/diff_poly1305_ifma
	$(MAKE) bin/diff_poly1305_vector
	./bin/diff_poly1305_vector
	$(MAKE) bin/diff_poly1305_wide
	./bin/diff_poly1305_wide
	$(MAKE) bin/diff_rsa_avx2
	./bin/diff_rsa_avx2
	$(MAKE) bin/diff_rsa_exp
	./bin/diff_rsa_exp
	$(MAKE) bin/diff_ed25519
	./bin/diff_ed25519
	$(MAKE) bin/diff_x25519_adx
	./bin/diff_x25519_adx
	$(MAKE) bin/diff_p256_adx
	./bin/diff_p256_adx
	$(MAKE) bin/diff_p256_arm64
	./bin/diff_p256_arm64
	$(MAKE) bin/diff_rsa_mont64_adx
	./bin/diff_rsa_mont64_adx
	$(MAKE) bin/diff_rsa_mont64_square
	./bin/diff_rsa_mont64_square
	$(MAKE) bin/diff_rsa_division
	./bin/diff_rsa_division
else
	@echo "SKIP diff's wide X25519 and P-256 binaries: $(CC) fails the host test"
	@echo "SKIP diff's RSA signers' binary: $(CC) fails the host test"
	@echo "SKIP diff's AVX-512 IFMA binaries: $(CC) fails the host test"
	@echo "SKIP diff's AVX2 binary: $(CC) fails the host test"
	@echo "SKIP diff's DNSSEC exponent binary: $(CC) fails the host test"
	@echo "SKIP diff's DNSSEC Ed25519 binary: $(CC) fails the host test"
	@echo "SKIP diff's radix-2^64 X25519 binary: $(CC) fails the host test"
	@echo "SKIP diff's RSA blocks' square binary: $(CC) fails the host test"
endif
endif

# ML-KEM-1024's arm: test/diff_mlkem.h's rows against the oracle's
# mlkem1024_ commands, over mlkem.c under -DCH_MLKEM_1024
# (docs/decisions.md 150). Its own main, because the parameter set changes
# no other row; test/diff_mlkem1024_test.c says so.
DIFF_MLKEM1024_SRCS := src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/sha3.c src/ct.c src/ct_wipe.c
bin/diff_mlkem1024: test/diff_mlkem1024_test.c $(DIFF_MLKEM1024_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_mlkem1024_test.c $(DIFF_MLKEM1024_SRCS)
# The same main over an object that runs both ranks, which compares each
# round's rows at rank 4 and then at rank 3 (docs/decisions.md 177).
bin/diff_mlkem_two_ranks: test/diff_mlkem1024_test.c $(DIFF_MLKEM1024_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_MLKEM_TWO_RANKS -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_mlkem1024_test.c \
	  $(DIFF_MLKEM1024_SRCS)

# ML-DSA-87's arm: the challenge Verify_internal recomputes and the
# verdict, against the oracle's mldsa87_ commands (docs/decisions.md 154),
# and key generation and signing (docs/decisions.md 159), through the
# signer's test entries, which CH_MLDSA_SIGN_TEST declares.
# Its own main, because no row of bin/diff runs mldsa.c.
DIFF_MLDSA_SRCS := src/mldsa.c src/mldsa_poly.c $(MLDSA_SIGN_SRCS) src/sha3.c src/ct.c src/ct_wipe.c
bin/diff_mldsa: test/diff_mldsa_test.c $(DIFF_MLDSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_mldsa_test.c $(DIFF_MLDSA_SRCS)

# The ML-DSA-87 arm of the certificate profile and the CertificateVerify
# content, against Spec.X509's parse .mldsa and Spec.HandshakeParser's
# verifyContent (docs/decisions.md 157), under the defines of a
# PROFILE=cnsa2 TRUST=ca-mldsa object. The test-only signer makes each
# certificate. CH_X509_CLIENT_TEST adds the copy for the chain a client
# sends, against parse .client .mldsa (docs/decisions.md 257), and
# x509_pem.c, which reads a client's leaf as far as its key for a pin.
bin/diff_x509_mldsa: test/diff_x509_mldsa_test.c $(SRCS) $(CNSA2_MLDSA_DEPS) $(X509_CLIENT_SRCS) src/x509_pem.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_X509_CLIENT_TEST $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ test/diff_x509_mldsa_test.c $(SRCS) $(CNSA2_MLDSA_SRCS) $(X509_CLIENT_SRCS) src/x509_pem.c

# The wide field's arm: the x25519 rows against spec/lean/Spec/X25519.lean
# with x25519_wide.c's entries answering, built as a host object builds
# that file. Its own main, because the field changes no other row bin/diff
# compares; test/diff_x25519_test.c says so, and why the spec needs no
# second model.
bin/diff_x25519_wide: test/diff_x25519_test.c src/x25519.c src/x25519_wide.c src/ct.c src/ct_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/diff_x25519_test.c src/ct.c src/ct_wipe.c

# The calls for stored data: xwing.h's against spec/lean/Spec/XWing.lean
# and aes256_gcm.h's against spec/lean/Spec/Gcm.lean at a 256-bit IV
# (docs/decisions.md 370 and 371). Its own main, because no object that
# bin/diff builds holds the two axes.
DIFF_STORED_DATA_SRCS := $(sort $(filter src/%,$(XWING_TEST_SRCS)) $(AES256_GCM_TEST_SRCS))
bin/diff_stored_data: test/diff_stored_data_test.c $(DIFF_STORED_DATA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) $(HOST_SUITE_DEF) -DCH_XWING -DCH_AES256_GCM -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o $@ test/diff_stored_data_test.c $(DIFF_STORED_DATA_SRCS)

# The constant-time P-256 arm: a key generation, a signature and a key
# exchange against spec/lean/Spec/P256.lean, under both answers, so the
# wide files and the 32-bit files each answer the spec
# (docs/decisions.md 94), and the wide incomplete additions, the Jacobian
# doubling and the two conversions against spec/lean/Spec/P256WidePoint.lean,
# coordinate for coordinate (docs/decisions.md 111 and 112). Its own main,
# for bin/diff_x25519_wide's reason:
# bin/diff compares the verifier in p256.c and no row of it reads these
# files.
DIFF_P256_WIDE_SRCS := src/p256_sign.c src/p256_ecdh.c src/p256_point.c src/p256_scalar.c src/p256_field.c \
                       $(P256_WIDE_SRCS) src/sha256.c src/hkdf.c $(call hash_hw_of,src/sha256.c src/hkdf.c) src/buf.c src/ct.c \
                       src/ct_wipe.c
bin/diff_p256_wide: test/diff_p256_wide_test.c $(DIFF_P256_WIDE_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_p256_wide_test.c $(DIFF_P256_WIDE_SRCS)
# The P-521 arm (docs/decisions.md 261): p521_ecdh.c's key generation and
# exchange against spec/lean/Spec/P521.lean, under both answers, so on
# both copies.
DIFF_P521_SRCS := $(call host_srcs,$(P521_ECDH_SRCS) src/ct.c src/ct_wipe.c)
bin/diff_p521: test/diff_p521_test.c $(DIFF_P521_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_p521_test.c $(DIFF_P521_SRCS)
# The PEM arm holds pem.c's five labels, pem_blocks.c's two text rules,
# x509_pem.c's readers and pem_files.c's three calls against
# spec/lean/Spec/PemBlocks.lean and spec/lean/Spec/PemFiles.lean. It has
# its own main, because the calls exist only in an object with a server
# role and TRUST=webpki, and bin/diff compiles neither. It builds as such
# a device object's sources (docs/decisions.md 131).
DIFF_PEM_FILES_SRCS := $(sort $(PEM_READER_SRCS) $(PEM_FILES_SRCS) $(P256_ECDH_SRCS) src/buf.c src/ct.c src/ct_wipe.c \
                       src/rsa_sign.c src/rsa_pss_encode.c src/rsa.c src/rsa_mont.c src/sha256.c $(WEBPKI_CERT_SRC) src/webpki_crl.c)
bin/diff_pem_files: test/diff_pem_files_test.c $(DIFF_PEM_FILES_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_pem_files_test.c \
	  $(DIFF_PEM_FILES_SRCS)
# The device arm of a server's client authentication (docs/decisions.md
# 257): x509_client.c's two readers of a client's leaf and
# srv_client_auth_device.c's verdict under pins and a CA key, against
# spec/lean/Spec/X509Client.lean. It has its own main, because the
# verdict exists only in an object with a server role, and bin/diff
# compiles none. It builds as bin/srv_client_device_test does.
bin/diff_x509_client: test/diff_x509_client_test.c $(SRV_CLIENT_DEVICE_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_x509_client_test.c $(SRV_CLIENT_DEVICE_SRCS)
# The RSA signers' arm: RSASSA-PSS signatures by spec/lean/Spec/Rsa.lean
# against the two signers a host object holds, the 64-bit one and the
# ladder, built as a host object builds them (docs/decisions.md 95). Its
# own main, because bin/diff is built as a device object's sources and
# holds no 64-bit signer; test/diff_rsa_sign_test.c says why the spec
# needs no second model. It builds at the 512-byte bound, so RSA-4096
# signs.
DIFF_RSA_SIGN_SRCS := src/rsa_sign.c src/rsa_pss_encode.c $(RSA_SIGN64_SRCS) $(AVX512_WIPE_SRCS) src/rsa_mont.c $(RSA_MONT64_SRCS) src/sha256.c \
                      $(call hash_hw_of,src/sha256.c) src/ct.c src/ct_wipe.c
bin/diff_rsa_sign64: test/diff_rsa_sign_test.c $(DIFF_RSA_SIGN_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/diff_rsa_sign_test.c $(DIFF_RSA_SIGN_SRCS)
# The AVX-512 IFMA arm: rsa_ifma.c's products, normalize_digits and
# rsa_ifma_public, rsa_mont.c's power_of_two_mod and rsa_ifma_sign.c's
# exponentiations, compiled over the lane model as bin/rsa_ifma_model_test
# and bin/rsa_ifma_sign_model_test compile them, against
# spec/lean/Spec/RsaIfma.lean. Its own main, for bin/diff_x25519_wide's
# reason: only a unit that defines CH_RSA_IFMA_MODEL compiles the kernels on
# every host, and no row of bin/diff reads them. It builds at the 512-byte
# bound, so every register count each kernel has a copy for runs.
bin/diff_rsa_ifma: test/diff_rsa_ifma_test.c test/rsa_ifma_model.c src/rsa_mont.c src/rsa_ifma.c \
                   src/rsa_ifma_sign.c $(RSA_IFMA_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_rsa_ifma_test.c test/rsa_ifma_model.c src/rsa_ifma_sign.c $(RSA_IFMA_TEST_SRCS)
# The AVX-512 IFMA Poly1305 arm: poly1305_ifma.c's group step and
# compute_powers, compiled over the lane model as bin/poly1305_equiv_test
# compiles them, against spec/lean/Spec/Poly1305Ifma.lean. Its own main,
# for bin/diff_rsa_ifma's reason. test/poly1305_ifma_model.c defines
# CH_CPU_RUNTIME itself, for ct.h's 64x64->128 multiply, so the line
# names no define.
bin/diff_poly1305_ifma: test/diff_poly1305_ifma_test.c test/poly1305_ifma_model.c src/poly1305.c \
                        src/poly1305_ifma.c src/ct.c src/ct_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_poly1305_ifma_test.c test/poly1305_ifma_model.c \
	  src/ct.c src/ct_wipe.c
# The vector Poly1305 arm: poly1305_vector.c's entry on this host's own
# instructions, NEON or SSE2, in a host object's native copy, as
# bin/poly1305_equiv_test compiles it, against
# spec/lean/Spec/Poly1305Vector.lean. Its own main, for
# bin/diff_rsa_ifma's reason. test/poly1305_equiv_vector.c defines
# CH_CPU_RUNTIME itself, so the line names no define. On x86-64 the
# native copy's update calls the AVX2 and IFMA kernels, so the line links
# their copies as bin/poly1305_equiv_test does; on arm64 they compile to
# nothing.
bin/diff_poly1305_vector: test/diff_poly1305_vector_test.c test/poly1305_equiv_vector.c \
                          test/poly1305_equiv_avx2.c test/poly1305_equiv_ifma.c src/poly1305.c \
                          src/poly1305_vector.c src/poly1305_avx2_native.c src/poly1305_avx2.c \
                          src/poly1305_ifma_native.c src/poly1305_ifma.c src/avx512_wipe.c src/ct.c \
                          src/ct_wipe.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ test/diff_poly1305_vector_test.c \
	  test/poly1305_equiv_vector.c test/poly1305_equiv_avx2.c test/poly1305_equiv_ifma.c src/ct.c src/ct_wipe.c
# The 64-bit-limb Poly1305 step of poly1305_wide.h, which aead_avx2.c's one
# pass runs, against spec/lean/Spec/Poly1305Wide.lean (docs/decisions.md
# 206). The step is a header under CH_CPU_RUNTIME, so the line compiles the
# test alone, on any host with unsigned __int128. -DPOLY1305_WIDE_ADC=0
# names the sum's form in C under every compiler, which the model is held
# to; bin/aead_avx2_equiv_test holds the statement a gcc build for x86-64
# compiles to the same sum (docs/decisions.md 211).
bin/diff_poly1305_wide: test/diff_poly1305_wide_test.c src/poly1305_wide.h $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DPOLY1305_WIDE_ADC=0 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_poly1305_wide_test.c
# The AVX2 arm: rsa_avx2.c's products and squares and rsa_vp1_cpu's AVX2
# path, compiled over the lane model as bin/rsa_avx2_model_test compiles
# them, against spec/lean/Spec/RsaAvx2.lean. Its own main for the same
# reason. It builds at the 512-byte bound, so both digit widths run.
bin/diff_rsa_avx2: test/diff_rsa_avx2_test.c test/rsa_avx2_model.c src/rsa_mont.c src/rsa_avx2.c \
                   $(RSA_AVX2_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_rsa_avx2_test.c test/rsa_avx2_model.c $(RSA_AVX2_TEST_SRCS)
# The DNSSEC exponent's arm: rsa_mont64_public_exp against
# spec/lean/Spec/RsaExp.lean, built as bin/rsa_exp_test is. Its own main
# for the same reason.
bin/diff_rsa_exp: test/diff_rsa_exp_test.c $(RSA_EQUIV_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_DNSSEC $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_rsa_exp_test.c $(RSA_EQUIV_TEST_SRCS)
# The DNSSEC Ed25519 arm: reduce_step and reduce_mod_l against
# spec/lean/Spec/Ed25519ModL.lean, and the signer's scalar_reduce and
# scalar_muladd against spec/lean/Spec/Ed25519Sign.lean. The unit includes
# x25519_wide.c, as bin/diff_x25519_wide's does, for its static functions.
# CH_JWS adds the signer's header to that file, which hashes with SHA-512
# through sha512.h's entries, so the list holds sha512_hw.c (hash_hw_of).
DIFF_ED25519_SRCS := src/ct.c src/ct_wipe.c src/sha512.c src/sha512_compress_blocks.c \
                     $(call hash_hw_of,src/sha512.c)
bin/diff_ed25519: test/diff_ed25519_test.c src/x25519.c src/x25519_wide.c $(DIFF_ED25519_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_DNSSEC -DCH_JWS -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_ed25519_test.c $(DIFF_ED25519_SRCS)
# The radix-2^64 X25519 arm: x25519_adx.c's five operations, its final
# reduction and its shared secret, compiled over its model as
# bin/x25519_adx_model_test compiles them, against
# spec/lean/Spec/X25519Adx.lean and spec/lean/Spec/X25519.lean. Its own
# main for the same reason.
bin/diff_x25519_adx: test/diff_x25519_adx_test.c src/x25519_adx.c $(X25519_ADX_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_X25519_ADX_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_x25519_adx_test.c $(X25519_ADX_TEST_SRCS)
# The x86-64 P-256 field's arm: p256_adx_field.c's product and square and
# its model's reduction, compiled over test/p256_adx_model.h as
# bin/p256_adx_model_test compiles them, against
# spec/lean/Spec/P256Adx.lean. Its own main for the same reason.
bin/diff_p256_adx: test/diff_p256_adx_test.c src/p256_adx_field.c src/ct.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_P256_ADX_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_p256_adx_test.c src/p256_adx_field.c src/ct.c
# The arm64 P-256 field's arm: p256_arm64_field.c's product and square,
# compiled over test/p256_arm64_model.h as bin/p256_arm64_model_test compiles
# them, against spec/lean/Spec/P256Adx.lean's mulMont (docs/decisions.md 215).
# Its own main for the same reason.
bin/diff_p256_arm64: test/diff_p256_arm64_test.c src/p256_arm64_field.c src/ct.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_P256_ARM64_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/diff_p256_arm64_test.c src/p256_arm64_field.c src/ct.c
# The x86-64 RSA signer's arm: rsa_mont64_adx.c's multiplication and square,
# compiled over test/rsa_mont64_adx_model.h as bin/rsa_mont64_adx_test
# compiles them, against spec/lean/Spec/RsaMont64Adx.lean. Its own main for
# the same reason. rsa_mont64.c computes each modulus's m0inv.
DIFF_RSA_MONT64_ADX_SRCS := test/diff_rsa_mont64_adx_test.c test/rsa_mont64_adx_model.c \
                            src/rsa_mont64.c src/rsa_mont64_blocks.c src/rsa_mont64_addcarry.c src/ct.c src/ct_wipe.c
bin/diff_rsa_mont64_adx: $(DIFF_RSA_MONT64_ADX_SRCS) src/rsa_mont64_adx.c test/rsa_mont64_adx_model.h \
                         $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=512 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  $(DIFF_RSA_MONT64_ADX_SRCS)

# The blocks' square: rsa_mont64_blocks.c's rsa_mont64_blocks_square against
# spec/lean/Spec/RsaMont64Square.lean (docs/decisions.md 192). Its own main,
# because the blocks compile here under -DRSA_MONT64_BLOCKS=1 whatever the
# compiler, as bin/rsa_blocks_equiv_test compiles them, and no row of
# bin/diff reads them. rsa_mont64.c computes each modulus's m0inv.
DIFF_RSA_MONT64_SQUARE_SRCS := test/diff_rsa_mont64_square_test.c src/rsa_mont64.c src/rsa_mont64_blocks.c \
                               src/rsa_mont64_addcarry.c src/ct.c src/ct_wipe.c
bin/diff_rsa_mont64_square: $(DIFF_RSA_MONT64_SQUARE_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_BLOCKS=1 -DRSA_MONT64_ADDCARRY=0 -DCH_RSA_MODULUS_MAX=512 \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(DIFF_RSA_MONT64_SQUARE_SRCS)

# The long division of rsa_mont.c's host arm, rsa_mont_division.h, and the
# public operation it starts: times_word_mod, times_word_mod_blocks and rsa_vp1 against
# spec/lean/Spec/RsaDivision.lean (docs/decisions.md 208). Its own main,
# because its unit includes rsa_mont.c to call that file's static
# functions, under -DRSA_MONT64_BLOCKS=1 whatever the compiler, so every
# host runs the step in blocks. It links every source rsa_mont.c calls:
# on x86-64 that file's rsa_vp1_cpu calls the two kernels.
DIFF_RSA_DIVISION_SRCS := test/diff_rsa_division_test.c $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c
bin/diff_rsa_division: $(DIFF_RSA_DIVISION_SRCS) src/rsa_mont.c $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_BLOCKS=1 -DRSA_MONT64_ADDCARRY=0 -DCH_RSA_MODULUS_MAX=512 \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ $(DIFF_RSA_DIVISION_SRCS)

# The TRANSPORT=quic-nonblocking arm of the differential. Its own main, because
# test/diff_test.c calls rec_seal and reads the TLS layout of ch_cfg, and
# a -DCH_TRANSPORT_QUIC_NONBLOCKING build compiles neither; test/diff_driver.h holds
# the plumbing both mains share. aes.c and the AES implementation are
# on the line for the reason bin/quic_test states. DIFF_QUIC_SRCS is what
# each of the three binaries links beside them: quic_keys.c and
# quic_retry.c, whose version 1 and version 2 rows test/diff_quic.h
# holds, and the HKDF and constant-time sources they call.
DIFF_QUIC_SRCS := src/quic_keys.c src/quic_retry.c src/hkdf.c src/sha256.c src/ct.c src/ct_wipe.c
bin/diff_quic: test/diff_quic_test.c src/aes.c $(AES_IMPL) src/gcm.c $(DIFF_QUIC_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING $(AES_DEF) $(AES_256_TEST_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/diff_quic_test.c src/aes.c $(AES_IMPL) src/gcm.c $(DIFF_QUIC_SRCS)
# The same main in a QUIC host object, whatever this build's AES value is,
# so the rows in test/diff_aes.h and test/diff_gcm.h run the AES instructions
# and the carry-less multiply GHASH against spec/lean/Spec/Aes.lean and
# spec/lean/Spec/Gcm.lean: each key the rows build names the instructions
# (test/diff_gcm.h, test/initial_cpu.h). bin/diff_quic runs them over the
# build's own AES value, which is AES=soft unless the caller says
# otherwise, and no other differential binary compiles GCM. `diff` builds
# this one only where HOST_TARGET found a host compiler. It is a host
# object's binary, so it links the hash sources such an object holds
# beside hkdf.c and sha256.c, which the entries its key derivations call
# name (docs/decisions.md 93).
DIFF_QUIC_HW_SRCS := src/aes.c $(AES_HW_SRCS) src/quic_aes_soft.c src/gcm.c $(DIFF_QUIC_SRCS) \
                     $(call hash_hw_of,$(DIFF_QUIC_SRCS)) $(AVX512_WIPE_SRCS)
bin/diff_quic_hw: test/diff_quic_test.c $(DIFF_QUIC_HW_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME $(AES_256_TEST_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/diff_quic_test.c $(DIFF_QUIC_HW_SRCS)
# The same main on AES=extern, with test/aes_extern_hook.c as the hook,
# so the AES and GCM rows, AES-256 among them, run aes_extern.c's
# forwarding against the spec. It needs no instruction, so `diff` builds
# it on every host.
bin/diff_quic_extern: test/diff_quic_test.c src/aes.c $(AES_EXTERN_DEPS) src/gcm.c $(DIFF_QUIC_SRCS) $(HDRS) \
                      $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_AES_EXTERN $(AES_256_TEST_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  test/diff_quic_test.c src/aes.c $(AES_EXTERN_SRCS) src/gcm.c $(DIFF_QUIC_SRCS)

# The sequence enumerations compare against spec/lean/.lake/build/bin/diffspec,
# and handshake_sequence_test skips the comparison when that binary is
# absent. A caller that runs the binary directly therefore has to build the
# spec first, or a restored cache decides what gets compared. Both targets
# run the binary as one shard per core through
# test/handshake_sequence_shards.sh, which fails unless the shards' counts
# add up to the whole enumeration.
.PHONY: handshake-sequence handshake-sequence-pq
# Only the oracle build is guarded: the enumeration itself still runs
# without lake, comparing nothing, which is what the binary does alone.
handshake-sequence: bin/handshake_sequence_test
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP spec comparison: lake not on PATH (install elan: https://leanprover.github.io)"
else
	$(call REQUIRE_MATHLIB,handshake-sequence)
	cd spec/lean && $(LAKE) build
endif
	./test/handshake_sequence_shards.sh ./bin/handshake_sequence_test

handshake-sequence-pq: bin/handshake_sequence_pq
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP spec comparison: lake not on PATH (install elan: https://leanprover.github.io)"
else
	$(call REQUIRE_MATHLIB,handshake-sequence-pq)
	cd spec/lean && $(LAKE) build
endif
	./test/handshake_sequence_shards.sh ./bin/handshake_sequence_pq

# Line coverage over the library sources, merged across six host test
# binaries in an RSA build and an ECDSA build, fourteen in a
# TRUST=webpki build, and three under the defines of their own rules.
# Per-pin object dirs share .gcno
# files, so each binary run accumulates counts into the same .gcda set
# and gcovr merges the whole tree into one number. The gate reads that
# one number only — per-file floors invite gaming and churn.
#
# COVERAGE_FLOOR ratchets by hand: it sits at measured-minus-one
# against CI's toolchain (gcc/gcov reads a few tenths lower than local
# llvm-cov), and it moves up in the same diff that adds the tests. A PR
# that lowers the number must either add tests or move the floor down
# in the same diff, with the reason in the commit message.
#
# The recipe below builds two object sets by hand, one per PIN over
# $(SRCS) and one over the webpki sources. Neither names a QUIC source,
# so the QUIC_SRCS contribute nothing to this number. That is a
# deferral, not an oversight: the QUIC pass lands in the shape of the
# webpki pass below, with bin/quic_test and bin/quic_driver_test in its run
# list, and that commit moves this floor to CI's re-measured reading,
# the way 3432a5d moved
# it for the webpki pass. docs/quic.md, "What is still open", carries
# the same debt.
COVERAGE_FLOOR := 93
GCOVR ?= $(shell command -v gcovr)
GCOV_TOOL := $(shell $(CC) --version 2>/dev/null | grep -qi clang \
  && echo "$$(xcrun --find llvm-cov 2>/dev/null || command -v llvm-cov) gcov" || echo gcov)
COV_CC = $(CC) --coverage -O0 -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $$def -Isrc -Iinclude/chapulin -Iinclude -I.
# drbg.c and test/drbg_test.c compile as bin/drbg_test does, under
# CH_RAND_DRBG in place of the host's pattern.
COV_DRBG_CC = $(filter-out $(HOST_RAND_DEF),$(COV_CC)) -DCH_RAND_DRBG
COV_LIB_OBJS = $(CLIENT_SRCS:%.c=$$d/%.o)
# Each pass compiles every source its links read, and each link reads the
# variable the binary's own rule reads, so a source a test's rule gains
# is compiled and linked here as well. drbg.c compiles on its own line,
# under COV_DRBG_CC.
COV_PIN_SRCS = $(sort $(filter-out test/% src/drbg.c,$(CLIENT_SRCS) $(DRBG_TEST_SRCS) $(RSA_TEST_SRCS) \
  $(HANDSHAKE_STRICT_SRCS) $(X509STRICT_RSA_SRCS) $(X509STRICT_ECDSA_SRCS)))
COV_WEBPKI_SRCS = $(sort $(WEBPKI_TEST_SRCS) $(WEBPKI_SRCS) $(SHA512_TEST_SRCS) $(P384_TEST_SRCS) \
  $(RSA_PKCS1_TEST_SRCS) $(WEBPKI_TIME_SRC) $(WEBPKI_NAME_SRC) $(WEBPKI_SPKI_SRC) $(WEBPKI_SIGALG_SRC) \
  $(WEBPKI_CERT_SRC) $(WEBPKI_CHAIN_TEST_SRC) $(HANDSHAKE_STRICT_SRCS))
.PHONY: coverage
# What CBMC proves: which sources a running harness compiles, and any
# harness that exists but no launch line starts. A static scan of a
# tenth of a second, so check runs it and a harness added without a
# launch line is caught on the same PR. It reports rather than fails:
# the gaps it finds today are known and tracked. --reach adds a slow
# cbmc pass and stays nightly.
# Reachability at the configured bounds. cbmc --cover location answers
# what a passing verdict cannot: whether the bound is large enough to enter
# the code the harness names. It costs minutes per harness, so the nightly
# runs it (https://github.com/c4milo/chapulin/issues/55).
#
# REACH_SHARD=K/N measures the Kth of N parts of the harnesses
# (proof/coverage.py --shard), and empty measures all of them. The
# nightly runs three proof-reach jobs, 1/3 to 3/3, and its
# merge-reach-table job joins their tables (proof/coverage.py --merge).
# As one job the measurement took 255 minutes of run 37448350680, and it
# ran out of its 300 minutes each night from 2026-10-07.
REACH_SHARD ?=
.PHONY: proof-reach
proof-reach:
	python3 -u proof/coverage.py --reach $(if $(REACH_SHARD),--shard=$(REACH_SHARD))

.PHONY: proof-coverage
proof-coverage:
	python3 proof/coverage.py

# One cover run through --reach's own code path, on the cheapest gated
# harness (epoch: a third of a second), so check executes the branch the
# nightly runs; 0ab9862 deleted a function on that path and check stayed
# green until the nightly failed. Its own target, not a line of
# proof-coverage, because it needs cbmc and the nightly's spec-coverage
# job runs proof-coverage on a runner without one.
.PHONY: proof-reach-smoke
proof-reach-smoke:
	python3 -u proof/coverage.py --reach --only epoch

# What the Lean spec checks: which spec ops any driver exercises, and
# how much of each shipping source the differential reaches on its own.
# Lean has no line-coverage tool, so the C side is measured instead —
# it answers the question that matters, which is how much of the code
# that ships is checked against an independent model. Slow (an -O0
# instrumented build), so it runs nightly rather than per PR.
.PHONY: spec-coverage
spec-coverage:
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP spec-coverage: lake not on PATH (install elan: https://leanprover.github.io)"
else
	$(call REQUIRE_MATHLIB,spec-coverage)
	cd spec/lean && $(LAKE) build
	python3 test/spec_coverage.py
endif

coverage:
ifeq ($(GCOVR),)
	$(call REQUIRE_ON_CI,gcovr)
	@echo "SKIP coverage: gcovr not on PATH (pip install --require-hashes -r tools/coverage-requirements.txt)"
else
	@rm -rf bin/cov bin/coverage.md && mkdir -p bin/cov/html
	@echo "| binary | build | result |" > bin/coverage.md
	@echo "| --- | --- | --- |" >> bin/coverage.md
	@set -e; for pin in rsa ecdsa; do \
	  def=""; [ $$pin = ecdsa ] && def=-DCH_PIN_ECDSA; \
	  d=bin/cov/$$pin; mkdir -p $$d/src; \
	  for f in $(COV_PIN_SRCS); do $(COV_CC) -c $$f -o $$d/$${f%.c}.o; done; \
	  $(COV_DRBG_CC) -c src/drbg.c -o $$d/src/drbg.o; \
	  $(COV_CC) test/unit_test.c $(COV_LIB_OBJS) -o $$d/unit; \
	  $(COV_DRBG_CC) test/drbg_test.c $(patsubst %.c,$$d/%.o,$(DRBG_TEST_SRCS)) -o $$d/drbg_test; \
	  $(COV_CC) test/rsa_test.c $(patsubst %.c,$$d/%.o,$(RSA_TEST_SRCS)) -o $$d/rsa_test; \
	  $(COV_CC) test/handshake_strict_test.c $(patsubst %.c,$$d/%.o,$(HANDSHAKE_STRICT_SRCS)) \
	    -o $$d/handshake_strict_test; \
	  strict_objs="$(patsubst %.c,$$d/%.o,$(filter-out test/%,$(X509STRICT_RSA_SRCS)))"; \
	  if [ $$pin = ecdsa ]; then \
	    strict_objs="$(patsubst %.c,$$d/%.o,$(filter-out test/%,$(X509STRICT_ECDSA_SRCS)))"; fi; \
	  $(COV_CC) $$def test/x509_strict_test.c $$strict_objs -o $$d/x509strict_test; \
	  $(COV_CC) test/handshake_sequence_test.c \
	    $(patsubst %.c,$$d/%.o,$(HANDSHAKE_SEQUENCE_SRCS)) -o $$d/handshake_sequence_test; \
	  for b in unit drbg_test rsa_test handshake_strict_test x509strict_test handshake_sequence_test; do \
	    if ENUM_DEPTH=4 ./$$d/$$b > /dev/null; then \
	      echo "| $$b | $$pin | pass |" >> bin/coverage.md; \
	    else \
	      echo "| $$b | $$pin | FAIL |" >> bin/coverage.md; exit 1; \
	    fi; \
	  done; \
	done
	# The TRUST=webpki pass: one object set under -DCH_TRUST_WEBPKI, which
	# widens the modulus gate the way RSA_WIDE_DEF does, then every
	# binary check runs for the mode, each over the sources its own rule
	# names. The strictness binary here runs the parsers' webpki arms.
	@set -e; d=bin/cov/webpki; def=-DCH_TRUST_WEBPKI; mkdir -p $$d/src; \
	  for f in $(COV_WEBPKI_SRCS); do $(COV_CC) -c $$f -o $$d/$${f%.c}.o; done; \
	  link() { name=$$1; shift; objs=""; for f in "$$@"; do objs="$$objs $$d/$${f%.c}.o"; done; \
	    $(COV_CC) test/$$name.c $$objs -o $$d/$$name; }; \
	  link sha512_test $(SHA512_TEST_SRCS); \
	  link p384_test $(P384_TEST_SRCS); \
	  link rsa_pkcs1_test $(RSA_PKCS1_TEST_SRCS); \
	  link webpki_time_test $(WEBPKI_TIME_SRC); \
	  link webpki_name_test $(WEBPKI_NAME_SRC); \
	  link webpki_spki_test $(WEBPKI_SPKI_SRC); \
	  link webpki_sigalg_test $(WEBPKI_SIGALG_SRC); \
	  link webpki_cert_test $(WEBPKI_CERT_SRC); \
	  link webpki_chain_test $(WEBPKI_CHAIN_TEST_SRC); \
	  link webpki_session_test $(WEBPKI_TEST_SRCS); \
	  link webpki_auth_test $(WEBPKI_TEST_SRCS); \
	  link webpki_encrypted_exts_test $(WEBPKI_TEST_SRCS); \
	  link handshake_client_auth_test $(WEBPKI_TEST_SRCS); \
	  link handshake_strict_test $(HANDSHAKE_STRICT_SRCS); \
	  for b in sha512_test p384_test rsa_pkcs1_test webpki_time_test webpki_name_test \
	           webpki_spki_test webpki_sigalg_test webpki_cert_test webpki_chain_test \
	           webpki_session_test webpki_auth_test webpki_encrypted_exts_test \
	           handshake_client_auth_test handshake_strict_test; do \
	    if ./$$d/$$b > /dev/null; then \
	      echo "| $$b | webpki | pass |" >> bin/coverage.md; \
	    else \
	      echo "| $$b | webpki | FAIL |" >> bin/coverage.md; exit 1; \
	    fi; \
	  done
	# Three passes, each under the defines of its test's own rule: the files
	# an operator holds, their RSA keys, and the readers of a certificate's
	# fields. The webpki pass compiles each source they measure, so they add
	# runs to its lines. x509_fields_test also links a host object's P-256
	# and P-384 files, which no pass here runs, so those compile without
	# coverage and stay out of the total.
	@set -e; \
	  pass() { name=$$1; def=$$2; shift 2; d=bin/cov/$$name; mkdir -p $$d/src $$d/test; objs=""; \
	    for f in "$$@" test/stack_residue.c; do \
	      case " $(COV_WEBPKI_SRCS) test/stack_residue.c " in \
	        *" $$f "*) cc="$(COV_CC)";; \
	        *) cc="$(filter-out --coverage,$(COV_CC))";; \
	      esac; \
	      $$cc -Itest -c $$f -o $$d/$${f%.c}.o; objs="$$objs $$d/$${f%.c}.o"; \
	    done; \
	    $(COV_CC) -Itest test/$$name.c $$objs -o $$d/$$name; \
	    if ./$$d/$$name > /dev/null; then \
	      echo "| $$name | $$def | pass |" >> bin/coverage.md; \
	    else \
	      echo "| $$name | $$def | FAIL |" >> bin/coverage.md; exit 1; \
	    fi; }; \
	  pass pem_files_test "$(PEM_FILES_TEST_DEFS)" $(PEM_FILES_TEST_SRCS); \
	  pass pem_files_rsa_test "-DCH_ROLE_SERVER" $(PEM_FILES_RSA_TEST_SRCS); \
	  pass x509_fields_test "-DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI" $(X509_FIELDS_TEST_SRCS)
	@echo "" >> bin/coverage.md
	# ENUM_DEPTH=4 above: line coverage saturates well below the check
	# tier's depth 5; the deeper run buys sequences, not lines, and
	# costs minutes at -O0. The filter keeps the report to the library
	# sources in src/; test mains and generated code stay out.
	# suspicious_hits.warn: the x25519 ladder legitimately racks up
	# billions of hits across the RSA and ECDSA runs; the counter
	# magnitude does not affect line coverage.
	$(GCOVR) --root . bin/cov --filter '^src/[a-z0-9_]+\.c$$' \
	  --merge-mode-functions=separate \
	  --gcov-executable "$(GCOV_TOOL)" \
	  --gcov-ignore-parse-errors suspicious_hits.warn_once_per_file \
	  --markdown bin/coverage-table.md --html-details bin/cov/html/index.html \
	  --print-summary --json-summary bin/coverage.json --fail-under-line $(COVERAGE_FLOOR) \
	  || { echo "coverage: total line coverage fell below the $(COVERAGE_FLOOR)% floor" >> bin/coverage.md; \
	       cat bin/coverage-table.md >> bin/coverage.md; exit 1; }
	@cat bin/coverage-table.md >> bin/coverage.md
	@echo "" >> bin/coverage.md
	@echo "Floor: $(COVERAGE_FLOOR)% (ratchets by hand; see the comment at COVERAGE_FLOOR)" >> bin/coverage.md
	@echo "coverage: report at bin/cov/html/index.html, summary at bin/coverage.md"
endif

# Wycheproof (C2SP): attack-derived vectors against every primitive.
# Fetched by WYCHEPROOF_COMMIT; tools/toolchain.env carries the reasoning:
# the suite publishes no releases to pin, and a branch head lets two runs
# read different cases. A new attack case is still the alarm we want,
# so the weekly pin bump proposes the newer commit and that pull request
# is where the case first fails. CI fetches fresh every run (bin/ is not
# cached); locally the fetch replaces a checkout that is not the pinned
# commit. Offline with no checkout, the target skips the way lint skips
# absent tools. Every run logs the vector commit.
WYCHEPROOF_DIR := bin/wycheproof
WYCHEPROOF_URL := https://github.com/C2SP/wycheproof

# The fetch, shared by the five targets that build the vectors: the three
# below, and the Cortex-M3 lane and rsa-ifma-sde-check in test/platforms.mk.
# One copy, so all five check the pin the same way. $(1) names the calling target in the skip and
# failure messages. A shallow fetch of the one commit, as the FreeRTOS
# kernel does, rather than a clone of the branch.
define wycheproof_fetch
if [ "$$(git -C $(WYCHEPROOF_DIR) rev-parse HEAD 2>/dev/null)" != "$(WYCHEPROOF_COMMIT)" ]; then \
	  rm -rf $(WYCHEPROOF_DIR) && mkdir -p $(WYCHEPROOF_DIR) && \
	  git -C $(WYCHEPROOF_DIR) init -q && \
	  git -C $(WYCHEPROOF_DIR) fetch -q --depth 1 $(WYCHEPROOF_URL) $(WYCHEPROOF_COMMIT) && \
	  git -C $(WYCHEPROOF_DIR) -c advice.detachedHead=false checkout -q $(WYCHEPROOF_COMMIT) \
	    || { [ -n "$$CI" ] && { echo "$(1): the wycheproof fetch failed and CI must not skip a gate"; exit 1; }; \
	         echo "SKIP $(1): the fetch of WYCHEPROOF_COMMIT failed; no network, or the pin names no commit"; exit 0; }; \
	fi; \
	[ "$$(git -C $(WYCHEPROOF_DIR) rev-parse HEAD)" = "$(WYCHEPROOF_COMMIT)" ] \
	  || { echo "$(1): the wycheproof checkout is not WYCHEPROOF_COMMIT"; exit 1; }
endef

.PHONY: wycheproof wycheproof-default wycheproof-host wycheproof-aes-extern \
        wycheproof-run-default wycheproof-run-host wycheproof-run-aes-extern
wycheproof:
	@$(call wycheproof_fetch,wycheproof); \
	python3 test/gen_wycheproof.py $(WYCHEPROOF_DIR) bin/wycheproof_vectors.h bin/wycheproof_mlkem1024_vectors.h \
	  bin/wycheproof_mldsa_sign_vectors.h && \
	python3 test/gen_wycheproof_ed25519.py $(WYCHEPROOF_DIR) bin/wycheproof_ed25519_vectors.h && \
	python3 test/gen_wycheproof_jws.py $(WYCHEPROOF_DIR) bin/wycheproof_jws_vectors.h && \
	python3 test/gen_wycheproof_jws_sign.py $(WYCHEPROOF_DIR) bin/wycheproof_jws_sign_vectors.h && \
	python3 test/gen_wycheproof_scram.py $(WYCHEPROOF_DIR) bin/wycheproof_scram_vectors.h && \
	python3 test/gen_wycheproof_hash.py $(WYCHEPROOF_DIR) bin/wycheproof_hash_vectors.h && \
	python3 test/gen_wycheproof_xchacha20.py $(WYCHEPROOF_DIR) bin/wycheproof_xchacha20_vectors.h && \
	$(MAKE) --no-print-directory -j4 wycheproof-default wycheproof-host wycheproof-aes-extern wycheproof-mldsa-library \
	  wycheproof-mldsa-library-host wycheproof-mlkem1024 wycheproof-mlkem1024-host wycheproof-mlkem1024-two-ranks \
	  wycheproof-mlkem1024-two-ranks-host wycheproof-mldsa-sign wycheproof-ed25519 wycheproof-jws wycheproof-jws-sign \
	  wycheproof-scram wycheproof-hash wycheproof-xchacha20
# The three tests build and run at once, each about 3 seconds to
# compile and 6 to run. Each writes its report to a file and prints it
# whole when it ends, so the reports never interleave. None is a target
# to run on its
# own: each reads the bin/wycheproof_vectors.h the target above writes.
#
# A test is skipped when it passed before on the same inputs
# (tools/stamp.py). Its key covers the Makefile, which holds its recipe,
# the compiler's version, the system's release, which names the linker
# and the C library, and the test's compile line run with -E: the flags,
# and every byte of every source and header the compile reads,
# bin/wycheproof_vectors.h among them, so a new vector or a changed
# expectation runs the test again. The binary reads no file, and the host
# test's arguments are in its recipe here. On x86-64 the host test's binary
# also reads its CPU and CH_REQUIRE_X86_KERNELS, to skip or fail a value
# that names instructions the CPU lacks (test/test_cpu.h): every key
# covers that variable, and a stamp never leaves the machine that wrote
# it, so what the binary prints follows from the key.
#
# What every test that builds test/wycheproof_test.c turns on beside its own
# flags: AES-256 for the AES-GCM suite at 256 bits, and SHA-384 in hkdf.c
# for the HKDF-SHA-384 and HMAC-SHA-384 suites. A library object has both
# only under SUITE=aesgcm, which needs a host object or AES=extern, so
# these two are how the other tests run TLS_AES_256_GCM_SHA384's primitives.
WYCHEPROOF_TEST_DEFS := $(AES_256_TEST_DEF) -DCH_HASH_SHA384
WYCHEPROOF_SRCS := src/x25519.c src/chacha20.c src/poly1305.c src/aead.c src/hkdf.c src/sha256.c src/p256.c src/rsa.c src/rsa_mont.c \
  $(P521_ECDH_SRCS) \
  src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/sha3.c src/buf.c src/ct.c src/ct_wipe.c src/sha512.c src/sha512_compress.c src/p384.c src/p384_field.c \
  src/rsa_pkcs1.c src/rsa_sign.c src/rsa_pss_encode.c src/aes.c src/gcm.c src/p256_sign.c src/p256_ecdh.c src/p256_point.c \
  src/p256_scalar.c src/p256_field.c src/mldsa.c src/mldsa_poly.c
WYCHEPROOF_STAMP_INPUTS = $(STAMP_MAKEFILES) --output '$(CC) --version' --output 'uname -srm'
# Each test's compile line without its output, so the stamp's -E run and
# the compile read the same flags and the same sources.
WYCHEPROOF_DEFAULT = $(CC) $(CFLAGS) $(RSA_WIDE_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING $(AES_DEF) \
  $(WYCHEPROOF_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin test/wycheproof_test.c $(WYCHEPROOF_SRCS) $(AES_IMPL)
WYCHEPROOF_HOST = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING \
  $(WYCHEPROOF_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin test/wycheproof_test.c $(call host_srcs,$(WYCHEPROOF_SRCS)) \
  $(AES_HW_SRCS) src/quic_aes_soft.c
WYCHEPROOF_AES_EXTERN = $(CC) $(CFLAGS) $(RSA_WIDE_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_AES_EXTERN \
  $(WYCHEPROOF_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin test/wycheproof_test.c $(WYCHEPROOF_SRCS) $(AES_EXTERN_SRCS)
# ML-KEM-1024's three suites (docs/decisions.md 150). One object holds one
# ML-KEM parameter set, so they run in a binary of their own over
# bin/wycheproof_mlkem1024_vectors.h, which the generator writes from the
# same checkout. The runners are wycheproof_test.c's (test/wycheproof_mlkem.h).
# The host binary runs the vector NTT, and under CH_CPU_CONSTANT_TIME_MULTIPLY
# the native compression.
WYCHEPROOF_MLKEM1024_SRCS := src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/sha3.c src/ct.c src/ct_wipe.c
WYCHEPROOF_MLKEM1024_DEFAULT = $(CC) $(CFLAGS) -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin \
  test/wycheproof_mlkem1024_test.c $(WYCHEPROOF_MLKEM1024_SRCS)
WYCHEPROOF_MLKEM1024_HOST = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin \
  test/wycheproof_mlkem1024_test.c $(call host_srcs,$(WYCHEPROOF_MLKEM1024_SRCS))
# The same suites on an object that runs both ranks (docs/decisions.md
# 177), whose own rank is 4: each call takes the rank at run time.
WYCHEPROOF_MLKEM1024_TWO_RANKS = $(CC) $(CFLAGS) -DCH_MLKEM_TWO_RANKS -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin \
  test/wycheproof_mlkem1024_test.c $(WYCHEPROOF_MLKEM1024_SRCS)
WYCHEPROOF_MLKEM1024_TWO_RANKS_HOST = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLKEM_TWO_RANKS -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. \
  -Itest -Ibin test/wycheproof_mlkem1024_test.c $(call host_srcs,$(WYCHEPROOF_MLKEM1024_SRCS))
# The test-only ML-DSA-87 signer the PROFILE=cnsa2 mocks sign with,
# held to the seeded signing suite over bin/wycheproof_mldsa_sign_vectors.h
# (docs/decisions.md 157). It is test code alone, so it runs on the
# portable files in one lane.
WYCHEPROOF_MLDSA_SIGN = $(CC) $(CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin test/wycheproof_mldsa_sign_test.c \
  test/mldsa_sign.c src/mldsa.c src/mldsa_poly.c src/sha3.c src/ct.c src/ct_wipe.c
.PHONY: wycheproof-mldsa-sign wycheproof-run-mldsa-sign
wycheproof-mldsa-sign:
	@python3 tools/stamp.py wycheproof-mldsa-sign $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_MLDSA_SIGN) -E' -- $(MAKE) --no-print-directory wycheproof-run-mldsa-sign
wycheproof-run-mldsa-sign:
	@$(WYCHEPROOF_MLDSA_SIGN) -o bin/wycheproof_mldsa_sign_test && ./bin/wycheproof_mldsa_sign_test
# The library's ML-DSA-87 signer, mldsa_signer.c, held to every case of
# both signing suites over the same header (docs/decisions.md 159). It
# links x509_pem.c's PKCS #8 reader under -DCH_SIGN_MLDSA, which refuses
# the suite's seeds of the wrong length, and takes -DCH_MLDSA_SIGN_TEST
# for the deterministic cases and the cases by mu.
WYCHEPROOF_MLDSA_LIBRARY_SRCS := $(MLDSA_SIGN_SRCS) src/mldsa.c src/mldsa_poly.c src/sha3.c src/ct.c src/ct_wipe.c src/x509_pem.c \
                                 src/x509_der.c src/buf.c
WYCHEPROOF_MLDSA_LIBRARY = $(CC) $(CFLAGS) -DCH_MLDSA_SIGN_TEST -DCH_SIGN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin \
  test/wycheproof_mldsa_library_test.c $(WYCHEPROOF_MLDSA_LIBRARY_SRCS)
.PHONY: wycheproof-mldsa-library wycheproof-run-mldsa-library
wycheproof-mldsa-library:
	@python3 tools/stamp.py wycheproof-mldsa-library $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_MLDSA_LIBRARY) -E' -- $(MAKE) --no-print-directory wycheproof-run-mldsa-library
wycheproof-run-mldsa-library:
	@$(WYCHEPROOF_MLDSA_LIBRARY) -o bin/wycheproof_mldsa_library_test && ./bin/wycheproof_mldsa_library_test
# The same suites as a host object signs, once for each value of
# HOST_VECTOR_CPU: on arm64 the value with the multiply bit runs the
# signer's NTT and products on mldsa_vector.c's lanes, and every value runs
# the check of each signature on them (docs/decisions.md 172). On an x86-64
# machine with AVX2, X86_UNIT_CPU's values add the AVX2 lanes, which both
# need CH_CPU_AVX2 there (docs/decisions.md 174).
WYCHEPROOF_MLDSA_LIBRARY_HOST = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -DCH_SIGN_MLDSA \
  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin test/wycheproof_mldsa_library_test.c $(call host_srcs,$(WYCHEPROOF_MLDSA_LIBRARY_SRCS))
.PHONY: wycheproof-mldsa-library-host wycheproof-run-mldsa-library-host
wycheproof-mldsa-library-host:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-mldsa-library-host)
	@echo "SKIP the host ML-DSA-87 library signer's Wycheproof test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-mldsa-library-host $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_MLDSA_LIBRARY_HOST) -E' -- $(MAKE) --no-print-directory \
	  wycheproof-run-mldsa-library-host
endif
wycheproof-run-mldsa-library-host:
	@set -e; $(WYCHEPROOF_MLDSA_LIBRARY_HOST) -o bin/wycheproof_mldsa_library_test_host; \
	for bits in $(HOST_VECTOR_CPU) $(X86_UNIT_CPU); do \
	  echo "== bin/wycheproof_mldsa_library_test_host $$bits (host object):"; \
	  ./bin/wycheproof_mldsa_library_test_host $$bits; \
	done
.PHONY: wycheproof-mlkem1024 wycheproof-mlkem1024-host wycheproof-run-mlkem1024 \
        wycheproof-run-mlkem1024-host
wycheproof-mlkem1024:
	@python3 tools/stamp.py wycheproof-mlkem1024 $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_MLKEM1024_DEFAULT) -E' -- $(MAKE) --no-print-directory wycheproof-run-mlkem1024
wycheproof-run-mlkem1024:
	@$(WYCHEPROOF_MLKEM1024_DEFAULT) -o bin/wycheproof_mlkem1024_test && ./bin/wycheproof_mlkem1024_test
.PHONY: wycheproof-mlkem1024-two-ranks wycheproof-mlkem1024-two-ranks-host \
        wycheproof-run-mlkem1024-two-ranks wycheproof-run-mlkem1024-two-ranks-host
wycheproof-mlkem1024-two-ranks:
	@python3 tools/stamp.py wycheproof-mlkem1024-two-ranks $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_MLKEM1024_TWO_RANKS) -E' -- $(MAKE) --no-print-directory \
	  wycheproof-run-mlkem1024-two-ranks
wycheproof-run-mlkem1024-two-ranks:
	@$(WYCHEPROOF_MLKEM1024_TWO_RANKS) -o bin/wycheproof_mlkem1024_two_ranks_test && \
	./bin/wycheproof_mlkem1024_two_ranks_test
wycheproof-mlkem1024-two-ranks-host:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-mlkem1024-two-ranks-host)
	@echo "SKIP the host two-rank ML-KEM-1024 Wycheproof test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-mlkem1024-two-ranks-host $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_MLKEM1024_TWO_RANKS_HOST) -E' -- $(MAKE) --no-print-directory \
	  wycheproof-run-mlkem1024-two-ranks-host
endif
wycheproof-run-mlkem1024-two-ranks-host:
	@set -e; $(WYCHEPROOF_MLKEM1024_TWO_RANKS_HOST) -o bin/wycheproof_mlkem1024_two_ranks_test_host; \
	for bits in $(HOST_VECTOR_CPU); do \
	  echo "== bin/wycheproof_mlkem1024_two_ranks_test_host $$bits (host object):"; \
	  ./bin/wycheproof_mlkem1024_two_ranks_test_host $$bits; \
	done
# The DNSSEC Ed25519 check, algorithm 15, held to every case of
# Wycheproof's ed25519_test.json through the public calls
# (https://github.com/c4milo/chapulin/issues/189). It builds as a host
# object with CH_DNSSEC, as bin/dnssec_test does, so a compiler that fails
# the host test skips it. The stamp preprocesses the kernel's source in
# place of its object, as wycheproof-hash's does.
WYCHEPROOF_ED25519 = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_DNSSEC -DCH_TRUST_WEBPKI $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
  -Ibin test/wycheproof_ed25519_test.c $(sort $(DNSSEC_TEST_SRCS))
wycheproof-ed25519:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-ed25519)
	@echo "SKIP the Wycheproof Ed25519 test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-ed25519 $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(call sha512_avx2_named,$(WYCHEPROOF_ED25519)) -E' \
	  -- $(MAKE) --no-print-directory wycheproof-run-ed25519
endif
wycheproof-run-ed25519: $(SHA512_AVX2_UNIT)
	@$(WYCHEPROOF_ED25519) -o bin/wycheproof_ed25519_test && ./bin/wycheproof_ed25519_test
# ch_jws_verify, held to Wycheproof's raw ECDSA P-256 suite, its three
# RSASSA-PKCS1-v1_5 SHA-256 suites, its Ed25519 suite and the tokens of its
# JWS suite (test/gen_wycheproof_jws.py, docs/decisions.md 221). It builds
# as a host object with CH_JWS, as bin/jws_test does, so a compiler that
# fails the host test skips it. The stamp preprocesses the kernel's source
# in place of its object, as wycheproof-hash's does.
WYCHEPROOF_JWS = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_JWS -DCH_TRUST_WEBPKI $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
  -Ibin test/wycheproof_jws_test.c $(sort $(JWS_TEST_SRCS))
.PHONY: wycheproof-jws wycheproof-run-jws
wycheproof-jws:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-jws)
	@echo "SKIP the Wycheproof JWS test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-jws $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(call sha512_avx2_named,$(WYCHEPROOF_JWS)) -E' \
	  -- $(MAKE) --no-print-directory wycheproof-run-jws
endif
wycheproof-run-jws: $(SHA512_AVX2_UNIT)
	@$(WYCHEPROOF_JWS) -o bin/wycheproof_jws_test && ./bin/wycheproof_jws_test
# ch_jws_sign, held to the SHA-256 groups of Wycheproof's five
# RSASSA-PKCS1-v1_5 signature generation suites and to the private keys of
# its JWS suite (test/gen_wycheproof_jws_sign.py, docs/decisions.md 223).
# It builds as bin/jws_sign_test does, as a host object with CH_JWS and a
# server role. It runs once under each ch_cfg.cpu value that picks another
# signer:
#
#   0x1    the ladder and the 32-bit P-256 files
#   0x5    the CRT signer and the wide P-256 files
#   0x11f  the CRT signer on rsa_ifma_sign.c, on x86-64
#   0x41f  the CRT signer on rsa_mont64_adx.c and P-256 on p256_adx.h's
#          copy, on x86-64
JWS_SIGN_WYCHEPROOF_CPU := 0x1 0x5 $(if $(X86_KERNEL_PROBE),0x11f 0x41f)
WYCHEPROOF_JWS_SIGN = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_JWS -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH $(RSA_WIDE_DEF) \
  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin test/wycheproof_jws_sign_test.c $(sort $(JWS_SIGN_TEST_SRCS))
.PHONY: wycheproof-jws-sign wycheproof-run-jws-sign
wycheproof-jws-sign:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-jws-sign)
	@echo "SKIP the Wycheproof JWS signer test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-jws-sign $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(call sha512_avx2_named,$(WYCHEPROOF_JWS_SIGN)) -E' \
	  -- $(MAKE) --no-print-directory wycheproof-run-jws-sign
endif
wycheproof-run-jws-sign: $(SHA512_AVX2_UNIT)
	@set -e; $(WYCHEPROOF_JWS_SIGN) -o bin/wycheproof_jws_sign_test; \
	for bits in $(JWS_SIGN_WYCHEPROOF_CPU); do \
	  ./bin/wycheproof_jws_sign_test $$bits; \
	done
# scram.h's PBKDF2, held to Wycheproof's suite
# (test/gen_wycheproof_scram.py, docs/decisions.md 222), under
# CH_CPU_PROBED and under the bits this CPU has. It builds as a host
# object with CH_SCRAM and CH_HASH, as bin/scram_test does, so a compiler
# that fails the host test skips it. The stamp preprocesses the kernel's
# source in place of its object, as wycheproof-hash's does.
WYCHEPROOF_SCRAM_CC = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_SCRAM -DCH_HASH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
  -Ibin test/wycheproof_scram_test.c
.PHONY: wycheproof-scram wycheproof-run-scram
wycheproof-scram:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-scram)
	@echo "SKIP the Wycheproof SCRAM test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-scram $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_SCRAM_CC) $(call sha512_avx2_named,$(sort $(SCRAM_TEST_SRCS))) -E' \
	  -- $(MAKE) --no-print-directory wycheproof-run-scram
endif
wycheproof-run-scram: $(SHA512_AVX2_UNIT)
	@$(WYCHEPROOF_SCRAM_CC) $(sort $(SCRAM_TEST_SRCS)) -o bin/wycheproof_scram_test && ./bin/wycheproof_scram_test
# hash.h's HMAC and HKDF over SHA-256, SHA-384 and SHA-512, held to
# Wycheproof's six suites (test/gen_wycheproof_hash.py, docs/decisions.md
# 246), under CH_CPU_PROBED and under the bits this CPU has. It builds as
# a host object with CH_HASH over bin/hash_test's sources, so a compiler
# that fails the host test skips it. The stamp preprocesses the kernel's
# source in place of its object.
WYCHEPROOF_HASH_CC = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_HASH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
  -Ibin test/wycheproof_hash_test.c
.PHONY: wycheproof-hash wycheproof-run-hash
wycheproof-hash:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-hash)
	@echo "SKIP the Wycheproof hash test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-hash $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_HASH_CC) $(call sha512_avx2_named,$(HASH_TEST_SRCS)) -E' \
	  -- $(MAKE) --no-print-directory wycheproof-run-hash
endif
wycheproof-run-hash: $(SHA512_AVX2_UNIT)
	@$(WYCHEPROOF_HASH_CC) $(HASH_TEST_SRCS) -o bin/wycheproof_hash_test && ./bin/wycheproof_hash_test
# xchacha20.h's two XChaCha20 calls, held to Wycheproof's XChaCha20-Poly1305 suite
# (test/gen_wycheproof_xchacha20.py, docs/decisions.md 362), under
# CH_CPU_PROBED and under the bits this CPU has. It builds over
# bin/xchacha20_test's sources.
WYCHEPROOF_XCHACHA20 = $(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_XCHACHA20 -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
  -Ibin test/wycheproof_xchacha20_test.c $(XCHACHA20_TEST_SRCS)
.PHONY: wycheproof-xchacha20 wycheproof-run-xchacha20
wycheproof-xchacha20:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-xchacha20)
	@echo "SKIP the Wycheproof XChaCha20-Poly1305 test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-xchacha20 $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_XCHACHA20) -E' \
	  -- $(MAKE) --no-print-directory wycheproof-run-xchacha20
endif
wycheproof-run-xchacha20:
	@$(WYCHEPROOF_XCHACHA20) -o bin/wycheproof_xchacha20_test && ./bin/wycheproof_xchacha20_test
wycheproof-mlkem1024-host:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-mlkem1024-host)
	@echo "SKIP the host ML-KEM-1024 Wycheproof test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-mlkem1024-host $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_MLKEM1024_HOST) -E' -- $(MAKE) --no-print-directory wycheproof-run-mlkem1024-host
endif
wycheproof-run-mlkem1024-host:
	@set -e; $(WYCHEPROOF_MLKEM1024_HOST) -o bin/wycheproof_mlkem1024_test_host; \
	for bits in $(HOST_VECTOR_CPU); do \
	  echo "== bin/wycheproof_mlkem1024_test_host $$bits (host object):"; \
	  ./bin/wycheproof_mlkem1024_test_host $$bits; \
	done
wycheproof-default:
	@python3 tools/stamp.py wycheproof-default $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_DEFAULT) -E' -- $(MAKE) --no-print-directory wycheproof-run-default
wycheproof-run-default:
	@$(WYCHEPROOF_DEFAULT) -o bin/wycheproof_test && \
	{ ./bin/wycheproof_test > bin/wycheproof_test.log 2>&1; rc=$$?; cat bin/wycheproof_test.log; exit $$rc; }
# The host Wycheproof test (docs/decisions.md 89). New crypto gets its
# Wycheproof suite in every test that builds test/wycheproof_test.c. The AES
# instructions are a second AES-128 in this tree, so the AES-GCM suite
# answers for them too, and a host object holds each file built on the
# widening multiply twice, so each suite of those files answers for both
# copies. The vector ChaCha20 and the vector Poly1305 are a second of
# each, so the ChaCha20-Poly1305 suite answers for them. The binary is a
# QUIC host object, and it
# runs once for each set of ch_cfg.cpu bits that changes a path,
# HOST_WYCHEPROOF_CPU. Without CH_CPU_CONSTANT_TIME_AES its AES-128-GCM
# runs on the table and the portable GHASH, and with it AES-128-GCM and
# AES-256-GCM run on the instructions and the carry-less multiply. Without
# CH_CPU_CONSTANT_TIME_MULTIPLY every call built on the multiply runs the
# file under its own names, on the decomposition, and with it the native
# copy, the vector Poly1305 included, and X25519 the wide field, whose
# 518 cases the x25519 suite then answers for (test/test_widemul.h). On
# x86-64 it runs three times more, under X86_WYCHEPROOF_CPU: with
# CH_CPU_AVX2 the ChaCha20-Poly1305 suite runs its keystream on the AVX2
# kernel, with CH_CPU_VAES beside the AES bit both AES-GCM suites run
# their whole blocks on the VAES kernels (docs/decisions.md 90), and with
# CH_CPU_AVX512_IFMA beside those the RSA-PSS and PKCS#1 v1.5 suites run
# their public operation on rsa_ifma.c, and the ChaCha20-Poly1305 suite
# its keystream on chacha20_avx512.c's kernel and its four longest
# messages' Poly1305 on poly1305_ifma.c's. On both
# architectures it runs once more under HASH_WYCHEPROOF_CPU, where the
# HMAC-SHA-256 and HKDF-SHA-256 suites hash on the CPU's SHA-256
# instructions (docs/decisions.md 93), and on arm64 once more under
# SVE2_UNIT_CPU, where the ChaCha20-Poly1305 suite runs its keystream on
# chacha20_sve2.c's copy (docs/decisions.md 242). Running the
# whole file each time is what the rule asks for and what keeps this test
# from rotting when a suite is added. A compiler that fails the host test
# skips, the way the fetch above skips offline.
HOST_WYCHEPROOF_CPU := 0x1 0x3 0x5 0x7 $(X86_WYCHEPROOF_CPU) $(HASH_WYCHEPROOF_CPU) $(SVE2_UNIT_CPU)
# WYCHEPROOF_HOST names sha512_avx2.c's object (SHA512_AVX2_UNIT), which
# both targets build first. The stamp's -E run names the source in its
# place, so an edit to the kernel runs the test again.
wycheproof-host wycheproof-run-host rsa-ifma-sde-check: $(if $(HOST_TARGET),$(SHA512_AVX2_UNIT))
wycheproof-host:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,wycheproof-host)
	@echo "SKIP the host Wycheproof test: $(CC) fails the host test"
else
	@python3 tools/stamp.py wycheproof-host $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(call sha512_avx2_named,$(WYCHEPROOF_HOST)) -E' -- $(MAKE) --no-print-directory wycheproof-run-host
endif
wycheproof-run-host:
	@set -e; $(WYCHEPROOF_HOST) -o bin/wycheproof_test_host; \
	for bits in $(HOST_WYCHEPROOF_CPU); do \
	  ./bin/wycheproof_test_host $$bits > bin/wycheproof_test_host.log 2>&1 \
	    || { echo "== bin/wycheproof_test_host $$bits failed:"; cat bin/wycheproof_test_host.log; exit 1; }; \
	  echo "== bin/wycheproof_test_host $$bits (host object):"; cat bin/wycheproof_test_host.log; \
	done
# The AES=extern Wycheproof test, for the host one's reason: an AES=extern
# object runs AES-GCM over the image's ch_aes_block, so the AES-GCM suite
# answers for aes_extern.c at both key sizes, with test/aes_extern_hook.c
# as the hook. It needs no AES instruction, so it never skips.
wycheproof-aes-extern:
	@python3 tools/stamp.py wycheproof-aes-extern $(WYCHEPROOF_STAMP_INPUTS) \
	  --output '$(WYCHEPROOF_AES_EXTERN) -E' -- $(MAKE) --no-print-directory wycheproof-run-aes-extern
wycheproof-run-aes-extern:
	@$(WYCHEPROOF_AES_EXTERN) -o bin/wycheproof_test_aes_extern && \
	{ ./bin/wycheproof_test_aes_extern > bin/wycheproof_test_aes_extern.log 2>&1; rc=$$?; \
	  echo "== bin/wycheproof_test_aes_extern (AES=extern):"; cat bin/wycheproof_test_aes_extern.log; exit $$rc; }

# The web PKI chain fixtures, test/webpki_corpus.h, live in the tree like
# test/rsa_pkcs1_vectors.h; regenerate them by hand. The keys under
# test/webpki_corpus/keys/ and the captures under test/webpki_captures/
# are fixed inputs, so a run over an unchanged tree reproduces the header
# byte for byte. The generator runs the openssl CLI as its oracle and
# opens no network connection.
.PHONY: webpki-corpus
webpki-corpus:
	python3 test/gen_webpki_corpus.py

# The ECDSA P-256 signing vectors, test/p256_sign_vectors.h. The
# generator checks every constant p256_scalar.c and p256_point.c carry,
# runs the complete addition formula against an affine reference, and
# reproduces RFC 6979 A.2.5 before it prints anything, so a wrong
# constant fails here rather than in a signature. clang-format runs over
# the result because lint-format covers TESTH: the generator prints
# sixteen bytes to a line and the struct nesting puts that one column
# past the limit.
.PHONY: p256-sign-vectors
p256-sign-vectors:
	python3 test/gen_p256_sign_vectors.py > test/p256_sign_vectors.h
	$(CLANG_FORMAT) -i test/p256_sign_vectors.h

# The CertificateVerify fixtures over those chains, test/webpki_auth_vectors.h.
# The generator re-mints the same certificates and signs the transcript each
# chain's Certificate message makes, so it runs after webpki-corpus. Its
# RSA-PSS salt is random, so those rows change on every run.
.PHONY: webpki-auth-vectors
webpki-auth-vectors:
	python3 test/gen_webpki_auth_vectors.py

# The same suites over the decomposed multiply, for ct-widemul-check. The
# fetch is the wycheproof target's, so a checkout already at the pinned
# commit is reused and an offline tree skips the same way.
.PHONY: wycheproof-ct-widemul
wycheproof-ct-widemul:
	@$(call wycheproof_fetch,wycheproof-ct-widemul); \
	python3 test/gen_wycheproof.py $(WYCHEPROOF_DIR) bin/wycheproof_vectors.h bin/wycheproof_mlkem1024_vectors.h \
	  bin/wycheproof_mldsa_sign_vectors.h && \
	$(CC) $(CT_WIDEMUL_CFLAGS) $(RSA_WIDE_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING $(AES_DEF) $(WYCHEPROOF_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin -o bin/wycheproof_test_ct_widemul test/wycheproof_test.c \
	  $(WYCHEPROOF_SRCS) $(AES_IMPL) && \
	./bin/wycheproof_test_ct_widemul && \
	$(CC) $(CT_WIDEMUL_CFLAGS) -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin -o bin/wycheproof_mlkem1024_test_ct_widemul \
	  test/wycheproof_mlkem1024_test.c $(WYCHEPROOF_MLKEM1024_SRCS) && \
	./bin/wycheproof_mlkem1024_test_ct_widemul && \
	$(CC) $(CT_WIDEMUL_CFLAGS) -DCH_MLDSA_SIGN_TEST -DCH_SIGN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin \
	  -o bin/wycheproof_mldsa_library_test_ct_widemul test/wycheproof_mldsa_library_test.c \
	  $(WYCHEPROOF_MLDSA_LIBRARY_SRCS) && \
	./bin/wycheproof_mldsa_library_test_ct_widemul

# Sanitizer lane: the deterministic suites under ASan + UBSan, test
# binaries only — sanitized codegen must never leak into coverage,
# timing, or release objects, so the lane builds into bin/san with its
# own compile lines, like coverage does. Each line takes its sources from
# the variable the binary's own rule reads, which check builds, so a call
# one source gains into another fails check before it fails this lane.
# O picks the optimization
# level and the output names it, because "passed UBSan" is ambiguous
# without one: -O0 sees code the optimizer would delete, -O2 is what
# ships. -fno-sanitize-recover=all turns any finding into an abort, so
# CI fails on the finding; no suite aborts on purpose (CH_ASSERT never
# fires on the clean tree), so exit status is the pass condition.
# LeakSanitizer joins free on Linux ASan; for a zero-heap library any
# leak is a real bug. Sanitizers are blind to timing: this lane says
# nothing about INV-16, which stays with construction and the t-test.
# -DTEST_ADDRESS_SANITIZER tells test/stack_residue.c that the binary's
# frames are AddressSanitizer's, so a test that searches the stack for
# what a call left skips the search and says so.
O ?= 2
SAN_CFLAGS = $(filter-out -O2,$(CFLAGS)) -O$(O) -g \
  -fsanitize=address,undefined -fno-sanitize-recover=all -DTEST_ADDRESS_SANITIZER
# The same for a host object's binary: without the host test flags'
# CH_NATIVE_WIDEMUL, which ct.h refuses beside -DCH_CPU_RUNTIME.
SAN_HOST_CFLAGS = $(filter-out $(HOST_WIDEMUL_DEF),$(SAN_CFLAGS))
# A host list as san-check links it: with sha512_avx2.c's object as the
# rule above compiles it under the sanitizers' flags, in bin/san, in
# place of the one the test binaries link.
SAN_SHA512_AVX2_UNIT := bin/san/sha512_avx2.o
san_host_srcs = $(patsubst $(SHA512_AVX2_UNIT),$(SAN_SHA512_AVX2_UNIT),$(1))
.PHONY: san-check san-selftest
san-check:
	@rm -rf bin/san && mkdir -p bin/san
	@echo "san-check at -O$(O) with $$($(CC) --version | head -1)"
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/unit test/unit_test.c $(CLIENT_SRCS)
	$(CC) $(filter-out $(HOST_RAND_DEF),$(SAN_CFLAGS)) -DCH_RAND_DRBG -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/drbg_test test/drbg_test.c $(DRBG_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/rsa_test test/rsa_test.c $(RSA_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/sha3_test test/sha3_test.c $(SHA3_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/sha3_equiv_test $(SHA3_EQUIV_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/chacha20_wipe_test $(CHACHA20_WIPE_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/poly1305_wipe_test $(POLY1305_WIPE_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/x25519_wipe_test $(X25519_WIPE_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/p256_ecdh_wipe_test $(P256_ECDH_WIPE_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/sha256_wipe_test $(SHA256_WIPE_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/sha512_test test/sha512_test.c $(SHA512_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_HASH_SHA384 -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/hkdf384_test test/hkdf384_test.c $(HKDF384_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/p384_test test/p384_test.c $(P384_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/p256_field_test test/p256_field_test.c $(P256_FIELD_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/p256_ecdh_test test/p256_ecdh_test.c $(P256_ECDH_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/p256_sign_test test/p256_sign_test.c $(P256_SIGN_SRC)
	$(CC) $(SAN_CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/rsa_pkcs1_test test/rsa_pkcs1_test.c $(RSA_PKCS1_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/rsa_sign_test test/rsa_sign_test.c $(RSA_SIGN_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_time_test test/webpki_time_test.c $(WEBPKI_TIME_SRC)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_name_test test/webpki_name_test.c $(WEBPKI_NAME_SRC)
	$(CC) $(SAN_CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_spki_test test/webpki_spki_test.c $(WEBPKI_SPKI_SRC)
	$(CC) $(SAN_CFLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_sigalg_test test/webpki_sigalg_test.c $(WEBPKI_SIGALG_SRC)
	$(CC) $(SAN_CFLAGS) $(RSA_WIDE_DEF) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_cert_test test/webpki_cert_test.c $(WEBPKI_CERT_SRC)
	# The walk, the session it runs inside and the CertificateVerify
	# binding, over the TRUST=webpki object's own source set, so the
	# sanitizers read the chain walk and the webpki ch_connect too.
	$(CC) $(SAN_CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_chain_test test/webpki_chain_test.c $(WEBPKI_CHAIN_TEST_SRC)
	$(CC) $(SAN_CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_session_test test/webpki_session_test.c $(WEBPKI_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_auth_test test/webpki_auth_test.c $(WEBPKI_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_encrypted_exts_test test/webpki_encrypted_exts_test.c $(WEBPKI_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/handshake_client_auth_test test/handshake_client_auth_test.c $(WEBPKI_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/mlkem_test test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/mlkem_test_1024 test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_MLKEM_TWO_RANKS -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/mlkem_test_two_ranks test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_MLKEM_TWO_RANKS -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/mlkem_test_two_ranks_1024 \
	  test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/mldsa_test test/mldsa_test.c $(MLDSA_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/mldsa_signer_test test/mldsa_signer_test.c \
	  $(MLDSA_SIGNER_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/handshake_strict_test test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/x509strict_test $(X509STRICT_RSA_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/x509strict_ecdsa $(X509STRICT_ECDSA_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/x509_client_test $(X509_CLIENT_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -DCH_ROLE_SERVER -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/x509_client_test_ecdsa \
	  $(X509_CLIENT_TEST_SRCS)
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/handshake_sequence_test test/handshake_sequence_test.c \
	  $(HANDSHAKE_SEQUENCE_SRCS)
	@set -e; for b in unit rsa_test rsa_sign_test sha3_test sha3_equiv_test chacha20_wipe_test poly1305_wipe_test x25519_wipe_test p256_ecdh_wipe_test sha256_wipe_test sha512_test hkdf384_test p384_test p256_field_test p256_ecdh_test p256_sign_test rsa_pkcs1_test webpki_time_test webpki_name_test webpki_spki_test webpki_sigalg_test webpki_cert_test webpki_chain_test webpki_session_test webpki_auth_test webpki_encrypted_exts_test handshake_client_auth_test mlkem_test mlkem_test_1024 mlkem_test_two_ranks mlkem_test_two_ranks_1024 mldsa_test mldsa_signer_test handshake_strict_test x509strict_test x509strict_ecdsa x509_client_test x509_client_test_ecdsa; do \
	  echo "== $$b (SAN -O$(O))"; ENUM_DEPTH=4 ./bin/san/$$b; done
	@$(call wycheproof_fetch,san wycheproof); \
	python3 test/gen_wycheproof.py $(WYCHEPROOF_DIR) bin/wycheproof_vectors.h bin/wycheproof_mlkem1024_vectors.h && \
	$(CC) $(SAN_CFLAGS) $(RSA_WIDE_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING $(AES_DEF) $(WYCHEPROOF_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin -o bin/san/wycheproof_test test/wycheproof_test.c \
	  $(WYCHEPROOF_SRCS) $(AES_IMPL) && \
	echo "== wycheproof_test (SAN -O$(O))" && ./bin/san/wycheproof_test && \
	$(CC) $(SAN_CFLAGS) -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin -o bin/san/wycheproof_mlkem1024_test \
	  test/wycheproof_mlkem1024_test.c $(WYCHEPROOF_MLKEM1024_SRCS) && \
	echo "== wycheproof_mlkem1024_test (SAN -O$(O))" && ./bin/san/wycheproof_mlkem1024_test
	# A host object's paths, where the compiler passes the host test. The
	# four equivalence binaries: the wide X25519 field, the vector
	# ChaCha20 and Poly1305, which run their cases on heap buffers that end
	# where each case ends, so ASan sees a read or a write one byte past
	# them, and RSA's 64-bit arithmetic, whose word arrays sit on the
	# stack; the signer's binary makes no run over the stack here, as the
	# SHA-2 one below makes none. Then the RSA signer's vectors and its
	# faulted keys under each value of HOST_VECTOR_CPU, which run the CRT
	# signer's refusals over keys whose integers do not belong together.
	# Then the Wycheproof
	# suites over the host object with the multiply bit, 0x5, under which
	# the x25519 rows run the wide field, every other row built on the
	# multiply its native copy, the vector Poly1305 among them, and
	# ChaCha20 the vector path; on x86-64 they run once more under each
	# value of X86_WYCHEPROOF_CPU, on the kernels, where the CPU has
	# their instructions. UBSan finds no unsigned wrap,
	# which C does not call undefined; the field's proofs check that class
	# with --unsigned-overflow-check instead. The SHA-2 equivalence binary
	# runs its cases on heap buffers that end where each case ends too, and
	# skips its search of the stack, which AddressSanitizer's frames would
	# not answer (test/stack_residue.c), and so does the Keccak one, which
	# has a path to test where clang builds for arm64. The wide P-256 files'
	# equivalence binary runs without its stack checks
	# (CH_P256_EQUIV_NO_STACK): a sanitizer's redzones make its frames
	# several times the object's, so how deep a sanitized call writes and
	# what it leaves there say nothing of the object. The Wycheproof suites
	# run once more under HASH_WYCHEPROOF_CPU, their HMAC and HKDF on the
	# SHA-256 instructions, where the CPU has them.
	@[ -z "$(HOST_TARGET)" ] || $(MAKE) -s --no-print-directory sha512-avx2-unit \
	  SHA512_AVX2_UNIT_DIR=bin/san SHA512_AVX2_UNIT_CFLAGS='$(SAN_HOST_CFLAGS)' > /dev/null
	@set -e; if [ -n "$(HOST_TARGET)" ]; then \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/x25519_equiv_test test/x25519_equiv_test.c \
	    $(X25519_EQUIV_TEST_SRCS); \
	  echo "== x25519_equiv_test (SAN -O$(O))"; ./bin/san/x25519_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/p256_equiv_test test/p256_equiv_test.c \
	    $(P256_EQUIV_TEST_SRCS); \
	  echo "== p256_equiv_test (SAN -O$(O))"; CH_P256_EQUIV_NO_STACK=1 ./bin/san/p256_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/chacha20_equiv_test test/chacha20_equiv_test.c \
	    $(CHACHA20_EQUIV_TEST_SRCS); \
	  echo "== chacha20_equiv_test (SAN -O$(O))"; ./bin/san/chacha20_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/poly1305_equiv_test test/poly1305_equiv_test.c \
	    $(POLY1305_EQUIV_TEST_SRCS); \
	  echo "== poly1305_equiv_test (SAN -O$(O))"; ./bin/san/poly1305_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) $(SHA2_EQUIV_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/sha2_equiv_test test/sha2_equiv_test.c \
	    $(call san_host_srcs,$(SHA2_EQUIV_TEST_SRCS)); \
	  echo "== sha2_equiv_test (SAN -O$(O))"; ./bin/san/sha2_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/sha3_hw_equiv_test test/sha3_hw_equiv_test.c \
	    $(SHA3_HW_EQUIV_TEST_SRCS); \
	  echo "== sha3_hw_equiv_test (SAN -O$(O))"; ./bin/san/sha3_hw_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/mlkem_hw_equiv_test test/mlkem_hw_equiv_test.c \
	    $(MLKEM_HW_EQUIV_TEST_SRCS); \
	  echo "== mlkem_hw_equiv_test (SAN -O$(O))"; ./bin/san/mlkem_hw_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/mlkem_vector_equiv_test \
	    test/mlkem_vector_equiv_test.c $(MLKEM_VECTOR_EQUIV_TEST_SRCS); \
	  echo "== mlkem_vector_equiv_test (SAN -O$(O))"; ./bin/san/mlkem_vector_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/mldsa_vector_equiv_test \
	    test/mldsa_vector_equiv_test.c $(MLDSA_VECTOR_EQUIV_TEST_SRCS); \
	  echo "== mldsa_vector_equiv_test (SAN -O$(O))"; ./bin/san/mldsa_vector_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/mldsa_runtime_test \
	    test/mldsa_runtime_test.c $(MLDSA_RUNTIME_TEST_SRCS); \
	  echo "== mldsa_runtime_test (SAN -O$(O))"; ./bin/san/mldsa_runtime_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/mldsa_avx2_equiv_test \
	    test/mldsa_avx2_equiv_test.c $(MLDSA_AVX2_EQUIV_TEST_SRCS); \
	  echo "== mldsa_avx2_equiv_test (SAN -O$(O))"; ./bin/san/mldsa_avx2_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/mlkem_avx2_equiv_test \
	    test/mlkem_avx2_equiv_test.c $(MLKEM_AVX2_EQUIV_TEST_SRCS); \
	  echo "== mlkem_avx2_equiv_test (SAN -O$(O))"; ./bin/san/mlkem_avx2_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/rsa_equiv_test \
	    $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS); \
	  echo "== rsa_equiv_test (SAN -O$(O))"; ./bin/san/rsa_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_BLOCKS=1 -DRSA_MONT64_ADDCARRY=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	    -o bin/san/rsa_equiv_test_blocks $(RSA_EQUIV_TEST_UNITS) $(RSA_EQUIV_TEST_SRCS); \
	  echo "== rsa_equiv_test_blocks (SAN -O$(O))"; ./bin/san/rsa_equiv_test_blocks; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_BLOCKS=1 -DRSA_MONT64_ADDCARRY=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	    -o bin/san/rsa_blocks_equiv_test $(RSA_BLOCKS_EQUIV_TEST_UNITS) $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c; \
	  echo "== rsa_blocks_equiv_test (SAN -O$(O))"; ./bin/san/rsa_blocks_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DRSA_MONT64_ADDCARRY=1 -DRSA_MONT64_BLOCKS=0 $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. \
	    -o bin/san/rsa_addcarry_equiv_test $(RSA_BLOCKS_EQUIV_TEST_UNITS) $(RSA_MONT64_SRCS) src/ct.c src/ct_wipe.c; \
	  echo "== rsa_addcarry_equiv_test (SAN -O$(O))"; ./bin/san/rsa_addcarry_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/rsa_ifma_model_test \
	    $(RSA_IFMA_MODEL_TEST_UNITS) $(RSA_IFMA_TEST_SRCS); \
	  echo "== rsa_ifma_model_test (SAN -O$(O))"; ./bin/san/rsa_ifma_model_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=384 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/rsa_ifma_model_test_384 $(RSA_IFMA_MODEL_TEST_UNITS) $(RSA_IFMA_TEST_SRCS); \
	  echo "== rsa_ifma_model_test_384 (SAN -O$(O))"; ./bin/san/rsa_ifma_model_test_384; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/rsa_ifma_equiv_test \
	    $(RSA_IFMA_EQUIV_TEST_UNITS) src/rsa_mont.c $(RSA_IFMA_TEST_SRCS); \
	  echo "== rsa_ifma_equiv_test (SAN -O$(O))"; ./bin/san/rsa_ifma_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/rsa_avx2_model_test \
	    $(RSA_AVX2_MODEL_TEST_UNITS) $(RSA_AVX2_TEST_SRCS); \
	  echo "== rsa_avx2_model_test (SAN -O$(O))"; ./bin/san/rsa_avx2_model_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=384 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/rsa_avx2_model_test_384 $(RSA_AVX2_MODEL_TEST_UNITS) $(RSA_AVX2_TEST_SRCS); \
	  echo "== rsa_avx2_model_test_384 (SAN -O$(O))"; ./bin/san/rsa_avx2_model_test_384; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/rsa_avx2_equiv_test \
	    $(RSA_AVX2_EQUIV_TEST_UNITS) src/rsa_mont.c $(RSA_AVX2_TEST_SRCS); \
	  echo "== rsa_avx2_equiv_test (SAN -O$(O))"; ./bin/san/rsa_avx2_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/rsa_sign_equiv_test \
	    test/rsa_sign_equiv_test.c $(RSA_SIGN_EQUIV_TEST_SRCS); \
	  echo "== rsa_sign_equiv_test (SAN -O$(O))"; ./bin/san/rsa_sign_equiv_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/rsa_sign_test_host \
	    test/rsa_sign_test.c $(call san_host_srcs,$(call host_srcs,$(RSA_SIGN_TEST_SRCS))); \
	  for bits in $(HOST_VECTOR_CPU); do \
	    echo "== rsa_sign_test_host $$bits (SAN -O$(O))"; ./bin/san/rsa_sign_test_host $$bits; \
	  done; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_X509_FIELDS -DCH_TRUST_WEBPKI $(X509_FIELDS_SERVER_DEF) -Isrc -Iinclude/chapulin \
	    -Iinclude -I. -Itest -o bin/san/x509_fields_test test/x509_fields_test.c $(X509_FIELDS_TEST_SRCS) $(P521_ECDH_SRCS); \
	  echo "== x509_fields_test (SAN -O$(O))"; ./bin/san/x509_fields_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_XCHACHA20 -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/xchacha20_test test/xchacha20_test.c $(XCHACHA20_TEST_SRCS); \
	  echo "== xchacha20_test (SAN -O$(O))"; ./bin/san/xchacha20_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_XWING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/xwing_test test/xwing_test.c $(call san_host_srcs,$(XWING_TEST_SRCS)); \
	  echo "== xwing_test (SAN -O$(O))"; ./bin/san/xwing_test; \
	  $(CC) $(SAN_HOST_CFLAGS) $(HOST_SUITE_DEF) -DCH_AES256_GCM -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/aes256_gcm_test test/aes256_gcm_test.c $(call san_host_srcs,$(AES256_GCM_TEST_SRCS)); \
	  echo "== aes256_gcm_test (SAN -O$(O))"; ./bin/san/aes256_gcm_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/certificate_request_test test/certificate_request_test.c $(call san_host_srcs,$(CERTIFICATE_REQUEST_TEST_SRCS)); \
	  echo "== certificate_request_test (SAN -O$(O))"; ./bin/san/certificate_request_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/certificate_sign_test test/certificate_sign_test.c $(call san_host_srcs,$(CERTIFICATE_SIGN_TEST_SRCS)); \
	  echo "== certificate_sign_test (SAN -O$(O))"; ./bin/san/certificate_sign_test; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST $(PEM_FILES_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/ca_certificate_sign_test test/ca_certificate_sign_test.c $(call san_host_srcs,$(CERTIFICATE_SIGN_TEST_SRCS)); \
	  echo "== ca_certificate_sign_test (SAN -O$(O))"; ./bin/san/ca_certificate_sign_test; \
	  [ -f bin/wycheproof_vectors.h ] || { echo "SKIP san wycheproof host object: the fetch above skipped"; exit 0; }; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING \
	    $(WYCHEPROOF_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin -o bin/san/wycheproof_test_host test/wycheproof_test.c \
	    $(call san_host_srcs,$(call host_srcs,$(WYCHEPROOF_SRCS))) $(AES_HW_SRCS) src/quic_aes_soft.c; \
	  for bits in 0x5 $(X86_WYCHEPROOF_CPU) $(HASH_WYCHEPROOF_CPU); do \
	    echo "== wycheproof_test_host $$bits (SAN -O$(O))"; ./bin/san/wycheproof_test_host $$bits; \
	  done; \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin \
	    -o bin/san/wycheproof_mlkem1024_test_host test/wycheproof_mlkem1024_test.c \
	    $(call san_host_srcs,$(call host_srcs,$(WYCHEPROOF_MLKEM1024_SRCS))); \
	  for bits in $(HOST_VECTOR_CPU); do \
	    echo "== wycheproof_mlkem1024_test_host $$bits (SAN -O$(O))"; \
	    ./bin/san/wycheproof_mlkem1024_test_host $$bits; \
	  done; \
	else \
	  echo "SKIP san host object: $(CC) fails the host test"; \
	fi
	$(MAKE) --no-print-directory san-tcp-nonblocking O=$(O)
	$(MAKE) --no-print-directory san-openssl-api O=$(O)
	$(MAKE) san-selftest

# The tcp-nonblocking session under the sanitizers, which san-check runs
# after its other suites. After its handshake such a session opens and
# seals each record where it lies in the caller's storage
# (docs/decisions.md 247 and 248), so a byte past a record is the
# caller's memory, or nobody's. test/tcp_nonblocking_exact_fit_tests.h
# puts each call's bytes at the end of heap of their exact length, where
# AddressSanitizer stops at the first byte past them, a read as well as a
# write. The loop runs every call of the transport on both roles, with a
# message in parts, a copy of a session and an input that ends (INV-73,
# INV-74, INV-77, INV-78, INV-79). The second binary is the KEX=pq client
# under RAND=session. The third is the ROLE=server object alone. The
# fourth is the TRUST=webpki loop at TX_RECORD=16384, whose records hold
# 16 KiB each way. Where the compiler passes the host test, three host
# objects follow: the loop on a host object's vector paths, every AEAD
# path that opens a record in place under each ch_cfg.cpu value this CPU
# holds, and the TRUST=webpki loop under the AES-GCM suites, which writes
# across a key's ceiling. Each binary runs as soon as it is built, so a
# finding stops the target at the first binary that has it. The target is
# one of its own, so that a person runs these seven binaries without the
# rest of the lane. Each line takes its sources from the variable the
# binary's own rule reads, as san-check's lines do.
SAN_LOOP_DEFS := -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING
.PHONY: san-tcp-nonblocking
san-tcp-nonblocking:
	@mkdir -p bin/san
	$(CC) $(SAN_CFLAGS) $(SAN_LOOP_DEFS) $(EXPORTER_DEF) -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/san/tcp_nonblocking_loop_test test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS)
	@echo "== tcp_nonblocking_loop_test (SAN -O$(O))"; ./bin/san/tcp_nonblocking_loop_test
	$(CC) $(filter-out $(HOST_RAND_DEF),$(SAN_CFLAGS)) -DCH_RAND_SESSION $(SAN_LOOP_DEFS) -DCH_KEX_PQ $(EXPORTER_DEF) \
	  -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/tcp_nonblocking_loop_session \
	  test/tcp_nonblocking_loop_test.c $(TCP_NONBLOCKING_LOOP_SRCS)
	@echo "== tcp_nonblocking_loop_session (SAN -O$(O))"; ./bin/san/tcp_nonblocking_loop_session
	$(CC) $(SAN_CFLAGS) -DCH_ROLE_SERVER -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/san/srv_tcp_nonblocking_test test/srv_tcp_nonblocking_test.c $(SRV_TCP_NONBLOCKING_SRCS)
	@echo "== srv_tcp_nonblocking_test (SAN -O$(O))"; ./bin/san/srv_tcp_nonblocking_test
	$(CC) $(SAN_CFLAGS) $(SAN_LOOP_DEFS) -DCH_TRUST_WEBPKI -DCH_TX_PT=16384 -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/san/webpki_loop_tx_record test/webpki_loop_test.c $(WEBPKI_LOOP_SRCS)
	@echo "== webpki_loop_tx_record (SAN -O$(O))"; ./bin/san/webpki_loop_tx_record
	$(CC) $(SAN_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/san/srv_client_auth_test test/srv_client_auth_test.c $(SRV_CLIENT_AUTH_SRCS)
	@echo "== srv_client_auth_test (SAN -O$(O))"; ./bin/san/srv_client_auth_test
	$(CC) $(SAN_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/san/srv_client_device_test test/srv_client_device_test.c $(SRV_CLIENT_DEVICE_SRCS)
	@echo "== srv_client_device_test (SAN -O$(O))"; ./bin/san/srv_client_device_test
	$(CC) $(SAN_CFLAGS) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/san/webpki_crl_test test/webpki_crl_test.c $(SRV_CLIENT_AUTH_SRCS)
	@echo "== webpki_crl_test (SAN -O$(O))"; ./bin/san/webpki_crl_test
	@[ -z "$(HOST_TARGET)" ] || $(MAKE) -s --no-print-directory sha512-avx2-unit \
	  SHA512_AVX2_UNIT_DIR=bin/san SHA512_AVX2_UNIT_CFLAGS='$(SAN_HOST_CFLAGS)' > /dev/null
	@set -e; if [ -n "$(HOST_TARGET)" ]; then \
	  $(CC) $(SAN_HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED $(SAN_LOOP_DEFS) $(EXPORTER_DEF) -DCH_KEYLOG \
	    -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/san/tcp_nonblocking_loop_host \
	    test/tcp_nonblocking_loop_test.c $(call san_host_srcs,$(call widemul_counted,$(TCP_NONBLOCKING_LOOP_SRCS))); \
	  echo "== tcp_nonblocking_loop_host (SAN -O$(O))"; ./bin/san/tcp_nonblocking_loop_host; \
	  $(CC) $(SAN_HOST_CFLAGS) $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	    -o bin/san/record_in_place_test test/record_in_place_test.c $(call san_host_srcs,$(AES_SUITE_TEST_SRCS)); \
	  echo "== record_in_place_test (SAN -O$(O))"; ./bin/san/record_in_place_test; \
	  $(CC) $(SAN_HOST_CFLAGS) $(SAN_LOOP_DEFS) -DCH_TRUST_WEBPKI -DTEST_WEBPKI_TICKET_COUNTED $(HOST_SUITE_DEF) \
	    -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/webpki_loop_aes test/webpki_loop_test.c \
	    $(call san_host_srcs,$(filter-out src/webpki_ticket.c,$(WEBPKI_LOOP_AES_SRCS))) test/webpki_ticket_count.c; \
	  echo "== webpki_loop_aes (SAN -O$(O))"; ./bin/san/webpki_loop_aes; \
	else \
	  echo "SKIP san-tcp-nonblocking host objects: $(CC) fails the host test"; \
	fi

# The OpenSSL API under the sanitizers (docs/openssl.md), which san-check
# runs after the tcp-nonblocking suites. No proof covers the layer, so
# its memory safety rests on its tests, and this target runs them with
# every source of the layer under ASan and UBSan, at both lines of the
# API. LeakSanitizer requires each block the layer allocated to come
# back. The chapulin object is the packaged one, which no sanitizer
# reads: its calls keep the lanes above. The inner target runs in a
# recursive make with the layer's axes, as check-openssl-api's does.
.PHONY: san-openssl-api san-openssl-api-run
san-openssl-api:
ifeq ($(HOST_TARGET),)
	@echo "SKIP san-openssl-api: $(CC) fails the host test"
else
	@mkdir -p bin/san
	$(MAKE) --no-print-directory san-openssl-api-run $(OPENSSL_API_AXES) OPENSSL_API=3 O=$(O)
	$(MAKE) --no-print-directory san-openssl-api-run $(OPENSSL_API_AXES) OPENSSL_API=4 O=$(O)
endif
san-openssl-api-run: $(LIB_OBJ) $(LIB_HEADER)
	@mkdir -p bin/san
	$(CC) $(filter-out -O2,$(OPENSSL_API_CFLAGS)) -O$(O) -g -fsanitize=address,undefined -fno-sanitize-recover=all \
	  -o bin/san/openssl_api_test_$(OPENSSL_API) $(OPENSSL_API_SRCS) $(OPENSSL_API_TEST_C) $(LIB_OBJ)
	@echo "== openssl_api_test, API $(OPENSSL_API) (SAN -O$(O))"; \
	  ./bin/san/openssl_api_test_$(OPENSSL_API) test/openssl_api_fixtures

# Proves the sanitizer has teeth on every run, not once in a scratch
# branch: a committed, deliberate out-of-bounds read that must abort.
san-selftest:
	@mkdir -p bin/san
	$(CC) $(SAN_CFLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/san/selftest test/san_selftest.c
	@if ./bin/san/selftest >/dev/null 2>&1; then \
	  echo "san-selftest: the deliberate violation did not trip the sanitizer"; exit 1; \
	else echo "san-selftest: sanitizer trips as required"; fi

# The taint lane (docs/decisions.md 155, INV-60): a host object's
# secret-key operations under Valgrind's Memcheck, with each secret input
# marked undefined (test/ct_taint.h). Memcheck reports each conditional
# jump and each memory address that an undefined value decides, so a
# branch or a table index on a secret fails the run. It reads the code the
# compiler wrote, at -O2 as a host object ships, which the constant-time
# rules of the C cannot see. -g gives each report its source line.
# CT_TAINT_SRCS is the operations' sources, and the binary links them as a
# host object holds them (host_srcs) beside the AES instructions' six
# files. VALGRIND names the program and VALGRIND_INCLUDE the directory of
# <valgrind/memcheck.h>; CI's install-valgrind action sets both.
CT_TAINT_SRCS := src/x25519.c src/chacha20.c src/poly1305.c src/aead.c src/hkdf.c src/keysched.c src/sha256.c src/sha512.c \
                 src/sha512_compress.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c src/buf.c src/ct.c src/ct_wipe.c src/p256_sign.c \
                 src/p256_ecdh.c src/p256_point.c src/p256_scalar.c src/p256_field.c src/rsa_sign.c src/rsa_pss_encode.c src/rsa_mont.c src/aes.c \
                 src/gcm.c src/base64.c $(MLDSA_SIGN_SRCS) src/mldsa.c src/mldsa_poly.c $(P521_ECDH_SRCS)
CT_TAINT_TEST_SRCS = test/ct_taint_keys.c test/ct_taint_p521.c $(call host_srcs,$(CT_TAINT_SRCS)) $(AES_HW_SRCS)
# The recipe links the binary again on every run, so a run under another
# CC tests that compiler's code.
VALGRIND ?= $(shell command -v valgrind 2>/dev/null)
VALGRIND_INCLUDE ?=
CT_TAINT_DEF := -DCH_CT_TAINT
# The ch_cfg.cpu values that pick another path on this architecture: the
# portable code, the multiply bit, the AES bit with and without it, and
# the SHA-256 bit; on x86-64 AVX2 and VAES beside those, and the two
# AVX-512 bits; on arm64 the SHA-512 bit. Valgrind's virtual x86-64 CPU
# reports no SHA extensions, no VAES and no AVX-512, so the binary prints
# SKIP for 0x27, 0x1f, 0x11f and 0x31f there. The SHA-3 bit is not on the
# list: Valgrind 3.27.1 decodes no EOR3, the first SHA-3 instruction
# sha3_hw.c's Keccak runs, which then dies of SIGILL. The notes of 3.28.0
# name EOR3 and none of RAX1, XAR and BCAX. For the same reason the list
# holds no CH_CPU_CONSTANT_TIME_EOR3, which runs AES-GCM's passes with
# EOR3 (docs/decisions.md 244). Nor is CH_CPU_SVE2: on CI's
# Neoverse N2, Valgrind 3.27.1 reports SVE2 in AT_HWCAP2 and then dies of
# SIGILL at the first XAR of chacha20_sve2.c's copy. The copy is
# chacha20_vector.c's text, which the lane reads on NEON, with XAR in place
# of an exclusive-or and a rotation (docs/decisions.md 242). On x86-64 0xc01, the probe's
# bit with CH_CPU_BMI2_ADX and CH_CPU_BMI1, runs SHA-3 and SHAKE on
# sha3_hw.c's x86-64 copy, whose ANDN and RORX Valgrind decodes, and picks
# no other path a case takes without the multiply bit (docs/decisions.md
# 217). Each run is one Valgrind process.
CT_TAINT_CPU := 0x1 0x5 0x3 0x7 0x27 \
                $(if $(X86_KERNEL_PROBE),0xf 0x1f 0x11f 0x31f 0xc01,0x67)
# VEX translates at most 24 guest instructions into one block. With
# --track-origins=yes, a block of 40 or more of the NEON inverse NTT's
# instructions under clang 23 needs more spill slots than VEX's 4,096
# bytes, and Valgrind aborts in genSpill_ARM64. The length of a block
# changes no report, because Memcheck writes each shadow value to the
# shadow guest state at the end of each block.
CT_TAINT_VALGRIND_FLAGS := --tool=memcheck --error-exitcode=1 --track-origins=yes \
                           --exit-on-first-error=no --leak-check=no -q \
                           --vex-guest-max-insns=24
# The JWS signers under the same marks (docs/decisions.md 223), in a binary
# of their own: it builds with CH_JWS and a server role, and
# bin/ct_taint_test builds without them.
bin/ct_taint_jws_test: test/ct_taint_jws_test.c test/jws_rfc_vectors.h $(JWS_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -g -DCH_CPU_RUNTIME -DCH_JWS -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER -DCH_ROLE_BOTH $(RSA_WIDE_DEF) \
	  $(CT_TAINT_DEF) $(if $(VALGRIND_INCLUDE),-isystem $(VALGRIND_INCLUDE)) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/ct_taint_jws_test.c $(sort $(JWS_SIGN_TEST_SRCS))
# certificate_request.h's calls under the same marks (docs/decisions.md
# 363 and 364), in a binary of their own for the same reason.
bin/ct_taint_certificate_request_test: $(SHA512_AVX2_UNIT)
bin/ct_taint_certificate_request_test: test/ct_taint_certificate_request_test.c $(CERTIFICATE_SIGN_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -g -DCH_CPU_RUNTIME -DCH_CERTIFICATE_REQUEST $(PEM_FILES_TEST_DEFS) \
	  $(CT_TAINT_DEF) $(if $(VALGRIND_INCLUDE),-isystem $(VALGRIND_INCLUDE)) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/ct_taint_certificate_request_test.c $(CERTIFICATE_SIGN_TEST_SRCS)
bin/ct_taint_test: test/ct_taint_test.c $(CT_TAINT_TEST_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -g $(HOST_SUITE_DEF) $(RSA_WIDE_DEF) $(CT_TAINT_DEF) \
	  $(if $(VALGRIND_INCLUDE),-isystem $(VALGRIND_INCLUDE)) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/ct_taint_test.c $(CT_TAINT_TEST_SRCS)
# BINSEC's checkct over the binaries of test/binsec: X25519 and ML-KEM-768
# decapsulation on rv32im and the Cortex-M3, as a firmware tree builds them,
# and decapsulation in an x86-64 and an arm64 host object, each with the
# controls of test/ct-binsec.sh (docs/decisions.md 350). It needs docker,
# so ci-slow runs it, as it runs test/e2e.sh. The script asks
# print-binsec-srcs for its sources, so a row builds what the Makefile
# links, and it skips without docker or the pinned clang's tools, except
# on CI.
.PHONY: ct-binsec print-binsec-srcs
ct-binsec:
	@CLANG='$(CLANG_RV)' ./test/ct-binsec.sh $(BINSEC_ROWS)
print-binsec-srcs:
	@echo $(X25519_DEVICE_SRCS)
	@echo $(MLKEM_TEST_SRCS)
	@echo $(sort $(MLKEM_TEST_SRCS) $(call host_srcs,$(MLKEM_TEST_SRCS)))
X25519_DEVICE_SRCS := src/x25519.c src/ct.c src/ct_wipe.c src/softmul.c

.PHONY: ct-taint ct-taint-docker
ct-taint:
ifeq ($(HOST_TARGET),)
	$(call REQUIRE_ON_CI,ct-taint)
	@echo "SKIP the taint lane: $(CC) fails the host test"
else ifeq ($(VALGRIND),)
	$(call REQUIRE_ON_CI,ct-taint)
	@echo "SKIP the taint lane: no valgrind; make ct-taint-docker runs it in the docker-check image"
else
	@rm -f bin/ct_taint_test
	@$(MAKE) --no-print-directory bin/ct_taint_test bin/ct_taint_jws_test bin/ct_taint_certificate_request_test
	@echo "ct-taint: $$($(VALGRIND) --version), $$($(CC) --version | head -1)"
	@set -e; for bits in $(CT_TAINT_CPU); do \
	  echo "== valgrind bin/ct_taint_test $$bits"; \
	  $(VALGRIND) $(CT_TAINT_VALGRIND_FLAGS) ./bin/ct_taint_test $$bits; \
	  echo "== valgrind bin/ct_taint_jws_test $$bits"; \
	  $(VALGRIND) $(CT_TAINT_VALGRIND_FLAGS) ./bin/ct_taint_jws_test $$bits; \
	  echo "== valgrind bin/ct_taint_certificate_request_test $$bits"; \
	  $(VALGRIND) $(CT_TAINT_VALGRIND_FLAGS) ./bin/ct_taint_certificate_request_test $$bits; \
	done
endif
# The lane in the docker-check image, which builds the pinned Valgrind,
# so a Mac runs it. Under Rosetta the image's CPU has no AVX2.
ct-taint-docker:
	test/docker-check.sh ct-taint

# Big-endian MIPS lane: the byte-exact suites on the deployment ISA.
# Every other test runs on little-endian x86-64; this lane proves no
# host byte order leaked into the wire path or the crypto, and lets the
# vectors meet mips32r2 code generation. CROSS names the toolchain
# prefix and RUNNER the emulator; the same command runs locally and on
# CI:  make cross-check CROSS="$HOME/mipstc/bin/mips-linux-" RUNNER=qemu-mips \
#        CROSS_EXTRA=-march=mips32r2
# Static binaries, so the emulator needs no target sysroot. The suites
# run from bin/cross on purpose: handshake_sequence then skips the Lean-spec
# comparison (the oracle is a host binary), keeping its direct ordering
# and alert tables; depth 3 keeps the emulated enumeration to minutes,
# and the x86 lane owns the deep run. Each line takes its sources from
# the variable the binary's own rule reads, as san-check does.
CROSS ?=
RUNNER ?=
CROSS_EXTRA ?= # extra flags for the cross lane (nightly adds UBSan here)
# The platform test lanes — the native suite roster, the bare-metal
# Cortex-M3 lane and the FreeRTOS lane — live in test/platforms.mk,
# beside the shims and harnesses they build. This file keeps the core
# build, the packaging and the lints.
include test/platforms.mk

.PHONY: cross-check
cross-check:
	@[ -n "$(CROSS)" ] || { echo "cross-check: set CROSS=<toolchain-prefix> (and RUNNER=<emulator>)"; exit 1; }
	@mkdir -p bin/cross
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/unit test/unit_test.c $(CLIENT_SRCS)
	$(CROSS)gcc $(filter-out $(HOST_RAND_DEF),$(CFLAGS)) -DCH_RAND_DRBG $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/drbg_test test/drbg_test.c $(DRBG_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) $(RSA_WIDE_DEF) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/rsa_test test/rsa_test.c $(RSA_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/sha3_test test/sha3_test.c $(SHA3_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/sha3_equiv_test $(SHA3_EQUIV_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/chacha20_wipe_test $(CHACHA20_WIPE_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/poly1305_wipe_test $(POLY1305_WIPE_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/x25519_wipe_test $(X25519_WIPE_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/p256_ecdh_wipe_test $(P256_ECDH_WIPE_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/sha256_wipe_test $(SHA256_WIPE_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) $(RESIDUE_DIFF_DEF) -static -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o bin/cross/residue_diff_test $(RESIDUE_DIFF_SRCS) $(RESIDUE_DIFF_LIB)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/sha512_test test/sha512_test.c $(SHA512_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_HASH_SHA384 -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/hkdf384_test test/hkdf384_test.c $(HKDF384_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/p384_test test/p384_test.c $(P384_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/p256_field_test test/p256_field_test.c $(P256_FIELD_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/p256_ecdh_test test/p256_ecdh_test.c $(P256_ECDH_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/cross/p256_sign_test test/p256_sign_test.c $(P256_SIGN_SRC)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) $(RSA_WIDE_DEF) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/rsa_pkcs1_test test/rsa_pkcs1_test.c $(RSA_PKCS1_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/webpki_time_test test/webpki_time_test.c $(WEBPKI_TIME_SRC)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/webpki_name_test test/webpki_name_test.c $(WEBPKI_NAME_SRC)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) $(RSA_WIDE_DEF) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/webpki_spki_test test/webpki_spki_test.c $(WEBPKI_SPKI_SRC)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) $(RSA_WIDE_DEF) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/webpki_sigalg_test test/webpki_sigalg_test.c $(WEBPKI_SIGALG_SRC)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) $(RSA_WIDE_DEF) -DCH_TRUST_WEBPKI -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/webpki_cert_test test/webpki_cert_test.c $(WEBPKI_CERT_SRC)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/mlkem_test test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/mlkem_test_1024 test/mlkem_test.c \
	  $(MLKEM_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_MLKEM_TWO_RANKS -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/mlkem_test_two_ranks \
	  test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_MLKEM_TWO_RANKS -DCH_MLKEM_1024 -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/cross/mlkem_test_two_ranks_1024 test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/mldsa_test test/mldsa_test.c $(MLDSA_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/cross/mldsa_signer_test \
	  test/mldsa_signer_test.c $(MLDSA_SIGNER_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/handshake_strict_test test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/x509strict_test $(X509STRICT_RSA_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/x509strict_ecdsa $(X509STRICT_ECDSA_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/x509_client_test \
	  $(X509_CLIENT_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -DCH_ROLE_SERVER -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -o bin/cross/x509_client_test_ecdsa $(X509_CLIENT_TEST_SRCS)
	$(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -static -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/cross/handshake_sequence_test test/handshake_sequence_test.c \
	  $(HANDSHAKE_SEQUENCE_SRCS)
	@if [ -d $(WYCHEPROOF_DIR)/.git ] \
	  || git clone --quiet --depth 1 https://github.com/C2SP/wycheproof $(WYCHEPROOF_DIR) 2>/dev/null; then \
	  python3 test/gen_wycheproof.py $(WYCHEPROOF_DIR) bin/wycheproof_vectors.h bin/wycheproof_mlkem1024_vectors.h && \
	  $(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) $(RSA_WIDE_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING $(AES_DEF) $(WYCHEPROOF_TEST_DEFS) -static -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin -o bin/cross/wycheproof_test test/wycheproof_test.c \
	    $(WYCHEPROOF_SRCS) $(AES_IMPL) && \
	  $(CROSS)gcc $(CFLAGS) $(CROSS_EXTRA) -DCH_MLKEM_1024 -static -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -Ibin -o bin/cross/wycheproof_mlkem1024_test \
	    test/wycheproof_mlkem1024_test.c $(WYCHEPROOF_MLKEM1024_SRCS) ; \
	else \
	  [ -n "$$CI" ] && { echo "wycheproof: clone failed and CI must not skip a gate"; exit 1; }; \
	  echo "SKIP cross wycheproof: no checkout and no network"; \
	fi
	@set -e; cd bin/cross; for b in unit rsa_test sha3_test sha3_equiv_test chacha20_wipe_test poly1305_wipe_test x25519_wipe_test p256_ecdh_wipe_test sha256_wipe_test residue_diff_test sha512_test hkdf384_test p384_test p256_field_test p256_ecdh_test p256_sign_test rsa_pkcs1_test webpki_time_test webpki_name_test webpki_spki_test webpki_sigalg_test webpki_cert_test mlkem_test mlkem_test_1024 mlkem_test_two_ranks mlkem_test_two_ranks_1024 mldsa_test mldsa_signer_test handshake_strict_test x509strict_test x509strict_ecdsa x509_client_test x509_client_test_ecdsa; do \
	  echo "== $$b ($(RUNNER))"; ENUM_DEPTH=3 $(RUNNER) ./$$b; done; \
	if [ -x wycheproof_test ]; then echo "== wycheproof_test ($(RUNNER))"; $(RUNNER) ./wycheproof_test; fi; \
	if [ -x wycheproof_mlkem1024_test ]; then echo "== wycheproof_mlkem1024_test ($(RUNNER))"; \
	  $(RUNNER) ./wycheproof_mlkem1024_test; fi

# Lean spec hygiene: the escape hatches that would quietly weaken the
# proofs are banned from the model (spec/lean/Spec/, Spec.lean) — sorry,
# admit, native_decide, unsafe, axiom declarations, and kernel-limit
# bumps. Main.lean is the IO oracle driver, not the model; its one
# `partial def loop` (a REPL cannot be proven terminating) is the sole
# allowed use. The axiom check then proves the load-bearing theorems
# rest only on Lean's three standard axioms.
SPEC_MODEL := $(wildcard spec/lean/Spec/*.lean) spec/lean/Spec.lean
lint-spec:
ifeq ($(LAKE),)
	$(call REQUIRE,lint-spec,lake is not on PATH — install elan from https://leanprover.github.io)
else
	@rc=0; for f in $(SPEC_MODEL) spec/lean/Main.lean; do \
	  hits=$$(sed 's/--.*//' $$f \
	    | grep -nwE 'sorry|admit|native_decide|unsafe' ; \
	    sed 's/--.*//' $$f | grep -nE '^[[:space:]]*axiom[[:space:]]' ; \
	    sed 's/--.*//' $$f | grep -nE 'set_option[[:space:]]+(maxHeartbeats|maxRecDepth)') ; \
	  [ -z "$$hits" ] || { printf '%s\n' "$$hits" | sed "s|^|$$f:|"; rc=1; }; \
	done; \
	for f in $(SPEC_MODEL); do \
	  hits=$$(sed 's/--.*//' $$f | grep -nwE 'partial'); \
	  [ -z "$$hits" ] || { printf '%s\n' "$$hits" | sed "s|^|$$f:|"; rc=1; }; \
	done; \
	[ $$rc -eq 0 ] || { echo "lint-spec: banned escape hatch in the model"; exit 1; }
	$(call REQUIRE_MATHLIB,lint-spec)
	# The Spec library, and Main.lean elaborated against it, so a warning
	# in either fails. A plain `lake build` builds the diffspec executable,
	# its default target, and links it against the native code of each
	# Mathlib module the spec imports, which lake compiles first from C
	# (spec/lean/CONTRACT.md).
	# lint-spec reads no executable, so it builds none. The targets that
	# run the differential build it themselves. The status comes from the
	# commands, not from a pipe into tee, so a failed build fails here.
	@cd spec/lean && { $(LAKE) build Spec && $(LAKE) env lean Main.lean; } \
	    > /tmp/lake-build.log 2>&1; rc=$$?; cat /tmp/lake-build.log; \
	  [ $$rc -eq 0 ] && ! grep -q "warning:" /tmp/lake-build.log \
	  || { echo "lint-spec: lake build failed or warned, and warnings are errors here"; exit 1; }
	# The axiom check elaborates against all of Mathlib, about 11 seconds.
	# Its answer depends only on the compiled Spec modules, the check
	# itself, the Lean toolchain and the Mathlib commit, so a run whose
	# hash of those matches bin/spec-axioms.ok, the hash of the last clean
	# run, has nothing new to check. lake has already rebuilt every
	# module whose source changed.
	@key=$$(cat spec/lean/AxiomCheck.lean spec/lean/lean-toolchain spec/lean/lake-manifest.json \
	    spec/lean/.lake/build/lib/lean/Spec.olean spec/lean/.lake/build/lib/lean/Spec/*.olean \
	    | shasum -a 256 | cut -d' ' -f1); \
	if [ "$$(cat bin/spec-axioms.ok 2>/dev/null)" = "$$key" ]; then \
	  echo "lint-spec: model clean; the compiled model is the one the last axiom check passed"; \
	  exit 0; \
	fi; \
	(cd spec/lean && $(LAKE) env lean AxiomCheck.lean) > /tmp/axioms.log 2>&1 \
	  || { cat /tmp/axioms.log; exit 1; }; \
	! grep -oE "depends on axioms: \[[^]]*\]" /tmp/axioms.log \
	  | tr ',[]' '\n' | sed 's/.*axioms: //;s/^ *//;s/ *$$//' | grep -v '^$$' \
	  | grep -vxE 'propext|Classical\.choice|Quot\.sound' \
	  || { echo "lint-spec: a theorem in the model depends on a non-standard axiom"; exit 1; }; \
	mkdir -p bin && echo "$$key" > bin/spec-axioms.ok; \
	echo "lint-spec: model clean, theorems rest on the standard axioms only"
endif

# Checks and thresholds live in .clang-tidy; every disable carries a reason
# there (fix-or-drop, never NOLINT in code).
lint: lint-toolchain lint-pins lint-workflow-tokens lint-proof-cover lint-size-floor lint-pinned-checkers lint-rfcs lint-exact-fill lint-analyzers lint-format lint-commits lint-docs lint-conflict-markers lint-invariants lint-stack lint-size lint-tracked-ignored lint-matrix lint-nightly-report lint-violation-builds lint-violation-anchors lint-impact lint-stamp lint-standard-terms lint-fuzz-budget lint-codegen-partition lint-runtime-symbols lint-wide-multiply lint-commit-citations lint-issue-links lint-doc-citations lint-shellcheck lint-bench-numbers lint-stack-walk lint-spec lint-trust-separation lint-quic-partition lint-quic-surface lint-zig-build lint-p256-wide lint-x25519-wide lint-mlkem-zetas-lanes lint-residue-cover lint-frame-align lint-schedule-order lint-prove-status

# The Zig build a Zig project depends on (build.zig, docs/decisions.md 69),
# held to make's, and the Zig API its module carries (docs/zig.md). zig
# fmt checks the Zig sources, `zig build test` runs the localizer's unit
# tests, test/localize-check.sh compares the localizer with llvm-objcopy
# -G and nmedit -s over objects of both formats,
# test/zig-cache-check.sh holds the next script to one Zig cache
# directory for each content of the files an #include can name, and
# test/zig-build-check.sh builds the default object, the four colibri
# links, stompy's and a SUITE=aesgcm tcp-nonblocking object both ways and
# requires the same sources, defines, exports and build record, builds
# test/zig-consumer against each object through the module the package
# exports for it and runs the API's unit tests and, for each ROLE=both
# object, a client and a server through the API, across an AES-GCM write
# key's ceiling under SUITE=aesgcm, then links two Zig objects of
# different transports into one image and runs it. It also builds the
# OpenSSL API with build.zig at both lines and runs the layer's tests over
# it, linked by zig cc (docs/decisions.md 365). check-slow runs the
# script over every lib-check build's configuration. With every object and
# program built the script takes 5 s on an M-series Mac, 20 to 23 s
# after an edit to cfg.h, and 44 to 45 s with no Zig build
# (docs/decisions.md 73). The SUITE=aesgcm object added 2 to 5 s to the
# second and under 3 s to the others, at load averages of 18 to 37, and
# nothing measurable to make -j8 check after that edit: 79 to 81 s with
# the object and without it, at load averages of 18 to 56. Those figures
# are of one Zig cache directory for every build. The script now builds
# in one for each content of those files (use_cache in it), so an edit to
# a header costs what a run with no Zig build costs. On a cloud machine
# of 4 x86-64 cores, one run each: 5.6 s with everything built, 12.6 s
# after an edit to tls_write.c with one directory and with one for each
# content, and after an edit to cfg.h 92 s with one directory and 153 s
# with one for each content.
#
# The two scripts build from every library source and header, the Zig
# sources, the Makefile and git's file list, with zig, $(CC), the LLVM
# tools beside $(LLVM_NM) and the system's linker, so the stamp covers
# every file git does not ignore, those tools' versions and the system's
# release (tools/stamp.py).
ZIG_SRCS := build.zig build.zig.zon openssl/library.zig $(wildcard chapulin*.zig tools/*.zig test/zig-consumer/*.zig) test/zig-consumer/build.zig.zon
.PHONY: lint-zig-build lint-zig-build-run
lint-zig-build:
ifeq ($(ZIG),)
	$(call REQUIRE,zig,brew install zig -- see the ZIG_VERSION pin in tools/toolchain.env)
else
	@python3 tools/stamp.py lint-zig-build --content . --output '$(ZIG) version' \
	  --output '$(CC) --version' --output '$(LLVM_NM) --version' --output 'uname -srm' \
	  -- $(MAKE) --no-print-directory lint-zig-build-run
endif
lint-zig-build-run:
	@$(ZIG) fmt --check $(ZIG_SRCS) || { echo "lint-zig-build: zig fmt would rewrite the files above"; exit 1; }
	@$(ZIG) build test --summary none --cache-dir bin/zig/root-cache
	+@ZIG='$(ZIG)' CC='$(CC)' LLVM_NM='$(LLVM_NM)' ./test/localize-check.sh
	@./test/zig-cache-check.sh
	+@ZIG='$(ZIG)' CC='$(CC)' ./test/zig-build-check.sh

# INV-19: bounded stack. The budget is the measured worst library
# frame (rsa_vp1's RSA-3072 word temporaries, 2,400 bytes) rounded up;
# a frame past it is a build error, not a bench surprise. Each source
# compiles alone so a breach names its file.
# Hand-written C, and the Zig API that forwards to it, stays under 500
# lines (CLAUDE.md): the rule serves third-party audit, so it covers what
# a person reads and skips what a generator emits. spec/ is Lean and
# carries its own reasoning for the exemption there.
# One wc and one awk read every file, rather than three processes per
# file: the file list has grown past four hundred. A file over the limit
# whose first three lines say "Generated by" is a generator's.
FILE_LINE_MAX := 500
.PHONY: lint-size
lint-size:
	@rc=0; \
	generated=$$(git ls-files -z '*.c' '*.h' | xargs -0 awk 'FNR <= 3 && /Generated by/ {print FILENAME}'); \
	over=$$(git ls-files -z '*.c' '*.h' 'chapulin*.zig' | xargs -0 wc -l \
	  | awk -v max=$(FILE_LINE_MAX) '$$2 != "total" && $$1 > max {print $$2 ":" $$1}'); \
	for e in $$over; do \
	  f=$${e%:*}; n=$${e##*:}; \
	  printf '%s\n' "$$generated" | grep -qxF "$$f" && continue; \
	  echo "lint-size: $$f is $$n lines, over $(FILE_LINE_MAX)"; rc=1; \
	done; \
	[ $$rc -eq 0 ] && echo "lint-size: every hand-written C file and the Zig API under $(FILE_LINE_MAX) lines"; exit $$rc

# .gitignore stops a future `git add`; it does not untrack a file the
# index already holds, so adding a rule for a tracked file needs a
# `git rm --cached` beside it. ac8faeb added the __pycache__/ rule and
# skipped that step, so the commit meant to drop the cache file
# committed a newer copy of it instead. The rules come from the
# repository's own .gitignore files alone, never from a machine's
# global excludes file, so the verdict is the same here and on CI.
.PHONY: lint-tracked-ignored
lint-tracked-ignored:
	@rc=0; for f in $$(git ls-files -i -c --exclude-per-directory=.gitignore); do \
	  echo "lint-tracked-ignored: $$f is tracked but .gitignore excludes it; git rm --cached untracks it"; rc=1; \
	done; \
	[ $$rc -eq 0 ] && echo "lint-tracked-ignored: no tracked file matches an ignore rule"; exit $$rc

# Compiles what THIS build packages, with the defines it packages them
# under: iterating $(SRCS) without $(LIB_DEF) measured the default build
# whatever PIN, TRUST or KEX asked for, so no variant was ever checked.
#
# check runs this for several builds at once, so each run compiles into
# a directory of its own. A run is skipped when every .c and .h file, the
# Makefile, the compiler's version, the system's release and the make
# variables, which name the build, are what they were when it last
# passed (tools/stamp.py).
# The test flags, less CH_NATIVE_WIDEMUL for a host object, which ct.h
# refuses beside -DCH_CPU_RUNTIME.
STACK_CFLAGS = $(if $(filter -DCH_CPU_RUNTIME,$(LIB_DEF)),$(HOST_CFLAGS),$(CFLAGS))
.PHONY: lint-stack-run
lint-stack:
	@python3 tools/stamp.py lint-stack --content '*.[ch]' $(STAMP_MAKEFILES) \
	  --output '$(CC) --version' --output 'uname -srm' -- $(MAKE) --no-print-directory lint-stack-run
lint-stack-run:
	@mkdir -p bin/obj; objs=$$(mktemp -d bin/obj/stack.XXXXXX); mkdir -p $$objs/src; \
	rc=0; for f in $(LIB_SRCS) src/drbg.c $(filter-out $(LIB_SRCS),$(MLDSA_SRCS) $(MLDSA_SIGN_SRCS)); do \
	  budget=$(STACK_BUDGET); apart=; \
	  case " $(KEX_HYBRID_SRCS) $(call hash_hw_of,$(KEX_HYBRID_SRCS)) " in \
	    *" $$f "*) budget=$(STACK_BUDGET_KEX_HYBRID) ;; esac; \
	  case " $(STACK_KEX_HYBRID_COPIES) " in *" $$f "*) budget=$(STACK_BUDGET_KEX_HYBRID_AVX2) ;; esac; \
	  case "$$f-$(STACK_KEX_HYBRID_NEON)" in src/mlkem.c-yes) budget=$(STACK_BUDGET_KEX_HYBRID_NEON) ;; esac; \
	  case " $(RSA_SIGN64_SRCS) " in *" $$f "*) budget=$(STACK_BUDGET_RSA_SIGN64) ;; esac; \
	  case "$$f" in src/p256_wide_wipe.c) budget=$(STACK_BUDGET_P256_WIDE_WIPE) ;; esac; \
	  case "$$f" in src/rsa_sign64_wipe.c) budget=$(STACK_BUDGET_RSA_SIGN64_WIPE) ;; esac; \
	  case "$$f" in src/rsa_ifma_sign.c) budget=$(STACK_BUDGET_RSA_IFMA_SIGN) ;; esac; \
	  case "$$f" in src/sha512_compress_blocks.c) budget=$(STACK_BUDGET_SHA512_COMPRESS_BLOCKS) ;; esac; \
	  case "$$f" in src/sha3.c) budget=$(STACK_BUDGET_SHA3) ;; esac; \
	  case "$$f" in src/chacha20.c) budget=$(STACK_BUDGET_CHACHA20) ;; esac; \
	  case "$$f" in src/chacha20_vector.c|src/chacha20_sve2.c|src/chacha20_avx2.c) \
	    budget=$(STACK_BUDGET_CHACHA20_PATH) ;; esac; \
	  case "$$f" in src/chacha20_avx512.c) budget=$(STACK_BUDGET_CHACHA20_AVX512) ;; esac; \
	  case "$$f" in src/poly1305.c) budget=$(STACK_BUDGET_POLY1305) ;; esac; \
	  case "$$f-$(filter -DCH_CPU_RUNTIME,$(LIB_DEF))" in src/aead.c--DCH_CPU_RUNTIME) budget=$(STACK_BUDGET_AEAD) ;; esac; \
	  case "$$f" in src/poly1305_native.c) budget=$(STACK_BUDGET_POLY1305_NATIVE) ;; esac; \
	  case "$$f" in src/poly1305_vector_native.c) budget=$(STACK_BUDGET_POLY1305_VECTOR) ;; esac; \
	  case "$$f" in src/poly1305_avx2_native.c) budget=$(STACK_BUDGET_POLY1305_AVX2) ;; esac; \
	  case "$$f" in src/poly1305_ifma_native.c) budget=$(STACK_BUDGET_POLY1305_IFMA) ;; esac; \
	  case "$$f" in src/aead_avx2.c) budget=$(STACK_BUDGET_AEAD_AVX2) ;; esac; \
	  case "$$f" in src/aead_avx512.c) budget=$(STACK_BUDGET_AEAD_AVX512) ;; esac; \
	  case "$$f" in src/sha256.c) budget=$(STACK_BUDGET_SHA256) ;; esac; \
	  case "$$f" in src/x25519.c) budget=$(STACK_BUDGET_X25519) ;; esac; \
	  case "$$f" in src/x25519_wide.c) budget=$(STACK_BUDGET_X25519_WIDE) ;; esac; \
	  case "$$f" in src/p256_ecdh.c) budget=$(STACK_BUDGET_P256_ECDH) ;; esac; \
	  case "$$f" in src/p256_point.c|src/p256_field.c|src/p256_scalar.c) budget=$(STACK_BUDGET_P256_PATH) ;; esac; \
	  case "$$f" in src/sha512.c) budget=$(STACK_BUDGET_SHA512) ;; esac; \
	  case "$$f" in src/sha512_compress.c) budget=$(STACK_BUDGET_SHA512_COMPRESS) ;; esac; \
	  case "$$f" in src/sha512_avx2.c) budget=$(STACK_BUDGET_SHA512_AVX2); apart="$(call unit_cflags,src/sha512_avx2.c)" ;; esac; \
	  case "$$f" in src/gcm_avx512_kernel.c) budget=$(STACK_BUDGET_GCM_AVX512) ;; esac; \
	  case "$$f" in src/gcm_avx512.c) budget=$(STACK_BUDGET_GCM_AVX512_WIPE) ;; esac; \
	  case "$$f" in src/mldsa.c) budget=$(STACK_BUDGET_MLDSA) ;; esac; \
	  case "$$f-$(STACK_MLDSA_AVX2)" in src/mldsa.c--DCH_CPU_RUNTIME) budget=$(STACK_BUDGET_MLDSA_AVX2) ;; \
	    src/mldsa_sign_steps.c--DCH_CPU_RUNTIME) budget=$(STACK_BUDGET_MLDSA_ROW_AVX2) ;; esac; \
	  case "$$f-$(filter -DCH_CPU_RUNTIME,$(LIB_DEF))" in src/mldsa_signer.c-) budget=$(STACK_BUDGET_MLDSA_SIGN) ;; \
	    src/mldsa_signer.c--DCH_CPU_RUNTIME) budget=$(STACK_BUDGET_MLDSA_SIGN_HOST) ;; esac; \
	  case "$$f" in src/srv_mldsa.c) budget=$(STACK_BUDGET_SRV_MLDSA) ;; esac; \
	  case "$$f-$(filter -DCH_PIN_MLDSA,$(LIB_DEF))" in src/handshake_flight_last.c--DCH_PIN_MLDSA) \
	    budget=$(STACK_BUDGET_HSF_MLDSA) ;; esac; \
	  case "$$f-$(filter -DCH_SIGN_MLDSA,$(LIB_DEF))" in src/pem_files.c--DCH_SIGN_MLDSA) \
	    budget=$(STACK_BUDGET_PEM_FILES_MLDSA) ;; esac; \
	  $(CC) $(STACK_CFLAGS) $(LIB_DEF) $$apart -Wframe-larger-than=$$budget -Isrc -Iinclude/chapulin -Iinclude -I. -c $$f -o $$objs/$$f.o || rc=1; \
	  case "$$f" in src/gcm_avx512_kernel.c) \
	    local_functions=$$(nm $$objs/$$f.o 2>/dev/null | awk '$$2 == "t" && $$3 !~ /^(\.|L|ltmp)/ {print $$3}' | tr '\n' ' '); \
	    if [ -n "$$local_functions" ]; then \
	      echo "lint-stack: src/gcm_avx512_kernel.c defines [$$local_functions] beside its four functions; a kernel must call no function, so that its frame is all the stack it writes"; rc=1; \
	    fi ;; esac; \
	done; rm -rf $$objs; \
	[ $$rc -eq 0 ] && echo "lint-stack: every library frame under $(STACK_BUDGET) B, ML-KEM's under $(if $(STACK_KEX_HYBRID_NEON),$(STACK_BUDGET_KEX_HYBRID_NEON) B in mlkem.c and $(STACK_BUDGET_KEX_HYBRID) B in its other files,$(STACK_BUDGET_KEX_HYBRID) B) and its x86-64 copy's under $(STACK_BUDGET_KEX_HYBRID_AVX2) B, the 64-bit RSA signer's under $(STACK_BUDGET_RSA_SIGN64) B, the wide P-256 stack wipe's under $(STACK_BUDGET_P256_WIDE_WIPE) B, the IFMA signer's under $(STACK_BUDGET_RSA_IFMA_SIGN) B, the SHA-512 block compression's under $(STACK_BUDGET_SHA512_COMPRESS_BLOCKS) B, its AVX2 kernel's under $(STACK_BUDGET_SHA512_AVX2) B, SHA-3's under $(STACK_BUDGET_SHA3) B, ChaCha20's under $(STACK_BUDGET_CHACHA20) B and its paths' under $(STACK_BUDGET_CHACHA20_PATH) B and $(STACK_BUDGET_CHACHA20_AVX512) B, Poly1305's under $(STACK_BUDGET_POLY1305) B$(if $(filter -DCH_CPU_RUNTIME,$(LIB_DEF)), and $(STACK_BUDGET_POLY1305_NATIVE) B and its paths' under $(STACK_BUDGET_POLY1305_VECTOR) B$(COMMA) $(STACK_BUDGET_POLY1305_AVX2) B and $(STACK_BUDGET_POLY1305_IFMA) B$(COMMA) the AEAD's under $(STACK_BUDGET_AEAD) B and its one passes' under $(STACK_BUDGET_AEAD_AVX2) B and $(STACK_BUDGET_AEAD_AVX512) B), X25519's under $(STACK_BUDGET_X25519) B$(if $(filter -DCH_CPU_RUNTIME,$(LIB_DEF)), and the wide field's under $(STACK_BUDGET_X25519_WIDE) B), P-256's key exchange under $(STACK_BUDGET_P256_ECDH) B and its point arithmetic's under $(STACK_BUDGET_P256_PATH) B, the 512-bit AES-GCM kernel's under $(STACK_BUDGET_GCM_AVX512) B, its stack wipe's under $(STACK_BUDGET_GCM_AVX512_WIPE) B, ML-DSA-87's verifier's under $(STACK_BUDGET_MLDSA) B and its signer's under $(if $(filter -DCH_CPU_RUNTIME,$(LIB_DEF)),$(STACK_BUDGET_MLDSA_SIGN_HOST),$(STACK_BUDGET_MLDSA_SIGN)) B$(if $(STACK_MLDSA_AVX2),; on the sampler of several entries its verifier's under $(STACK_BUDGET_MLDSA_AVX2) B and its signer's row under $(STACK_BUDGET_MLDSA_ROW_AVX2) B)$(if $(filter -DCH_SIGN_MLDSA,$(LIB_DEF)),; $(if $(filter -DCH_PIN_MLDSA,$(LIB_DEF)),the ML-DSA-87 client's last flight under $(STACK_BUDGET_HSF_MLDSA) B,the profile server's CertificateVerify under $(STACK_BUDGET_SRV_MLDSA) B) and its key file call under $(STACK_BUDGET_PEM_FILES_MLDSA) B)"; exit $$rc

# Every document must be named in the README; an orphaned doc is a doc
# nobody finds. The second and third loops keep the invariants
# doc-to-rules mapping honest in both directions: every INV id the
# rules cite has an entry, and every rule id the doc claims exists.
# Pure shell, so it never skips.
DOCS_MD := $(wildcard docs/*.md) SECURITY.md CONTRIBUTING.md
lint-docs:
	@rc=0; for d in $(DOCS_MD); do \
	  grep -q "$$d" README.md || { echo "lint-docs: README does not name $$d"; rc=1; }; \
	done; \
	for id in $$(grep -o 'INV-[0-9]*' .semgrep/invariants.yml | sort -u); do \
	  grep -q "^### $$id " docs/invariants.md \
	    || { echo "lint-docs: invariants.yml cites $$id, which has no entry in docs/invariants.md"; rc=1; }; \
	done; \
	for rule in $$(grep -o '`inv-[a-z0-9-]*`' docs/invariants.md | tr -d '`' | sort -u); do \
	  grep -q "id: $$rule" .semgrep/invariants.yml \
	    || { echo "lint-docs: docs/invariants.md claims rule $$rule, which invariants.yml does not define"; rc=1; }; \
	done; exit $$rc

SEMGREP ?= $(shell command -v semgrep)
# Semgrep reads the rules, their tests and the files it scans, so the run
# is skipped when every .c and .h file, .semgrep/, the JSON reader, the
# Makefile, Semgrep's version and the make variables are what they were
# when it last passed (tools/stamp.py).
# SEMGREP_ENABLE_VERSION_CHECK=0 keeps --version from asking semgrep.dev
# for a newer release, which would put a network answer in the key.
lint-invariants:
ifeq ($(SEMGREP),)
	$(call REQUIRE,semgrep,pip install --require-hashes -r .semgrep/requirements.txt)
else
	@python3 tools/stamp.py lint-invariants --content '*.[ch]' --content .semgrep \
	  --file tools/semgrep-parse.py $(STAMP_MAKEFILES) \
	  --output 'SEMGREP_ENABLE_VERSION_CHECK=0 $(SEMGREP) --version' \
	  -- $(MAKE) --no-print-directory lint-invariants-run
endif
.PHONY: lint-invariants-run
lint-invariants-run:
	# Local rules only and --metrics=off, never --config auto or a
	# registry config: those fetch rules from and upload scan context
	# to semgrep.dev. The version pin lives in .semgrep/requirements.txt
	# with hashes because semgrep carries a large dependency tree and is
	# the only pip package in the security path.
	# Tracked files only: CI builds tools from source inside the
	# workspace, and a dot target would audit their sources too. The
	# violation file is excluded here because semgrep scans explicit
	# targets regardless of --exclude.
	# The rule tests run beside the scan: each semgrep start costs about
	# three seconds, and neither run reads what the other writes.
	# Semgrep reports a file it could not parse as a warning and exits 0,
	# and no rule checks that file. tools/semgrep-parse.py reads the
	# scan's JSON and fails on that, and on a partial parse of any file
	# its PARTIAL list does not name. A rule that runs past --timeout
	# skips the file the same way: inv-23 took over the default five
	# seconds on test/mlkem_vectors.h at a load average of 70. So the
	# scan sets no time limit, and its result does not depend on load.
	# The rule tests set none either. Under docker-check at load averages
	# of 160 to 217 they failed twice on an unchanged tree: 16 of the 17
	# rules that .semgrep/invariants.c names reported a ruleid
	# annotation with no YAML rule.
	@mkdir -p bin; rm -f bin/semgrep-scan.json; \
	$(SEMGREP) --metrics=off --test --timeout 0 \
	  --config .semgrep/invariants.yml .semgrep/invariants.c > bin/semgrep-test.log 2>&1 & \
	test_pid=$$!; \
	$(SEMGREP) scan --metrics=off --quiet --error --timeout 0 --json-output=bin/semgrep-scan.json \
	  --config .semgrep/invariants.yml $$(git ls-files '*.c' '*.h' ':!.semgrep'); \
	scan_rc=$$?; \
	wait $$test_pid || { cat bin/semgrep-test.log; echo "lint-invariants: a rule missed its tripwire or matched a clean line"; exit 1; }; \
	python3 tools/semgrep-parse.py bin/semgrep-scan.json || exit 1; \
	[ $$scan_rc -eq 0 ] || exit $$scan_rc; \
	echo "lint-invariants: rules clean, tripwires trip, no parse failure outside the PARTIAL list"

# Assert the resolved checkers are the pinned ones before any of them runs.
# CI has asserted this since the pins existed; a development machine had no
# equivalent, so an upgraded Homebrew LLVM reported eight new diagnostics in
# x509_der.c and read as the code being broken rather than the checker having
# moved. A version this does
# not recognise is a stop, not a warning: CLAUDE.md forbids adapting code or
# suppressions to an older checker, and the same rule makes a silent newer
# one just as wrong. lint-tidy, lint-cppcheck, lint-wide-multiply and
# lint-runtime-symbols also check their own checkers (REQUIRE_PINNED),
# because a catch script runs them without this.
.PHONY: lint-toolchain
lint-toolchain:
	@rc=0; \
	 for spec in "clang-tidy:$(CLANG_TIDY):version $(LLVM_MAJOR)\\." \
	             "clang-format:$(CLANG_FORMAT):version $(LLVM_MAJOR)\\." \
	             "clang:$(CLANG_RV):version $(LLVM_MAJOR)\\." \
	             "llvm-nm:$(LLVM_NM):$(LLVM_MAJOR)\\."; do \
	   name=$${spec%%:*}; rest=$${spec#*:}; bin=$${rest%%:*}; want=$${rest#*:}; \
	   if [ -z "$$bin" ]; then \
	     echo "lint-toolchain: $$name is missing; the pin is LLVM $(LLVM_MAJOR) (tools/toolchain.env)"; rc=1; \
	   elif ! "$$bin" --version 2>/dev/null | grep -qE "$$want"; then \
	     echo "lint-toolchain: $$bin is $$("$$bin" --version 2>/dev/null | head -1)"; \
	     echo "lint-toolchain: the pin is LLVM $(LLVM_MAJOR) (tools/toolchain.env). Install it, or bump the pin"; \
	     echo "lint-toolchain: and take the new diagnostics as work -- never adapt the code to an older checker."; rc=1; \
	   fi; \
	 done; \
	 if [ -z "$(ZIG)" ]; then \
	   echo "lint-toolchain: zig is missing; the pin is Zig $(ZIG_VERSION) (tools/toolchain.env)"; rc=1; \
	 elif [ "$$($(ZIG) version 2>/dev/null)" != "$(ZIG_VERSION)" ]; then \
	   echo "lint-toolchain: $(ZIG) is Zig $$($(ZIG) version 2>/dev/null), and the pin is $(ZIG_VERSION) (tools/toolchain.env)"; rc=1; \
	 fi; \
	 [ $$rc -eq 0 ] && echo "lint-toolchain: every checker is the pinned LLVM $(LLVM_MAJOR), and zig is the pinned $(ZIG_VERSION)"; exit $$rc

# tools/toolchain.env is the only place a tool version is written, and every
# job that reads one loads it. tools/toolchain-pins.py carries the reasoning
# for both halves.
.PHONY: lint-pins
lint-pins:
	@python3 tools/toolchain-pins.py

# No workflow job that holds a write token runs a package installer, and
# dependabot-automerge.yml's allowlist equals .github/dependabot.yml.
# tools/workflow-tokens.py carries the reasoning and runs its own cases
# first.
.PHONY: lint-workflow-tokens
lint-workflow-tokens:
	@python3 tools/workflow-tokens.py

# lint-tidy, lint-cppcheck, lint-wide-multiply and lint-runtime-symbols
# fail on a checker at another version (REQUIRE_PINNED): each gets a
# stand-in that reports an older one and a newer one, and must fail and name
# the pin (test/pinned-checkers.sh). The stand-ins need no LLVM and no
# cppcheck, and the recipe starts with + so the lints the script runs share
# this make's job slots.
.PHONY: lint-pinned-checkers
lint-pinned-checkers:
	+@./test/pinned-checkers.sh

# ct.h's size_t floor: refused at a 16-bit target, compiled at a 32-bit one
# (test/size-floor.sh). CLANG_RV is the clang the codegen lints already use,
# which can target both.
.PHONY: lint-size-floor
lint-size-floor:
	@./test/size-floor.sh "$(CLANG_RV)"

# .clang-tidy disables bugprone-signed-bitwise because the signed arithmetic
# here is deliberate and CBMC proves the class the check approximates. That
# argument holds only while every shipped source is proven with the
# signed-overflow class on. tools/proof-cover.py carries the reasoning.
.PHONY: lint-proof-cover
lint-proof-cover:
	@python3 tools/proof-cover.py

# docs/decisions.md 269: every function of tools/residue-cover.py's
# headers has a row of the differential residue check, or a line of
# test/residue_exempt.txt that says why it has none.
.PHONY: lint-residue-cover
lint-residue-cover:
	@python3 tools/residue-cover.py

# INV-75: proof/run.sh reports each harness's own verdict, though bash 5.2
# forgets a job's status once a new child takes the job's process id, and
# wait and kill -0 then answer for that child. test/prove-status-check.sh
# runs run.sh's own code over a stand-in cbmc with both answers wrong, in
# about 6 s, and says what it does not check.
.PHONY: lint-prove-status
lint-prove-status:
	@python3 tools/stamp.py lint-prove-status --content proof/run.sh \
	  --content test/prove-status-check.sh --output 'bash --version' -- test/prove-status-check.sh

# INV-25: a reader that opens a slice must compare what is left in it
# against a length, or a trailing byte inside the container passes
# unread. tools/exact-fill.py
# carries the reasoning and states what the check cannot see.
.PHONY: lint-exact-fill
lint-exact-fill:
	@python3 tools/exact-fill.py

# INV-27: the QUIC mode's partition, read from the preprocessor rather
# than from a list kept by hand. A file in src/ belongs to TRANSPORT=quic-nonblocking
# when it writes no declaration without -DCH_TRANSPORT_QUIC_NONBLOCKING and gains
# something with it. The rule is that every such file is named quic*,
# and that no other file in src/ is one, so `git ls-files 'quic*'` names
# every file the mode owns and a reader sees how much it covers without
# reading the build. tools/quic-partition.py carries the reasoning, the
# flags each run passes and what the check cannot see.
#
# The two lists below are the mode's text outside the prefix, and the
# lint reads them from here.
#
# handshake_flight.[ch] is the one file the QUIC mode adds that every
# transport compiles: the tcp-blocking driver in handshake.c, the
# tcp-nonblocking driver in tcp_nonblocking_step.c and the QUIC driver in
# quic_step.c call the same flight handlers, so no protocol rule
# exists twice (docs/quic.md, "The design: one whole message per step").
# It carries no quic prefix on purpose, and QUIC_SHARED names it here so
# a reader sees the exemption rather than reading the missing prefix as
# a mistake. The exemption checks its file rather than skipping it: a
# QUIC_SHARED file that becomes QUIC-only fails this lint too, under the
# message that belongs to it, which says a file both transports compile
# has stopped compiling in a TCP build.
QUIC_SHARED := src/handshake_flight.c src/handshake_flight_last.c src/handshake_flight.h
# The shared files that carry a #ifdef CH_TRANSPORT_QUIC_NONBLOCKING arm: the
# configuration, the session struct, the handshake layers the mode
# reuses, the build record, which holds sizeof(ch_quic) in a QUIC build
# and 0 in the others, the CA provisioning call, whose symbol name
# x509_ca.h gives the QUIC transport's suffix in a QUIC build
# (docs/decisions.md 61), and the AES key entries, whose QUIC arms
# build the Initial and Retry keys and run header protection, which a
# TLS record does not have. Each holds text only a QUIC build compiles,
# so each is a place to look that the prefix does not name, and a file
# that gains such an arm without joining this list fails the lint. A file
# that stops carrying one fails it too, so the list never sends a reader
# to a file that holds nothing. pem_files.h is in the list for the reason
# x509_ca.h is. In a QUIC build it gives the symbol names of the three
# PEM calls the QUIC transport's suffix (docs/decisions.md 131).
# session_report.c reads a QUIC session's ALPN field, session_storage.h
# declares ch_quic, and tls_calls.h declares nothing in a QUIC build
# (docs/decisions.md 185). handshake_client_auth.c's sink rule reads
# on_crypto_out in a QUIC build and on_record_out in a tcp-nonblocking one
# (docs/decisions.md 257).
QUIC_CONDITIONAL := include/chapulin/cfg.h src/session.h src/session_calls.h src/handshake_record.h src/handshake_post.h \
                    src/handshake_auth.h src/handshake_parser.h src/handshake_message.c src/handshake_client_auth.c \
                    src/handshake_parser_ee.c src/handshake_record.c src/handshake_auth.c \
                    src/handshake_post.c include/chapulin/build.h src/build.c include/chapulin/x509_ca.h src/x509_ca.c \
                    include/chapulin/pem_files.h src/aes.h src/aes.c include/chapulin/ticket.h include/chapulin/alert.h include/chapulin/result.h include/chapulin/session_report.h \
                    src/session_report.c include/chapulin/session_storage.h src/tls_calls.h
# A QUIC host object holds two AES ciphers, the instructions and the table
# (CH_AES_TWO_CIPHERS, aes.h), so where this compiler passes the host test
# QUIC_EXTRA_DEFINES judges these three under the host object's suite
# defines, and the transport define adds aes_block.h's two aes_soft_
# entries, aes_schedule.h's record of the cipher, gcm_ghash.h's choice of
# GHASH by that record and gcm.c's choice of counter mode by it. Under any
# other compiler the four are judged under the AES=extern suite build,
# which holds one cipher and no such arm.
QUIC_CONDITIONAL += $(if $(HOST_TARGET),src/aes_block.h src/aes_schedule.h src/gcm.c src/gcm_ghash.h)
#
# The lint preprocesses every library source and header with $(CC) and reads
# the Makefile and git's file list, so its stamp covers every file git
# does not ignore and the compiler's version (tools/stamp.py).
.PHONY: lint-quic-partition
lint-quic-partition:
	+@python3 tools/stamp.py lint-quic-partition --content . --output '$(CC) --version' \
	  -- env CC='$(CC)' python3 tools/quic-partition.py

# quic.h and docs/quic.md's interface table must name the same ch_quic_
# entries. A name in one and not the other means the header and its
# design record disagree about the public surface, which is a defect in
# whichever moved last. `make quic-footprint` prints the same comparison
# inside its report; this target is the one that fails, so the report
# reaches no verdict of its own.
.PHONY: lint-quic-surface
lint-quic-surface:
	+@python3 tools/quic-footprint.py --check-surface

# The two analyzers write nothing and read nothing the other writes, so
# they run at once, each LINT_JOBS processes wide. Their lines can
# interleave; each finding still names its file. Each skips what passed
# before on the same inputs, so on an unchanged tree neither analyses a
# file.
.PHONY: lint-analyzers
lint-analyzers:
	@$(MAKE) --no-print-directory -j2 lint-tidy lint-cppcheck

# The checks the M3 smoke pass turns off, named once because the list's
# commas would split a $(call) argument. lint-tidy says why each is off.
QEMU_TIDY_CHECKS := -bugprone-reserved-identifier,-cert-dcl37-c,-cert-dcl51-cpp,-misc-use-internal-linkage,-portability-no-assembler
lint-tidy:
ifeq ($(CLANG_TIDY),)
	$(call REQUIRE,clang-tidy,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else
	$(call REQUIRE_PINNED,lint-tidy,$(CLANG_TIDY),version $(LLVM_MAJOR)\.,LLVM $(LLVM_MAJOR))
	@mkdir -p bin && : > $(TIDY_PASSES)
	# webpki.c, the three webpki test mains and the webpki example read
	# ch_cfg fields that exist only under -DCH_TRUST_WEBPKI, so this
	# pass, which defines no trust mode, leaves them to the next one.
	# handshake_groups.c guards its whole body on CH_KEX_TWO_GROUPS,
	# which only that define sets, so it goes there too.
	# The QUIC sources and their test main are left out for the same
	# reason: every declaration they hold sits behind
	# -DCH_TRANSPORT_QUIC_NONBLOCKING, which this pass does not define, so it would
	# read eight empty translation units. The two passes below read them.
	# x509_ca.c, drbg.c and the two mains that call ch_drbg_seed get
	# passes of their own too: x509_ca.h declares ch_pubkey_from_pem only
	# under -DCH_TRUST_CA, and drbg.h declares ch_drbg_seed only under
	# -DCH_RAND_DRBG. test/stack_residue.c stays out of every pass: it
	# declares its one call beside the definition, where its callers
	# declare it too, and misc-use-internal-linkage asks a file read alone
	# to make that call static, which its callers' link would refuse.
	# test/avx512_wipe_test.c, and test/chacha20_equiv_avx512.c and
	# test/poly1305_equiv_ifma.c, which compile avx512_wipe.c's text, stay
	# out of every pass, as softmul.c stays out of LINT_C: the wipe of the
	# AVX-512 registers is a block of assembly because C names no register,
	# so portability-no-assembler's finding in that text, and the test's in
	# the block that fills the registers and reads them back, are the
	# design. Leaving the files out keeps the check on every other file.
	# clang-format and cppcheck still read them. avx512_wipe.c itself has a
	# pass of its own below with that check off. test/webpki_ticket_count.c
	# compiles webpki_ticket.c's text with two calls under other names. It
	# stays out of every pass, for the reason test/aes_equiv_soft.c does
	# below.
	@$(call TIDY_EACH,$(filter-out src/webpki.c src/webpki_ticket.c src/webpki_pin.c \
	  src/webpki_cfg.c src/peer_chain.c src/handshake_groups.c src/x509_ca.c src/drbg.c test/drbg_test.c test/entropy_recipe.c \
	  test/webpki_resume_test.c test/webpki_session_test.c test/cnsa2_test.c test/cnsa2_quic_test.c \
	  test/x509_mldsa_test.c test/diff_x509_mldsa_test.c test/webpki_chain_test.c test/webpki_auth_test.c \
	  test/x509_client_test.c test/x509_client_mldsa_test.c test/mldsa_signer_test.c test/diff_mldsa_test.c \
	  test/p256_adx_model_test.c test/p256_adx_equiv_test.c test/p256_adx_verify_model_test.c \
	  test/p256_adx_verify_equiv_test.c test/p256_arm64_model_test.c test/p256_arm64_equiv_test.c \
	  test/p256_arm64_verify_model_test.c test/p256_arm64_verify_equiv_test.c \
	  test/webpki_encrypted_exts_test.c test/handshake_client_auth_test.c examples/webpki_client.c $(QUIC_SRCS) \
	  $(AES_IMPL_SRCS) test/quic_driver_test.c test/quic_vectors.c \
	  test/diff_quic_test.c test/aes_equiv_test.c test/aes_equiv_soft.c \
	  test/aes_equiv_hw.c test/aes_equiv_arm64.c test/aes_equiv_arm64_eor3.c test/aes_extern_hook.c test/ghash_equiv_test.c test/ghash_equiv_soft.c \
	  test/aes_runtime_test.c test/aes_runtime_soft.c test/aes_runtime_hw.c test/aes_runtime_arm64_eor3.c \
	  $(SRV_SRCS) test/srv_auth_test.c test/srv_test.c test/srv_flight_test.c \
	  test/tls_server.c src/srv_quic.c src/quic_token.c src/srv_tcp_nonblocking.c test/srv_tcp_nonblocking_test.c \
	  test/tcp_nonblocking_loop_test.c test/tcp_blocking_loop_test.c test/webpki_loop_test.c \
	  test/tcp_blocking_key_limit_test.c test/quic_loop_test.c test/ticket_epoch_test.c \
	  test/exporter_test.c src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/tcp_nonblocking_step.c src/x25519_wide.c \
	  test/x25519_equiv_test.c src/x25519_adx.c test/x25519_adx_model.c test/x25519_adx_model_test.c \
	  test/x25519_adx_equiv_test.c $(P256_WIDE_SRCS) test/p256_equiv_test.c test/hkdf384_test.c \
	  src/rsa_mont64_adx.c test/rsa_mont64_adx_model.c test/rsa_mont64_adx_test.c \
	  $(P384_WIDE_SRCS) test/p384_equiv_test.c test/p384_equiv_field.c test/p384_equiv_sign.c \
	  test/p384_portable.c \
	  test/diff_x25519_test.c test/diff_p256_wide_test.c test/p521_test.c test/diff_p521_test.c \
	  src/chacha20_vector.c src/chacha20_sve2.c test/chacha20_equiv_vector.c \
	  test/chacha20_equiv_test.c src/aead_avx2.c test/aead_avx2_equiv_test.c \
	  src/aead_avx512.c test/aead_avx512_equiv_test.c test/aead_avx512_model.c \
	  test/aead_avx512_model_halves.c \
	  src/avx512_wipe.c test/avx512_wipe_test.c test/chacha20_equiv_avx512.c src/poly1305_vector.c \
	  test/poly1305_equiv_vector.c test/stack_residue.c \
	  src/poly1305_avx2.c test/poly1305_equiv_avx2.c src/poly1305_ifma.c test/poly1305_equiv_ifma.c \
	  test/poly1305_equiv_test.c test/poly1305_ifma_model.c test/diff_poly1305_ifma_test.c test/diff_poly1305_vector_test.c \
	  test/diff_poly1305_wide_test.c \
	  src/mlkem_vector.c test/mlkem_vector_equiv_test.c \
	  src/mldsa_vector.c test/mldsa_vector_equiv_test.c test/mldsa_runtime_test.c test/mldsa_vector_count.c \
	  src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c test/mlkem_avx2_equiv_test.c \
	  src/mldsa_avx2.c test/mldsa_avx2_equiv_test.c test/mldsa_avx2_count.c \
	  src/keccak_neon.c src/mlkem_neon.c src/mldsa_neon.c test/keccak_neon_equiv_test.c test/keccak_neon_count.c \
	  test/x86_kernels_test.c test/x86_kernels_count.c test/rsa_ifma_count.c test/aead_avx512_count.c \
	  test/gcm_avx512_equiv_test.c test/webpki_ticket_count.c test/ct_taint_test.c test/ct_taint_keys.c \
	  test/ct_taint_p521.c \
	  examples/cpu_probe.c $(RSA_HOST_LINT_C) $(WIDEMUL_HOST_LINT_C) $(HASH_HOST_LINT_C) \
	  $(RESIDUE_DIFF_SRCS),$(LINT_C)), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The wide X25519 field. x25519_wide.c guards its body on
	# -DCH_CPU_RUNTIME and compiles x25519.c's clamp and all-zero check
	# inside it, so the pass above reads the 16-word field and this one
	# reads the other, with the equivalence test, which calls both, and the
	# differential main, which refuses any other build.
	@$(call TIDY_EACH,src/x25519_wide.c test/x25519_equiv_test.c test/diff_x25519_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# examples/cpu_probe.c builds under -DCH_CPU_RUNTIME alone, and on arm64
	# it sets and reads PSTATE.DIT with two instructions C cannot name, so
	# this pass defines it and turns portability-no-assembler off for that
	# file alone (docs/decisions.md 240).
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler examples/cpu_probe.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_CPU_RUNTIME -Iinclude)
	# The OpenSSL API (docs/decisions.md 256), under the flags its own
	# build compiles it with. Its sources read the header make writes
	# beside the object they sit on, so the pass asks make for that header
	# first, and runs where a host object builds. Two checks are off, each
	# for the files it cannot hold. bugprone-macro-parentheses is off for
	# every file that includes the layer's API headers: a macro of that API
	# is OpenSSL's text, token for token, which test/openssl-api.sh holds
	# against OpenSSL's own headers, and OpenSSL writes a macro's argument
	# bare, as in SSL_set_tlsext_host_name's (void *)name.
	# portability-no-assembler is off for cpu_statement.c alone, which sets
	# and reads PSTATE.DIT on arm64 as examples/cpu_probe.c does.
ifneq ($(HOST_TARGET),)
	@header_dir=$$($(MAKE) -s --no-print-directory openssl-api-header $(OPENSSL_API_AXES)) && \
	  flags="-std=c11 -D_DEFAULT_SOURCE -DCH_OPENSSL_API=3 -I$$header_dir -Iinclude -Iopenssl/include -Iopenssl" && \
	  printf '%s\n' "--tidy-arg --checks=-bugprone-macro-parentheses $(filter-out openssl/cpu_statement.c,$(OPENSSL_API_SRCS)) $(OPENSSL_API_TEST_C) $(OPENSSL_API_PROGRAM_C) $(OPENSSL_API_CONSTANT_C) -- $$flags -Itest" \
	    "--tidy-arg --checks=-portability-no-assembler openssl/cpu_statement.c -- $$flags" >> $(TIDY_PASSES)
endif
	# x25519_adx.c over its model, the build bin/x25519_adx_model_test runs
	# on every host, so this pass reads test/x25519_adx_model.h and the
	# field's C, with the two test mains: on another architecture than
	# x86-64 the equivalence test's main is its SKIP alone. The x86-64 pass
	# after it reads the assembly, for an x86-64 target whatever the host,
	# with portability-no-assembler off for that file alone: its five
	# operations are inline assembly, because C names neither MULX's
	# implicit operand nor the two carry flags ADCX and ADOX keep apart
	# (docs/decisions.md 165). test/x25519_adx_model.c stays out of every
	# pass, for test/rsa_ifma_model.c's reason.
	@$(call TIDY_EACH,src/x25519_adx.c test/x25519_adx_model_test.c test/x25519_adx_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_X25519_ADX_MODEL \
	  -DCH_X25519_ADX_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler src/x25519_adx.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# rsa_mont64_adx.c the same two ways: over its model with its test main,
	# and the assembly for an x86-64 target, with portability-no-assembler
	# off for that file alone, for x25519_adx.c's reason (docs/decisions.md
	# 183). test/rsa_mont64_adx_model.c stays out of every pass, for
	# test/rsa_ifma_model.c's reason.
	@$(call TIDY_EACH,src/rsa_mont64_adx.c test/rsa_mont64_adx_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_RSA_MONT64_ADX_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler src/rsa_mont64_adx.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The wide P-256 files, whose bodies sit behind -DCH_CPU_RUNTIME too,
	# with the equivalence test, which calls them and the files under
	# their own names, and the differential main, which refuses any other
	# build. p256.c compiles its other arm under the define, the one that
	# calls p256_wide_verify.c, so the pass above reads the 32-bit arm and
	# this one reads the host arm, with the verifiers' equivalence test.
	# test/p256_verify_portable.c stays out of every pass, for the reason
	# test/aes_equiv_soft.c does below.
	# P256_ADX_INLINE_SRCS is out of this pass: on an x86-64 host each
	# body holds the assembly, which the two passes after this one read.
	# P256_ARM64_INLINE_SRCS is out of it for the same reason on an arm64
	# host, and the two passes after those read it.
	@$(call TIDY_EACH,$(filter-out $(P256_ADX_INLINE_SRCS) $(P256_ARM64_INLINE_SRCS),$(P256_WIDE_SRCS)) src/p256.c test/p256_equiv_test.c \
	  test/diff_p256_wide_test.c test/p256_verify_equiv_test.c test/p521_test.c test/diff_p521_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The x86-64 P-256 field's copy over its model, the build
	# bin/p256_adx_model_test runs on every host, so this pass reads
	# test/p256_adx_model.h and the copy, with the four test mains: on
	# another architecture than x86-64 each equivalence test's main is its
	# SKIP alone. The x86-64 pass after it reads the assembly, for an
	# x86-64 target whatever the host, with portability-no-assembler off for
	# the files that include the assembly alone, for x25519_adx.c's reason
	# (docs/decisions.md 171 and 175).
	@$(call TIDY_EACH,$(P256_ADX_SRCS) src/p256.c test/p256_adx_model_test.c test/p256_adx_equiv_test.c \
	  test/p256_adx_verify_model_test.c test/p256_adx_verify_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_P256_ADX_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler $(P256_ADX_INLINE_SRCS), \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The arm64 P-256 field's copy over its model, the build
	# bin/p256_arm64_model_test runs on every host, and then the assembly
	# for an arm64 target whatever the host, as the two passes above read
	# the x86-64 copy (docs/decisions.md 215).
	@$(call TIDY_EACH,$(P256_ARM64_SRCS) src/p256.c test/p256_arm64_model_test.c test/p256_arm64_equiv_test.c \
	  test/p256_arm64_verify_model_test.c test/p256_arm64_verify_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_P256_ARM64_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler $(P256_ARM64_INLINE_SRCS), \
	  -std=c11 --target=aarch64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# P-384's 64-bit field, points and verifier (docs/decisions.md
	# 97), whose bodies sit behind -DCH_CPU_RUNTIME, with p384.c, which
	# compiles the arm that calls them under the define, and the three
	# units of the equivalence test that are its own. test/p384_portable.c stays out of every
	# pass, for the reason test/aes_equiv_soft.c does below.
	@$(call TIDY_EACH,$(P384_WIDE_SRCS) src/p384.c test/p384_equiv_test.c test/p384_equiv_field.c \
	  test/p384_equiv_sign.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# RSA's arithmetic on 64-bit words and the signer built on it
	# (docs/decisions.md 95). rsa_mont64.c and rsa_sign64.c guard their
	# bodies on -DCH_CPU_RUNTIME and rsa_mont.c compiles its other arm
	# under it, so the pass above reads the 32-bit arm and this one reads
	# the 64-bit one, with the two equivalence tests, which call both.
	# rsa.c and rsa_pkcs1.c define the verifiers' entries that take a
	# session's ch_cfg.cpu under the define, so this pass reads those.
	# rsa_sign64.c ends by compiling rsa_sign.c's encoder, so this pass
	# reads that under the define too. test/rsa_equiv_portable.c stays out
	# of every pass,
	# for the reason test/aes_equiv_soft.c does below. ct.h defines the
	# 64x64->128 multiply with unsigned __int128, so the pass runs only
	# where HOST_TARGET found a host compiler.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/rsa_mont64.c src/rsa_mont.c src/rsa.c src/rsa_pkcs1.c src/rsa_sign64.c test/rsa_equiv_test.c \
	  test/rsa_sign_equiv_test.c test/rsa_sign_equiv_pieces.c test/diff_rsa_sign_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The IFMA signer's residue test, under the same defines, with
	# portability-no-assembler off for this file alone: on x86-64 it reads
	# zmm0 to zmm31 back with a block of assembly, because C names no
	# register (docs/decisions.md 120). Every other check reads it.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler \
	  test/rsa_ifma_sign_residue_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# rsa_mont64_blocks.c's blocks, rsa_mont64.c's calls into them and
	# rsa_mont_division.h's division step on them (docs/decisions.md 208),
	# which only a clang build for arm64 compiles unless a build names them
	# (docs/decisions.md 118). This pass names them with
	# -DRSA_MONT64_BLOCKS=1, as bin/rsa_blocks_equiv_test does, so every
	# host reads them, CI's x86-64 runner among them.
	# test/rsa_mont64_loops.c stays out of every pass, for the reason
	# test/rsa_equiv_portable.c does.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/rsa_mont64.c src/rsa_mont64_blocks.c src/rsa_mont.c test/rsa_blocks_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DRSA_MONT64_BLOCKS=1 \
	  -DRSA_MONT64_ADDCARRY=0 -Isrc -Iinclude/chapulin -Iinclude -I.)
	# rsa_mont64_addcarry.c's rows and rsa_mont64.c's calls into them,
	# which only a gcc build for x86-64 compiles unless a build names them
	# (docs/decisions.md 122). This pass names them with
	# -DRSA_MONT64_ADDCARRY=1, as bin/rsa_addcarry_equiv_test does, on the
	# host's form of the add with carry: the 128-bit sum on an arm64
	# machine and _addcarry_u64 on CI's x86-64 runner. The pass after it
	# reads the intrinsic for an x86-64 target whatever the host.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/rsa_mont64.c src/rsa_mont64_addcarry.c test/rsa_blocks_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DRSA_MONT64_ADDCARRY=1 \
	  -DRSA_MONT64_BLOCKS=0 -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/rsa_mont64_addcarry.c src/rsa_mont64.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DRSA_MONT64_ADDCARRY=1 -Isrc -Iinclude/chapulin -Iinclude -I.)
	# rsa_ifma.c over the lane model, the build bin/rsa_ifma_model_test
	# runs on every host, so this pass reads test/rsa_ifma_model_lanes.h
	# and, at the 512-byte bound, the kernel's copies for nine and ten
	# registers, with the two test mains and the differential main. So
	# does rsa_ifma_sign.c, with rsa_sign64.c, whose calls into it compile
	# under the model on any host, and the signer's test main. The x86-64
	# pass below reads the instructions. test/rsa_ifma_model.c,
	# test/rsa_ifma_instructions.c and test/rsa_ifma_sign_entries.c stay
	# out of every pass, for the reason test/aes_equiv_soft.c does below.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/rsa_ifma.c test/rsa_ifma_model_test.c test/rsa_ifma_equiv_test.c \
	  test/diff_rsa_ifma_test.c src/rsa_ifma_sign.c src/rsa_sign64.c test/rsa_ifma_sign_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_RSA_IFMA_MODEL $(RSA_WIDE_DEF) \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# poly1305_ifma.c over the lane model, the build bin/poly1305_equiv_test
	# and bin/diff_poly1305_ifma run on every host, so this pass reads
	# test/poly1305_ifma_model_lanes.h; the pass of the native copies below
	# reads the instructions. The two mains follow under their binaries'
	# flags. test/poly1305_ifma_model.c stays out of every pass, for the
	# reason test/aes_equiv_soft.c does below.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/poly1305_ifma.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_POLY1305_IFMA_MODEL -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/diff_poly1305_ifma_test.c test/diff_poly1305_vector_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The 64-bit-limb Poly1305 arm of the differential, whose step sits
	# under CH_CPU_RUNTIME (docs/decisions.md 206).
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/diff_poly1305_wide_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The ChaCha20 and Poly1305 equivalence tests, each in a pass of its
	# own with portability-no-assembler off for that file alone: on x86-64
	# each reads ymm0 to ymm15 back after its AVX2 kernel through
	# test/avx2_registers.h's block of assembly, for the reason the SHA-2
	# test's pass below gives (docs/decisions.md 129). Every other check
	# reads them. A host for arm64 compiles none of that block, so the
	# x86-64 hosts alone read it.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler \
	  test/poly1305_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler \
	  test/chacha20_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler \
	  test/aead_avx2_equiv_test.c test/aead_avx512_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# aead_avx512.c and chacha20_avx512.c over the lane models, the build
	# bin/aead_avx512_equiv_test runs on every host, so this pass reads
	# test/chacha20_avx512_model_lanes.h and test/poly1305_ifma_model_lanes.h;
	# the pass of the native copies below reads the instructions. This pass
	# reads gcc's layout of a pass's groups, and the pass below clang's, the
	# layout clang-tidy's compiler takes (docs/decisions.md 238).
	# test/aead_avx512_model.c and test/aead_avx512_model_halves.c stay out
	# of every pass, for the reason test/aes_equiv_soft.c does below
	# (docs/decisions.md 226).
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/aead_avx512.c src/chacha20_avx512.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME $(AEAD_AVX512_MODEL_DEFS) \
	  -DAEAD_AVX512_CHUNKS_AFTER_HALF_ROUNDS=0 -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# rsa_avx2.c over its lane model, as bin/rsa_avx2_model_test runs it on
	# every host, with rsa_mont.c's dispatch to it and the two test mains
	# (docs/decisions.md 122). test/rsa_avx2_model.c and
	# test/rsa_avx2_instructions.c stay out of every pass, for the reason
	# test/aes_equiv_soft.c does below.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/rsa_avx2.c src/rsa_mont.c test/rsa_avx2_model_test.c test/rsa_avx2_equiv_test.c \
	  test/diff_rsa_avx2_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_RSA_AVX2_MODEL $(RSA_WIDE_DEF) \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The AVX2 kernel on the instructions at the 512-byte bound, where its
	# copies for digits of 27 bits exist alone. The x86-64 pass of the IFMA
	# kernel below reads it at the 384-byte bound.
	@$(call TIDY_EACH,src/rsa_avx2.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RSA_MODULUS_MAX=512 -Isrc -Iinclude/chapulin -Iinclude -I.)
	# A host object's ChaCha20. chacha20_vector.c guards its body on
	# -DCH_CPU_RUNTIME, and chacha20.c and aead.c hold the entries that
	# take a session's ch_cfg.cpu under it, so this pass reads the three in
	# the instruction set of the host that runs the lint: NEON on an arm64
	# machine, SSE2 on CI's x86-64 runner. The pass of the native copies
	# below reads the vector Poly1305. test/chacha20_equiv_vector.c,
	# test/poly1305_equiv_vector.c and test/poly1305_equiv_avx2.c stay out
	# of every pass, for the reason test/aes_equiv_soft.c does below.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/chacha20.c src/chacha20_vector.c src/aead.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The x86-64 kernels and the two files that choose them, read for an
	# x86-64 target whatever the host, as the QEMU pass below names its
	# core: chacha20_avx2.c, chacha20_avx512.c, gcm_vaes.c, gcm_avx512.c and
	# gcm_avx512_kernel.c have no body on any other target, and chacha20.c's
	# use_avx2, gcm_vaes.h's gcm_use_vaes and gcm_avx512.h's gcm_use_avx512
	# compile on x86-64 alone, so on an arm64 machine no pass above reads them. The
	# counting test of the kernels joins the second line, whose defines are
	# its binary's, and test/aead_avx512_count.c, the counting binaries'
	# stand-in for the AVX-512 kernels, joins the first. Freestanding, with
	# tools/freestanding's string.h.
	@$(call TIDY_EACH,src/chacha20_avx2.c src/chacha20_avx512.c src/chacha20.c test/aead_avx512_count.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# chacha20_sve2.c, the NEON path's SVE2 copy, and chacha20.c, whose
	# use_sve2 picks it, read for an arm64 target whatever the host: the
	# copy has a body on arm64 alone, so on CI's x86-64 runner no pass above
	# reads it (docs/decisions.md 242).
	@$(call TIDY_EACH,src/chacha20_sve2.c src/chacha20.c, \
	  -std=c11 --target=aarch64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/gcm_vaes.c src/gcm_avx512.c src/gcm_avx512_kernel.c src/gcm.c test/x86_kernels_count.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_RAND_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The AVX2 Poly1305 (docs/decisions.md 110) and the AVX-512 IFMA
	# Poly1305 as their native copies, which have a body on x86-64 alone,
	# with poly1305.c's native copy, whose x86-64 arm holds the updates that
	# call them, and aead.c, whose MAC calls them through widemul.h's x86-64
	# arm, and aead_avx2.c and aead_avx512.c, the one-pass AEADs
	# (docs/decisions.md 199 and 226).
	@$(call TIDY_EACH,src/poly1305_avx2_native.c src/poly1305_ifma_native.c src/poly1305_native.c src/aead.c \
	  src/aead_avx2.c src/aead_avx512.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	# A host object's ML-KEM NTT (docs/decisions.md 101). mlkem_vector.c
	# holds one arm for each architecture, so two passes read it for a named
	# target whatever the host, as the passes above read the kernels, with
	# mlkem.c, whose host arm calls it. Its equivalence test follows with
	# the Keccak test mains below.
	@$(call TIDY_EACH,src/mlkem_vector.c src/mlkem.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/mlkem_vector.c src/mlkem.c, \
	  -std=c11 --target=aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	# A host object's ML-DSA-87 NTT (docs/decisions.md 172 and 174).
	# mldsa_vector.c holds one arm for each architecture, so a pass reads it
	# for each named target whatever the host. The passes read the files
	# whose host arms call it or hold lanes of their own too: mldsa.c, the
	# signer's dispatchers, mldsa_sign_poly.c and mldsa_sign_pack.c. Each
	# pass of mldsa_vector.c turns portability-no-assembler off for that
	# file alone. Its AVX2 and AVX-512 lanes, its NEON passes of
	# RejBoundedPoly and its NEON sum of four lanes hold empty statements of
	# inline assembler that emit no instruction (mldsa_avx2_lanes.h,
	# mldsa_eta_neon.h and mldsa_round_neon.h). mldsa.c and
	# mldsa_sign_steps.c have their x86-64 pass with the four-way Keccak
	# below.
	@$(call TIDY_EACH,src/mldsa.c src/mldsa_sign_steps.c src/mldsa_signer.c \
	  src/mldsa_sign_poly.c src/mldsa_sign_pack.c, \
	  -std=c11 --target=aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler src/mldsa_vector.c, \
	  -std=c11 --target=aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler src/mldsa_vector.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/mldsa_signer.c src/mldsa_sign_poly.c src/mldsa_sign_pack.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The multi-state Keccak and its two samplers (docs/decisions.md 198 and 343),
	# which have a body on arm64 alone, read for an arm64 target whatever
	# the host, with mlkem.c, whose arm64 host arm calls the ML-KEM
	# sampler. keccak_neon.c takes a pass of its own with
	# portability-no-assembler off for that file alone: its secret entry
	# writes zero to v0 to v31 with a block of assembly, because C names no
	# register (docs/decisions.md 309). Every other check reads it.
	@$(call TIDY_EACH,src/mlkem_neon.c src/mldsa_neon.c src/mlkem.c, \
	  -std=c11 --target=aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler src/keccak_neon.c, \
	  -std=c11 --target=aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The four-way Keccak and ML-KEM's copy over it (docs/decisions.md
	# 107), which have a body on x86-64 alone, read for an x86-64 target
	# whatever the host, as the kernels' passes above are. mlkem_avx2.c
	# compiles mlkem.c's text, so the pass reads the copy's arms too. Their
	# equivalence test follows with the Keccak test mains below. The pass
	# reads ML-DSA-87's sampler of A over the four-way Keccak, and the x86-64
	# arms of its two callers, the same way (docs/decisions.md 178).
	@$(call TIDY_EACH,src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c src/mldsa_avx2.c src/mldsa.c src/mldsa_sign_steps.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	# sha3.c as an x86-64 host object, which runs the form of
	# sha3_inverted_lanes.h (docs/decisions.md 216), and sha3_hw.c, whose
	# x86-64 arm compiles sha3.c once more and runs sha3_andn.h's form
	# (docs/decisions.md 217), read for an x86-64 target whatever the host.
	# portability-no-assembler is off for these two files. The two forms
	# hold empty statements that clobber memory or that make a loop's end
	# address their output (docs/decisions.md 218). Each is inline
	# assembler that emits no instruction. Every other pass reads the files
	# with the statements empty, but the pass of the SHA-3 test below.
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler src/sha3.c src/sha3_hw.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	# RSA's public operation on AVX-512 IFMA and on AVX2, which have a body
	# on x86-64 alone, with rsa_mont.c, whose x86-64 host arm holds use_ifma,
	# use_avx2, power_of_two_mod, base_times_power_of_two_mod and the
	# dispatch in rsa_vp1_cpu that calls them, and test/rsa_ifma_count.c and
	# test/rsa_avx2_count.c, the counts
	# the test binaries link in their place, read for an x86-64 target
	# whatever the host, as the kernels' passes above are. The signer's
	# exponentiations on AVX-512 IFMA join them, with rsa_sign64.c, whose
	# x86-64 arm calls them and the wipes, and test/rsa_ifma_sign_count.c,
	# the counts linked in their place.
	@$(call TIDY_EACH,src/rsa_ifma.c src/rsa_avx2.c src/rsa_mont.c test/rsa_ifma_count.c test/rsa_avx2_count.c \
	  src/rsa_ifma_sign.c src/rsa_sign64.c test/rsa_ifma_sign_count.c test/rsa_mont64_adx_count.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The wipe of the vector registers, which has a body on x86-64 alone,
	# read for an x86-64 target whatever the host, as the kernels' passes
	# above are. portability-no-assembler is off for this file alone: its
	# body is the one block of assembly in the library, because C names
	# no register, and the block is the file's whole purpose
	# (avx512_wipe.c).
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler src/avx512_wipe.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	# A host object's SHA-256 and SHA-512 on the CPU's instructions
	# (docs/decisions.md 93). sha256_hw.c holds one arm for each
	# architecture, so two passes read it for a named target whatever the
	# host, as the pass above reads the kernels: x86-64 and arm64,
	# freestanding. Both read sha512_hw.c too, which holds an arm for each:
	# the SHA-512 instructions for arm64, and for x86-64 sha512.c's first
	# arm once more over sha512_avx2.c's kernel, which the x86-64 pass
	# reads beside it (docs/decisions.md 128). The two copies and the
	# files they copy follow under the host's own target with the defines
	# the equivalence test's binary takes, so the pass reads the entries
	# that end sha256.h, hkdf.h and keysched.h too, and then the two test
	# mains under their binaries' defines. The pass for
	# test/hash_runtime_test.c also reads webpki_ticket.c, whose host arm
	# that TRUST=webpki binary calls (docs/decisions.md 132).
	# test/hash_runtime_count.c, test/hash_runtime_sha3_count.c,
	# test/sha3_route_count.c and test/sha3_hw_route_count.c stay out of
	# every pass, for the reason test/aes_equiv_soft.c does below.
	# sha3_hw.c's arm64 arm has a body for arm64 under clang alone
	# (docs/decisions.md 99), which the arm64 pass's target gives it. Its
	# x86-64 arm has a pass with sha3.c's (docs/decisions.md 217). The two
	# Keccak test mains follow under the host's own target.
	@$(call TIDY_EACH,src/sha256_hw.c src/sha512_hw.c src/sha512_avx2.c, \
	  -std=c11 --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/sha256_hw.c src/sha512_hw.c, \
	  -std=c11 --target=aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/sha3_hw.c, \
	  -std=c11 --target=aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I.)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/hkdf.c src/keysched.c src/hkdf_hw.c src/keysched_hw.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(SHA2_EQUIV_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The equivalence test, under the same defines, with
	# portability-no-assembler off for this file alone: on x86-64 it sets
	# ymm0 to ymm15, calls sha512_avx2.c's kernel and stores the sixteen
	# registers in one block of assembly, because C names no register and
	# a compiler may use one between two statements (docs/decisions.md
	# 128). Every other check reads it. A host for arm64 compiles none of
	# that block, so the x86-64 hosts alone read it: CI's, and
	# test/docker-check.sh's amd64 image.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler \
	  test/sha2_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(SHA2_EQUIV_TEST_DEFS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/sha3_hw_equiv_test.c test/mlkem_hw_equiv_test.c test/mlkem_vector_equiv_test.c \
	    test/mlkem_avx2_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The two-way Keccak's equivalence test, with portability-no-assembler
	# off for that file alone: on arm64 it reads v0 to v31 back after the
	# secret entry through test/neon_registers.h's block of assembly
	# (docs/decisions.md 309). Every other check reads it.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler test/keccak_neon_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The SHA-3 test as bin/sha3_equiv_test_host builds it, with its search
	# of the stack (docs/decisions.md 218 and 219). portability-no-assembler
	# is off for this file alone. It includes sha3.c, whose x86-64 host form
	# holds empty statements of inline assembler.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler test/sha3_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The ML-DSA-87 lanes' equivalence test, in a pass of its own with
	# portability-no-assembler off for that file alone: on x86-64 it reads
	# ymm0 to ymm15 back after each AVX2 entry through
	# test/avx2_registers.h's block of assembly, as the ChaCha20 and
	# Poly1305 tests do (docs/decisions.md 174). Every other check reads
	# it, and a host for arm64 compiles none of that block.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler \
	  test/mldsa_vector_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/mldsa_runtime_test.c test/mldsa_vector_count.c test/mldsa_avx2_count.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The four-way sampler's equivalence test, with portability-no-assembler
	# off for that file alone: on x86-64 it reads ymm0 to ymm15 back after
	# the secret entry through test/avx2_registers.h's block of assembly
	# (docs/decisions.md 309). Every other check reads it.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler test/mldsa_avx2_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The x86-64 arms of the ML-KEM, SHA-3 and ML-DSA-87 test mains above,
	# and of the headers that read the AVX2 and AVX-512 registers back, read
	# for x86-64 on an arm64 Mac (TIDY_X86_HOSTED). The passes above read
	# them on an x86-64 host. Each pass takes the defines of its pass above.
ifneq ($(TIDY_X86_HOSTED),)
	@$(call TIDY_EACH,test/sha3_hw_equiv_test.c test/mlkem_hw_equiv_test.c test/mlkem_vector_equiv_test.c \
	    test/mlkem_avx2_equiv_test.c, \
	  -std=c11 $(TIDY_X86_HOSTED) -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler test/mldsa_vector_equiv_test.c, \
	  -std=c11 $(TIDY_X86_HOSTED) -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,test/mldsa_runtime_test.c test/mldsa_vector_count.c test/mldsa_avx2_count.c, \
	  -std=c11 $(TIDY_X86_HOSTED) -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler test/mldsa_avx2_equiv_test.c, \
	  -std=c11 $(TIDY_X86_HOSTED) -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
endif
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/hash_runtime_test.c src/record.c src/quic_keys.c src/webpki_ticket.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI -DCH_JWS \
	  $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The pass above defines no trust mode, so it reads none of the
	# TRUST=webpki arms. This pass parses the sources that carry them or
	# compile against the webpki layout of ch_cfg and handshake_state, and
	# the four tests built under the define, with -DCH_TRUST_WEBPKI, so
	# the cognitive-complexity threshold holds in that build too. That
	# build offers the hybrid (docs/decisions.md 53), so the pass reads
	# webpki_session_test.c's hybrid arm too. Measured with clang-tidy
	# 23.1.1: 2.9 s.
	@$(call TIDY_EACH,src/tls.c src/tls_entry.c src/session_report.c src/handshake_parser.c src/handshake_parser_ee.c \
	  src/handshake_message.c src/handshake_auth.c src/handshake_auth_content.c src/handshake.c src/handshake_record.c src/handshake_flight.c src/handshake_flight_last.c \
	  src/handshake_groups.c src/webpki.c src/webpki_values.c src/webpki_ticket.c src/webpki_pin.c src/webpki_cfg.c \
	  src/peer_chain.c src/handshake_client_auth.c test/webpki_session_test.c test/webpki_chain_test.c test/webpki_auth_test.c \
	  test/webpki_encrypted_exts_test.c test/handshake_client_auth_test.c test/handshake_strict_test.c \
	  test/diff_test.c examples/webpki_client.c test/webpki_resume_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_WEBPKI -DCH_WEBPKI_CLIENT_CHAIN_TEST -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The CA mode's provisioning call, under -DCH_TRUST_CA: every object
	# that packages x509_ca.c compiles with that define, and x509_ca.h
	# declares ch_pubkey_from_pem only under it.
	@$(call TIDY_EACH,src/x509_ca.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_CA -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The reference generator, its test main and docs/entropy.md's recipe,
	# under -DCH_RAND_DRBG in place of the host's pattern, as bin/drbg_test
	# builds: drbg.h declares ch_drbg_seed only under that define.
	@$(call TIDY_EACH,src/drbg.c test/drbg_test.c test/entropy_recipe.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_DRBG -Isrc -Iinclude/chapulin -Iinclude -I.)
	# RAND=session, in place of the host's pattern: the draw sites and the
	# configuration checks read rand.h's session arm and ch_cfg's two
	# fields only under -DCH_RAND_SESSION, and so do the three loop tests
	# built under it, whose fixture is test/rand_session.h. Each file takes
	# the role, trust mode or transport its body sits behind.
	@$(call TIDY_EACH,src/tls.c src/tls_entry.c src/session_report.c src/handshake_flight.c src/handshake_flight_last.c src/srv_flight.c src/srv_kex.c src/srv_resume.c src/srv_auth.c src/srv.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_SESSION -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/handshake_groups.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_SESSION -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/quic_config.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_SESSION -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/tcp_nonblocking_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_SESSION -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_KEX_PQ $(EXPORTER_DEF) -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/tcp_blocking_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_SESSION -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/quic_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DCH_RAND_SESSION -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# PROFILE=cnsa2 (docs/decisions.md 151): the sources that carry its
	# arms and its two test mains, under the defines a profile object
	# compiles with, once for each transport.
	@$(call TIDY_EACH,src/tls.c src/tls_entry.c src/session_report.c src/handshake_message.c src/handshake_parser.c src/handshake_flight.c src/handshake_flight_last.c \
	  src/handshake_record.c test/cnsa2_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,test/cnsa2_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_TCP_NONBLOCKING $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,src/quic_config.c test/cnsa2_quic_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING $(CNSA2_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The profile's two ML-DSA-87 trust modes (docs/decisions.md 157): the
	# sources whose arms CH_PIN_MLDSA picks and the test mains that run
	# them, raw and CA, and the CA mode over QUIC.
	@$(call TIDY_EACH,src/tls.c src/tls_entry.c src/session_report.c src/handshake_auth.c src/handshake_auth_content.c src/handshake_message.c src/handshake_parser.c src/x509.c src/x509_der.c \
	  test/cnsa2_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(CNSA2_DEF) -DCH_PIN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,src/handshake_auth.c src/handshake_auth_content.c src/x509_ca.c test/cnsa2_test.c test/x509_mldsa_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(CNSA2_DEF) -DCH_TRUST_CA -DCH_PIN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# bin/diff_x509_mldsa's main, with the copy for the chain a client
	# sends, which CH_X509_CLIENT_TEST gives it (docs/decisions.md 257).
	@$(call TIDY_EACH,test/diff_x509_mldsa_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(CNSA2_DEF) -DCH_TRUST_CA -DCH_PIN_MLDSA -DCH_X509_CLIENT_TEST -Isrc -Iinclude/chapulin \
	  -Iinclude -I. -Itest)
	@$(call TIDY_EACH,src/quic_config.c test/cnsa2_quic_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_CA $(CNSA2_DEF) \
	  -DCH_PIN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The chain a client sends to a server of the profile (docs/decisions.md
	# 257): the ML-DSA-87 copy of x509.c, the call that picks it, the key
	# reader it calls, and its test, under CH_X509_CLIENT_TEST.
	@$(call TIDY_EACH,src/x509_client.c src/x509_client_mldsa.c src/x509_der.c test/x509_client_mldsa_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(CNSA2_DEF) -DCH_X509_CLIENT_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# ML-DSA-87 signing (docs/decisions.md 159): the signer with the test
	# entries CH_MLDSA_SIGN_TEST declares, and the test main that calls
	# them, and the key file's readers under CH_SIGN_MLDSA, the define of
	# the object that signs, in a server role.
	@$(call TIDY_EACH,src/mldsa_signer.c test/mldsa_signer_test.c test/diff_mldsa_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The ladder's test entry, which CH_RSA_SIGN_TEST declares, and the
	# test main that reads the blinded exponent through it
	# (docs/decisions.md 186). bin/rsa_sign_test alone takes the define.
	@$(call TIDY_EACH,src/rsa_sign.c src/rsa_pss_encode.c test/rsa_sign_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_RSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,src/x509_pem.c src/pem_files.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_SIGN_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The QUIC mode: its sources and its three test mains, under every
	# check.
	@$(call TIDY_EACH,$(QUIC_SRCS), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/quic_driver_test.c test/quic_vectors.c \
	  test/diff_quic_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The AES implementation this build did not pick, read under the suite
	# build's defines, the text that holds its AES-256 pair as well as the
	# AES-128 one. The pass above already read what $(AES_IMPL) names.
	@$(call TIDY_EACH,$(filter-out $(AES_IMPL),src/aes_extern.c), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	# test/aes_equiv_test.c alone: the two wrappers beside it compile a
	# library source in under a renamed symbol, so linting them would
	# report that source's findings a second time under a name no file
	# on disk carries. test/aes_extern_hook.c stays out for the same
	# reason: it compiles quic_aes_soft.c in under renamed entries.
	@$(call TIDY_EACH,test/aes_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The host object's AES (docs/decisions.md 81 and 89), in the builds of
	# the binaries that run it, where HOST_TARGET found a host compiler:
	# the instructions' six sources and gcm.c's arm for them, which compile
	# only under -DCH_CPU_RUNTIME; the QUIC object that holds both ciphers,
	# with its test mains and loop; the TCP object, which holds the
	# instructions alone, with the client and server rules; and the four
	# test mains built on the TCP objects, the blocking loop's raw client
	# among them. No line takes an instruction flag, because the
	# instructions' functions turn them on for themselves.
	# test/ghash_equiv_test.c joins alone, for the reason
	# test/aes_equiv_test.c does above, and test/aes_runtime_soft.c and
	# test/aes_runtime_hw.c stay out for the same reason.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,$(filter-out $(GCM_ARM64_SRCS),$(AES_HW_SRCS)) src/aes.c src/quic_aes_soft.c src/gcm.c \
	  src/quic_initial.c src/quic.c src/quic_entry.c src/session_report.c src/quic_config.c \
	  src/srv_flight.c src/srv.c src/webpki_cfg.c test/aes_runtime_test.c test/quic_loop_test.c test/ghash_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI \
	  -DCH_TRANSPORT_QUIC_NONBLOCKING $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# gcm_arm64.c and its EOR3 copy, read for an arm64 target whatever the
	# host, as the x86-64 kernels are read for theirs, with
	# portability-no-assembler off for these two files alone: their passes
	# are inline assembly, because neither compiler kept an order between
	# the AES rounds and GHASH's products (docs/decisions.md 158). Every
	# other check reads them. Freestanding, with tools/freestanding's
	# string.h.
	@$(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler $(GCM_ARM64_SRCS), \
	  -std=c11 --target=aarch64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding \
	  -DCH_RAND_EXTERN -DCH_CPU_RUNTIME -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_SUITE_AES_GCM -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The 512-bit AES-GCM kernel's equivalence test, under the defines
	# bin/gcm_avx512_equiv_test builds with, with portability-no-assembler
	# off for this file alone: on x86-64 it stores zmm0 to zmm31 and k1 to
	# k7 with a block of assembly, because C names no register
	# (docs/decisions.md 130). Every other check reads it. A host for arm64
	# compiles none of the test, so the x86-64 hosts alone read it.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,--tidy-arg --checks=-portability-no-assembler \
	  test/gcm_avx512_equiv_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/quic_vectors.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME \
	  $(AES_256_TEST_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/x86_kernels_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_QUIC_NONBLOCKING $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The taint lane's two units (docs/decisions.md 155), under the defines
	# bin/ct_taint_test builds with, less -DCH_CT_TAINT: with it each mark is
	# a Valgrind client request, whose header the lint machine need not hold.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/ct_taint_test.c test/ct_taint_keys.c test/ct_taint_p521.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(HOST_SUITE_DEF) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,$(filter-out $(GCM_ARM64_SRCS),$(AES_HW_SRCS)) src/aes.c src/gcm.c src/tls.c src/tls_entry.c src/session_report.c test/webpki_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI \
	  -DCH_TRANSPORT_TCP_NONBLOCKING $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/webpki_session_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_WEBPKI $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/srv_flight_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,test/tcp_blocking_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The host object's multiply (docs/decisions.md 87 and 89): the native
	# copies, which ct.h refuses outside -DCH_CPU_RUNTIME; the answer the
	# record directions hold, which compiles only under it; and the vector
	# tests and the counting test, built under it. The count units stay
	# out, for the reason test/aes_equiv_soft.c does below.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,$(WIDEMUL_COPIED:.c=_native.c) src/poly1305_vector_native.c src/record.c \
	  test/widemul_runtime_test.c test/widemul_runtime_count.c test/unit_test.c test/mlkem_test.c \
	  test/p256_ecdh_test.c test/p256_sign_test.c test/rsa_sign_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# A host object (docs/decisions.md 89): the rule every init call and
	# ch_srv_check apply to ch_cfg.cpu, which compiles only under
	# -DCH_CPU_RUNTIME, in each role, trust mode and transport that has it,
	# and the host binaries' rows and the files that set the field, built
	# under the same define. The loop and session mains take
	# -DTEST_WIDEMUL_COUNTED, as their host binaries do, so their rows of
	# the multiply bit are read too. cpu_cfg.h refuses the define on a
	# compiler that fails the host test, so the passes run only where
	# HOST_TARGET found one.
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/tls.c src/tls_entry.c src/session_report.c src/srv.c test/tcp_blocking_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_ROLE_SERVER \
	  -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/tls.c src/tls_entry.c src/session_report.c test/webpki_session_test.c test/webpki_auth_test.c examples/webpki_client.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_TRUST_WEBPKI \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/tcp_nonblocking.c src/tcp_entry.c src/srv_tcp_nonblocking.c test/tcp_nonblocking_loop_test.c \
	  test/lib_pair_half.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_ROLE_SERVER \
	  -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING $(EXPORTER_DEF) -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@set -e; [ -z "$(HOST_BINS)" ] || \
	  $(call TIDY_EACH,src/quic_config.c test/quic_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME -DTEST_WIDEMUL_COUNTED -DCH_ROLE_SERVER \
	  -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The server role gets its own pass: every declaration these files
	# hold sits behind -DCH_ROLE_SERVER, so the pass above would read
	# seven empty translation units.
	@$(call TIDY_EACH,$(SRV_SRCS) test/srv_auth_test.c test/srv_test.c \
	  test/srv_flight_test.c test/tls_server.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The chain a client sends (docs/decisions.md 257). The role's pass
	# above reads the two copies of x509.c and the call that picks one.
	# This pass reads their test, and x509_der.c with the two key readers
	# that a server object holds. The second pass gives the test the
	# sizes of an ECDSA build, as bin/x509_client_test_ecdsa has them.
	@$(call TIDY_EACH,src/x509_der.c test/x509_client_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/x509_der.c test/x509_client_test.c $(X509_CLIENT_SRCS), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The tcp-nonblocking transport's client driver, behind -DCH_TRANSPORT_TCP_NONBLOCKING,
	# and the build record's arm for that transport.
	@$(call TIDY_EACH,src/tcp_nonblocking.c src/tcp_entry.c src/tcp_nonblocking_frame.c src/tcp_read.c src/tcp_seal.c src/tcp_nonblocking_step.c src/build.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	# Each server driver with the transport it is written for. Neither
	# reads a declaration the role pass above sets, because both sit
	# behind a transport define as well as the role. quic_token.c, the
	# QUIC server's Retry token, sits behind the same two defines, and so
	# do the build record's QUIC and server arms.
	@$(call TIDY_EACH,src/srv_quic.c src/quic_token.c src/build.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/srv_tcp_nonblocking.c test/srv_tcp_nonblocking_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The loopback drives both drivers, so it is the one source that needs
	# CH_ROLE_BOTH as well: srv_cfg.h and tls.h keep the client half only
	# under that define.
	@$(call TIDY_EACH,test/tcp_nonblocking_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING $(EXPORTER_DEF) -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/tcp_nonblocking_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_KEX_PQ $(EXPORTER_DEF) -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The blocking loopback, under the ROLE=both TRANSPORT=tcp-blocking
	# defines its object takes.
	@$(call TIDY_EACH,test/tcp_blocking_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The QUIC loopback, once per trust mode it is built in, because each
	# includes a different half.
	@$(call TIDY_EACH,test/quic_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,test/quic_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The TRUST=webpki record loopback, under the defines its object takes.
	@$(call TIDY_EACH,test/webpki_loop_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I.)
	# A server that asks its client for a certificate (docs/decisions.md
	# 257). The role's pass above reads both arm files as an object with
	# no TRUST=webpki holds them. The host arm of srv_client_auth.c
	# compiles only in an object with a server role and TRUST=webpki, and
	# so do the arms of the files beside it, the device arm's copy of the
	# client's path, and the check of the CRLs (docs/decisions.md 262).
	# The three passes are the three transports' drivers.
	@$(call TIDY_EACH,$(SRV_CLIENT_AUTH_ARM_SRCS) src/srv_handshake.c src/srv_resume.c src/srv.c src/srv_message.c src/handshake_auth.c src/handshake_auth_content.c \
	  src/peer_chain.c src/webpki.c src/webpki_crl.c src/webpki_crl_check.c src/pem_files.c test/srv_client_auth_test.c \
	  test/webpki_crl_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,$(SRV_CLIENT_AUTH_ARM_SRCS) src/srv_tcp_nonblocking.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_TCP_NONBLOCKING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,$(SRV_CLIENT_AUTH_ARM_SRCS) src/srv_quic.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The device arm's flight test, under the ROLE=both TRUST=raw-rsa
	# defines of its object, and the two arms' sources as a QUIC server
	# object with no TRUST=webpki compiles them.
	@$(call TIDY_EACH,test/srv_client_device_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,$(SRV_CLIENT_AUTH_ARM_SRCS), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The AES-GCM key-usage ceiling (docs/decisions.md 78): tls_write.c's
	# KeyUpdate step and record.c's refusal compile only under
	# -DCH_SUITE_AES_GCM, and so do the tcp-blocking loop that writes
	# across the ceiling with test/key_limit_cases.h and the AES-GCM rows
	# of test/diff_writable_len.h, which bin/diff_webpki_aes runs. The
	# AES=extern defines name a suite build no instruction flag has to
	# turn on.
	@$(call TIDY_EACH,src/tls_write.c src/record.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/tcp_blocking_key_limit_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_TRUST_WEBPKI $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/diff_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_WEBPKI -DCH_WEBPKI_CLIENT_CHAIN_TEST $(AES_EXTERN_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The ticket epoch test, once per non-blocking transport it is built
	# for, under the CA mode it refuses to build without.
	@$(call TIDY_EACH,test/ticket_epoch_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_CA -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/ticket_epoch_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_CA -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The four ch_keylog call sites, which no other pass compiles: the
	# hook exists only under CH_KEYLOG, and keylog.h refuses that define
	# without a server role, so this pass names ROLE=both's pair.
	@$(call TIDY_EACH,src/handshake_flight.c src/handshake_flight_last.c src/srv_flight.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_ROLE_BOTH -DCH_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I.)
	# SHA-384 in the key schedule, behind -DCH_HASH_SHA384: hmac_sha384,
	# the dispatcher's second arm and keysched.c's SHA-384 constants and
	# context hash compile only there, and so do the SHA-384 rows of the
	# differential and test/hkdf384_test.c. The exporter's defines ride
	# along, so ks_exporter's SHA-384 arm is read too.
	@$(call TIDY_EACH,src/hkdf.c src/keysched.c test/hkdf384_test.c test/diff_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_HASH_SHA384 $(EXPORTER_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The differential's last section, the chain a client sends, compiles
	# only under bin/diff's and bin/diff_ecdsa's CH_X509_CLIENT_TEST.
	@$(call TIDY_EACH,test/diff_test.c $(X509_CLIENT_SRCS), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(RSA_WIDE_DEF) $(DIFF_X509_CLIENT_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/diff_test.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(RSA_WIDE_DEF) $(DIFF_X509_CLIENT_DEF) -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The differential residue check (docs/decisions.md 269), under the
	# defines of its device build and of its host build: its rows of
	# SHA-384, the exporter, both ML-KEM ranks, the AES-GCM suites, P-521
	# and SCRAM compile only there.
	@$(call TIDY_EACH,$(filter-out test/stack_residue.c,$(RESIDUE_DIFF_SRCS)), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(RESIDUE_DIFF_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	@$(call TIDY_EACH,$(filter-out test/stack_residue.c,$(RESIDUE_DIFF_SRCS)), \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_CPU_RUNTIME $(HOST_SUITE_DEF) $(RESIDUE_DIFF_HOST_DEF) \
	  -Isrc -Iinclude/chapulin -Iinclude -I. -Itest)
	# The exporter, behind its own axis: without these defines tls.h
	# declares no ch_export and keysched.h no ks_exporter, so this pass
	# would read a file with nothing in it.
	@$(call TIDY_EACH,test/exporter_test.c src/tls.c src/tls_entry.c src/session_report.c src/keysched.c src/hkdf.c \
	  src/handshake_flight.c src/handshake_flight_last.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(EXPORTER_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,src/srv_flight.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) $(EXPORTER_DEF) -DCH_ROLE_SERVER -Isrc -Iinclude/chapulin -Iinclude -I.)
	# test/lib_pair_half.c, under the defines of the objects
	# test/lib-pair-check.sh compiles it for. The first pass above reads
	# its TRANSPORT=tcp-blocking client; these read the tcp-nonblocking client with the
	# webpki configuration, the QUIC client with the CA provisioning call
	# and the boot check, and the two server-only drivers. The last reads
	# the image's key log hook, which only a KEYLOG=on pair compiles.
	@$(call TIDY_EACH,test/lib_pair_half.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_WEBPKI -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/lib_pair_half.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_TRUST_CA -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_ROLE_SERVER -DCH_ROLE_BOTH -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/lib_pair_half.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_TRANSPORT_TCP_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/lib_pair_half.c, \
	  -std=c11 -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -DCH_ROLE_SERVER -DCH_TRANSPORT_QUIC_NONBLOCKING -Isrc -Iinclude/chapulin -Iinclude -I.)
	@$(call TIDY_EACH,test/lib_pair_main.c, \
	  -std=c11 -D_DEFAULT_SOURCE -DLIB_PAIR_TCP_BLOCKING -DLIB_PAIR_TCP_NONBLOCKING -DLIB_PAIR_QUIC_NONBLOCKING -DLIB_PAIR_KEYLOG -Isrc -Iinclude/chapulin -Iinclude -I.)
	# The M3 smoke runtimes and the KAT program lint with the target's
	# own flags. Three checks are off, each with its reason:
	# bugprone-reserved-identifier and its two cert aliases, because the
	# linker script and the EABI name _start, __bss_start and
	# __aeabi_*; misc-use-internal-linkage, because reset_handler, main
	# and the mem routines are called by the vector fetch and the
	# compiler's own lowering, which no header reaches; and
	# portability-no-assembler, because semihosting is a bkpt
	# instruction. The FreeRTOS programs need the fetched kernel
	# headers, so freertos-check lints them (test/platforms.mk).
	@$(call TIDY_EACH,--tidy-arg --checks=$(QEMU_TIDY_CHECKS) \
	  test/qemu/m3_runtime.c test/qemu/m3_start.c test/qemu/m3_kat.c, \
	  -std=c11 --target=armv7m-none-eabi -ffreestanding -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I. -Itest/qemu)
	# The host half of the KAT diff is ordinary hosted C; no checks off.
	@$(call TIDY_EACH,test/qemu/host_runtime.c,-std=c11 -D_DEFAULT_SOURCE -Isrc -Iinclude/chapulin -Iinclude -I. -Itest/qemu)
	# Every pass above wrote one line; this checks them all from one pool.
	+@CLANG_TIDY='$(CLANG_TIDY)' CLANG='$(CLANG_RV)' LINT_JOBS=$(LINT_JOBS) \
	  python3 tools/tidy-each.py --passes $(TIDY_PASSES)
endif

# clang-format reads every C source and header that git tracks, and the
# .clang-format files above them. A list of names let 148 files, a new
# test among them, go unread, and 24 of them drifted. A generated header
# carries its generator's "clang-format off" line, so the script stays its
# formatter. The run is skipped when every file git does not ignore and
# clang-format's version are what they were when it last passed
# (tools/stamp.py).
FORMAT_C := $(shell git ls-files '*.c' '*.h' 2>/dev/null)

lint-format:
ifeq ($(CLANG_FORMAT),)
	$(call REQUIRE,clang-format,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else
	@test -n "$(firstword $(FORMAT_C))" || { echo "lint-format: git ls-files named no C file"; exit 1; }
	@python3 tools/stamp.py lint-format --content . --output '$(CLANG_FORMAT) --version' \
	  -- $(CLANG_FORMAT) --dry-run --Werror $(FORMAT_C)
endif

lint-cppcheck:
ifeq ($(CPPCHECK),)
	$(call REQUIRE,cppcheck,build it at the CPPCHECK_VERSION pinned in tools/toolchain.env)
else
	$(call REQUIRE_PINNED,lint-cppcheck,$(CPPCHECK),^Cppcheck $(subst .,\.,$(CPPCHECK_VERSION))$$,Cppcheck $(CPPCHECK_VERSION))
	# constParameterCallback: I/O callback signatures are fixed by the
	# ch_cfg contract in tls.h; const-ing an implementation's void *io
	# would need function-pointer casts, which is worse.
	# shiftTooManyBitsSigned: it reports a signed right shift by width-1
	# as undefined, and C11 6.5.7 makes a negative value's right shift
	# implementation-defined, which every compiler chapulin targets
	# defines as arithmetic. That shift is the sign-spread mask x25519's
	# cswap builds on purpose, the form gcc
	# leaves alone where it rewrote `x & (0 - bit)` as a multiply
	# (https://github.com/c4milo/chapulin/issues/106). The undefined
	# class the check also covers, a left shift out of range, is proven
	# absent by CBMC's --undefined-shift-check on every harness.
	# cfg.h demands a declared entropy pattern, so cppcheck needs one to
	# get past the preprocessor. Passing -D alone would limit it to that
	# single configuration; --force keeps it exploring CH_PIN_ECDSA,
	# CH_TRUST_CA and CH_KEX_PQ the way it did before the declaration
	# existed. Measured at 3.1 s without and 10.4 s with, over 42 files.
	#
	# The run is skipped when every .c and .h file, the Makefile,
	# cppcheck's version and the make variables are what they were when
	# it last passed (tools/stamp.py). When it does run,
	# lint-cppcheck-run analyses again only what changed.
	@python3 tools/stamp.py lint-cppcheck --content '*.[ch]' $(STAMP_MAKEFILES) \
	  --output '$(CPPCHECK) --version' -- $(MAKE) --no-print-directory lint-cppcheck-run
endif

# cppcheck keeps each file's analysis, its findings and its whole-program
# summary, in a build directory, and analyses a file again only when a
# hash over its tokens, the tokens of every header it includes, its
# defines, cppcheck's version and its suppressions changes. The
# whole-program pass reads every file's summary on every run, so a
# finding that spans two files still sees both. A build directory serves
# one command line: its name is a hash of the flags and the file list,
# so a run under other flags starts from an empty one.
#
# The files go to cppcheck by absolute path, and --relative-paths prints
# them relative again. cppcheck 2.22 finds a file's entry in the build
# directory's files.txt by suffix (getAnalyzerInfoFileFromFilesTxt in
# lib/analyzerinfo.cpp), so given relative paths, handshake_record.c,
# srv_handshake.c and srv_quic.c read and write the entries of record.c,
# handshake.c and quic.c, and the whole-program pass loses one of each
# pair. No absolute path in the tree ends with another. With each file
# in its own entry, -j keeps the whole-program checks, so the files are
# analysed LINT_JOBS at a time. A caller that passes NULL to a callee in
# another file that dereferences it is reported on the first run, on a
# run that analyses only the caller, and on one that analyses only the
# callee.
#
# The base run leaves out CH_MLKEM_1024's configuration (-U). Under --force
# the whole-program pass otherwise pairs a caller of ML-KEM-768, whose ek
# is 1184 bytes, with the ML-KEM-1024 arm of mlk_pke_encrypt, which reads
# that ek at byte 1536, and no object holds both sets (docs/decisions.md
# 150). MLKEM1024_CPPCHECK_C gets a run of its own under the define.
#
# shiftNegativeLHS is off for ct.h alone. ct_widemul_s shifts a signed
# operand right, and ML-DSA-87's signer passes it the negative twiddles of
# its inverse NTT, so cppcheck sees the shift of a negative value. C11
# 6.5.7 makes that shift implementation-defined, not undefined, and every
# compiler chapulin targets defines it as an arithmetic shift, as ct.h
# states; proof/ctwidemul_harness.c proves the product over negative
# operands.
#
# cppcheck finds a header beside the file that includes it and nowhere
# else without an include path. The API headers in include/chapulin are
# beside no source (docs/decisions.md 189), and read without cpu_cfg.h,
# srv.c's profile_cpu_ok looked constant. So CPPCHECK_SPLIT runs the src/
# files of a list with -Iinclude/chapulin and the rest without it: each
# file sees the headers it saw beside it before the move, and a test main
# reads no API header it did not read then. The cost is that the two
# halves run apart, so no check across files pairs a source with a test.
CPPCHECK_SPLIT = build=bin/cppcheck/$$(printf '%s\n' '$(1) $(2)' | $(SHA256) | cut -c1-16); \
	mkdir -p $$build/src $$build/rest; \
	$(if $(filter src/%,$(2)),$(CPPCHECK) $(1) -Iinclude/chapulin --cppcheck-build-dir=$$build/src \
	  -j$(LINT_JOBS) --relative-paths=$(CURDIR) $(addprefix $(CURDIR)/,$(filter src/%,$(2))) &&) \
	$(if $(filter-out src/%,$(2)),$(CPPCHECK) $(1) --cppcheck-build-dir=$$build/rest \
	  -j$(LINT_JOBS) --relative-paths=$(CURDIR) $(addprefix $(CURDIR)/,$(filter-out src/%,$(2))),:)
CPPCHECK_FLAGS := --std=c11 --enable=warning,style,performance,portability \
  --inline-suppr --suppress=missingIncludeSystem \
  --suppress=constParameterCallback --suppress=shiftTooManyBitsSigned \
  --suppress=shiftNegativeLHS:src/ct.h \
  $(HOST_RAND_DEF) -UCH_MLKEM_1024 -UCH_PROFILE_CNSA2 -UCH_PIN_MLDSA --force --error-exitcode=1 --quiet
# ML-KEM-1024's sources and the tests that build it, in one set's
# configuration: the files stop at an #error without the define.
MLKEM1024_CPPCHECK_C := src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c test/mlkem_test.c test/diff_mlkem1024_test.c \
  test/wycheproof_mlkem1024_test.c
# A host object's native copies, and the units that compile them again
# under counted names, define CH_WIDEMUL_NATIVE_COPY, which ct.h refuses
# outside -DCH_CPU_RUNTIME. In cppcheck's base configuration that #error
# is the whole file, so they get a run of their own under that define,
# with a build directory of its own (docs/decisions.md 87 and 89).
# Poly1305's native copy holds the vector path, whose header refuses a
# target without NEON or SSE2 on a little-endian core, and cppcheck
# defines no compiler macro, so the run states SSE2 and the byte order as
# a host compiler does. --force then reads the NEON arm as well.
#
# The two copies on the hash instructions join that run for the same
# reason: hash_hw.h refuses a copy outside -DCH_CPU_RUNTIME, so in the
# base configuration its #error is the whole file (docs/decisions.md 93).
# In a host object sha256.h includes cpu_cfg.h, for the bit its entries
# read, and cpu_cfg.h refuses a target that is not arm64 or x86-64 or
# that has no unsigned __int128. So the run states x86-64 and the type's
# size too, as an x86-64 compiler does: without them the configuration
# the run names is one cpu_cfg.h refuses, and cppcheck 2.22 reports that
# #error for every file that includes sha256.h on its second run over a
# build directory, though not on its first.
WIDEMUL_NATIVE_COPY_DEFS := -DCH_CPU_RUNTIME -D__x86_64__ -D__SIZEOF_INT128__=16 -D__SSE2__ \
                            -D__BYTE_ORDER__=__ORDER_LITTLE_ENDIAN__
WIDEMUL_NATIVE_COPY_C := src/poly1305_native.c src/mlkem_poly_native.c \
                         src/poly1305_vector_native.c src/poly1305_avx2_native.c src/poly1305_ifma_native.c \
                         test/widemul_count_native.c test/widemul_count_native_vector.c \
                         test/widemul_count_native_avx2.c test/widemul_count_native_p521.c \
                         src/p521_field_native.c src/p521_point_native.c src/p521_ecdh_native.c \
                         src/hkdf_hw.c src/keysched_hw.c
# PROFILE=cnsa2's sources and its two test mains, in the profile's
# configuration, which the base run leaves out (-U): the profile builds
# ML-KEM-1024, and its test mains stop at an #error without the define.
# The run turns off knownConditionTrueFalse in handshake_flight.c alone.
# hsf_derive_handshake_secrets refuses a key exchange whose x25519 step
# fails, and the profile runs no x25519, so in this configuration the
# refusal's condition is always false. The base run keeps the check there.
CNSA2_CPPCHECK_C := src/tls.c src/tls_entry.c src/session_report.c src/handshake_message.c src/handshake_parser.c src/handshake_flight.c src/handshake_flight_last.c src/handshake_record.c \
  src/quic_config.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c test/cnsa2_test.c test/cnsa2_quic_test.c
# The two ML-DSA-87 trust modes (docs/decisions.md 157 and 295): the
# sources whose arms CH_PIN_MLDSA picks, and the test mains, in the CA
# mode's configuration, which --force reads with the raw arms as well.
# One run states the profile's defines, and one states the hybrid's
# CH_KEX_PQ, which the modes take outside the profile.
MLDSA_CPPCHECK_C := src/tls.c src/tls_entry.c src/session_report.c src/handshake_auth.c src/handshake_auth_content.c src/x509.c src/x509_der.c src/x509_ca.c src/quic_config.c test/cnsa2_test.c \
  test/cnsa2_quic_test.c test/x509_mldsa_test.c test/diff_x509_mldsa_test.c
CPPCHECK_C = $(filter-out $(WIDEMUL_NATIVE_COPY_C) test/cnsa2_test.c test/cnsa2_quic_test.c \
  test/x509_mldsa_test.c test/diff_x509_mldsa_test.c test/x509_client_mldsa_test.c,$(LINT_C))
# The chain a client sends to a server of the profile (docs/decisions.md
# 257), under CH_X509_CLIENT_TEST, which gives an object of the profile
# with no server role the verifier the profile's server holds.
X509_CLIENT_MLDSA_CPPCHECK_C := src/x509_client.c src/x509_client_mldsa.c test/x509_client_mldsa_test.c
.PHONY: lint-cppcheck-run
lint-cppcheck-run:
	@$(call CPPCHECK_SPLIT,$(CPPCHECK_FLAGS),$(CPPCHECK_C))
	@$(call CPPCHECK_SPLIT,$(CPPCHECK_FLAGS) $(WIDEMUL_NATIVE_COPY_DEFS),$(WIDEMUL_NATIVE_COPY_C))
	@$(call CPPCHECK_SPLIT,$(filter-out -UCH_MLKEM_1024,$(CPPCHECK_FLAGS)) -DCH_MLKEM_1024 -Itest,$(MLKEM1024_CPPCHECK_C))
	@$(call CPPCHECK_SPLIT,$(filter-out -UCH_MLKEM_1024 -UCH_PROFILE_CNSA2,$(CPPCHECK_FLAGS)) $(CNSA2_DEF) -Itest \
	  --suppress=knownConditionTrueFalse:src/handshake_flight.c,$(CNSA2_CPPCHECK_C))
	@$(call CPPCHECK_SPLIT,$(filter-out -UCH_MLKEM_1024 -UCH_PROFILE_CNSA2 -UCH_PIN_MLDSA,$(CPPCHECK_FLAGS)) \
	  $(CNSA2_DEF) -DCH_PIN_MLDSA -Itest,$(MLDSA_CPPCHECK_C))
	@$(call CPPCHECK_SPLIT,$(filter-out -UCH_PIN_MLDSA,$(CPPCHECK_FLAGS)) \
	  -DCH_PIN_MLDSA -DCH_KEX_PQ -Itest,$(MLDSA_CPPCHECK_C))
	@$(call CPPCHECK_SPLIT,$(filter-out -UCH_MLKEM_1024 -UCH_PROFILE_CNSA2,$(CPPCHECK_FLAGS)) \
	  $(CNSA2_DEF) -DCH_X509_CLIENT_TEST -Itest,$(X509_CLIENT_MLDSA_CPPCHECK_C))
	# The OpenSSL API's sources and its test (docs/openssl.md). The
	# object's header gives the layer -DCH_CPU_RUNTIME, and cpu_cfg.h
	# stops unless the target is a host's, so each run names the macros
	# of one host: line 3 of the API for x86-64, and line 4 for arm64. So
	# both arms of each #if are read. constParameterPointer is off for
	# these files alone: a call's parameters are OpenSSL's, which
	# test/openssl-api.sh holds, so the layer adds no const that
	# OpenSSL's prototype lacks.
ifneq ($(HOST_TARGET),)
	@header_dir=$$($(MAKE) -s --no-print-directory openssl-api-header $(OPENSSL_API_AXES)) && \
	for host in "-DCH_OPENSSL_API=3 -D__x86_64__ -D__SSE2__" "-DCH_OPENSSL_API=4 -D__aarch64__ -D__ARM_NEON"; do \
	  $(CPPCHECK) --std=c11 --enable=warning,style,performance,portability \
	    --inline-suppr --suppress=missingIncludeSystem --suppress=constParameterCallback \
	    --suppress=constParameterPointer --error-exitcode=1 --quiet -D_DEFAULT_SOURCE $$host \
	    -D__BYTE_ORDER__=1234 -D__ORDER_LITTLE_ENDIAN__=1234 -D__SIZEOF_INT128__=16 -D__GNUC__=14 \
	    -I$$header_dir -Iinclude -Iopenssl/include -Iopenssl -Itest \
	    $(OPENSSL_API_SRCS) $(OPENSSL_API_TEST_C) $(OPENSSL_API_PROGRAM_C) $(OPENSSL_API_DEPRECATED_C) $(OPENSSL_API_CONSTANT_C) || exit 1; \
	done
endif
	# The QEMU and FreeRTOS smoke sources, with two suppressions:
	# unusedStructMember, because the hardware, not C, reads the vector
	# table entries; and comparePointers, because __bss_start and
	# __bss_end are one region to the linker and two objects to C.
	$(CPPCHECK) --std=c11 --enable=warning,style,performance,portability \
	  --suppress=missingIncludeSystem \
	  --suppress=unusedStructMember --suppress=comparePointers \
	  --error-exitcode=1 --quiet $(filter %.c,$(QEMU_SMOKE_C))

# Dev tooling lives in tools/, so npm installs into tools/node_modules and
# npx cannot resolve commitlint from the repo root. Name the binary and its
# config outright.
COMMITLINT := tools/node_modules/.bin/commitlint --config tools/commitlint.config.mjs

# One-time setup: point git at the committed hooks. commit-msg runs
# commitlint (run npm ci in tools/ first), and pre-push refuses a release
# tag that build.zig.zon's .version does not name (tools/release-version.sh).
.PHONY: hooks lint-commits
hooks:
	git config core.hooksPath .githooks

# The tools make check runs, installed on an x86-64 Linux machine with apt
# as CI's check job installs them, at the pins: tools/dev-tools.sh runs the
# scripts the job's actions run. dev-tools-slow installs those and the
# tools the jobs of make check-slow add: OpenSSL, the Arm GNU toolchain,
# Rust, qemu-system-arm and kissat. A shell finds the tools after
# eval "$(tools/dev-tools.sh env)". test/docker-check.sh is the lane for a
# machine with docker, and it needs none of this.
.PHONY: dev-tools dev-tools-slow
dev-tools:
	@tools/dev-tools.sh

dev-tools-slow:
	@tools/dev-tools.sh slow

lint-commits:
ifeq ($(wildcard tools/node_modules/.bin/commitlint),)
	$(call REQUIRE,commitlint,install node then run: npm ci --prefix tools)
else
	$(COMMITLINT) --from=$(shell git rev-list --max-parents=0 HEAD)~0 --to=HEAD \
	  || $(COMMITLINT) --from=HEAD~1 --to=HEAD
endif

# The examples build against the packaged library, the way a consumer
# links them, and e2e.sh then runs them against real servers. Building
# alone catches a changed signature; only running catches a changed
# meaning, and the reviewers found exactly that class of bug in the
# first drafts. Building them is also what stops the API drifting out
# from under the one place a reader learns it from.
#
# psk_client and pinned_client link $(LIB_OBJ), so they are built under
# the variant that built it and compiled under $(LIB_HEADER) alone, as
# their comments tell a reader to compile them: the header holds the
# defines the object was compiled with. session.h sizes ch_tls.tx by
# CH_KEX_PQ, so an example compiled without the object's defines declares
# a ch_tls of another size, the link still succeeds, and ch_build_matches
# stops it at the start of main. The fixed paths e2e.sh
# runs are copies, refreshed on every invocation the way lib refreshes
# bin/chapulin.o, because a timestamp cannot say which variant wrote
# them: `make bin/example_psk RAND=drbg` followed in the same second by
# `make examples-check RAND=extern` relinked nothing, since make 3.81
# compares mtimes to the second, and e2e then ran a drbg-linked example
# that aborted on drbg.c's CH_ASSERT(g_seeded)
# (https://github.com/c4milo/chapulin/issues/89).
EXAMPLE_PSK := bin/obj/$(LIB_VARIANT)/example_psk
EXAMPLE_PINNED := bin/obj/$(LIB_VARIANT)/example_pinned

$(EXAMPLE_PSK): examples/psk_client.c $(LIB_OBJ) $(LIB_HEADER)
	$(CC) $(CFLAGS) -Iinclude -include $(LIB_HEADER) -o $@ examples/psk_client.c $(LIB_OBJ)

$(EXAMPLE_PINNED): examples/pinned_client.c $(LIB_OBJ) $(LIB_HEADER)
	$(CC) $(CFLAGS) -Iinclude -include $(LIB_HEADER) -o $@ examples/pinned_client.c $(LIB_OBJ)

# Phony on purpose: the file at each path is whichever variant was copied
# there last, so the copy runs on every invocation instead of when make
# judges the path stale. The paths stay make targets because
# test/violations.py builds and deletes the binaries e2e.sh runs by
# these names.
.PHONY: bin/example_psk bin/example_pinned
bin/example_psk: $(EXAMPLE_PSK)
	@cp $(EXAMPLE_PSK) $@

bin/example_pinned: $(EXAMPLE_PINNED)
	@cp $(EXAMPLE_PINNED) $@

# The CA example needs the CA-trust library, so it links its own copy of
# the sources rather than the packaged raw-pin object. It takes the
# default key exchange, the hybrid, as `make lib TRUST=ca-rsa` does
# (docs/decisions.md 291).
bin/example_ca: examples/ca_client.c $(SRCS) $(CLIENT_SIGN_RSA_SRCS) $(KEX_HYBRID_SRCS) $(HDRS)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_TRUST_CA -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ examples/ca_client.c $(SRCS) $(CLIENT_SIGN_RSA_SRCS) \
	  $(KEX_HYBRID_SRCS)

# The web PKI example needs the TRUST=webpki library, so it links its own
# copy of the sources that object packages, under that object's defines:
# -DCH_TRUST_WEBPKI, and where HOST_TARGET makes that object a host
# object, -DCH_CPU_RUNTIME, no CH_NATIVE_WIDEMUL and the native copies
# beside the files built on the multiply.
EXAMPLE_WEBPKI_SRCS := $(if $(HOST_TARGET),$(call host_srcs,$(WEBPKI_TEST_SRCS)),$(WEBPKI_TEST_SRCS))
bin/example_webpki: examples/webpki_client.c $(EXAMPLE_WEBPKI_SRCS) $(HDRS)
	@mkdir -p bin
	$(CC) $(if $(HOST_TARGET),$(HOST_CFLAGS) -DCH_CPU_RUNTIME,$(CFLAGS)) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ \
	  examples/webpki_client.c $(EXAMPLE_WEBPKI_SRCS)

# The CPU probe builds and runs where the compiler targets a host, and
# prints the value it found. Its exit status fails a value with a bit the
# object does not define for its architecture.
bin/example_cpu_probe: examples/cpu_probe.c include/chapulin/cpu_cfg.h
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Iinclude -o $@ examples/cpu_probe.c

.PHONY: examples-check
examples-check: bin/example_psk bin/example_pinned bin/example_ca bin/example_webpki $(if $(HOST_TARGET),bin/example_cpu_probe)
	$(if $(HOST_TARGET),@./bin/example_cpu_probe)
	@echo "examples-check: the PSK and pinned examples link the packaged library; ca_client links the CA-trust sources; webpki_client links the TRUST=webpki sources$(if $(HOST_TARGET),; cpu_probe builds a ch_cfg.cpu value on this host)"


# lint-invariants checks that the code does not violate an invariant.
# This checks that a test notices when it does: each Violation field in
# docs/invariants.md becomes an edit, and some test must object. Too
# slow for check (each one rebuilds and reruns a target), so the nightly
# runs it, in two jobs.
# The violation runner requires each target to PASS on unedited source
# before it trusts the target's verdict on an edit, so every prerequisite
# a violation names must build here. bin/diff execs the Lean oracle at
# run time and nothing else in this target's lane builds it, so the
# recipe runs the lake step itself; the epoch violation drives e2e,
# which needs the CA clients.
# The fast tier: violations backed by the second-scale binaries (unit,
# the strictness parsers, rsa_test, softmul_test, webpki_spki_test,
# webpki_sigalg_test, webpki_cert_test, the decomposed-multiply unit and
# ML-KEM binaries)
# and the codegen gate scripts, so the PR lane runs them. The diff,
# handshake_sequence and e2e-backed violations run in the nightly's
# test-invariants job — each of those targets is slow enough that a
# baseline plus a mutation pass costs real minutes — and the
# proof-backed ones in its test-invariants-proof-backed job.
#
# The fast tier and the not-proof-backed class run one violation per
# worker, half as many workers as cores. With --jobs above 1,
# test/violations.py runs each violation in a copy of the tree under
# bin/violations/, one copy per worker, and never edits the working tree;
# its docstring says what a copy holds. The fast tier took 13 minutes one
# violation at a time in CI's check job on a 4-core runner (run
# 36228452875). Half the cores, because many catch targets run parallel
# jobs of their own (semgrep, zig, the clang lint specs): on a 10-core Mac
# the fast tier took 1,158 s with one worker, 393 s with five and 489 s
# with ten.
VIOLATION_JOBS ?= $(shell n=$$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2); echo $$(( n > 1 ? n / 2 : 1 )))
# VIOLATION_SHARD=K/N runs the Kth of N parts of the fast tier or of the
# not-proof-backed class (test/violations.py --shard), and empty runs all
# of it. CI's mutants job runs the tier as six jobs, 1/6 to 6/6: as one
# job it checked 529 violations in 53 minutes on run 38334786704 and
# reached its 60-minute limit on run 38338501302, as three jobs it
# reached that limit again on de4ce730, and as four jobs two of them
# reached it on 519e4dc6. The nightly's
# test-invariants job runs the class as four jobs, 1/4 to 4/4: as one job
# it took 119 minutes of run 37605840873 for 818 violations, and from
# 2026-10-08 it reached its 150-minute limit each night.
VIOLATION_SHARD ?=
.PHONY: test-invariants-fast
test-invariants-fast: bin/unit bin/unit_ca bin/x509strict bin/x509strict_ecdsa bin/x509_client_test bin/x509_client_test_mldsa bin/rsa_test bin/drbg_test bin/handshake_strict_test bin/handshake_strict_webpki bin/webpki_session_test bin/webpki_resume_test bin/webpki_resume_tcp_nonblocking bin/webpki_auth_test bin/webpki_encrypted_exts_test bin/softmul_test bin/unit_ct_widemul bin/mlkem_test_ct_widemul bin/webpki_spki_test bin/webpki_sigalg_test bin/webpki_cert_test bin/x25519_equiv_test bin/rsa_equiv_test bin/rsa_sign_equiv_test bin/rsa_sign_test_host
	+python3 test/violations.py --tier=fast --jobs $(VIOLATION_JOBS) \
	  $(if $(VIOLATION_SHARD),--shard=$(VIOLATION_SHARD))

# Every violation but the proof-backed ones: the fast tier plus the
# handshake_sequence_test, diff and e2e-backed violations that cost
# minutes each. The nightly's test-invariants job runs this in four
# parts (VIOLATION_SHARD).
.PHONY: test-invariants-not-proof-backed
test-invariants-not-proof-backed: bin/unit bin/diff bin/tlsclient bin/tlsclient_ecdsa bin/tlsclient_ca bin/tlsclient_ca_ecdsa
ifeq ($(LAKE),)
	$(call REQUIRE_ON_CI,lake)
	@echo "SKIP test-invariants-not-proof-backed: lake not on PATH (install elan: https://leanprover.github.io)"
else
	# The examples link the packaged object, and RAND has no default, so
	# they cannot be prerequisites of a target invoked without one. check
	# builds them through the same recursion.
	$(MAKE) RAND=extern bin/example_psk bin/example_pinned bin/example_ca
	$(call REQUIRE_MATHLIB,test-invariants-not-proof-backed)
	cd spec/lean && $(LAKE) build
	+python3 test/violations.py --not-proof-backed --jobs $(VIOLATION_JOBS) \
	  $(if $(VIOLATION_SHARD),--shard=$(VIOLATION_SHARD))
endif

# The proof-backed violations, whose target is proof/prove-one.sh running
# one CBMC harness: they need cbmc on PATH, and kissat for the harness to
# verify inside the wrapper's clock. Without cbmc the baseline fails and
# the runner reports ERROR, never caught. Each run is a proof of minutes,
# twice, so the nightly gives the class its own job with its own timeout,
# test-invariants-proof-backed
# (https://github.com/c4milo/chapulin/issues/144). test/violations.py
# reads the class from each catches line, so a new proof-backed
# violation lands here without a Makefile edit. The class runs one
# violation at a time, in the working tree: proof/run.sh admits each
# proof against the whole machine's memory, so two at once could
# exhaust it.
.PHONY: test-invariants-proof-backed
test-invariants-proof-backed:
	+python3 test/violations.py --proof-backed

# The whole set, one class after the other. Two recipe lines rather than
# two prerequisites: the proof-backed class edits sources in the working
# tree, and the other class copies the working tree when it starts, so
# a copy made during a proof-backed edit would hold that edit. The
# classes must never run at the same time under make -j.
.PHONY: test-invariants
test-invariants:
	$(MAKE) test-invariants-not-proof-backed
	$(MAKE) test-invariants-proof-backed

# The nightly runs one job per slow proof, from a static matrix. A
# launch line added without a matching matrix entry would simply never
# run in CI, and nothing would say so. A sharded job can fail the same
# way: a shard that its matrix leaves out never runs, and the job stays
# green on the parts that it ran. tools/shard-matrix.py requires each
# shard list to be 1 to N, where the job passes "$SHARD/N", and requires
# the N parts to split their set. It also requires the recipe of the job's
# make target to pass the part to the tool, merges reach parts with each
# part absent, and requires always() in a job that needs a sharded job.
# Last, it gives proof/coverage.py's reach_table the stderr that cbmc
# wrote for each cause of a missing number, and requires the cell that
# names the cause. It also runs main over the same stderr, and requires
# exit 1 for a floored harness with no number or one under its floor
# (INV-54).
.PHONY: lint-matrix
lint-matrix:
	@python3 tools/shard-matrix.py
	@a=$$(awk '$$1=="launch" && $$2 ~ /^slow/ {print $$4}' proof/run.sh | sort | tr '\n' ' '); \
	 b=$$(sed -n 's/.*proof: \[\(.*\)\]/\1/p' .github/workflows/nightly.yml \
	      | tr -d ' ' | tr ',' '\n' | sort | tr '\n' ' '); \
	 if [ "$$a" != "$$b" ]; then \
	   echo "lint-matrix: nightly matrix and run.sh slow tier disagree"; \
	   echo "  run.sh:  $$a"; \
	   echo "  nightly: $$b"; \
	   exit 1; \
	 fi; \
	 echo "lint-matrix: nightly runs every slow proof"

# The nightly's report job files an issue only for the jobs in its needs
# list. A job left out of the list runs and goes red, and nothing says
# so: proof-reach ran that way from the day it was added.
# tools/nightly-report.py holds the list equal to the job set.
.PHONY: lint-nightly-report
lint-nightly-report:
	@python3 tools/nightly-report.py

# A violation whose target is a script must name every binary that script
# runs: a script runs no make, so the 'builds' line is the only thing that
# puts them on disk. A name missing there fails quietly, since the baseline
# runs a binary nobody built and that invariant loses its verdict.
.PHONY: lint-violation-builds
lint-violation-builds:
	+@python3 test/violations.py --lint-builds

# Every violation's edit still matches its file exactly once. The runner
# reports a stale edit too, but only after building that edit's target,
# which is minutes away and lives in check-slow; matching the text costs
# no build, so it belongs here. Three edits went stale in one day without
# this: two when a header's guard gained a condition, and one when five
# TRUST arms came to write the same filter line and an edit naming that
# line alone matched three of them.
.PHONY: lint-violation-anchors
lint-violation-anchors:
	+@python3 test/violations.py --lint-anchors

# The impact selection, checked against test/violations/ as its ground
# truth: every violation names a file and the target that objects when
# that file breaks, so the plan for that file must select that target. A
# plan that drops one would let an inner loop miss a failure the tree
# already knows about. It reads files and starts a few make invocations,
# a second or two, so check runs it rather than the slow tier.
# docs/impact.md says what selection is for and what it never replaces.
#
# The checker sits in test/ and its subject sits in tools/. CLAUDE.md
# puts dev tooling in tools/ and keeps a script with the thing it
# operates on; this one reads test/violations/ as its data, so it stays
# beside that data.
#
# The test reads the Makefile through make, the harnesses and the files
# they include, the violations, the scripts and git's view of the tree,
# so its stamp covers every file git does not ignore, with git's, make's
# and Python's versions (tools/stamp.py).
.PHONY: lint-impact
lint-impact:
	+@python3 tools/stamp.py lint-impact --content . --output 'git --version' \
	  --output 'make --version' --output 'python3 --version' -- python3 test/impact_test.py

# Every name in the code uses the term that programmers know: a buffer, a
# pending answer. tools/standard-terms.py holds the words it refuses.
.PHONY: lint-standard-terms
lint-standard-terms:
	@python3 test/standard_terms_test.py
	@python3 tools/standard-terms.py

# tools/stamp.py's reader of MAKEFLAGS, held to the forms GNU Make 3.81
# and 4 write, and run through the make on PATH. Under -n, -q or -t, make
# still runs a recipe line that holds $(MAKE), and a stamp written then
# records a pass that no check made. A key that misses a variable of
# make's command line takes the stamp of a run under another value. The
# test reads the two scripts and runs make and Python (tools/stamp.py).
.PHONY: lint-stamp
lint-stamp:
	@python3 tools/stamp.py lint-stamp --content tools/stamp.py --content test/stamp_test.py \
	  --output 'make --version' --output 'python3 --version' -- python3 test/stamp_test.py

# ---------------------------------------------------------------------------
# Codegen gates. Three leaks are instruction selection rather than source, so
# no source-level rule sees them (https://github.com/c4milo/chapulin/issues/53):
# a widening multiply or a division the compiler emits for a secret operand,
# the runtime-library call a core without a multiplier makes for `*`, and a
# conditional branch the compiler chooses for a select the source wrote as
# a mask (https://github.com/c4milo/chapulin/issues/141).
# lint-wide-multiply and lint-runtime-symbols read what the compiler emits.
#
# CODEGEN_SRCS is every source a key, a shared secret, a session secret or
# record plaintext passes through: the chain from ct.c and ct_wipe.c up to tls.c, plus
# drbg.c (the reference generator ships outside the packaged object, but a
# firmware that picks RAND=drbg compiles it) and softmul.c (the multiply
# itself, on a core with none). buf.c is in because the binder and the
# Finished bytes pass through wbuf; its only arithmetic is on lengths, so
# its ceiling is zero like the rest. aes.c, aes_extern.c and gcm.c
# are in because a -DCH_SUITE_AES_GCM build passes them a traffic key,
# and quic_aes_soft.c is in beside them, a table cipher whose ceiling was
# written down before any suite build existed (INV-26 in
# docs/invariants.md).
# its ceiling is zero like the rest. p256_field.c is in for the plainest
# reason: a P-256 private scalar and an ECDSA nonce are its operands, which
# is why it exists beside the verify-only p256.c rather than inside it.
# quic_token.c is in because the Retry token key, which the caller holds
# secret, passes through it on its way to hmac_sha256; it multiplies
# nothing, so its ceiling is zero.
# pem.c, base64.c, x509_pem.c and pem_files.c are in because
# ch_p256_key_from_pem passes a private key file through them. pem.c and
# base64.c decode its text, x509_pem.c copies the scalar out of its DER,
# and pem_files.c computes the scalar's point. base64.c also takes a
# count of zero conditional branches, because each character it decodes
# is a byte of the key file (docs/decisions.md 131). pem.c takes no count
# of branches. Its body loop branches on the class that base64.c gives a
# byte, above 63 for every byte outside the alphabet. So each test
# answers the same for every alphabet character, and a count cannot tell
# those branches from the parser's others. .semgrep/invariants.yml's
# inv-16-pem-body-class holds that the loop never tests the byte itself.
#
# WIDEMUL_PUBLIC is every other library source, each with the reason it
# may multiply or divide: its operands are bytes the peer sent in the
# clear.
#   p256.c, rsa.c, rsa_mont.c: public-key verify. Each does three wide
#     multiply-accumulates, measured, over a server or CA public key, a
#     transcript hash and a signature, and the client never signs, so
#     there is no signing entry point to add a secret to.
#   p384.c, p384_field.c, p384_wide_field.c, p384_wide_point.c,
#     p384_wide_verify.c, rsa_pkcs1.c: the same verify-only shape for the
#     signatures a public chain carries under TRUST=webpki — a CA's key,
#     a certificate's digest and its signature, every byte from the wire
#     or from the caller's anchor table, and the client never signs.
#   dnssec.c, rsa_mont64_exp.c, sha1.c: a DNSSEC check, over the
#     key's modulus and exponent and a signature from a zone, all public
#     (https://github.com/c4milo/chapulin/issues/189).
#   jws.c: a JWS check, over a public key, a token's signing input and
#     its signature. The check holds no secret of its own, and it runs
#     the verifiers dnssec.c runs (docs/decisions.md 221).
#   x509_end_point.c: the tls-server-end-point channel binding, a hash
#     of a server's certificate, which the server sends in the clear
#     (docs/decisions.md 222).
#   x509_fields.c, x509_fields_text.c, x509_fields_values.c,
#     x509_fields_content.c, x509_fields_calls.c: the ranges of a
#     certificate's fields, the characters of its strings, the values of
#     five of its extensions and the DER rules of each value, for a caller
#     that reads a certificate its peer sent in the clear
#     (docs/decisions.md 259).
#   x509_extension_*.c: the notation of an extension's value, in the
#     same certificate (docs/decisions.md 264).
#   x509_public_key_check.c: the form of the key in the same
#     certificate, which it hands to each curve's check of a public point
#     (docs/decisions.md 266).
#   x509_fields_time.c: the fields of a date in the same certificate
#     (docs/decisions.md 279).
#   x509_fields_arcs.c: the arcs of an identifier in the same
#     certificate (docs/decisions.md 281).
#   mldsa.c, mldsa_poly.c: ML-DSA-87 verify. Every product is over the
#     public key, the message's mu and the signature, and no file here
#     signs (docs/decisions.md 154).
#   x509.c, x509_der.c, x509_ca.c: the certificate readers. The
#     certificate is public too (gcc lowers x509_der.c's decimal date
#     digits to two madd on mips32r2, and nothing there is secret).
#     x509_pem.c reads a private key's DER through x509_der.c's readers.
#     They judge its tags and lengths and the constants around the
#     scalar, and never read the scalar's bytes as values.
#   x509_client.c, x509_client_ecdsa.c, x509_client_rsa.c: x509.c's text
#     compiled once more for the chain a client sends, and the call that
#     picks a copy (docs/decisions.md 257). That chain is public too.
#   pem_blocks.c: the text around a chain's and a bundle's CERTIFICATE
#     blocks, every byte of it public. pem.c left this list when it began
#     to decode key files (docs/decisions.md 131).
#   webpki_spki.c, webpki_sigalg.c: a public chain's keys, signature
#     algorithms and signatures under TRUST=webpki. The reader doubles a
#     coordinate length; the dispatch hashes a certificate's TBS bytes
#     and hands them, a CA's key and the signature to the three verifiers
#     above. Every byte is from the wire or from the caller's anchor
#     table.
#   webpki_time.c, webpki_name.c: a certificate's dates and names, the
#     caller's clock and the caller's hostname, under TRUST=webpki. The
#     date packer multiplies decimal fields by constants and the clock
#     conversion divides, every operand public.
#   webpki_ext.c, webpki_cert.c: one certificate's fields and extensions
#     under TRUST=webpki. The extension walk multiplies a
#     pathLenConstraint's high octet by 256, and every byte either file
#     reads is from the wire.
#   webpki.c: the chain walk under TRUST=webpki. It multiplies the two
#     high octets of a CertificateEntry's u24 length, and compares
#     Names, dates and depths. A public chain is public: every byte it
#     reads is from the wire or from the caller's anchor table, and it
#     never sees a key, a shared secret or record plaintext.
#   webpki_cfg.c: the configuration rules under TRUST=webpki. It reads
#     the caller's configuration alone and compares ALPN names.
#   webpki_pin.c: SPKI pins and RFC 7250 raw public keys under
#     TRUST=webpki. It hashes a server's public key and compares the
#     hash with the caller's pins, which are hashes of public keys too.
#   peer_chain.c: the copy of the certificates a session verified to
#     the caller's buffer, and its reader. Every byte it reads is a
#     certificate from the wire or the buffer's own lengths.
#   srv_parser.c, srv_parser_ext.c, srv_message.c, srv_cookie.c,
#     srv_ticket.c, srv_auth.c, srv_resume.c, srv_kex.c, srv_alpn.c,
#     srv_client_auth.c, srv_client_auth_device.c,
#     srv_client_auth_mldsa.c, srv_flight.c,
#     srv_handshake.c, srv.c: the ROLE=server protocol files. They are
#     parsers and builders, and the transcript hash, the verify_data, the
#     cookie MAC, the ticket's PSK, the binder and the key exchange's
#     shared secrets pass through them, so they take a ceiling here.
#     They take no conditional-branch count, for the reason BRANCH_SRCS
#     gives below: they branch on lengths, types and states the peer
#     sent in the clear.
#   quic_initial.c, quic_retry.c: the Initial packet path and the Retry
#     tag check, the only two library sources INV-26 lets call those
#     entries. They see the same three keys and the packet bytes that
#     travel under them, which RFC 9001 §5 says have neither
#     confidentiality nor integrity protection.
#   build.c: the build record, one const struct of sizes and bounds the
#     compiler computes (docs/decisions.md 56). It defines no function,
#     so a gate would count nothing in it, and no byte of it depends on
#     a key or a peer.
# A secret arriving in any of these is a design change, and this list is
# where it lands. Until https://github.com/c4milo/chapulin/issues/85 the
# gate read four files and the rest went unmeasured.
#
# Both lists are hand-kept, so lint-codegen-partition holds them to a
# partition of the library sources: every source is in exactly one, and
# every entry names a source. Without it a new secret-bearing file was
# measured by neither gate until someone added it
# (https://github.com/c4milo/chapulin/issues/143).
#
# Ceilings are file:count and hold on every spec below unless
# WIDEMUL_CEILING_SPEC names the spec and file. Going over fails. Coming in
# under only prints, because the only non-zero entries are multiplies whose
# lowering is a compiler choice, and zero cannot be undershot, so every
# other module is held exactly. The divisions take a count and a ceiling of
# their own, DIVIDE_CEILING below.
WIDEMUL_CEILING := src/ct.c:0 src/ct_wipe.c:0 src/sha256.c:0 src/sha3.c:0 src/hkdf.c:0 src/chacha20.c:0 src/poly1305.c:0 src/aead.c:0 \
                   src/x25519.c:0 src/p256_field.c:0 src/mlkem.c:0 src/mlkem_poly.c:0 src/mlkem_sample.c:0 src/buf.c:0 src/record.c:0 src/keysched.c:0 src/io.c:0 \
                   src/session.c:0 src/handshake_message.c:0 src/handshake_parser.c:0 src/handshake_parser_ee.c:0 src/handshake_record.c:0 \
                   src/handshake_auth.c:0 src/handshake_auth_content.c:0 src/handshake_flight.c:0 src/handshake_flight_last.c:0 src/handshake.c:0 src/handshake_post.c:0 \
                   src/tls.c:0 src/tls_entry.c:0 src/session_report.c:0 src/tls_write.c:0 src/drbg.c:0 src/softmul.c:0 src/tcp_nonblocking.c:0 src/tcp_entry.c:0 src/tcp_nonblocking_frame.c:0 src/tcp_read.c:0 src/tcp_seal.c:0 \
                   src/tcp_nonblocking_step.c:0 \
                   src/quic_keys.c:0 src/quic_packet.c:0 src/quic_config.c:0 src/quic_step.c:0 src/quic.c:0 src/quic_entry.c:0 \
                   src/quic_fail.c:0 src/srv_quic.c:0 src/quic_token.c:0 src/srv_tcp_nonblocking.c:0 \
                   src/aes.c:0 src/quic_aes_soft.c:0 src/aes_extern.c:0 src/gcm.c:0 \
                   src/srv_parser.c:0 src/srv_parser_ext.c:0 src/srv_message.c:0 src/srv_cookie.c:0 \
                   src/srv_ticket.c:0 src/srv_resume.c:0 src/srv_kex.c:0 src/srv_alpn.c:0 src/srv_client_auth.c:0 \
                   src/srv_client_auth_device.c:0 src/srv_client_auth_mldsa.c:0 \
                   src/srv_auth.c:0 src/srv_mldsa.c:0 src/srv_out.c:0 src/srv_flight.c:0 src/srv_handshake.c:0 src/srv.c:0 src/rsa_sign.c:0 src/rsa_pss_encode.c:0 \
                   src/p256_scalar.c:0 src/p256_point.c:0 src/p256_sign.c:0 src/p256_ecdh.c:0 src/webpki_ticket.c:0 \
                   src/sha512.c:0 src/sha512_compress.c:0 src/handshake_groups.c:0 src/handshake_client_auth.c:0 \
                   src/pem.c:0 src/base64.c:0 src/x509_pem.c:0 src/pem_files.c:0 $(addsuffix :0,$(MLDSA_SIGN_SRCS))
# The wide X25519 field, x25519_wide.c, is one of three secret-bearing sources
# no spec in WIDEMUL_SPECS can compile: its products are unsigned __int128,
# which no 32-bit target has, and it compiles only in a host object, which
# cpu_cfg.h refuses on every one of them. WIDE64_SPECS below measure it
# instead, on 64-bit targets, and this list is what they compile,
# file:ceiling as above. Its multiply is the 64x64->128 instruction the
# session's multiply bit states, so that spec's tokens are
# the divisions and the 128-bit runtime calls, and the ceiling is zero.
# The others are a host object's vector paths, chacha20_vector.c,
# chacha20_avx2.c, poly1305_vector.c and mlkem_vector.c: they need NEON,
# SSE2 or AVX2, which no 32-bit spec targets, and the arm64 and x86-64
# specs have. chacha20_avx2.c compiles to nothing on arm64 and, under its
# own target attribute, to the AVX2 kernel on x86-64 (docs/decisions.md
# 90), and chacha20_avx512.c the same way to the AVX-512 kernel.
# chacha20_vector.c and the two kernels multiply nothing.
# mlkem_vector.c multiplies 16-bit lanes alone, which these specs do not
# count, and divides nothing (docs/decisions.md 101). mldsa_vector.c
# multiplies 32-bit lanes alone, on NEON for arm64 and on AVX2 for x86-64,
# which these specs do not count either, and divides nothing
# (docs/decisions.md 172 and 174). keccak_avx2.c and
# mlkem_avx2.c, the four-way Keccak and ML-KEM's copy over it, compile to
# nothing on arm64, and on x86-64 the first multiplies nothing and the
# second holds mlkem.c's text, whose products these specs count no more
# than mlkem_vector.c's (docs/decisions.md 107). mldsa_avx2.c, ML-DSA-87's
# sampler of A over the four-way Keccak, compiles to nothing on arm64, and
# on x86-64 multiplies and divides nothing (docs/decisions.md 178).
# keccak_neon.c, mlkem_neon.c and mldsa_neon.c, the multi-state Keccak and
# its two samplers, compile to nothing on x86-64, and on arm64 multiply and
# divide nothing (docs/decisions.md 198 and 343).
# poly1305_vector.c compiles to nothing under its own name: a host object
# holds it as poly1305_vector_native.c alone, and the entry here holds
# that, because the file would compile to its four branches if
# poly1305_vector.h turned the path on outside the native copy. So the
# four ceilings are zero too. poly1305_avx2.c, the AVX2 Poly1305, is
# the same under its own name on both specs, and its native copy has a
# body on x86-64 alone (docs/decisions.md 110). So are poly1305_ifma.c,
# the AVX-512 IFMA Poly1305, and its native copy, whose products are
# VPMADD52LUQ and VPMADD52HUQ, which these specs do not count either.
#
# A host object's native copies join this list (docs/decisions.md 87 and
# 89). A host object targets arm64 or x86-64, so no 32-bit spec compiles a
# copy, and the 64-bit specs are the targets the copies run on. What they
# hold for a copy is its branch count, as for the vector paths.
# poly1305_vector_native.c and poly1305_avx2_native.c multiply on the
# 32x32->64 widening multiply, scalar and vector, that the session's
# multiply bit states, which these specs count no more than
# x25519_wide.c's; they divide nothing and call no runtime routine.
#
# A host object's hash sources join it too (docs/decisions.md 93):
# sha256_hw.c, whose SHA-256 instructions no 32-bit spec targets and which
# compiles under its own target attribute on both 64-bit specs,
# sha512_hw.c, which does the same on arm64 and on x86-64 is sha512.c's
# first arm compiled once more, sha512_avx2.c, the kernel that arm
# compresses on, which has a body on x86-64 alone (docs/decisions.md
# 128), and hkdf_hw.c and keysched_hw.c, the copies of hkdf.c and
# keysched.c over them, which hash_hw.h refuses outside a host object.
# They multiply and divide nothing, and what the specs hold for each is
# its branch count.
#
# The wide P-256 files join it for x25519_wide.c's reason
# (docs/decisions.md 94): their products are unsigned __int128, and they
# compile only in a host object. They divide nothing and call no runtime
# routine, so their ceilings are zero.
# rsa_mont64.c, RSA's Montgomery arithmetic on 64-bit words, joins it for
# x25519_wide.c's reasons (docs/decisions.md 95): its products are
# unsigned __int128 and its body sits behind -DCH_CPU_RUNTIME. Its
# multiply is the same 64x64->128 instruction, so its tokens are the
# divisions and the 128-bit runtime calls too, and its ceiling is zero.
# rsa_sign64.c, the signer on those words, multiplies only through
# rsa_mont64.c and joins on the same terms. rsa_ifma.c, the public
# operation on AVX-512 IFMA, compiles to nothing on arm64, and on x86-64
# its body sits behind -DCH_CPU_RUNTIME. Its scalar products are
# ct_mul128's 64x64->128 multiply and its lanes' are VPMADD52LUQ and
# VPMADD52HUQ, it divides nowhere, and it calls no 128-bit runtime
# routine, so its ceiling is zero too. rsa_ifma_sign.c, the signer's
# exponentiations on AVX-512 IFMA, joins on rsa_ifma.c's terms: its
# products are the same, through rsa_ifma_product.h, and the rest of the
# file multiplies through rsa_mont64.c. avx512_wipe.c, the wipe of the
# vector registers, compiles to nothing on arm64 and to one block of
# assembly on x86-64, behind -DCH_CPU_RUNTIME. It multiplies and divides
# nothing, so its ceiling is zero.
#
# sha512_compress_blocks.c, the SHA-512 compression function a host object
# runs in every session (docs/decisions.md 127), joins it because its body
# sits behind -DCH_CPU_RUNTIME, which cpu_cfg.h refuses on every 32-bit
# target. It adds, rotates, shifts and combines 64-bit words and
# multiplies and divides nothing, so its ceiling is zero, and what the
# specs hold is its branch count.
#
# base64_codec.c, base64url for a JWS (docs/decisions.md 221), joins it
# because its body sits behind -DCH_JWS, which jws.h refuses outside a
# host object. A token is a bearer credential, so its bytes pass through
# the file as secrets. It multiplies and divides nothing at run time, a
# division by 3 among them, which a compiler writes as a widening multiply:
# the encoder counts its groups by subtraction. So its ceiling is zero. It
# takes no branch count, as pem.c takes none: its loops branch on the
# lengths, and once on whether the decoder refused the text. The character
# functions it calls are base64.c's, whose count of branches is zero, and
# base64.c@host compiles them under -DCH_JWS.
#
# scram.c and pbkdf2.c, the parts of SCRAM-SHA-256 (docs/decisions.md
# 222), join it on base64_codec.c's terms: their bodies sit behind
# -DCH_SCRAM, which scram.h refuses outside a host object, and a password
# and the keys derived from it pass through them. They forward to
# sha256.c through its _cpu entries, XOR bytes and copy them, and
# multiply and divide nothing, so each ceiling is zero. They take no
# branch count: their branches read the cpu value, the iteration count
# and the lengths, which are public, and they hold no masked select for a
# compiler to write as a jump.
# base64_codec.c compiles under both axes' defines here, so the count
# reads both of its codecs. jws_sign.c, the JWS signer's dispatcher
# (docs/decisions.md 223), joins on the same terms: a private key and the
# noise pass through it to the signers, and it copies bytes and multiplies
# nothing. hash.c, the hashes, HMAC and HKDF as public calls
# (docs/decisions.md 246), joins on the same terms: its body sits behind
# -DCH_HASH, which hash.h refuses outside a host object, and a key or a
# secret a program derives passes through it to sha256.c, sha512.c, sha3.c
# and hkdf.c. It copies a pointer and a value, and multiplies and divides
# nothing. The host copy of hkdf.c and hkdf_hw.c compile under -DCH_HASH
# too, so the count reads HMAC-SHA-512.
#
# The AES instructions' six files, AES_HW_SRCS, joined it from
# WIDEMUL_PUBLIC for their division count (docs/decisions.md 156): aes_hw.c,
# the forward cipher; ghash_hw.c, GHASH's multiply on the carry-less
# multiply; gcm_hw.c, counter mode and the seal's and the open's loops;
# gcm_vaes.c, those loops on x86-64's 256-bit VAES and VPCLMULQDQ; and
# gcm_avx512.c and gcm_avx512_kernel.c, the whole seal and the whole open on
# the 512-bit ones (docs/decisions.md 130). INV-26 admits three public keys
# to them, and in a SUITE=aesgcm object the traffic keys, which a session
# runs on them only under its caller's CH_CPU_CONSTANT_TIME_AES
# (docs/decisions.md 89). No 32-bit spec targets a core with the
# instructions, and cpu_cfg.h stops their define there, so these two specs
# are the ones that can read them. Each compiles under the defines of a QUIC
# host object with the suite, as aes.c@host does. They divide nothing, so
# each ceiling is zero. They take no branch count: they are not in
# BRANCH_SRCS, and their branches read the round count, the block count,
# the lengths and loop indices alone. The taint lane runs them under
# Valgrind where its virtual CPU has their instructions (make ct-taint,
# docs/decisions.md 155), and bin/aes_equiv_test, bin/ghash_equiv_test,
# bin/gcm_avx512_equiv_test, bin/quic_test_hw and the host Wycheproof test
# hold their bytes. None of these measures timing (docs/quic.md, "What the
# AES axis proves").
WIDE64_CEILING := src/x25519_wide.c:0 src/x25519_adx.c:0 src/rsa_mont64_adx.c:0 src/chacha20_vector.c:0 src/chacha20_sve2.c:0 src/chacha20_avx2.c:0 src/chacha20_avx512.c:0 \
                  src/poly1305_vector.c:0 \
                  src/poly1305_avx2.c:0 src/poly1305_native.c:0 src/mlkem_poly_native.c:0 \
                  src/poly1305_vector_native.c:0 src/poly1305_avx2_native.c:0 src/poly1305_ifma.c:0 \
                  src/poly1305_ifma_native.c:0 src/sha256_hw.c:0 src/sha512_hw.c:0 src/hkdf_hw.c:0 src/keysched_hw.c:0 src/rsa_mont64.c:0 \
                  src/rsa_mont64_blocks.c:0 src/rsa_mont64_addcarry.c:0 src/rsa_sign64.c:0 src/rsa_sign64_wipe.c:0 src/rsa_ifma.c:0 src/rsa_ifma_sign.c:0 \
                  src/rsa_avx2.c:0 src/aead_avx2.c:0 src/aead_avx512.c:0 \
                  src/sha3_hw.c:0 src/mlkem_vector.c:0 src/mldsa_vector.c:0 \
                  src/keccak_avx2.c:0 src/keccak_avx512.c:0 src/mlkem_avx2.c:0 src/mldsa_avx2.c:0 src/avx512_wipe.c:0 \
                  src/sha512_compress_blocks.c:0 \
                  src/base64_codec.c:0 src/scram.c:0 src/pbkdf2.c:0 src/jws_sign.c:0 src/hash.c:0 src/xchacha20.c:0 src/xwing.c:0 src/aes256_gcm.c:0 src/certificate_request.c:0 src/certificate_sign.c:0 src/ca_certificate_sign.c:0 src/tbs_certificate.c:0 src/certificate_write.c:0 src/p256_key_pem.c:0 \
                  src/keccak_neon.c:0 src/mlkem_neon.c:0 src/mldsa_neon.c:0 \
                  src/sha512_avx2.c:0 $(addsuffix :0,$(AES_HW_SRCS)) \
                  $(addsuffix :0,$(P256_WIDE_SRCS)) \
                  $(addsuffix :0,$(P521_ECDH_SRCS) $(P521_ECDH_SRCS:.c=_native.c))
# Files the two 64-bit specs compile once more under other defines, each
# entry name:ceiling, whose name is a file, an @ and a tag.
# lint-wide-multiply compiles the file before the @ under the defines
# WIDEMUL_DEFINES gives the whole name, and records its counts under the
# whole name, which BRANCH_SRCS and BRANCH_CEILING name too. The file
# keeps its own entry in WIDE64_CEILING, which is the one
# lint-codegen-partition reads.
# rsa_ifma.c@512 is rsa_ifma.c at the 512-byte bound of a TRUST=webpki
# object: its copies of the product for nine and ten registers exist
# there alone, and the shared flags compile the file at the 384-byte
# bound. rsa_ifma_sign.c@512 is rsa_ifma_sign.c at the same bound, which a
# ROLE=both TRUST=webpki object compiles: its copy of the pair for five
# registers exists there alone. rsa_avx2.c@512 is rsa_avx2.c at the same
# bound, where its copies for digits of 27 bits exist alone
# (docs/decisions.md 122). rsa_sign64.c@512 is rsa_sign64.c at that bound:
# at -O2 the loop over a table entry's words holds one more test of the
# word count for each four words a prime may hold.
# WIDE64_HOST_COPIES are the BRANCH_SRCS files of WIDEMUL_CEILING that a
# host object compiles too, and each has an entry here, `<file>@host`: the
# file under its own name and -DCH_CPU_RUNTIME, with the defines its own
# entry takes. Each keeps its entry in WIDEMUL_CEILING, which the 32-bit
# specs compile and lint-codegen-partition reads. A host object runs these
# files in a session whose ch_cfg.cpu lacks the bit that picks a faster
# path, and some in every session, and until docs/decisions.md 125 and 126
# no spec compiled one for a 64-bit target: clang for x86-64 wrote a jump
# on a secret in two of them. aes.c@host, gcm.c@host and
# quic_packet.c@host take the QUIC and the SUITE=aesgcm defines together,
# so the count reads the text that carries a traffic key beside the text
# that carries a public one.
# quic_aes_soft.c and aes_extern.c have no entry: a host object runs the
# first under public keys alone, and no host object holds the second.
# sha512.c@host is sha512.c's first arm, the framing that copies with
# memcpy and wipes the stack below each compression call, and the 32-bit
# specs read the file's second arm, a device object's, under its own
# name. sha512_compress.c has no entry since docs/decisions.md 127: a
# host object compiles sha512_compress_blocks.c in its place, which
# WIDE64_CEILING holds.
WIDE64_HOST_COPIES := src/x25519.c src/mlkem_poly.c src/ct.c src/ct_wipe.c src/sha256.c src/sha3.c src/hkdf.c src/chacha20.c \
                      src/poly1305.c src/aead.c src/mlkem.c src/mlkem_sample.c src/drbg.c src/rsa_sign.c src/rsa_pss_encode.c src/aes.c src/gcm.c src/p256_field.c \
                      src/p256_scalar.c src/sha512.c src/quic_packet.c src/base64.c $(MLDSA_SIGN_SRCS)
WIDE64_REBUILT := src/rsa_ifma.c@512:0 src/rsa_ifma_sign.c@512:0 src/rsa_avx2.c@512:0 src/rsa_sign64.c@512:0 \
                  $(addsuffix @host:0,$(WIDE64_HOST_COPIES))
# The sources the 32-bit specs compile, which lint-runtime-symbols compiles
# for rv32ic too, and the whole codegen list, which lint-codegen-partition
# holds to a partition of the library sources.
CODEGEN32_SRCS := $(foreach e,$(WIDEMUL_CEILING),$(firstword $(subst :, ,$(e))))
CODEGEN_SRCS := $(CODEGEN32_SRCS) $(foreach e,$(WIDE64_CEILING),$(firstword $(subst :, ,$(e))))
# Per-file defines both gates below add for one file alone, file:defines,
# in the shape WIDEMUL_CEILING_SPEC uses for per-spec ceilings. Each gate
# compiles every CODEGEN_SRCS file under one fixed flag set that names no
# transport and no role, and two groups of entries above hold nothing
# without their own define. The QUIC entries need
# -DCH_TRANSPORT_QUIC_NONBLOCKING: CH_LEVEL_*, the ch_quic struct and the QUIC
# ch_cfg fields all sit behind it, and the four AES entries guard their
# whole body on it. aes_extern.c takes the SUITE=aesgcm AES=extern
# defines instead: its body sits behind -DCH_AES_EXTERN, and the suite
# define adds the AES-256 pair a suite object compiles, so the count
# reads the text that carries a traffic key and not an empty file. The
# server entries need -DCH_ROLE_SERVER
# for the same reason, and preprocess to an empty file without it;
# srv_quic.c and quic_token.c need both defines. webpki_ticket.c needs
# -DCH_TRUST_WEBPKI, because the ch_cfg hostname and anchor fields it
# hashes exist only under that define, and handshake_groups.c needs it
# because its body sits behind CH_KEX_TWO_GROUPS, which that define sets.
# handshake_client_auth.c needs it because its whole body sits behind it.
# chacha20_vector.c, chacha20_avx2.c and chacha20_avx512.c need -DCH_CPU_RUNTIME, because
# their whole bodies sit behind that define, and poly1305_vector.c takes
# it to be read as a host object would compile it under its own name.
# Adding any of the three to the shared line would break record.c, io.c,
# session.c, handshake.c and tls.c, which are on the same list and
# compile only without the transport and role defines, and
# quic_aes_soft.c, which preprocesses to an empty file under
# -DCH_AES_EXTERN.
# The native copies of a host object need -DCH_CPU_RUNTIME, because ct.h
# refuses a native copy anywhere else, and x25519_wide.c, rsa_mont64.c,
# rsa_sign64.c, rsa_ifma.c and avx512_wipe.c need it because their whole
# bodies sit behind that define.
# sha256_hw.c needs it for that reason too, and hkdf_hw.c and keysched_hw.c
# because hash_hw.h refuses a copy without it; the two copies take
# -DCH_HASH_SHA384 as hkdf.c and keysched.c do, so the count reads both
# hashes' arms. sha512_compress_blocks.c and sha512_avx2.c need it because
# their whole bodies sit behind that define, and in sha512.c@host the
# define is what picks the file's first arm.
WIDEMUL_NATIVE_DEFINES := -DCH_CPU_RUNTIME
WIDE64_HOST_AES_DEFINES := -DCH_CPU_RUNTIME$(COMMA)-DCH_TRANSPORT_QUIC_NONBLOCKING$(COMMA)-DCH_SUITE_AES_GCM
# webpki_ticket.c, handshake_groups.c and handshake_client_auth.c carry
# -UCH_KEX_PQ because the codegen lints compile every source with
# -DCH_KEX_PQ and cfg.h refuses it beside -DCH_TRUST_WEBPKI: that
# client offers both groups in every build (docs/decisions.md 53). The server
# entries need no such flag. -DCH_KEX_PQ chooses a client's group, and a
# server source holds both groups whatever it says (docs/decisions.md 54).
WIDEMUL_DEFINES := src/quic_keys.c:-DCH_TRANSPORT_QUIC_NONBLOCKING src/quic_packet.c:-DCH_TRANSPORT_QUIC_NONBLOCKING \
                   src/quic_config.c:-DCH_TRANSPORT_QUIC_NONBLOCKING src/quic_step.c:-DCH_TRANSPORT_QUIC_NONBLOCKING \
                   src/quic.c:-DCH_TRANSPORT_QUIC_NONBLOCKING src/quic_entry.c:-DCH_TRANSPORT_QUIC_NONBLOCKING src/quic_fail.c:-DCH_TRANSPORT_QUIC_NONBLOCKING \
                   src/srv_quic.c:-DCH_ROLE_SERVER$(COMMA)-DCH_TRANSPORT_QUIC_NONBLOCKING \
                   src/quic_token.c:-DCH_ROLE_SERVER$(COMMA)-DCH_TRANSPORT_QUIC_NONBLOCKING \
                   src/aes.c:-DCH_TRANSPORT_QUIC_NONBLOCKING src/quic_aes_soft.c:-DCH_TRANSPORT_QUIC_NONBLOCKING \
                   src/aes_extern.c:$(AES_EXTERN_SUITE_ENTRY) \
                   src/gcm.c:-DCH_TRANSPORT_QUIC_NONBLOCKING \
                   src/srv_parser.c:-DCH_ROLE_SERVER src/srv_parser_ext.c:-DCH_ROLE_SERVER \
                   src/srv_message.c:-DCH_ROLE_SERVER \
                   src/srv_cookie.c:-DCH_ROLE_SERVER src/srv_auth.c:-DCH_ROLE_SERVER \
                   src/srv_ticket.c:-DCH_ROLE_SERVER \
                   src/srv_resume.c:-DCH_ROLE_SERVER src/srv_out.c:-DCH_ROLE_SERVER \
                   src/srv_kex.c:-DCH_ROLE_SERVER src/srv_alpn.c:-DCH_ROLE_SERVER src/srv_flight.c:-DCH_ROLE_SERVER \
                   src/srv_client_auth.c:-DCH_ROLE_SERVER$(COMMA)-DCH_ROLE_BOTH$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/srv_client_auth_device.c:-DCH_ROLE_SERVER \
                   src/srv_handshake.c:-DCH_ROLE_SERVER \
                   src/srv.c:-DCH_ROLE_SERVER src/webpki_ticket.c:-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/hkdf.c:-DCH_HASH_SHA384 src/keysched.c:-DCH_HASH_SHA384 \
                   src/handshake_groups.c:-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/handshake_client_auth.c:-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/chacha20_vector.c:-DCH_CPU_RUNTIME src/chacha20_sve2.c:-DCH_CPU_RUNTIME \
                   src/chacha20_avx2.c:-DCH_CPU_RUNTIME \
                   src/chacha20_avx512.c:-DCH_CPU_RUNTIME \
                   src/poly1305_vector.c:-DCH_CPU_RUNTIME src/poly1305_avx2.c:-DCH_CPU_RUNTIME \
                   src/poly1305_ifma.c:-DCH_CPU_RUNTIME src/aead_avx2.c:-DCH_CPU_RUNTIME \
                   src/aead_avx512.c:-DCH_CPU_RUNTIME \
                   src/x25519_wide.c:-DCH_CPU_RUNTIME src/x25519_adx.c:-DCH_CPU_RUNTIME src/rsa_mont64_adx.c:-DCH_CPU_RUNTIME src/rsa_mont64.c:-DCH_CPU_RUNTIME src/rsa_mont64_blocks.c:-DCH_CPU_RUNTIME \
                   src/rsa_mont64_addcarry.c:-DCH_CPU_RUNTIME$(COMMA)-DRSA_MONT64_ADDCARRY=1$(COMMA)-DRSA_MONT64_BLOCKS=0 \
                   $(addsuffix :-DCH_CPU_RUNTIME,$(P256_WIDE_SRCS)) \
                   src/rsa_sign64.c:-DCH_CPU_RUNTIME src/rsa_sign64_wipe.c:-DCH_CPU_RUNTIME src/rsa_ifma.c:-DCH_CPU_RUNTIME \
                   src/avx512_wipe.c:-DCH_CPU_RUNTIME \
                   src/rsa_avx2.c:-DCH_CPU_RUNTIME src/rsa_avx2.c@512:-DCH_CPU_RUNTIME$(COMMA)-DCH_RSA_MODULUS_MAX=512 \
                   src/rsa_ifma.c@512:-DCH_CPU_RUNTIME$(COMMA)-DCH_RSA_MODULUS_MAX=512 \
                   src/rsa_ifma_sign.c:-DCH_CPU_RUNTIME \
                   src/rsa_ifma_sign.c@512:-DCH_CPU_RUNTIME$(COMMA)-DCH_RSA_MODULUS_MAX=512 \
                   src/rsa_sign64.c@512:-DCH_CPU_RUNTIME$(COMMA)-DCH_RSA_MODULUS_MAX=512 \
                   $(addsuffix @host:-DCH_CPU_RUNTIME,$(filter-out src/hkdf.c src/aes.c src/gcm.c src/quic_packet.c src/base64.c,$(WIDE64_HOST_COPIES))) \
                   src/base64.c@host:-DCH_CPU_RUNTIME$(COMMA)-DCH_JWS \
                   src/base64_codec.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_JWS$(COMMA)-DCH_SCRAM$(COMMA)-DCH_TRUST_WEBPKI \
                   src/scram.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_SCRAM$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/jws_sign.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_JWS$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-DCH_ROLE_SERVER$(COMMA)-DCH_ROLE_BOTH$(COMMA)-UCH_KEX_PQ \
                   src/pbkdf2.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_SCRAM$(COMMA)-DCH_TRUST_WEBPKI \
                   src/hash.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_HASH$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/xchacha20.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_XCHACHA20$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/xwing.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_XWING$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/aes256_gcm.c:$(WIDE64_HOST_AES_DEFINES)$(COMMA)-DCH_AES256_GCM$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/certificate_request.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_CERTIFICATE_REQUEST$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/certificate_sign.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_CERTIFICATE_REQUEST$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/ca_certificate_sign.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_CERTIFICATE_REQUEST$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/tbs_certificate.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_CERTIFICATE_REQUEST$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/certificate_write.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_CERTIFICATE_REQUEST$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/p256_key_pem.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_CERTIFICATE_REQUEST$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   src/hkdf.c@host:-DCH_CPU_RUNTIME$(COMMA)-DCH_HASH_SHA384$(COMMA)-DCH_HASH \
                   src/aes.c@host:$(WIDE64_HOST_AES_DEFINES) src/gcm.c@host:$(WIDE64_HOST_AES_DEFINES) \
                   src/quic_packet.c@host:$(WIDE64_HOST_AES_DEFINES) \
                   $(foreach f,$(WIDEMUL_COPIED),$(f:.c=_native.c):$(WIDEMUL_NATIVE_DEFINES)) \
                   src/poly1305_vector_native.c:$(WIDEMUL_NATIVE_DEFINES) \
                   src/poly1305_avx2_native.c:$(WIDEMUL_NATIVE_DEFINES) \
                   src/poly1305_ifma_native.c:$(WIDEMUL_NATIVE_DEFINES) \
                   src/sha256_hw.c:-DCH_CPU_RUNTIME src/sha512_hw.c:-DCH_CPU_RUNTIME \
                   src/sha512_avx2.c:-DCH_CPU_RUNTIME \
                   src/sha512_compress_blocks.c:-DCH_CPU_RUNTIME \
                   src/sha3_hw.c:-DCH_CPU_RUNTIME \
                   src/keccak_avx2.c:-DCH_CPU_RUNTIME src/keccak_avx512.c:-DCH_CPU_RUNTIME src/mlkem_avx2.c:-DCH_CPU_RUNTIME \
                   src/mldsa_avx2.c:-DCH_CPU_RUNTIME \
                   src/keccak_neon.c:-DCH_CPU_RUNTIME src/mlkem_neon.c:-DCH_CPU_RUNTIME src/mldsa_neon.c:-DCH_CPU_RUNTIME \
                   src/mlkem_vector.c:-DCH_CPU_RUNTIME src/mldsa_vector.c:-DCH_CPU_RUNTIME \
                   src/hkdf_hw.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_HASH_SHA384$(COMMA)-DCH_HASH \
                   src/keysched_hw.c:-DCH_CPU_RUNTIME$(COMMA)-DCH_HASH_SHA384 \
                   src/pem_files.c:-DCH_ROLE_SERVER$(COMMA)-DCH_ROLE_BOTH$(COMMA)-DCH_TRUST_WEBPKI$(COMMA)-UCH_KEX_PQ \
                   $(addsuffix :$(WIDE64_HOST_AES_DEFINES),$(AES_HW_SRCS))
WIDEMUL_PUBLIC := src/p256.c src/rsa.c src/rsa_mont.c src/rsa_mont64_exp.c src/dnssec.c src/sha1.c src/jws.c src/x509_end_point.c src/x509_fields.c src/x509_fields_text.c src/x509_fields_values.c src/x509_fields_content.c src/x509_fields_calls.c $(X509_EXTENSION_SRCS) src/x509_public_key_check.c src/x509_fields_time.c src/x509_fields_arcs.c src/certificate_sign_read.c src/pem_blocks.c src/x509.c src/x509_der.c src/x509_ca.c \
                  src/p384.c src/p384_field.c $(P384_WIDE_SRCS) src/rsa_pkcs1.c src/webpki_time.c src/webpki_name.c src/webpki_spki.c \
                  src/webpki_sigalg.c \
                  src/webpki_ext.c src/webpki_cert.c src/webpki.c src/webpki_values.c src/webpki_pin.c src/webpki_cfg.c \
                  src/peer_chain.c src/webpki_crl.c src/webpki_crl_check.c src/quic_initial.c src/quic_retry.c src/build.c $(MLDSA_SRCS) \
                  $(X509_CLIENT_SRCS)

# The library sources are $(SRCS), drbg.c, and every .c file git tracks
# at the repository root. The KEX=pq sources join LIB_SRCS by += rather
# than through SRCS, and every library source sits in src/ whichever
# build variable lists it, so git's view is the one no Makefile list can
# fall behind (SH_SRCS is the precedent). $(SRCS) stays in the union so a
# file listed before it is tracked fails here rather than on CI.
.PHONY: lint-codegen-partition
lint-codegen-partition:
	@rc=0; \
	 srcs=" $$({ printf '%s\n' $(SRCS) src/drbg.c; git ls-files 'src/*.c'; } | sort -u | tr '\n' ' ')"; \
	 for f in $$srcs; do \
	   gated=0; public=0; \
	   for g in $(CODEGEN_SRCS); do [ "$$g" = "$$f" ] && gated=1; done; \
	   for p in $(WIDEMUL_PUBLIC); do [ "$$p" = "$$f" ] && public=1; done; \
	   case "$$gated$$public" in \
	     00) echo "lint-codegen-partition: $$f is in none of WIDEMUL_CEILING, WIDE64_CEILING and WIDEMUL_PUBLIC, so no codegen gate measures it"; rc=1 ;; \
	     11) echo "lint-codegen-partition: $$f is in a ceiling list and in WIDEMUL_PUBLIC; a source is gated or public, never both"; rc=1 ;; \
	   esac; \
	 done; \
	 for e in $(CODEGEN_SRCS) $(WIDEMUL_PUBLIC); do \
	   case "$$srcs" in *" $$e "*) ;; \
	     *) echo "lint-codegen-partition: $$e is in a gate list and is not a library source"; rc=1 ;; \
	   esac; \
	 done; \
	 [ $$rc -eq 0 ] && echo "lint-codegen-partition: every library source is in exactly one of WIDEMUL_CEILING, WIDE64_CEILING and WIDEMUL_PUBLIC"; exit $$rc

# The Cortex-M3 has two multiply opcodes: mul is constant-time, umull is
# not -- it returns sooner when both operands are below 65536, and has
# undocumented early exits on zero and powers of two. The 32->64 one has
# been used to extract Curve25519 keys. So a product wider than 32 bits
# reached from a secret is a leak on that part, whatever the source says.
# A division is the same shape on every core here: udiv, div and rem take
# a data-dependent number of cycles (KyberSlash was a division on a
# secret-derived coefficient), and a 64-bit quotient becomes a call into
# the compiler's runtime, which branches on its operands. 64-bit addition
# is fine: it is two 32-bit adds.
#
# ct_widemul and ct_mulsmall in ct.h build a wide product out of 16x16
# pieces, so every secret-touching module is at zero where the compiler
# keeps the pieces apart.
#
# Each spec is name:compiler:machine:flags:tokens:branches.
#   compiler  clang or gcc. clang specs compile under $(CLANG_RV) with
#             -target machine, always, and are part of lint. gcc specs
#             compile under the driver lint-wide-multiply-gcc is given
#             (WIDEMUL_GCC), and a spec runs only when that driver's
#             -dumpmachine starts with machine, so a CI lane runs the spec
#             its toolchain is for and cannot run another's by mistake.
#   flags     comma-separated: the CPU or arch selection the spec measures,
#             and after it an optimisation level when the spec measures
#             one other than its default. The lint passes the default
#             before the flags, so a level in the flags wins. The default
#             is -Os with -ffreestanding, and for the two 64-bit specs
#             below -O2 and a hosted compile, which is how a host object
#             is built.
#   tokens    comma-separated. A token without a leading __ is an opcode
#             and counts every instruction whose mnemonic begins with it,
#             so umullne, umulls, umull.w and udiveq count under umull and
#             udiv (a word-boundary match let the condition-code forms
#             through). A token with a leading __ is a runtime routine and
#             counts every call whose target begins with it, which is
#             where a 64-bit division goes on every one of these cores.
#             A prefix can only over-count, and an over-count fails the
#             gate loudly; it cannot let a form through. Assembler
#             directives, the lines that begin with a dot, are dropped
#             before the count: a file that defines a runtime routine
#             names it in .globl, .type and .size, and none of those is
#             a call. softmul.c is that file.
#   branches  comma-separated opcodes, matched as prefixes the same way:
#             the conditional-branch mnemonics of the ISA, one of the
#             BRANCH_OPS lists below. The recipe escapes each dot in
#             them, so b.cs matches b.cs and not bics, which sets flags
#             and branches nowhere. Every file in BRANCH_SRCS holds a
#             recorded count of them per spec.
# The arm list carries the Thumb-2 forms whose product or quotient is
# wider than 32 bits, the DSP ones included, so it holds on an M4 too;
# mips carries the r6 spellings beside the r2 ones for the same reason.
#
# The division tokens are listed apart, in DIVIDE_OPS_ARM, DIVIDE_OPS_MIPS
# and DIVIDE_OPS_RV, and the gate counts them apart from the multiplies:
# each file holds a division ceiling of its own, DIVIDE_CEILING, which is
# zero for every file but one (below). A division is the KyberSlash class
# of leak (https://kyberslash.cr.yp.to): a compiler writes udiv, div or
# divu for a `/` or a `%` whose divisor is not a constant, and on a 32-bit
# core a division of 64-bit operands is a call into the __udiv, __div,
# __umod and __mod routines (__udivsi3, __udivdi3, __umoddi3 and the rest)
# or the Arm EABI's __aeabi_uidiv and __aeabi_uldivmod, whose loops branch
# on both operands. The tokens are prefixes, so each family takes its
# 32-bit and its 64-bit routines.
DIVIDE_OPS_ARM := udiv,sdiv,__aeabi_uidiv,__aeabi_idiv,__aeabi_uldiv,__aeabi_ldiv,__udiv,__div,__umod,__mod
DIVIDE_OPS_MIPS := div,divu,ddiv,ddivu,mod,modu,__udiv,__div,__umod,__mod
DIVIDE_OPS_RV := div,divu,rem,remu,__udiv,__div,__umod,__mod
WIDEMUL_OPS_ARM := umull,umlal,umaal,smull,smlal,smlsld,smmul,smmla,smmls,smulw,smlaw,$(DIVIDE_OPS_ARM)
WIDEMUL_OPS_MIPS := mult,multu,madd,maddu,msub,msubu,muh,muhu,$(DIVIDE_OPS_MIPS)
WIDEMUL_OPS_RV := mulh,mulhu,mulhsu,$(DIVIDE_OPS_RV)
# rv32ic has no M extension, so there is no mulh to count: a 64-bit
# product is a call to __muldi3 and a division a call into the __div and
# __mod family, and those names are the whole list. On a chapulin build
# __muldi3 is softmul.c's own constant-time routine, so a count is a
# 64-bit product the decomposition should have kept out, the same finding
# mulh is on rv32imac. __mulsi3 is not listed: it is the 32-to-32
# multiply, which no spec counts as mul either, and poly1305, x25519 and
# mlkem_poly call it once per 16x16 piece. softmul.c's zero holds one
# more thing: gcc at -Os rewrote its masked add into a 64-bit multiply,
# which on this core was a call to __muldi3 from inside __muldi3
# (https://github.com/c4milo/chapulin/issues/107).
WIDEMUL_OPS_RV32I := __muldi3,__udiv,__div,__umod,__mod
# The second count, read from the same assembly: the conditional branches
# each file emits (https://github.com/c4milo/chapulin/issues/141). INV-16
# claims no emitted instruction branches on a secret, and the multiply
# tokens above cannot see one. The compare-carries in ct_widemul_opaque,
# `mid < lh` and `lo < ll`, and the sign masks in cswap and
# poly1305_final are branch-free in C, and each compiler in the table
# lowers them to a predicated instruction, sltu or an arithmetic shift
# today -- by its choice, and no check held it to that choice. This count
# is the check. ct_widemul_s held two such masks until clang for x86-64
# wrote one as a jump, in a file no spec then compiled for that target;
# it reads no sign bit by itself now (docs/decisions.md 125). It cannot tell a branch on a public loop counter from one
# on a word, so every file in BRANCH_SRCS carries a measured count per
# spec in BRANCH_CEILING, all of them loop control on public counts (a
# block loop, x25519's ladder, poly1305's `n >= 16`, Keccak's round and
# lane counters, softmul's fixed 32 and 64 iterations), and what the gate
# holds is that the count does not grow: a branch a compiler puts on a
# word lands on top of the recorded ones.
#
# rsa_sign.c's count is loop control over word counts, plus one site that
# is not loop control and is on a public value: mont_r2's conditional
# subtract runs on the modulus, which is public, and is the only caller
# of cond_sub. mont_mul, which handles every secret intermediate, emits
# five loop back-edges and nothing else under each of the three clang
# specs, read at -Os from the assembly the gate itself compiles.
# rsa_pss_encode.c's count is on public values alone: MGF1's loop and its
# choice of the smaller of the remaining mask length and 32, the loop that
# masks DB, and the assertion that the drawn salt is not all zero (INV-4),
# which the signature publishes anyway (docs/decisions.md 334).
# test/violations/inv16-poly1305-final-sign-branch.violation writes
# poly1305_final's select as an if on the last word's sign, and the
# count rises by one under every compiler in the table.
# test/violations/inv16-widemul-s-sign-branch.violation writes
# ct_widemul_s as the unsigned product and two corrections of its high
# word, each an if on an operand's sign: clang for the three 32-bit
# targets lowers both back to a mask and its count there does not move,
# and every gcc emits two branches on the signs where x25519 inlines the
# routine, so the gcc specs see it -- the split the multiply count found
# first (https://github.com/c4milo/chapulin/issues/106).
# test/violations/inv16-widemul-s-sign-mask.violation writes the two
# corrections as masks of the sign bits, the form the routine had: x86-64's
# x25519.c@host goes one over its ceiling, the jump clang writes for the
# mask of a row's word, and m3's x25519.c one over its own, an IT block.
# test/violations/inv16-mlkem-frommsg-bit-known.violation builds
# mlk_poly_frommsg's mask from the bit without the volatile read, and
# x86-64's mlkem_poly.c@host and mlkem_poly_native.c each go ten over:
# eight jumps on message bits and two branches of a vector loop.
#
# arm counts every b<cond> -- both spellings of carry-set and carry-clear,
# and the .w and .n widths through the prefix -- cbz and cbnz, the table
# branches tbb and tbh, and the IT instruction, one per block. A
# predicated instruction takes the same cycles on the Cortex-M3 whether
# or not its condition holds, so an IT block is not a timing leak there;
# it is counted because it is the form clang gives an if on a word (it
# mi, addmi), and a count that saw only b<cond> would pass that form
# through. Unconditional b, bl, blx and bx do not count. mips counts beq,
# bne and the four compare-with-zero branches, and the prefixes take the
# likely (beql), link (bgezal), assembler (beqz, bnez) and r6 compact
# (beqc, bltc, bgeuc) spellings with them; movz and movn are selects, not
# branches, and do not count. rv32 counts the six base branches and the
# compressed c.beqz and c.bnez, and the prefixes take the assembler's
# beqz, bnez, bgt, ble, bgtu and bleu. No spec counts a jump through a
# register (jr, jalr, a load into pc): it is a return as often as a table
# jump, and no file in BRANCH_SRCS has a switch.
BRANCH_OPS_ARM := beq,bne,bcs,bhs,bcc,blo,bmi,bpl,bvs,bvc,bhi,bls,bge,blt,bgt,ble,cbz,cbnz,tbb,tbh,it
BRANCH_OPS_MIPS := beq,bne,blt,bge,bgt,ble
BRANCH_OPS_RV := beq,bne,blt,bge,bgt,ble,c.beqz,c.bnez
# Both compiler families are measured: CLAUDE.md names gcc-shipping
# firmware trees as the audience, and gcc does not keep the 16x16 pieces
# apart where clang does (https://github.com/c4milo/chapulin/issues/86).
# The five gcc specs are the three CI toolchains: the Arm GNU release
# ARM_GNU_VERSION pins; the Bootlin mips32 toolchain MIPS_TC_VERSION
# pins, which runs twice -- at -Os like every other spec, and at -O2, the
# one compiler and level where a secret-bearing file is not at zero
# (https://github.com/c4milo/chapulin/issues/122); and the Bootlin
# riscv32 toolchain RV32_TC_VERSION pins, which runs twice -- rv32imac,
# and rv32ic, the core with no multiplier, where softmul.c compiles.
WIDEMUL_SPECS := \
  m3:clang:thumbv7m-none-eabi:-mcpu=cortex-m3:$(WIDEMUL_OPS_ARM):$(BRANCH_OPS_ARM) \
  mips32r2:clang:mips-linux-musl:-march=mips32r2:$(WIDEMUL_OPS_MIPS):$(BRANCH_OPS_MIPS) \
  rv32imac:clang:riscv32-unknown-elf:-march=rv32imac:$(WIDEMUL_OPS_RV):$(BRANCH_OPS_RV) \
  m3-gcc:gcc:arm-none-eabi:-mcpu=cortex-m3,-mthumb:$(WIDEMUL_OPS_ARM):$(BRANCH_OPS_ARM) \
  mips32r2-gcc:gcc:mips-:-march=mips32r2,-mabi=32:$(WIDEMUL_OPS_MIPS):$(BRANCH_OPS_MIPS) \
  mips32r2-gcc-O2:gcc:mips-:-march=mips32r2,-mabi=32,-O2:$(WIDEMUL_OPS_MIPS):$(BRANCH_OPS_MIPS) \
  rv32imac-gcc:gcc:riscv32-:-march=rv32imac,-mabi=ilp32:$(WIDEMUL_OPS_RV):$(BRANCH_OPS_RV) \
  rv32ic-gcc:gcc:riscv32-:-march=rv32ic,-mabi=ilp32:$(WIDEMUL_OPS_RV32I):$(BRANCH_OPS_RV)
# The two 64-bit specs compile WIDE64_CEILING's and WIDE64_REBUILT's entries
# and nothing else, under the pinned clang, each with the defines
# WIDEMUL_DEFINES gives it. They compile as a host object is compiled:
# hosted and at -O2, the level `make lib` and build.zig build at. Every other
# spec compiles freestanding at -Os, which is how a firmware tree builds a
# device object. These two did so too until docs/decisions.md 126, and
# their counts were then of code no host object held: at -O2 clang unrolls
# loops and runs them in vector registers where the -Os reading kept them
# whole, and -ffreestanding implies -fno-builtin, which changes what clang
# does with a copy, a fill and an array of lanes. A clang with no libc
# headers compiles hosted here because tools/freestanding holds the headers
# the sources and <immintrin.h> include.
#
# Their multiply tokens are the divisions and the 128-bit runtime calls: a
# 64x64->128 multiply is the instruction the wide field is built on, and
# the session's multiply bit is the statement about its timing, so counting it
# would hold nothing. What these specs hold is the branch count, which is the
# claim that no instruction branches on a word or a scalar bit. arm64 counts
# the sixteen b.<cond> mnemonics, cbz, cbnz, tbz and tbnz; each dot matches
# a dot alone, so no token matches bl or bics. x86-64 counts every j<cond>,
# by prefixes that cannot match jmp. A compiler run that emits either
# family's multiply by a word as a call to __multi3 fails the zero. No gcc
# spec measures these entries: no CI lane runs a 64-bit gcc through
# lint-wide-multiply-gcc, and a spec nothing runs would pass unread.
#
# How the branches were read. For each conditional branch, the instruction
# that sets its flags was found, and each value that instruction reads was
# traced back through the function to where it comes from. A count below
# holds only branches whose every such value is one of these:
#   - a constant, or a loop's counter, which a constant steps;
#   - a length or a count: an argument, or a field such as a modulus's word
#     count, a hash's or a MAC's count of buffered bytes, or the sponge's
#     position in its block;
#   - the position of a word, a digit or a window, which a loop's counter
#     gives;
#   - an address: before clang runs a loop in vector registers it tests
#     whether the loop's arguments overlap, and runs the plain loop where
#     they do;
#   - the session's ch_cfg.cpu, or the multiply answer it gives;
#   - a verdict the caller is told, or a public value. Each of those is
#     named below.
# At -O2 the second and fourth kinds are most of a file's branches: a loop
# that runs two, four or more items a pass tests its count before its first
# pass and tests the count's low bits for the items left over. A count
# cannot tell any of these from a jump on a word. The x86-64 ceiling of
# mlkem_poly_native.c held a jump on a message bit for as long as the count
# was the whole reading (docs/decisions.md 125), so a count that rises is
# read by instruction before it is recorded.
#
# The entries, with arm64's count and then x86-64's. An entry with no body
# on a target is at zero there.
#
# x25519_wide.c, 8 and 9: the 255 ladder steps and sqr_times' count, the
#   test in x25519.c's clamp_and_ladder() of whether its caller passed a
#   point, which reads an address, and five loops of the key generation
#   (x25519_wide_edwards.h, docs/decisions.md 148): recode()'s two loops over
#   the 64 digits, the two loops over the 32 rows of the table, and
#   select_entry()'s loop over the eight entries of a row. x86-64 holds one
#   more, the four doublings, which arm64 unrolls. The loops over the five words are unrolled, and cswap,
#   pack's conditional subtraction, equal_mask and the negation of an entry
#   stay masks. Before equal_mask read its bit back from a volatile object,
#   x86-64 held 15: a jump on each comparison of a digit's size with an
#   entry's number, around the load of word 4 of the entry.
# x25519_adx.c, 0 and 4: on x86-64 the ladder's loop over the 255 bits and
#   the three loops of adx_invert's squares that clang keeps, on public
#   counts; arm64 compiles no body. The swap reads its bit back from a
#   volatile object: before it did, clang for x86-64 wrote each step's
#   swap as eight jumps on the scalar's bit, and the count read 12
#   (docs/decisions.md 125 and 165).
# x25519.c@host, 8 and 12: the 255 ladder steps, the inverse's 254
#   squarings and its two tests of a squaring's number against 2 and 4, and
#   mul's two loops over its products and its loop over the 15 words it
#   reduces. arm64 holds one more, pack's test of which of its two passes
#   ran. x86-64 holds five more, the ends of loops over the 16 words in
#   pack and in mul. ct_widemul_s reads no sign bit by itself: before it
#   took that form x86-64 held a 13th, a jump on the sign of a word in
#   mul's inner loop.
# chacha20_vector.c, 45 and 26; chacha20_avx2.c, 0 and 31; chacha20_avx512.c,
#   0 and 77: each closes a loop over a public count or tests the byte
#   count n. An xor entry tests n against the bytes of a pass, against zero
#   and against the rows and bytes the last pass leaves, and clang runs the
#   loops over those last bytes several bytes a pass, each with tests of its
#   own. A pass holds the loop over the ten double rounds and tests of the
#   limit against the rows it writes: 34 branches on arm64, whose pass
#   holds two groups, and 17 in each x86-64 file.
# aead_avx2.c, 0 and 48: the 17 of chacha20_avx2.c's pass, its own copy of the
#   xor entry's tests of n in each of the seal and the open, the CH_ASSERT's
#   tests of n and p->fill, and the loops over the passes and over the
#   round steps of a pass (docs/decisions.md 206). Each reads n, a
#   loop index or p->fill, which are public (docs/decisions.md 199).
# poly1305_native.c, 22 and 22; poly1305.c@host, 21 and 19: update's tests
#   of the count of buffered bytes and of n, final's tests of that count
#   and the loop that pads the last block, and the block loop. The native
#   copy's update also tests n against a vector path's minimum and, on
#   x86-64, the kernel an update names, a constant each entry passes. The
#   final reduction and its select stay masks.
# poly1305_vector_native.c, 10 and 4; poly1305_avx2_native.c, 0 and 4;
#   poly1305_ifma_native.c, 0 and 4: the CH_ASSERT's two tests of n, and
#   the group loop's entry and back edge. arm64 holds six more, each on n:
#   two tests of n against 2,048 bytes, the test for a lead group, the
#   entry and back edge of the loop of passes of four pairs, and the test
#   of the last pass's width (docs/decisions.md 194). poly1305_vector.c, poly1305_avx2.c and
#   poly1305_ifma.c have no body under their own names.
# mlkem_poly_native.c, 76 and 61; mlkem_poly.c@host, 56 and 59: the loops over the file's constants -- the
#   256 coefficients, the 128 pairs, the 32 bytes, the three polynomials and
#   the layers of each transform -- the tests of whether a function's two
#   arguments overlap, one before each loop clang runs in vector registers,
#   and mlk_sample_ntt's seven, which test a candidate against q, the count
#   of coefficients written, the groups a squeeze holds and the squeezes.
#   The candidates come from the public matrix seed. A native copy holds
#   more than the file under its own name, because clang runs in vector
#   registers the loops whose multiply is native: one test of addresses
#   more in each of mlk_poly_compress and mlk_poly_tomsg, and on arm64 18
#   more in mlk_polyvec_compress, tests of whether the output overlaps the
#   input or another part of itself and of the range of its index.
#   mlk_poly_frommsg holds one branch, its loop over the 32 bytes: it reads
#   each bit back from a volatile object, and before it did x86-64 held
#   eight jumps on message bits in the loop for overlapping arguments.
# mlkem.c@host, 5 and 5; mlkem_avx2.c, 0 and 28: the
#   loop of mlkem_encaps_derand's check of an encapsulation key and its two
#   tests of a coefficient against q, which read a public key, and the test
#   of the session's multiply answer in mlk_pke_encrypt and in
#   decapsulation. mlkem_avx2.c holds 11 more in mlk_matvec_row, the row
#   sampler's tests of the three streams' blocks and of each entry's count
#   of coefficients, and 10 in mlk_sample_groups_avx2: its test of whether
#   a step of eight groups runs, the step loop's two tests, on the groups
#   left and on the count, and the seven of the loop over the groups left,
#   which test a candidate against q and the count and the groups
#   (docs/decisions.md 225). The candidates come from the public matrix
#   seed. In the copy the check of an encapsulation key runs on AVX2 in
#   mlk_field_at_or_above_q_avx2, which tests the key's length for zero and
#   loops over its 24-byte steps, ByteDecode12 in mlk_poly_frombytes_avx2,
#   whose one branch is its loop over 16 steps, and Compress_10 and
#   Compress_4 in mlk_poly_compress_10_avx2 and mlk_poly_compress_4_avx2,
#   each a loop over 16 steps and a loop over its bytes; the copy is at 34
#   (docs/decisions.md 232).
# mlkem_vector.c, 11 and 11: the loops over the layers and blocks of the two
#   transforms, the base multiplication's 16 blocks, the sum's 32 steps
#   (docs/decisions.md 214), the noise's 8 (docs/decisions.md 225), and the
#   reduction's 32 steps and the message expansion's 32 (docs/decisions.md
#   232), all constants.
# mldsa_vector.c, 13 and 13: the loops over the layers, the blocks and
#   the coefficients of the two transforms and the two products, all over
#   constants. On arm64 they are the NEON arm's, and on x86-64 the AVX2
#   arm's: in mld_vector_ntt the reduction, the three loops of the layers
#   of span 128 to 8 and the 16 blocks of the last three layers; in
#   mld_vector_invntt_tomont the reduction, the 16 blocks, the three loops
#   of the layers of span 8 to 128 and the multiply by MLD_INVNTT_FACTOR; and one loop
#   in each product (docs/decisions.md 174).
# The ML-DSA-87 signer's arm64 host arms (docs/decisions.md 172):
#   mldsa_sign_steps.c@host's 43 hold 19 TBNZ and one TBZ on bit 2 of the
#   session's ch_cfg.cpu, mldsa_sign_poly.h's dispatchers, which pick the
#   lanes under the multiply bit, and mldsa_signer.c@host's 23 hold one
#   more for key generation's NTT of s1 beside its loop.
#   mldsa_sign_poly.c@host's 25 hold the loops of mlds_poly_center and
#   mlds_poly_freeze. cpu is the caller's description, not a secret.
# The ML-DSA-87 hashes on the session's value (docs/decisions.md 173):
#   on arm64, mldsa_signer.c@host's 27, mldsa_sign_steps.c@host's 46 and
#   mldsa_sign_pack.c@host's 30 hold 4, 3 and 3 more TBNZ and TBZ on bit 7
#   of cpu, CH_CPU_CONSTANT_TIME_SHA3, in mld_absorb and mld_squeeze. On
#   x86-64, where the bit picks nothing, mldsa_sign_steps.c@host's 36 held
#   13 more JE: clang now inlines mlds_matrix_row into mlds_commit and
#   mlds_keygen_row and unrolls its seven samples, and each JE is the test
#   of a sampler's verdict, which FIPS 204 Appendix C treats as public.
# RejBoundedPoly's compaction (docs/decisions.md 176): mldsa_sign_pack.c
#   holds mlds_eta_from_stream's loops over the 481 bytes, the ten passes,
#   each pass's two loops and the 256 coefficients, all over constants, in
#   place of keep_half_byte and store_at. m3's 27, mips32r2's 24 and
#   rv32imac's 25 hold 2 or 3 more, and the m3 code holds no IT on an
#   entry: eta_choose masks with a 1 read from a volatile object, as
#   clang for Cortex-M3 wrote 0 minus a visible bit as IT MI. arm64's 40
#   and x86-64's 32 hold 13 in mlds_eta_from_stream, where clang
#   vectorizes each pass and adds its trip-count tests, which read only
#   the pass's step. Under gcc m3-gcc's 20, mips32r2-gcc's 17,
#   mips32r2-gcc-O2's 24 and the two rv32 gcc's 23 hold the same loops; a
#   MOVZ on mips picks a trip count from SLTU on 963, and on rv32 one BEQ
#   is the stack protector's check, which the 1924-byte array of entries
#   adds. The m3 gcc code holds no IT.
# RejBoundedPoly's passes over a padded array (docs/decisions.md 200): a
#   host object writes the ten passes out, and each pass's two loops run to
#   constants. arm64's 42 and x86-64's 34 hold 15 in mlds_eta_from_stream,
#   the back edges of those loops. A device object's code is the same as
#   before.
# SampleInBall over the positions of its signs (docs/decisions.md 307):
#   mlds_ball_from_stream compares each position j with 64 entries by
#   mask, in place of store_at and load_at over 256 coefficients. m3's 28
#   hold one more back edge, the loop that reads the 60 sign bits. Its
#   three IT blocks each hold one MOV after a compare of an entry with j, a
#   wait with 0 or an entry with n, as the three of the scans did; a MOV
#   takes one cycle on Cortex-M3 whether it runs or not. arm64's host
#   count is down from 42 to 40, read by instruction under clang 23. The
#   gcc counts of m3, rv32imac and rv32ic are down by one, to 19, 22 and
#   22.
# RejBoundedPoly's passes on 16-bit entries, then on 8-bit entries
#   (docs/decisions.md 308): mlds_eta_from_stream writes out the passes for
#   bits 5 to 9, and the pass for bit 8 runs over two ranges. m3's 38,
#   rv32imac's 35 and mips32r2's 34 hold 16 in mlds_eta_from_stream, each
#   the back edge of a loop over positions, read by instruction on m3 and
#   rv32imac under clang 23. arm64's host count is down to 38, and
#   x86-64's to 36. Under gcc, m3's 24, mips32r2's 20, 35 at -O2, and
#   rv32's 27 hold the same loops. gcc at -Os keeps eta_pass_narrow out of
#   line on m3: its branches end its two loops, and its two IT blocks
#   each hold a MOV after a compare of two loop bounds.
# The X25519 stores with empty statements between them (docs/decisions.md
#   203): x86-64's 5 in x25519_adx.c are the ladder's loop and four loops of
#   repeated squares in the inversion, each on a constant count; clang now
#   keeps one more of those loops.
# ML-KEM's rank at run time (docs/decisions.md 177): mlkem.c's loops run
#   to the rank a call passes, not to a constant, and K-PKE codes u one
#   poly at a time. m3's 16 hold a BEQ in mlk_matvec_row on the term
#   index and a CBZ in mlk_dot_term on it. arm64's and x86-64's 11 in
#   mlkem.c@host, and arm64's 11 in its copy for the SHA-3 bit, held
#   mlk_matvec_row's tests of the rank and its loop, and in
#   mlk_pke_encrypt one test of the widemul answer for each u poly that
#   clang unrolls. The rank, the term
#   index and the answer are public. Every other count went down.
# The ML-DSA-87 signer's x86-64 host arms (docs/decisions.md 174), where
#   the dispatchers pick the AVX2 lanes under CH_CPU_AVX2 and the multiply
#   bit: each new branch is a TESTB or a CMPL of cpu with 12, those two
#   bits. mldsa_signer.c@host's 18 hold two more than before: the test in
#   key generation's NTT of s1, and the loop over the seven polynomials of
#   s1, which clang no longer unrolls. mldsa_sign_steps.c@host is down to
#   35: clang no longer inlines mlds_matrix_row into mlds_keygen_row, which
#   drops seven sampler tests, and the dispatchers in mlds_commit,
#   mlds_response and times_c add six. mldsa_sign_poly.c@host's 26 hold the
#   loops of mlds_poly_center and mlds_poly_freeze, which MLD_VECTOR now
#   compiles on x86-64 too.
# ML-DSA-87's matrix on the four-way Keccak (docs/decisions.md 178):
#   mldsa_sign_steps.c@host's 40 on x86-64 hold five more, all in
#   mlds_matrix_row: a TESTB of cpu with 8, CH_CPU_AVX2, that picks the
#   four-way sampler, a TESTB of cpu with 12 for the products' lanes, and
#   three JE on the verdicts of mld_sample_ntt_avx2 and the samples it
#   unrolls beside. mldsa_avx2.c's 8 on x86-64 are its loops over the four
#   states and the six blocks and the tests of each entry's count, all
#   over the public stream of A.
# ML-DSA-87's A and the key's NTTs once a signature (docs/decisions.md
#   191): mldsa_sign_steps.c@host's 71 on arm64 and 67 on x86-64 hold 25
#   and 27 more, in mlds_expand, mlds_commit and mlds_hint_row. Each was
#   read by its instruction under clang 23: a test of st->ex against
#   NULL, a TBNZ or TBZ on bits 2 and 7 of cpu or a TESTB of cpu with 8
#   or 12 in the dispatchers that clang now inlines into stored_row and
#   mlds_expand, a test of a sampler's verdict for each entry of A that
#   mlds_expand unrolls, the loops over the rows, the entries and the
#   four-way copies, and on x86-64 the vectorizer's tests of whether
#   st->w[i] and st->product overlap, which compare addresses. None reads
#   a coefficient. The device arm's counts do not move.
# keccak_avx2.c, 0 and 1: the permutation's 24 rounds.
# The SHA-3 copy on BMI1 and BMI2 (docs/decisions.md 217): on x86-64
#   mld_absorb and mld_squeeze now test cpu against CH_CPU_BMI1 and
#   CH_CPU_BMI2_ADX, a NOTL and a TESTL with 0xC00 or a CMPL with 0xC00,
#   read by instruction under clang 23. mldsa_signer.c@host's 22,
#   mldsa_sign_steps.c@host's 70 and mldsa_sign_pack.c@host's 37 hold 4, 3
#   and 3 more, one at each SHAKE call that takes the session's value.
# The two-way Keccak on arm64 (docs/decisions.md 198), each count read by
#   its instruction under clang 23. keccak_neon.c's 2 are the loops over
#   the 24 rounds of its two forms. mlkem_neon.c's 7 and mldsa_neon.c's 9
#   are their loops over the two states and the blocks, the tests of each
#   entry's count and of mld_sample_groups's candidates, which the
#   compiler inlines, the TBNZ on bit 7 of cpu,
#   CH_CPU_CONSTANT_TIME_SHA3, that picks the form, and mldsa_neon.c's test
#   of the count a caller asks for. mlkem.c@host's copy for the SHA-3
#   bit on arm64 held one more, 12, in mlk_matvec_row: the test of whether
#   two entries are left in the row. mldsa_sign_steps.c@host on arm64 is down from 71 to 62:
#   the sampler's tests of each entry's verdict, which mlds_expand
#   unrolled, are now in mldsa_neon.c. Each reads the rank, a count or a
#   coefficient of the public matrix, and none reads a secret.
# ML-DSA-87's secret streams on the multi-state Keccak (docs/decisions.md
#   309), each count read by its instruction under clang 23. Every new
#   branch tests a public value: a length, a loop index, a group's count,
#   a bit of cpu or the verdict of a sampler of the public A. Under
#   make ct-taint the secrets decide none. keccak_avx2.c's 16 on x86-64
#   and keccak_neon.c's 7 on arm64 add the secret entry's loops over its
#   blocks, the 66 input bytes and the four or two states.
#   mldsa_signer.c and mldsa_sign_steps.c hold one more on each 32-bit
#   device spec, under clang and under each gcc: the sample of s1 and
#   the NTT of s1 run in two loops, and so do
#   ExpandMask and the NTT of y in mlds_commit. Each new branch is the
#   backward branch of the new loop over the public index. mlkem.c@host on
#   arm64 is down from 12 to 11: mlk_matvec_row samples one entry at a
#   time under its own names, so its test of two entries left is gone.
#   On the hosts,
#   expand_mask_group and mlds_sample_eta_group hold 4 each: the test of a
#   count above one, the bit of cpu that picks the kernel, and the loop
#   over a group's count. keygen in mldsa_signer.c@host and mlds_response
#   hold the same tests, inlined. On arm64 mlds_matrix_row and mlds_expand
#   now hold the one-state sampler beside the two-way one, because the
#   TBNZ on bit 7 of cpu picks between them: 14 CBZ on the verdicts of
#   mld_sample_ntt_cpu. So mldsa_sign_steps.c@host is 99 on arm64 and 84
#   on x86-64, and mldsa_signer.c@host is 32 and 27.
# The AVX-512VL four-way Keccak and ML-KEM's noise on four states
#   (docs/decisions.md 311 and 312), read by instruction under clang 23.
#   keccak_avx512.c's 1 on x86-64 is the loop over its 24 rounds.
#   keccak_avx2.c's 19 add three TESTL of cpu with 0x200, CH_CPU_AVX512:
#   one in keccak_avx2_shake128_start, one before each permutation of the
#   squeeze and one that picks the register wipe after the entry's body.
#   mlkem_avx2.c's 39 and mldsa_avx2.c's 21 add the same test of cpu
#   before each permutation of a row, in mlk_matvec_row and in
#   mld_sample_ntt_avx2. mlkem_avx2.c holds four more in mlk_noise_draw:
#   two tests of the nonce against the first nonce and the count of
#   streams the source holds, a test of that count for zero and a test of
#   the nonces left against two. Each reads cpu, a nonce or a count, and
#   none reads a secret.
# ML-DSA-87's y once a round and RejBoundedPoly's entries on NEON
#   (docs/decisions.md 313), each count read by its instruction. mlds_commit
#   now forms w column by column and keeps y, so it holds the loop over the
#   columns, the test of the first column and the sampler's verdict: two
#   more under clang and gcc at -Os, three more at -O2. mlds_eta_entries
#   holds its loop and its test of from against to, and
#   mlds_eta_from_stream one fewer, so mldsa_sign_pack.c holds one more
#   under clang and at -O2. Each branch reads a loop index, a public length
#   or the verdict of a sampler of the public A. The gcc entries at -Os
#   of mldsa_sign_pack.c did not move.
# ML-DSA-87's round on x86-64 lanes and the packs at constant widths
#   (docs/decisions.md 317), read by instruction under clang 23.
#   mldsa_sign_pack.c@host's 50 and 46 hold mlds_pack's tests of bits, one
#   loop for each of the five widths, and the tests of out against p that
#   pick a vector loop. mldsa_sign_steps.c@host's 77 on x86-64 holds a test
#   of cpu with CH_CPU_AVX2 and the multiply bit before each call of the
#   round's lanes: four in mlds_hint_row and two in mlds_commit.
#   mldsa_vector.c's 16 on x86-64 add the loop of each of the round's six
#   entries, and the SSE2 eta entries' loop with its test of bytes for
#   zero. Each reads cpu, a width, a length, a loop index or an address,
#   and none reads a coefficient.
# RejBoundedPoly's passes and the round's loops on NEON (docs/decisions.md
#   321 and 322), read by instruction under clang 23. mldsa_vector.c's 30
#   on arm64 add 13 loops of the passes, the conversion and the read-out,
#   and the loop of each of the round's six entries. mldsa_sign_pack.c@host's
#   51 add the TBNZ on bit 0 of cpu that picks the NEON passes.
#   mldsa_sign_steps.c@host's 96 add five TBZ or TBNZ on bit 2 of cpu, the
#   multiply bit, in mlds_commit, and eight in mlds_hint_row, where clang
#   writes the NTT and the product of c t0 once for each arm with the
#   test of the stored NTTs' address. Each reads cpu, an address or a loop
#   index, and none reads a coefficient.
# The eight-way Keccak and the sixteen lanes on AVX-512 (docs/decisions.md
#   318), read by instruction under clang 23. keccak_avx512.c's 2 on x86-64
#   are the loops over the 24 rounds of the four-way and the eight-way
#   permutation. mldsa_avx2.c's 38 hold both
#   samplers inlined in mld_sample_ntt_avx2: the four-way loop over the
#   groups of a row beside the eight-way sampler, each with its loops over
#   the blocks and its verdicts on candidates of the public A.
#   mldsa_vector.c's 20 add the loop of each of the four mld_avx512_
#   entries. mldsa_sign_steps.c@host's 88 add a TESTL of cpu with 0x200,
#   CH_CPU_AVX512, before each transform and product in mlds_commit,
#   mlds_expand, mlds_matrix_row and mlds_response. mldsa_signer.c@host
#   fell to 23: clang tests cpu once ahead of keygen's loops.
#   mldsa_vector.c's 30 on x86-64 add the ten loops of
#   mld_vector_eta_coefficients: five passes on 16-bit entries, the
#   conversion, three passes on 8-bit entries over the span, and the
#   read-out. clang writes the zeros and the short passes for bits 8 and 9
#   out. Each exit compares a position with a constant
#   (docs/decisions.md 319).
#   mldsa_sign_pack.c@host's 56 on x86-64 hold mlds_pack on two 64-bit
#   words: clang makes vector loops of the 3-bit and 4-bit copies, and
#   tests offset with TESTL once for each of the 8 coefficients of a group
#   in each, 16 branches, beside the loop exits. offset is a parameter,
#   a constant at each call. A mask in place of the test did not help:
#   clang made the same test of it. Each reads cpu, offset, a loop index
#   or a sampler's verdict, and none reads a secret. The 57th is the TESTB
#   of cpu with 0x8, CH_CPU_AVX2, in mlds_eta_from_stream_cpu, which picks
#   mld_vector_eta_coefficients (docs/decisions.md 319).
# The round's loops on AVX-512 (docs/decisions.md 329), read by instruction
#   under clang 23. mldsa_vector.c's 38 on x86-64 add 8: the loop over
#   16 groups in mld_avx512_center, mld_avx512_low_check and
#   mld_avx512_hints, and five in mld_avx512_use_hint. Those five are the
#   test of hint_count for zero, the test for an odd count, the loop over
#   the hint list, the loop over the 16 groups and the check of the stack
#   guard. The hint list is the signature's, which is public.
#   mldsa_sign_steps.c@host's 90 add two TESTL of cpu with 0x200,
#   CH_CPU_AVX512, in mlds_hint_row, which pick the AVX-512 entries. Each
#   reads cpu, a count, a loop index or a public hint position, and none
#   reads a coefficient.
# RejBoundedPoly's entries on AVX2 (docs/decisions.md 336), read by
#   instruction under clang 23. mldsa_vector.c's 40 on x86-64 add the loop
#   of mld_vector_eta_entries_avx2 over its steps of 16 bytes and its test
#   of bytes for zero. mldsa_sign_pack.c@host's 58 on x86-64 add the TESTB
#   of cpu with 0x8, CH_CPU_AVX2, in mlds_eta_from_stream_cpu, which picks
#   the AVX2 entries over the SSE2 ones. Each reads cpu or a public length,
#   and none reads a byte of the stream.
# ML-DSA-87's secret streams on the eight-way Keccak (docs/decisions.md
#   337), read by instruction under clang 23. keccak_avx512.c's 20 on x86-64
#   add 18 in keccak_avx512_shake256_squeeze_x8: the test of n against 8
#   and the loop over the whole lanes of input; the test for no byte after
#   them and the loop over those bytes; the test for no block, the loop
#   over the blocks and the loop over the eight states; and a vector copy
#   of the input lanes for n of 192 or more, which no caller gives: its
#   test of n, eight tests of an input address against the state's, its
#   loop and the test of the lanes left. mldsa_avx2.c's 41 add three in
#   mlds_shake256_avx2: the TESTL of cpu with 0x200, CH_CPU_AVX512, that
#   picks the eight-way entry, and the four-way loop over count with its
#   test for zero. mldsa_sign_steps.c@host's 87 on x86-64 hold three fewer:
#   a group of streams is now eight, so y, s1 and s2 take one group each.
#   Each reads cpu, a byte count, a loop index or an address, and none
#   reads a byte of a stream.
# ML-KEM's SHA-3 under the session's value (docs/decisions.md 339), read
#   by instruction under clang 23. Each new branch tests cpu: a TBNZ on
#   bit 7, CH_CPU_CONSTANT_TIME_SHA3, on arm64, and a TESTL or CMPL of cpu
#   with 0xC00, CH_CPU_BMI1 and CH_CPU_BMI2_ADX, on x86-64. mlkem.c@host
#   holds one at each SHA-3 call that clang does not merge, 6 on arm64
#   and 5 on x86-64, and mlkem_avx2.c 5. On arm64 mlkem.c@host's 21 also
#   hold the 4 tests of the rank on the two-way sampler's path, which the
#   copy for the SHA-3 bit held. The samplers moved from mlkem_poly.c to
#   mlkem_sample.c, and each count of mlkem_poly.c fell by the count it
#   gave: m3's 35 by 8, mips32r2's and rv32imac's 27 by 9, m3-gcc's 27 by
#   10, and the host copies' 41, 42, 45 and 46 by 8. mlkem_sample.c's 11
#   on x86-64 hold those 8 and 3 tests of cpu: two in
#   mlk_sample_ntt and one in mlk_sample_cbd, where clang tests once for
#   both calls. Each reads cpu, a count or a candidate of the public
#   matrix, and none reads a secret.
# ML-KEM's matrix candidates on NEON on arm64 (docs/decisions.md 361), each
#   count read by its instruction under clang 23. mlkem_sample.c@host rose
#   from 11 to 26. mlk_sample_groups_neon's 10 are the test of its entry,
#   its loop's two bounds, and the tail, mlk_sample_groups, which clang
#   inlines: the tests of the groups left, of each candidate against q and
#   of the count of coefficients. mlk_sample_ntt inlines it, and its 14 are
#   those 9 without the entry's test, the two TBNZ on bit 7 of cpu, the
#   test that skips the NEON step and the two bounds of the block loop.
#   mlk_sample_cbd keeps its 2. mlkem_neon.c fell from 17 to 7, because its
#   candidates now go through mlk_sample_groups_neon: the two TBNZ on bit
#   7, the test that both entries are full after the first block, the
#   test of each entry's count, the cap and the test of the entries left.
#   Each reads cpu, a count or a candidate of the public matrix, and none
#   reads a secret.
# ML-KEM's matrix on three Keccak states on arm64 (docs/decisions.md 343),
#   each count read by its instruction under clang 23. keccak_neon.c rose
#   from 7 to 9: the loop over the 24 rounds of keccak_neon_permute_x3,
#   and keccak_neon_block_x3's test of which state k names. mlkem_neon.c
#   rose from 7 to 8. mlk_sample_x3_neon takes no cpu, so its two TBNZ on
#   bit 7 are gone. Its 8 are the test that the three entries are full
#   after the first block, five tests of an entry's count, which clang
#   writes once on each path through the three states, the cap and the
#   loop's test of the entries left. mlk_block_groups's choice for the
#   tenth block is a CSEL. mlkem.c@host stays at 21: mlk_matvec_row_x3's
#   two loops take the place of the pairs' loop and its test of the entry
#   left. Each reads a count or the rank, and none reads a secret.
# ML-DSA-87's A on the three Keccak states on arm64 (docs/decisions.md 343
#   as amended on 2026-12-19), each count read by its instruction under
#   clang 23. mldsa_neon.c rose from 9 to 12. The TBNZ on bit 7 that picked
#   the pair's form is gone. mld_sample_ntt_neon's 9 are the test of a
#   count above two, the test of a count of zero, the verdict of the first
#   one-state call, the test of a count of one, and five tests of the three
#   entries' count, one after each block of the unrolled loop.
#   mld_sample_block's 3, which clang now writes out of line, test each
#   entry's count against 256. mldsa_sign_steps.c@host fell from 96 to 94:
#   mlds_matrix_row and mlds_expand test the SHA-3 and EOR3 bits with one
#   TST in place of the TBNZ, and call the sampler for three, three and one
#   entries in place of the loop over the row's pairs. Each reads a count,
#   a bit of cpu or a sampler's verdict on the public A.
# A row's int32 sums with one reduction (docs/decisions.md 344), each count
#   read by its instruction under clang 23 on rv32imac, x86-64 and arm64.
#   mlk_poly_basemul_sums holds three where mlk_poly_basemul held one: the
#   test of j, the term index, and the back edge of each of the two loops
#   its value of first gives. mlk_poly_sums_reduce adds the back edge of its
#   loop, and mlk_vector_basemul_sums and mlk_vector_sums_reduce do the same
#   in mlkem_vector.c. So mlkem_poly.c rises by 3 on m3, rv32imac and
#   mips32r2, by 3 on x86-64's host copy and its native copy, and by 1 on
#   arm64's, whose loop of 64 pairs clang wrote with two back edges before.
#   mlk_sample_clear_short adds a test of each entry's count against 256
#   and the loop of its 256 stores: mlk_sample_ntt rises by 2 on the
#   device specs and by 1 on the host copies, mlkem_neon.c by 5 for the
#   three entries, and mlkem_avx2.c by 5 for four entries and the rank's
#   test. The loops over the rank that write or read the sums are do
#   loops, since the rank is 2 at least, and test the rank at their back
#   edges alone. So mlkem.c falls by 2 on rv32imac and mips32r2 and keeps
#   its count on m3: mlk_dot_term and its test of the term index are
#   gone, mlk_matvec_row loses its test of the rank at entry, and
#   mlk_dot_ek, which lint-stack keeps apart, holds its loop's back edge.
#   mlkem.c@host keeps its count on arm64, where clang unrolls mlk_dot_ek's
#   loop into two tests of the rank. mlkem_avx2.c rises by 1 more on
#   x86-64, for mlk_dot_ek's back edge. mlk_pke_decrypt takes
#   decapsulation's test of widemul. Each reads j, a loop counter, the
#   rank, widemul or a count of the public matrix, and none reads a
#   secret.
#   Under gcc, Arm's gcc 16.2 gave the m3-gcc counts, and CI's Bootlin
#   gcc 16.2 gave the others. mlkem_poly.c rises by 4 on m3-gcc,
#   mips32r2-gcc, rv32imac-gcc and rv32ic-gcc: Arm's gcc 16.2 keeps
#   mlk_basemul_row out of line, tests first once for each pair, and adds
#   the row's back edge and the reduction's. It rises by 3 on
#   mips32r2-gcc-O2. mlkem_sample.c rises by 2 on each for the clear.
#   mlkem.c falls by 1 on m3-gcc and by 3 on mips32r2-gcc-O2. MLK_HOLD
#   keeps each product of a row's sums and each offset of a row of a key
#   in a register, so gcc for mips32r2 forms them with mul and adds them
#   with addu: without it, the sums took mult and madd, and key generation
#   two madd.
# Barrett's product in both transforms (docs/decisions.md 345), each count
#   read by its instruction under clang 23 on m3, rv32imac, mips32r2, x86-64
#   and arm64, and under Arm's gcc 16.2 on m3-gcc. mlk_poly_invntt's two
#   loops over the layers become seven calls of two passes,
#   mlk_invntt_reduced and mlk_invntt_plain, each with its two loops' back
#   edges. So mlkem_poly.c falls by 2 on m3, rv32imac and mips32r2. At -Os
#   gcc for m3 calls one copy of the pass from both, which selects the
#   reduced sum with an IT block on the flag, a constant of each call, so
#   m3-gcc falls by 3. clang for
#   x86-64 and arm64 runs each pass's inner loop in vector registers, with a
#   test of len against the vector's width, the vector loop's back edge, a
#   test of the pairs left and the scalar loop's back edge. So x86-64's host
#   copy and its native copy fall by 1, and arm64's rise by 3. Each reads
#   len, k or a loop index, and none reads a secret.
# ML-DSA-87's secret streams on the three Keccak states on arm64
#   (docs/decisions.md 347), each count read by its instruction under
#   clang 23. keccak_neon.c rises from 9 to 11. keccak_neon_shake256_squeeze
#   adds the TBZ on bit 7 of cpu that picks the form of the three states,
#   beside the back edge of its loop over the states, its tests of n and of
#   blocks for zero and the back edges of its loops over the bytes and the
#   blocks; x3_lane's test of k is a CSEL. keccak_neon_permute_x3_eor3 adds
#   its loop's back edge over the 24 rounds. mldsa_sign_steps.c@host rises
#   from 94 to 100. mlds_commit adds four: the one-state path's test of a
#   group's third stream, the TBNZ on bit 2 of cpu that unpacks the third y
#   on the lanes, and a test of the count after the second unpack in each
#   of its two copies. mlds_keygen_row adds two: clang versions the loop of
#   t1 and t0 with a test of the two addresses, row and the group's s2 at i
#   mod 3, and keeps the second copy's back edge. Each reads a count, a
#   loop index, a bit of cpu or an address, and none reads a secret.
#   mldsa_vector.c is 27 on arm64 under clang 23 at this commit and at the
#   two before it, so its ceiling falls from 30.
# ML-DSA-87's row sums with one reduction (docs/decisions.md 349), each
#   count read by its instruction under clang 23 on m3, mips32r2,
#   rv32imac, arm64 and x86-64, and under Arm's gcc 16.2 on m3-gcc.
#   mlds_poly_row tests its count and its flags, and splits off one entry
#   that starts, continues or ends a sum. Each of those three paths has a
#   loop over the coefficients. The general loop has its loop over the
#   entries, a test of the count for zero, and a test of each of the bits
#   MLD_ROW_FIRST and MLD_ROW_LAST. mldsa_sign_poly.c rises from 16 to 31
#   on m3, from 13 to 26 on mips32r2 and rv32imac, from 12 to 24 on
#   m3-gcc, from 25 to 39 on arm64 and from 26 to 38 on x86-64.
#   mlds_poly_product_plus holds mlds_poly_product's loops, and on m3 the
#   same two IT blocks of mlds_center. On arm64 and x86-64 the vectorizer
#   adds a test of whether r overlaps an operand, which compares addresses.
#   mlds_poly_pointwise_acc and its loop go. mldsa_sign_steps.c rises from
#   32 to 33 on m3 and from 24 to 25 on m3-gcc. mlds_commit adds the loop
#   of the NTT of y in place, and the flags of entry j test j against 0
#   and 6 where the old code tested j against 0. On mips32r2 and rv32imac
#   it falls from 24 to 23, because clang builds the flags with no branch.
#   On x86-64 it rises from 87 to 98. clang unrolls the NTT of y over its
#   seven polynomials, and each copy keeps the dispatcher's TESTB of cpu
#   with 12 and TESTL with 512. arm64 stays at 100. mlds_commit adds nine
#   for the same seven copies, each with a TBNZ or TBZ on bit 2 of cpu.
#   mlds_matrix_row drops ten, because clang no longer writes its loop of
#   one entry once for each value of bit 2. mlds_keygen_row's test of
#   whether row overlaps the group's s2 takes two compares in place of
#   one. mldsa_vector.c rises from 27 to 32 on arm64 and from 40 to 50 on
#   x86-64. mld_vector_row, and mld_avx512_row on x86-64, hold the loop
#   over the coefficients, a test of each flag bit, a test of the count
#   for zero and the loop over the entries. Each branch reads a count, a
#   flag, a loop index, a bit of cpu, a sampler's verdict or an address,
#   and none reads a secret. Under Ubuntu's mips gcc 12.4 and riscv gcc
#   13.3 the same functions hold the same tests. CI's Bootlin gcc 16.2
#   gave the other gcc counts, each read by its instruction.
#   mldsa_sign_poly.c rises from 12 to 24 on mips32r2-gcc, rv32imac-gcc
#   and rv32ic-gcc, and from 14 to 27 on mips32r2-gcc-O2. mlds_poly_row
#   holds 11: the tests of count against 1 and of flags against 3, 1 and
#   2, the three loops of one entry, the loop over the coefficients, the
#   loop over the entries, and a test of each flag bit in it. At -O2 gcc
#   also tests count for zero before the loop over the entries, and it
#   writes ct_widemul_s's 16x16 pieces inline with no branch.
#   mlds_poly_product_plus holds its two loops, and mlds_poly_pointwise_acc
#   and its loop go. mldsa_sign_steps.c rises from 27 to 28 on the two rv32
#   gcc specs: mlds_commit adds the loop of the NTT of y in place. It falls
#   from 27 to 26 on mips32r2-gcc, where mlds_matrix_row drops one.
#   mlkem_poly.c counts 28 and 30 on the two mips gcc specs, as at the
#   commit before this one, so its ceilings fall from 31.
# The center and the freeze in the inverse NTT's last pass on arm64
#   (docs/decisions.md 352), read by instruction under clang 23.
#   mldsa_vector.c rises from 32 to 33. Three entries now hold the
#   inverse NTT: mld_vector_invntt_tomont, mld_vector_invntt_center and
#   mld_vector_invntt_freeze. clang keeps inverse_blocks out of line,
#   with no branch, and each entry calls it four times in place of a loop
#   over the blocks. Each entry keeps the back edge of its loop over the
#   strided layers, a CMP of the index with 12. So two back edges become
#   three. Each reads a loop index, and none reads a coefficient.
# ML-DSA-87's A in groups of three in row order on arm64 (docs/decisions.md
#   354), read by instruction under clang 23. mldsa_neon.c rises from 12 to
#   13. mld_sample_ntt_neon writes the indices of its count entries in one
#   loop before it picks a path, and the loop's back edge, a CMP of the
#   index with the count, is the new branch. The step to the next row is a
#   CINC and a CSINC on a CMP of the column with 7. mldsa_sign_steps.c@host
#   falls from 100 to 95. mlds_expand falls from 14 to 10: one loop over A's
#   groups in row order, with the sampler's verdict, two tests of the
#   group's count among the steps of the indices and the back edge, in
#   place of the three calls of each row, and one loop over the 56 entries
#   without the bits in place of a loop over the rows and their columns.
#   mlds_matrix_row falls from 11 to 10: a test of the entries the row
#   before left, then one loop over the row's groups with one verdict and
#   its back edge, in place of three calls with a verdict each. Each reads
#   a count or an index of the public A, a bit of cpu or a verdict. The step
#   of expand_matrix by a whole group then takes mldsa_sign_steps.c@host to
#   93: mlds_expand falls from 10 to 8, one test for the end of a row in
#   place of two tests of the group's count.
# A verification's UseHint on NEON on arm64 (docs/decisions.md 355), read
#   by instruction under clang 23. mldsa_vector.c rises from 33 to 36, all
#   three in mld_vector_use_hint: a CBZ of hint_count that skips the loop
#   over the list, that loop's back edge on the count, and the back edge of
#   the loop over the 16 steps, a CMP of the index with 240. Each reads the
#   length of the signature's list or a loop index, and none reads a
#   coefficient.
# K-PKE's noise on the three Keccak states on arm64 (docs/decisions.md
#   357), read by instruction under clang 23. mlkem.c@host rises from 21
#   to 25, all four in mlk_noise_draw: a test of the nonce against the
#   first nonce the source holds; one test of the index against held and
#   against 3, which CCMP joins; a test of the nonces left against 2; and
#   a test of the session's value against the SHA-3 and EOR3 bits. The
#   draw's fifth, a TBNZ of the SHA-3 bit in mlk_noise, was there before.
#   Each reads a nonce, a count the call fixes or a bit of cpu, and none
#   reads a byte of a seed or of a stream.
# The SVE2 form of the three Keccak states on arm64 (docs/decisions.md
#   359), read by instruction under clang 23. keccak_neon.c rises from 11
#   to 13: keccak_neon_permute_x3_sve2's back edge over its 24 rounds, and
#   in keccak_neon_shake256_squeeze a TBNZ on bit 12 of cpu, CH_CPU_SVE2,
#   beside the TBNZ on bit 7 that picks the SHA-3 form. Each reads a round
#   index or a bit of cpu, and none reads a lane.
# sha256_hw.c, 6 and 10; sha512_hw.c, 17 and 13; sha256.c@host, 13 and 16:
#   an update's tests of n and of the count of buffered bytes, the loop
#   over whole blocks, a final's tests of where the padding ends and its
#   loops that pad and write the digest, and the compression function's
#   loops over its words, rounds and schedule. Each reads a length or a
#   count, and none reads a message byte or a state word. sha256.c@host
#   held 28 and 35 until its two bodies stopped being inlined into each
#   entry, which held a copy of each (docs/decisions.md 268 and 272).
#   sha512_hw.c's 13 on x86-64 are another text's: there the file is
#   sha512.c's first arm compiled once more over sha512_avx2.c's kernel
#   (docs/decisions.md 128). They are the five of sha512_update and
#   finalize, read under sha512.c@host below, under the _hw names, and
#   four each in sha512_of_hw and sha384_of_hw: the copy calls sha512.c's
#   two init functions, so clang does not know the count of buffered bytes
#   there and keeps all four of sha512_update's tests in each.
# sha512_avx2.c, 0 and 3: the test for no block, the loop over the blocks,
#   and the loop over the four groups of sixteen rounds that follow a
#   block's first sixteen. The schedule steps, the rounds and the sum that
#   ends a block are straight line, and no branch reads a message word, a
#   schedule word, a sum or a state word.
# sha512.c@host, 9 and 9; sha512_compress_blocks.c, 3 and 3: SHA-512 as
#   every session of a host object runs it (docs/decisions.md 127).
#   sha512.c@host is the file's first arm. sha512_update holds four: its
#   tests of n for zero, of the count of buffered bytes for zero, of that
#   count against a block after the copy, and of the count of whole
#   blocks for zero. finalize holds one, the test of where the padding
#   ends. sha512_of and sha384_of hold two each: clang compiles
#   sha512_update into them with the count of buffered bytes at zero,
#   which leaves the tests of n and of the count of whole blocks. The
#   loop over a digest's words is unrolled. sha512_compress_blocks.c's
#   three are the test for no block, the loop over the blocks, and the
#   loop over the four groups of sixteen rounds that follow a block's
#   first sixteen: the rounds, the schedule and the sum that ends a block
#   are straight line. None of the twelve reads a message byte, a
#   schedule word or a state word.
# hkdf_hw.c, 19 and 19; hkdf.c@host, 19 and 19: each HMAC's test of the key
#   length against a block, the tests of hash_len that pick a hash, the
#   contract checks of hkdf_expand and hkdf_expand_label, the output loop
#   and the test of an empty context. keysched_hw.c is calls in a straight
#   line.
# sha3_hw.c, 72 and 84; sha3.c@host, 75 and 84: absorb and squeeze test the
#   position in the block, the bytes left and the rate. block_xor and
#   block_bytes move 1 to 7 bytes up to a lane's edge, and clang writes that
#   loop as tests of the count and of the position against each of 1 to 7,
#   which is most of the two functions' branches. The rest are the loop
#   over whole lanes, the tests before it, the round loop, and in
#   sha3_hw.c permute_blocks' loop over blocks and its tests of how many
#   lanes of the message a block takes. On x86-64 sha3_hw.c is sha3.c on
#   BMI1 and BMI2 (docs/decisions.md 217), and its 84 are sha3.c@host's.
#   None reads a lane or a message byte.
# ct.c@host, 9 and 4: ct_memeq's test of n for zero and its loop, which
#   clang runs several bytes a pass with a test of n for each width.
#   ct_wipe.c@host, 5 and 11: its three loops, over the bytes before the
#   first aligned address, over the 16-byte words and over the bytes after
#   them. On x86-64 clang runs the head loop and the word loop several
#   iterations a pass, with a test of the count for each part. Each reads
#   the length or the address, both public (docs/decisions.md 144).
# drbg.c@host, 5 and 5: ch_drbg_seed's CH_ASSERT on the seed's length, and
#   ch_rand_bytes' tests of whether the generator was seeded and of n for
#   zero and its loop over n.
# aead.c@host, 4 and 19: mac's tests of the session's multiply answer and of
#   the CPU bits that pick a Poly1305, and aead_open's and aead_open_cpu's
#   `if (!ok)` on the tag, which the caller is told. On x86-64 one_pass_of
#   tests the CPU bits and n, the one-pass seal and open test which pass
#   runs, the one-pass open tests its verdict, and mac_start and mac_end,
#   inlined in the one pass's seal and open, test the answer each time
#   (docs/decisions.md 199 and 226).
# aead_avx512.c, 0 and 58: the loops over the passes, the groups of
#   hash_rest and the ten double rounds, each entry's CH_ASSERT on n and
#   p->fill, the seal's tests of the rest against 0 and 256 and of the
#   index against the last pass, and in xor_blocks, xor_rows and
#   xor_partial the tests of the limit, the rest and the byte count. Each
#   reads n, a loop index or p->fill, which are public; arm64 compiles no
#   body (docs/decisions.md 226).
# aes.c@host, 20 and 19; gcm.c@host, 30 and 47: the bytes of a schedule that
#   record its round count and which cipher expanded it, a key length
#   against 16 and 32, aes_traffic_key_load's CH_ASSERT on its key_len,
#   two branches, whose round count is a select, and in
#   aes_traffic_key_store its test of CH_CPU_CONSTANT_TIME_AES in the
#   caller's cpu, the inlined aes_traffic_key_init's CH_ASSERT and its
#   choice of the AES-256 expansion, four (docs/decisions.md 160),
#   the session's CPU bits, the lengths counter_mode
#   takes and its loops, GHASH's block loop, multiply_by_subkey's 128 steps,
#   and open's `if (!ok)` on the tag. multiply_by_subkey's two selects stay
#   masks. On x86-64 the seal and the open each test the cipher byte, the AES
#   bit and CH_CPU_AVX512 with CH_CPU_VAES before they run the 512-bit
#   kernel, three branches each, and the open's `if (!ok)` on the tag
#   compiles once on each of its two paths (docs/decisions.md 130). On
#   arm64 the seal and the open each test the cipher byte before they run
#   gcm_arm64.c's whole AEAD, and gcm_use_eor3's two bits before they pick
#   its EOR3 copy, and run no pass of gcm_hw.c (docs/decisions.md 158).
#   Since decision 234 the seal's and the open's bodies compile into each
#   typed entry, so the traffic entries hold the public entries' branches
#   once more, 5 on arm64 and 12 on x86-64. Three are new on both: in the
#   traffic seal and the traffic open, hash_start's test of the key's
#   pointer to its stored powers against NULL, and in
#   gcm_traffic_key_store the test of aes_traffic_key_store's answer, which
#   is the AES bit of the caller's cpu. The pointer is an address in the
#   session, and none of the three reads a byte of a key.
# p256_field.c@host, 4 and 4; p256_scalar.c@host, 4 and 4: mont_mul's two
#   loops over the eight words, the inverse's 256 rounds and its test of a
#   bit of the exponent, which is a build constant.
# p256_wide_field.c, p256_wide_scalar.c, p256_wide_table.c and
#   p256_wide_wipe.c hold none: clang unrolls the loops over four words.
# p256_wide_inverse.c, 3 and 3: the 31 steps of a round, and in
#   p256_wide_inverse_public the loop over the rounds and its test of a's
#   words, which it computes from a public y. gcc writes the steps out
#   (docs/decisions.md 232).
# p256_wide_point.c, 3 and 3: the leading byte and the range of a peer's
#   point in p256_wide_point_from_bytes, both public, and whether the
#   caller of p256_wide_point_affine asked for Y.
# p256_wide_mul.c, 14 and 14: the 42 windows of the table's multiplication
#   and the 32 entries a table scan reads, twice, once in p256_wide_base_mul
#   and once in digit_entry; the windows of a point's multiplication and
#   the eight multiples its scan reads, and the loops that move them to
#   affine coordinates, which each copy unrolls in part (docs/decisions.md
#   224); and nine tests of a bit's position
#   against 255 or of a window's number against the top window's, which
#   read a window's number and never the scalar. Every scan reads all its
#   entries and keeps one by mask.
# p256_wide_verify.c, 6 and 6; p256_wide_verify_point.c, 30 and 30: the
#   verifier's range checks, digits, point tests and comparisons. Every one
#   reads a signature, a key or a hash, which are public
#   (docs/decisions.md 96 and 104).
# p256_adx_field.c, 0 and 0; p256_adx_point.c, 0 and 3; p256_adx_mul.c, 0
#   and 14; p256_adx_verify_point.c, 0 and 30; p256_adx_verify.c, 0 and 6:
#   the x86-64 copy of the wide files (docs/decisions.md 171), which
#   compiles to nothing on arm64. On x86-64 each copy holds the branches of
#   the wide file it copies, read above, and the product and square of
#   p256_adx_asm.h hold none.
# p256_arm64_field.c, 0 and 0; p256_arm64_point.c, 3 and 0;
#   p256_arm64_mul.c, 15 and 0; p256_arm64_verify_point.c, 31 and 0;
#   p256_arm64_verify.c, 6 and 0: the arm64 copy of the wide files
#   (docs/decisions.md 215), which compiles to nothing on x86-64. On arm64
#   each copy holds the branches of the wide file it copies, read above,
#   and the product and square of p256_arm64_asm.h hold none. In
#   p256_arm64_jacobian_double_mul clang writes the test of u2's digit for
#   zero twice, once more at the loop's end, which reads a public digit:
#   the one branch more than p256_wide_verify_point.c.
# rsa_mont64.c, 97 and 132: every one reads the word count k, a byte length
#   or the bits argument of rsa_mont64_modulus_init, all public. They are
#   the tests of k for zero, the loops over words and rows, the tests a
#   square makes of a row's index, the CH_ASSERTs on the lengths the
#   entries take, and on arm64 the tests of whether k is a multiple of 4,
#   which send a multiplication to rsa_mont64_blocks.c. x86-64 holds 35
#   more because clang runs each loop there two words a pass, with a test
#   of k's low bit for the odd word and a test of k - 1 for zero, and runs
#   rsa_mont64_mul_add's copy in vector registers behind a test of k and
#   one of its arguments' addresses. The comparison and the subtraction
#   that end a multiplication, a sum and a difference stay a carry and a
#   mask. The byte moves hold 9 each, where they held 2 and 4
#   (docs/decisions.md 209): the loop over a length's whole words, the
#   test of its low three bits, and one test of those bits for each of
#   the seven bytes a number can have at the front, which clang writes
#   out. rsa_mont64_modulus_load and rsa_mont64_public hold the same
#   tests in their copies of the moves. Each reads a length, never a
#   byte. On arm64 the multiplication and the square hold 3 fewer each:
#   the last subtraction they copied in is a call into the blocks.
# rsa_mont64_blocks.c, 21 and 0; rsa_mont64_addcarry.c, 11 and 23: loop
#   control over the word count and a row's length, and the tests that skip
#   a loop of no iterations. The blocks' square adds one more, a test of a
#   row's index for whether its cross products start in the first block
#   (docs/decisions.md 192). The blocks' last subtraction holds 7
#   (docs/decisions.md 209): its test of k for zero, the loop of its first
#   pass, and for the second pass, which clang runs in vector registers,
#   a test of k against four, a comparison of its two arrays' addresses,
#   and the loops and the test for the words a vector pass leaves. None
#   reads the mask the second pass selects under. A select written as an
#   if raises the count to 22
#   (test/violations/inv16-rsa-mont64-blocks-reduce-select-branch.violation).
#   A count does not hold the read-back of the mask: with none, clang
#   keeps the 7 and picks with a csel which array it loads each word
#   from, so inv-16-rsa-blocks-last-subtraction holds it
#   (test/violations/inv16-rsa-mont64-blocks-reduce-mask-not-read-back.violation).
# rsa_sign64.c, 31 and 32; rsa_sign64.c@512, 35 and 32: the CH_ASSERTs on a
#   key's and a prime's public lengths; rsa_sign64_power's loops over the
#   exponent's digits, the four squarings and the sixteen entries a read of
#   the table visits, and its loop over an entry's words, which clang runs
#   four words a pass with a test of the word count against each multiple
#   of four; rsa_sign64_key_ok's tests of the modulus's length and of two
#   of its bits and its loop that compares the product with the modulus;
#   rsa_sign64_sp1's loops and its test of whether the signature passed its
#   check, which the caller sees; and rsa_sign64_pss's test of cap and the
#   verdict. The encoding's branches are rsa_pss_encode.c's, below. Each
#   entry fell by 11 or 10 when the encoder left the file
#   (docs/decisions.md 334). The digit that picks a
#   table entry is a mask and no branch. A count does not hold that by
#   itself: a read that stops at the entry it wants compiles to the same
#   counts, so inv-16-rsa-table-read holds it
#   (test/violations/inv16-rsa-sign64-table-read-stops-early.violation).
#   x86-64 holds two more than it did, which read the session's ch_cfg.cpu:
#   the test of CH_CPU_BMI2_ADX and the multiply bit in rsa_sign64_sp1, and
#   power_window's test of the flag that picks rsa_mont64_adx.c
#   (docs/decisions.md 183). Each entry rose by one when the exponents were
#   blinded (docs/decisions.md 187): blinded_prime_exponent's loop over a
#   prime's words, read on both. The carry of its sum is a SETB on x86-64
#   and a CSET on arm64, and no branch reads d, p or r.
# rsa_mont64_adx.c, 0 and 32: arm64 compiles no body. On x86-64, 23 JRCXZ
#   in the five assembly operations, each a loop over a public word count;
#   the CH_ASSERT on the word count in each entry; the two loops over the
#   rows of each entry and the tests clang puts before them; and the
#   square's test that skips its cross-product loop under 3 words. No
#   branch reads a word of an operand or of the product (docs/decisions.md
#   183).
# rsa_sign.c@host, 73 and 63: the CH_ASSERT on the key's length, the loops
#   over words in rsa_sp1 and mont_mul, with clang's tests of the count's
#   low bits beside them, and rsa_pss_sign's tests of the modulus's length
#   and of two of its bits and of cap. On x86-64
#   one branch reads data: mont_r2's subtraction of the modulus, a mask in
#   the C, is a jump on the trial subtraction's borrow for the last word of
#   an odd count. The modulus is public, and so is R^2 modulo it.
# rsa_pss_encode.c@host, 13 and 12: the salt assertion, the two tests of
#   the cpu value's SHA-256 bit, before H's calls and in MGF1's loop
#   (docs/decisions.md 334), MGF1's loop and its compare of the remaining
#   length with 32, and the loops that mask DB, which clang runs in vector
#   passes with tests of db_len against each pass's width. No branch reads
#   a byte of the salt, the digest or the encoded message.
# rsa_ifma.c, 0 and 41; rsa_ifma.c@512, 0 and 45; rsa_avx2.c, 0 and 52;
#   rsa_avx2.c@512, 0 and 92: the public operation, whose every input is
#   public. They test word, digit, group and register counts, a digit's or
#   a word's index, and the digit width that picks a copy.
# rsa_ifma_sign.c, 0 and 62; rsa_ifma_sign.c@512, 0 and 65: the CH_ASSERTs
#   on the word counts, the loops over the exponents' digits, the four
#   squarings and the sixteen entries a read of the table visits, the tests
#   of a word's or a digit's index against the word count in the
#   conversions between words and digits, the register count that picks a
#   copy of the product, and the loops that double R and the base. No
#   branch reads a digit of an exponent: table_select keeps an entry by a
#   mask, which inv-16-rsa-ifma-table-read holds.
# avx512_wipe.c holds none: it is one block of assembly with no branch.
DIVIDE_OPS_ARM64 := udiv,sdiv,__udivti3,__divti3,__umodti3,__modti3
DIVIDE_OPS_X86 := div,idiv,__udivti3,__divti3,__umodti3,__modti3
WIDE64_OPS_ARM64 := $(DIVIDE_OPS_ARM64),__multi3
WIDE64_OPS_X86 := $(DIVIDE_OPS_X86),__multi3
# Every division token of every spec. The gate counts a spec's token as a
# division when it is on this list, and as a multiply when it is not.
DIVIDE_TOKENS := $(DIVIDE_OPS_ARM),$(DIVIDE_OPS_MIPS),$(DIVIDE_OPS_RV),$(DIVIDE_OPS_ARM64),$(DIVIDE_OPS_X86)
BRANCH_OPS_ARM64 := b.eq,b.ne,b.cs,b.hs,b.cc,b.lo,b.mi,b.pl,b.vs,b.vc,b.hi,b.ls,b.ge,b.lt,b.gt,b.le,cbz,cbnz,tbz,tbnz
BRANCH_OPS_X86 := ja,jb,jc,je,jg,jl,jn,jo,jp,jr,js,jz
WIDE64_SPECS := \
  arm64:clang:aarch64-none-elf:-march=armv8-a:$(WIDE64_OPS_ARM64):$(BRANCH_OPS_ARM64) \
  x86-64:clang:x86_64-unknown-linux-gnu:-march=x86-64:$(WIDE64_OPS_X86):$(BRANCH_OPS_X86)
WIDE64_SPEC_NAMES := $(foreach s,$(WIDE64_SPECS),$(firstword $(subst :, ,$(s))))
# Per-spec ceilings, spec/file:count, where a spec measures a file above its
# WIDEMUL_CEILING entry. Every number is measured with the spec's compiler
# at its flags, at -Os unless the flags carry another level. The entries
# are p256_scalar.c under the mips gcc at -O2 and mldsa_sign_steps.c under
# the mips gcc at -Os, two madd each.
#
# Each two is a record, not an allowance. poly1305.c held two madd under
# the mips gcc at -O2 until CI's mips gcc moved from Ubuntu 24.04's gcc
# 12.4 to Bootlin's gcc 16.2 (https://github.com/c4milo/chapulin/issues/240).
# At -O2 the mips gcc inlines ct_widemul into poly1305's block, and for two
# of the 75 `product + x` sums the 25 recombinations hand it, gcc 12.4's
# register allocator kept the accumulator in LO and emitted madd (mtlo,
# madd, mflo) where the other 73 got mul and addu. gcc 16.2 gives mul and
# addu to all 75. The operands are the same 16-bit halves either way. At
# -Os every gcc keeps ct_widemul out of line, so the -Os specs read the
# recombination once per file and never inlined under the block's register
# pressure; this spec is the one that does. The form that hands gcc no
# such sum costs 38% of AEAD seal and 19% of x25519 on mips32r2, so the
# ladder stays; docs/porting.md has the measurements, and the
# inv16-widemul-compare-carries violation is the edit this spec catches
# and the -Os spec does not (https://github.com/c4milo/chapulin/issues/122).
#
# poly1305.c, x25519.c and mlkem_poly.c held non-zero gcc entries once: the
# leak https://github.com/c4milo/chapulin/issues/86 predicted, found the
# first time the gate ran under gcc. arm-none-eabi-gcc fused ct_widemul's
# `(uint64_t)lh + hl` -- a 64-bit sum of two products it could prove narrow
# -- into umlal, and both it and the Bootlin riscv32 gcc rewrote the sign
# mask `x & (0 - bit)` in ct_widemul_s and cswap as `x * bit`, a widening
# multiply by a secret bit. ct.h and x25519.c no longer carry either form
# (https://github.com/c4milo/chapulin/issues/106), every secret-bearing
# file is at zero under every -Os spec but for the address products below,
# and the inv16-widemul-mid-widened violation keeps the first form caught.
#
# p256_scalar.c reads two madd under the mips gcc at -O2, and unlike
# poly1305's its operands are readable straight from the assembly. Both
# come from one call, mont_mul's `ct_widemul(t[0], N0_INV)`, and both are
# the ladder's middle products: `madd $2,$10` multiplies `srl $2,$18,16`,
# a word's high half, by `li $10,0xbc4f`, N0_INV's low half, and `madd
# $24,$11` multiplies `andi $24,$18,0xffff` by `li $11,0xee00`, N0_INV's
# high half. gcc holds both halves of the constant, so it adds both
# products to `ll >> 16` in the multiplier's accumulator instead of mul
# and addu. Every operand is 16 bits, the file's other 13 products stay on
# mul, and the p256-scalar-widemul-native violation is the edit this entry
# catches.
#
# mldsa_sign_steps.c reads two madd under the mips gcc at -Os, both in
# mlds_hint_row and both on an address. `madd $6,$5` adds i * 96 to sk, the
# start of row i of s2, and `madd $16,$5` adds i * 416 to sk, the start of
# row i of t0. i is the row index, a public loop count. gcc emits them only
# beside the stack-protector canary that Bootlin's gcc adds: under
# -fno-stack-protector the file holds no widening multiply.
#
# rv32ic-gcc counts runtime names, since rv32ic has no multiply or divide
# instruction: the `% 5` is five calls to __modsi3. softmul.c is at zero
# calls to __muldi3 there, which is the point of the spec
# (https://github.com/c4milo/chapulin/issues/107).
#
# DIVIDE_CEILING_SPEC below records tls_write.c's three divu under the
# -O2 spec, from ch_writable_len's two divisions of a public length by a record's length: the caller's
# cap, and what it holds after a KeyUpdate record (docs/decisions.md 138).
# gcc copies the first division into both arms of the smaller-of in
# record_plaintext_max, where one arm divides by peer_limit + 22 and the
# other by CH_TX_PT + 22, and keeps the second division once, which both
# arms reach. Each path still runs at most the two divisions, and every
# operand is a public length. Measured with Ubuntu 24.04's
# mips-linux-gnu-gcc 12.4.0 under this spec's flags: CI run 36285635999
# failed on the copy when the function divided once, and run 39160780495
# read three. Bootlin's mips gcc 16.2 reads three too.
# A host object's native copies (docs/decisions.md 87 and 89) have their
# own branch ceilings, in the table below, which BRANCH_CEILING takes in
# whole. The copy differs from the file under its own names in the
# multiply, and in the vector paths poly1305_native.c's update hands whole
# groups to. The comment above WIDE64_SPECS says what each copy's branches
# read. No 32-bit spec compiles a copy: a host object targets arm64 or
# x86-64, so the 96 entries the eight 32-bit specs held for
# WIDEMUL=runtime's copies went with that value.
#
# p256_scalar.c joined BRANCH_SRCS when it had a native copy, because the
# branch count held both copies of every file built on the multiply, and
# it stays beside p256_field.c now that the wide files are the second copy
# of both (docs/decisions.md 94). Its branches were read under each spec:
# loop back edges over the eight words and the 256 rounds of
# p256_scalar_inverse, whose exponent n-2 is a build constant, the same
# shape as p256_field.c's.
WIDEMUL_NATIVE_BRANCH_CEILING := \
  arm64/src/poly1305_native.c:25 arm64/src/mlkem_poly_native.c:51 \
  x86-64/src/poly1305_native.c:25 \
  x86-64/src/mlkem_poly_native.c:51 \
  arm64/src/poly1305_vector_native.c:9 x86-64/src/poly1305_vector_native.c:4 \
  arm64/src/poly1305_avx2_native.c:0 x86-64/src/poly1305_avx2_native.c:4 \
  arm64/src/poly1305_ifma_native.c:0 x86-64/src/poly1305_ifma_native.c:4
# A host object's hash sources on the CPU's instructions (docs/decisions.md
# 93 and 99), under the two 64-bit specs, which are the targets they run
# on. sha3_hw.c has a body on x86-64 since docs/decisions.md 217.
# sha512_hw.c has one there since docs/decisions.md 128: sha512.c's first
# arm compiled once more over sha512_avx2.c's kernel, which has no body
# on arm64. The comment above WIDE64_SPECS says what each one's branches
# read: lengths, counts and positions, and never a message byte, a state
# word or a lane. sha512_compress_blocks.c stands with them, though it is
# plain C that every session of a host object runs (docs/decisions.md
# 127): only a host object compiles it, so only these two specs read it.
# hkdf_hw.c, and hkdf.c@host below, compile under -DCH_HASH too
# (docs/decisions.md 246). hmac_sha512 and the dispatch to it add five
# branches on each spec, 19 to 24, measured as that difference under
# clang 18. Each reads hash_len, the key's length or a loop counter, as
# hmac_sha384's do.
HASH_HW_BRANCH_CEILING := \
  arm64/src/sha256_hw.c:6 x86-64/src/sha256_hw.c:10 arm64/src/hkdf_hw.c:24 x86-64/src/hkdf_hw.c:24 \
  arm64/src/keysched_hw.c:0 x86-64/src/keysched_hw.c:0 arm64/src/sha512_hw.c:17 x86-64/src/sha512_hw.c:13 \
  arm64/src/sha3_hw.c:72 x86-64/src/sha3_hw.c:84 \
  arm64/src/sha512_compress_blocks.c:3 x86-64/src/sha512_compress_blocks.c:3 \
  arm64/src/sha512_avx2.c:0 x86-64/src/sha512_avx2.c:3
# secp521r1's key exchange and its native copies (docs/decisions.md 261),
# under the two 64-bit specs alone: a host server object holds them, and
# no 32-bit spec compiles them. They divide nothing and call no runtime
# routine, so each WIDE64_CEILING entry is zero. Each branch was read under
# clang 23 at -O2 for both specs: it closes a loop over a word count, a
# byte count, a squaring count or the ladder's bit index, tests whether
# the two operands of p521_fe_cswap overlap or whether Y is absent, or
# reads a public verdict: the peer point's tag, its range and its curve
# check, and the scalar range check the return code reports. None reads a
# word or a bit of a secret.
P521_BRANCH_CEILING := \
  arm64/src/p521_field.c:10 x86-64/src/p521_field.c:14 \
  arm64/src/p521_point.c:4 x86-64/src/p521_point.c:4 \
  arm64/src/p521_ecdh.c:11 x86-64/src/p521_ecdh.c:11 \
  arm64/src/p521_field_native.c:9 x86-64/src/p521_field_native.c:14 \
  arm64/src/p521_point_native.c:4 x86-64/src/p521_point_native.c:4 \
  arm64/src/p521_ecdh_native.c:11 x86-64/src/p521_ecdh_native.c:11
# The wide P-256 files, under the two 64-bit specs alone, for the reason
# WIDE64_CEILING gives. The counts are the same on both specs, and the
# comment above WIDE64_SPECS says what each file's branches read. Every one
# closes a loop over a public count or tests a public value, and none reads
# a word or a bit of a secret. p256_wide_verify.c's and
# p256_wide_verify_point.c's are the verifier's, which is variable time on
# purpose (docs/decisions.md 96 and 104).
P256_WIDE_BRANCH_CEILING := \
  arm64/src/p256_wide_field.c:0 x86-64/src/p256_wide_field.c:0 \
  arm64/src/p256_wide_scalar.c:0 x86-64/src/p256_wide_scalar.c:0 \
  arm64/src/p256_wide_inverse.c:3 x86-64/src/p256_wide_inverse.c:3 \
  arm64/src/p256_wide_point.c:3 x86-64/src/p256_wide_point.c:3 \
  arm64/src/p256_wide_mul.c:14 x86-64/src/p256_wide_mul.c:14 \
  arm64/src/p256_wide_table.c:0 x86-64/src/p256_wide_table.c:0 \
  arm64/src/p256_wide_wipe.c:0 x86-64/src/p256_wide_wipe.c:0 \
  arm64/src/p256_wide_verify.c:6 x86-64/src/p256_wide_verify.c:6 \
  arm64/src/p256_wide_verify_point.c:30 x86-64/src/p256_wide_verify_point.c:30 \
  arm64/src/p256_adx_field.c:0 x86-64/src/p256_adx_field.c:0 arm64/src/p256_adx_point.c:0 \
  x86-64/src/p256_adx_point.c:3 arm64/src/p256_adx_mul.c:0 x86-64/src/p256_adx_mul.c:14 \
  arm64/src/p256_adx_verify_point.c:0 x86-64/src/p256_adx_verify_point.c:30 arm64/src/p256_adx_verify.c:0 \
  x86-64/src/p256_adx_verify.c:6 \
  arm64/src/p256_arm64_field.c:0 x86-64/src/p256_arm64_field.c:0 arm64/src/p256_arm64_point.c:3 \
  x86-64/src/p256_arm64_point.c:0 arm64/src/p256_arm64_mul.c:15 x86-64/src/p256_arm64_mul.c:0 \
  arm64/src/p256_arm64_verify_point.c:31 x86-64/src/p256_arm64_verify_point.c:0 \
  arm64/src/p256_arm64_verify.c:6 x86-64/src/p256_arm64_verify.c:0
P256_SCALAR_BRANCH_CEILING := \
  m3/src/p256_scalar.c:15 mips32r2/src/p256_scalar.c:14 rv32imac/src/p256_scalar.c:14 m3-gcc/src/p256_scalar.c:12 \
  mips32r2-gcc/src/p256_scalar.c:18 mips32r2-gcc-O2/src/p256_scalar.c:20 rv32imac-gcc/src/p256_scalar.c:18 rv32ic-gcc/src/p256_scalar.c:18
MLDSA_SIGN_BRANCH_CEILING := \
  m3/src/mldsa_signer.c:27 m3/src/mldsa_sign_round.c:5 m3/src/mldsa_sign_steps.c:33 m3/src/mldsa_sign_poly.c:30 \
  m3/src/mldsa_sign_pack.c:39 \
  mips32r2/src/mldsa_signer.c:26 mips32r2/src/mldsa_sign_round.c:5 mips32r2/src/mldsa_sign_steps.c:23 \
  mips32r2/src/mldsa_sign_poly.c:25 mips32r2/src/mldsa_sign_pack.c:35 \
  rv32imac/src/mldsa_signer.c:26 rv32imac/src/mldsa_sign_round.c:5 rv32imac/src/mldsa_sign_steps.c:23 \
  rv32imac/src/mldsa_sign_poly.c:25 rv32imac/src/mldsa_sign_pack.c:36 \
  m3-gcc/src/mldsa_signer.c:28 m3-gcc/src/mldsa_sign_round.c:5 m3-gcc/src/mldsa_sign_steps.c:25 \
  m3-gcc/src/mldsa_sign_poly.c:24 m3-gcc/src/mldsa_sign_pack.c:24 \
  mips32r2-gcc/src/mldsa_signer.c:30 mips32r2-gcc/src/mldsa_sign_round.c:6 \
  mips32r2-gcc/src/mldsa_sign_steps.c:26 mips32r2-gcc/src/mldsa_sign_poly.c:24 \
  mips32r2-gcc/src/mldsa_sign_pack.c:24 \
  mips32r2-gcc-O2/src/mldsa_signer.c:30 mips32r2-gcc-O2/src/mldsa_sign_round.c:6 \
  mips32r2-gcc-O2/src/mldsa_sign_steps.c:27 mips32r2-gcc-O2/src/mldsa_sign_poly.c:26 \
  mips32r2-gcc-O2/src/mldsa_sign_pack.c:40 \
  rv32imac-gcc/src/mldsa_signer.c:26 rv32imac-gcc/src/mldsa_sign_round.c:6 \
  rv32imac-gcc/src/mldsa_sign_steps.c:28 rv32imac-gcc/src/mldsa_sign_poly.c:24 \
  rv32imac-gcc/src/mldsa_sign_pack.c:27 \
  rv32ic-gcc/src/mldsa_signer.c:26 rv32ic-gcc/src/mldsa_sign_round.c:6 rv32ic-gcc/src/mldsa_sign_steps.c:28 \
  rv32ic-gcc/src/mldsa_sign_poly.c:24 rv32ic-gcc/src/mldsa_sign_pack.c:27 \
  arm64/src/mldsa_signer.c@host:32 arm64/src/mldsa_sign_round.c@host:2 arm64/src/mldsa_sign_steps.c@host:93 \
  arm64/src/mldsa_sign_poly.c@host:38 arm64/src/mldsa_sign_pack.c@host:51 \
  x86-64/src/mldsa_signer.c@host:23 x86-64/src/mldsa_sign_round.c@host:2 \
  x86-64/src/mldsa_sign_steps.c@host:98 x86-64/src/mldsa_sign_poly.c@host:37 \
  x86-64/src/mldsa_sign_pack.c@host:58
# quic_packet_open_application's INV-81 check added one branch to every
# spec, the CH_ASSERT that holds installed to three bits, which reads the
# session's own state. The tag's answer and the verdict are each read back
# from a volatile, so one branch reads the tag and the held set together
# (inv16-quic-open-verdict-split), and nothing branches or predicates an
# instruction on the set the packet selected.
QUIC_PACKET_BRANCH_CEILING := \
  m3/src/quic_packet.c:62 mips32r2/src/quic_packet.c:43 rv32imac/src/quic_packet.c:47 m3-gcc/src/quic_packet.c:48 \
  mips32r2-gcc/src/quic_packet.c:53 mips32r2-gcc-O2/src/quic_packet.c:60 rv32imac-gcc/src/quic_packet.c:56 \
  rv32ic-gcc/src/quic_packet.c:56 arm64/src/quic_packet.c@host:38 x86-64/src/quic_packet.c@host:38
WIDEMUL_CEILING_SPEC := mips32r2-gcc-O2/src/p256_scalar.c:2 mips32r2-gcc/src/mldsa_sign_steps.c:2
# The division count, read from the same assembly with the DIVIDE_OPS
# tokens (docs/decisions.md 156). DIVIDE_CEILING is file:count and holds on
# every spec; DIVIDE_CEILING_SPEC is spec/file:count and holds where it
# names the spec. A file neither names is held at zero, which is every
# CODEGEN_SRCS file but one. Going over fails, and coming in under prints,
# as for the multiply count.
#
# tls_write.c is the one: ch_writable_len divides the caller's buffer
# length by the length of a record (docs/decisions.md 72), and what that
# length holds after a KeyUpdate record by the same length
# (docs/decisions.md 138). Every operand of both divisions is a public
# length, and no key, plaintext or secret reaches either.
DIVIDE_CEILING := src/tls_write.c:2
DIVIDE_CEILING_SPEC := mips32r2-gcc-O2/src/tls_write.c:3
# The files the branch count covers: the arithmetic under the record
# layer, whose every input is a key, a word or a block. Almost every
# branch they hold is loop control on a public count; the two exceptions
# are aead_open's and gcm_open's `if (!ok)` on the tag comparison, where
# ct_memeq has already run in constant time and whether the packet
# authenticates is what the caller is told anyway. The other CODEGEN_SRCS
# files -- buf.c, record.c, keysched.c, io.c, session.c, the handshake
# files and tls.c -- branch on lengths, types and states the peer sent in
# the clear, several dozen each, so a count there would record the parser
# and move with every feature. The multiply count still covers them; a
# secret reaching their control paths is a design change, not a codegen
# choice, and review holds that line.
#
# aes.c, quic_aes_soft.c, aes_extern.c and gcm.c joined the
# list on the commit that wrote the -DCH_SUITE_AES_GCM rules into ct.h,
# for the build whose AES key is a traffic secret. INV-26 said what that
# build would need -- these files sat in WIDEMUL_PUBLIC, so no codegen
# gate compiled them and no count held their masked selects to a
# branchless lowering. gcm.c's multiply_by_subkey is the select that
# matters: under a secret key the accumulator bit and the shifted-out bit
# are both derived from the hash subkey, and the two 0xff masks are what
# keep them off a branch, exactly as poly1305_final's are. aes_hw.c
# is not here and cannot be: it is an #error under every spec below,
# because no spec's target has the AES instructions.
# test/aes_equiv_test.c and the Wycheproof AES-GCM suite on the host
# object check it instead (docs/quic.md, "What the AES axis proves").
#
# aes.c's counts did not move when QUIC version 2's salt, Retry key and
# labels joined version 1's (docs/decisions.md 79). Each is read from a
# two-entry table at quic_version_index, the 0 or 1 a comparison of the
# version yields, and every compiler in the table writes that comparison
# without a branch. A comparison per constant cost m3 five more and
# rv32imac three more under the pinned clang. All eight specs were read
# after the change.
#
# sha512.c and sha512_compress.c joined when TLS_AES_256_GCM_SHA384 put
# SHA-384 under the key schedule: hmac_sha384 hashes HMAC keys and the
# transcript through them, so they left WIDEMUL_PUBLIC for WIDEMUL_CEILING
# at 0 and this list. Their branches were read under every spec: the
# compression function's four are the back edges of its sixteen-word load,
# its eighty rounds and its message schedule, and the streaming half's are
# loops over the caller's length and the pad, which are public. hkdf.c is
# measured under -DCH_HASH_SHA384 (WIDEMUL_DEFINES), the build a suite
# object compiles, and its count rose by six to twelve with it. The new
# branches were read too: hmac_sha384's key-length test and its two pad
# loops, the dispatcher's test of hash_len, and hkdf_expand's CH_ASSERT on
# hash_len. hash_len is the suite's, which the ServerHello names in the
# clear, and none of them reads a key byte.
#
# quic_packet.c joined for RFC 9001 §9.5, which makes a packet number, its
# encoded length and the Key Phase bit secrets on the seal and the open
# path (rfc9001.txt:2110-2116). By the rule above it is a protocol file,
# and most of its branches are the kind that rule leaves uncounted. It is
# counted because it also holds mask arithmetic on those secrets, in
# byte_in_use, mask_pn_field, quic_pn_read, quic_pn_decode and
# quic_key_set_select, and a compiler that knows a mask is all ones or
# zero may write a choice by it as a branch. clang for rv32imac did:
# quic_pn_read's choice by byte_in_use's mask was a bgez on the sign of
# i - pn_len, until byte_in_use read its borrow back from a volatile
# object (docs/decisions.md 125).
# test/violations/inv16-quic-byte-in-use-bit-known.violation builds the
# mask from the borrow itself again, and the three 32-bit clang specs'
# counts rise: by three for rv32imac, four for m3 and one for mips32r2.
# Every branch was read under all ten specs, by the C line each
# compiler's line table names for it, and each is one of these:
#   - loop control over a constant count: the four bytes of a packet
#     number field, the bytes of the header protection sample and mask,
#     of the nonce, and of the keys and IVs quic_keys_select copies;
#   - in a host object, quic_keys_select's test of whether out overlaps
#     sets, which picks the vector copy or the byte loop: it compares the
#     two addresses and no byte;
#   - in a host object, each AES key's stored byte, which picks a stored
#     schedule's copy or the key's expansion: the caller's cpu and the
#     call path decide it, and no secret (docs/decisions.md 160);
#   - first_byte_bits' compare of level, quic_packet_seal's compare of
#     level, which picks the bit its Key Phase mask covers, and the
#     compares of the suite, all of which the wire carries in the clear;
#   - CH_ASSERT's tests of a pointer and of the writer's error;
#   - the refusals on entry and the §5.4.2 length check. quic_packet_seal
#     reads pn_len, pt_len, hdr_len and cap there: every call it admits
#     takes the same side of each test, and a call it refuses seals
#     nothing;
#   - the header step's return code and the AEAD's verdict, which the
#     caller is told;
#   - the two §6.6 limits, which compare counts of packets;
#   - where a compiler writes quic_nonce's 64-bit shift of the packet
#     number inline, a test of the distance, 8 * i, the loop's counter;
#   - under the Bootlin gcc, which compiles a stack protector in unless
#     told otherwise, the test of the guard word at seven returns.
# One kind reads a secret. Under clang for Cortex-M3, four of the 59 are
# IT blocks whose condition comes from one: the borrow byte_in_use
# computes in quic_header_unprotect, the two window tests of
# quic_pn_decode, and quic_key_set_select's choice of a phase. Each is
# one predicated instruction and none is a branch, the form the arm list
# counts for the reason it gives. No other spec has a counted instruction
# on those lines.
BRANCH_SRCS := src/ct.c src/ct_wipe.c src/sha256.c src/sha3.c src/hkdf.c src/chacha20.c src/poly1305.c src/aead.c src/x25519.c src/mlkem.c \
               src/mlkem_poly.c src/mlkem_sample.c src/drbg.c src/softmul.c src/rsa_sign.c src/rsa_pss_encode.c src/aes.c src/quic_aes_soft.c src/quic_packet.c \
               src/aes_extern.c src/gcm.c src/p256_field.c src/x25519_wide.c src/x25519_adx.c src/rsa_mont64_adx.c src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c src/chacha20_avx512.c \
               src/poly1305_vector.c \
               src/sha512.c \
               src/sha512_compress.c src/p256_scalar.c src/poly1305_native.c src/mlkem_poly_native.c \
               src/poly1305_vector_native.c src/poly1305_avx2.c src/poly1305_avx2_native.c src/poly1305_ifma.c \
               src/poly1305_ifma_native.c src/aead_avx2.c src/aead_avx512.c \
               src/sha256_hw.c src/sha512_hw.c src/hkdf_hw.c src/keysched_hw.c src/rsa_mont64.c src/rsa_mont64_blocks.c \
               src/sha512_compress_blocks.c src/sha512_avx2.c \
               src/rsa_mont64_addcarry.c src/rsa_sign64.c src/rsa_sign64_wipe.c src/rsa_ifma.c src/rsa_ifma.c@512 src/rsa_avx2.c \
               src/rsa_avx2.c@512 \
               $(P256_WIDE_SRCS) \
               src/sha3_hw.c src/mlkem_vector.c src/mldsa_vector.c src/keccak_avx2.c src/keccak_avx512.c src/mlkem_avx2.c \
               src/keccak_neon.c src/mlkem_neon.c src/mldsa_neon.c \
               src/mldsa_avx2.c src/avx512_wipe.c src/rsa_ifma_sign.c src/rsa_ifma_sign.c@512 src/rsa_sign64.c@512 src/base64.c \
               $(MLDSA_SIGN_SRCS) $(addsuffix @host,$(WIDE64_HOST_COPIES)) \
               $(P521_ECDH_SRCS) $(P521_ECDH_SRCS:.c=_native.c)
# Per-spec branch ceilings, spec/file:count, one for every BRANCH_SRCS
# file under every spec. A spec that lacks one fails, and the gate's own
# output is where a new spec reads its numbers. Every number is measured
# with the spec's compiler at its flags: make lint-wide-multiply for the
# three clang rows, make lint-wide-multiply-gcc for m3-gcc, and
# test/docker-mips.sh and test/docker-riscv32.sh for the other four.
# Going over fails; coming in under prints, and the entry then comes
# down. softmul.c compiles to nothing where a multiplier exists and to
# its two fixed-count loops on rv32ic, which is the one nonzero entry
# for it.
#
# p256_field.c's entries were read before they were recorded, which is
# what the gate's message asks for. Every branch it emits is a loop back
# edge over a literal count -- eight words, thirty-two bytes, 256 rounds
# -- except one: p256_fe_inv tests a bit of p-2, a build constant, so the
# test is the same on every call and no operand reaches it. The two arm
# numbers also count IT and ITE, which BRANCH_OPS_ARM lists: both
# compilers write the masked select in reduce_once and the mask in
# p256_fe_zero_mask as predicated moves, which is the gate's good case
# rather than its bad one -- a predicated move is the select staying off
# the control path.
#
# sha3.c's entry under the mips gcc at -O2 rose from 31 to 36, and its
# other seven fell, when block_xor and block_bytes took the byte loops
# out of absorb and squeeze and the round lost its loops
# (docs/decisions.md 98). Each of the two has three loops, and at -O2
# this gcc tests a loop's condition before its first pass as well as
# after each one. The branches were read. More than half are in
# block_xor and block_bytes, each a compare of the byte count with the
# length or of a byte's place in its lane with zero. The rest are in
# absorb, squeeze and the entries that inline them, on the block's fill,
# the bytes left, the rate, the squeezing flag and the round counter.
# keccak_round holds none: it is straight-line. No branch reads a lane
# or a message byte. The entry fell to 33 when absorb's loop over whole
# blocks moved into absorb_whole_blocks (docs/decisions.md 99). It fell
# to 32, and this gcc's -Os entry from 18 to 17, when lane_to_bytes
# named a lane's eight bytes in place of a loop over them
# (docs/performance-pitfalls.md). This gcc inlines
# lane_to_bytes into block_bytes, and the branch it no longer emits
# closed that loop: a compare of the shift count with 64. Both entries
# were read again. At -O2 block_xor and block_bytes hold nine each,
# absorb six, squeeze four, and pad_finish, shake128_init,
# shake256_init and shake_squeeze one each. At -Os block_xor and
# block_bytes hold four each, absorb three, squeeze two, and
# keccak_f1600, shake128_init, shake256_init and shake_squeeze one each.
# Each reads a length, a position in the block, the squeezing flag, the
# round counter or, in shake128_init and shake256_init, the count of the
# lanes they zero.
#
# mlkem_poly.c's entry, and its native and _hw copies', rose by two on
# every spec when mlk_sample_ntt took the stream eight three-byte groups a
# squeeze: the loop over a chunk's groups adds its own test and a second
# test of the coefficients written against 256. The mips gcc at -O2 adds
# a third, the test before the loop's first pass. Each reads a counter,
# and the stream the loop parses is the public matrix's.
#
# mlkem_poly.c's entries rose again with mlk_poly_mulcache_compute
# (docs/decisions.md 344): its loop over the 64 pairs of pairs adds a
# back edge under each clang spec, under Arm's gcc 16.2, and under the
# Bootlin gcc 16.2 for riscv32, whose two entries rose from 28 to 29 in CI
# run 50443542793. Ubuntu's gcc 13.3 for riscv64 at -march=rv32imac adds
# the same one branch, a BNE on the pair counter. For arm64 and x86-64
# clang runs that loop in vector registers behind a test of whether the
# cache overlaps b, and on x86-64 keeps a scalar loop for the overlap, so
# the native and @host copies take two and three. mlkem_vector.c's entries rose by one,
# the loop over the eight blocks of mlk_vector_mulcache_compute. Each
# reads an address or a loop counter.
#
# sha3.c's entries under the Arm GNU gcc and the two riscv32 gcc entries
# rose by one, from 21 to 22 and from 22 to 23, when absorb's loop over
# whole blocks moved into absorb_whole_blocks, which sha3_hw.c replaces
# (docs/decisions.md 99). At -Os both gccs then inline absorb into its two
# callers, where they kept one copy out of line before: shake_absorb holds
# absorb's four branches, on the block's fill, the bytes it takes, a full
# block and the bytes left against the rate, and keccak holds the last of
# them again, because its block starts empty. The branches were read.
# None reads a lane or a message byte. The three entries are 21 and 22
# again since lane_to_bytes named a lane's eight bytes in place of a loop
# over them (docs/performance-pitfalls.md): both gccs inline
# it into block_bytes, and the branch they no longer emit closed that
# loop, a compare of the shift count with 64. The entries were read
# again. block_xor, block_bytes, squeeze and shake_absorb hold four each,
# and keccak_f1600, keccak, shake128_init, shake256_init and
# shake_squeeze one each. Each reads a length, a position in the block,
# the squeezing flag, the round counter or, in shake128_init and
# shake256_init, the count of the lanes they zero. Under the riscv32 gcc
# keccak holds one more, as it did before: the test of the
# stack-protector canary this toolchain adds to a function holding an
# array.
#
# sha3.c's entries rose by two when shake_absorb and shake_squeeze began to
# test whether their bodies ran the permutation, before the wipe of the
# stack below them (docs/decisions.md 219): m3 from 38 to 40, mips32r2 from
# 25 to 27, rv32imac from 32 to 34 and arm64's host entry from 75 to 77.
# The gcc entries rose the same way: m3-gcc from 21 to 23 under the Arm
# GNU gcc 15.3, mips32r2-gcc from 17 to 19 and mips32r2-gcc-O2 from 32 to
# 34 under Ubuntu 24.04's mips gcc 12.4, and rv32imac-gcc and rv32ic-gcc
# from 22 to 24 under the Bootlin gcc 14.3.
# The new branches were read. shake_absorb compares the bytes with the
# space left in the block, and shake_squeeze the bytes with the bytes left
# in the block; gcc writes the second as an IT block or a set and a test of
# its result. Each reads a length and the position in the block, which are
# public. x86-64's host entry runs no wipe and did not move.
#
# sha3.c's clang entries rose again when a context that
# shake128_init_public started began to skip that wipe (docs/decisions.md
# 236): m3 from 40 to 43, mips32r2 from 27 to 29 and rv32imac from 34 to
# 36. The new branches were read. On each spec shake_absorb tests the
# context's wipes_below after its test of the bytes against the space left
# in the block, and on m3 shake_squeeze does the same after its test of the
# bytes left. shake128_init_public holds the loop over the 25 lanes it
# zeroes, as shake128_init and shake256_init do. arm64's host entry rose
# from 77 to 78: shake_absorb tests the flag with a tbz, and the -O2 init
# holds no loop. Each branch reads a length, the position in the block, the
# flag or the lane counter, which are public. x86-64's host entry runs no
# wipe and did not move. The gcc entries rose too: m3-gcc from 23 to 25
# under the Arm GNU gcc 15.3, mips32r2-gcc from 19 to 20 and
# mips32r2-gcc-O2 from 34 to 35 under Ubuntu 24.04's mips gcc 12.4, and
# rv32imac-gcc and rv32ic-gcc from 24 to 25 under the Bootlin gcc 14.3.
# Under each the new branch is the bne that closes shake128_init_public's
# loop over the lanes, and under the Arm GNU gcc shake_absorb also tests
# the AND of its length test and the flag with a beq after an ITE. The
# branches were read.
#
# x25519.c's two riscv32 gcc entries rose from 23 to 24 when the clamp
# moved into clamp_and_ladder(), which the wide field shares. Both branches
# that function adds were read: a bne that closes the 32-byte copy loop,
# and a beq that tests the stack-protector canary this toolchain adds to a
# function holding an array. ladder() lost the copy loop's branch, so the
# net is the canary. Neither reads the scalar.
#
# drbg.c's two riscv32 gcc entries rose from 9 to 10 when ch_drbg_seed began
# to hash the seed (docs/decisions.md 66). Both branches the function now
# holds were read: a bgtu that tests seed_len against CH_DRBG_SEED_MIN for
# CH_ASSERT, a length the caller chose, and a beq that tests the
# stack-protector canary this toolchain adds to a function holding an
# array, here the SHA-256 context. The 32-byte copy loop and its bne are
# gone. Neither reads a seed byte.
#
# gcm.c's two riscv32 gcc entries rose from 22 to 23 when the one-pass
# open split compute_tag and ghash_schedule into hash_start, hash_finish
# and mask_tag (docs/decisions.md 85). Their branches moved into
# hash_finish and mask_tag. The one new branch was read: a beq that
# tests the stack-protector canary this toolchain adds to a function
# holding an array, here gcm_ghash, which now keeps the gcm_hash state
# on its own frame. It reads no key, subkey or data byte.
#
# rsa_sign.c's clang entries rose when the ladder began to walk a blinded
# exponent (docs/decisions.md 186): m3 from 29 to 36, mips32r2 from 27 to
# 34 and rv32imac from 27 to 32, and the host builds' arm64 from 55 to 79
# and x86-64 from 47 to 67. Every new branch was read, all in rsa_sp1,
# where blinded_exponent is inlined. On the three 32-bit specs each closes
# a loop of the blinding over a word count or of its 64 passes. The host
# builds add the branches of unrolled copies of those loops, which test a
# word count's low bits or compare it with the unroll width. None reads d
# or r. A first form of the passes gave clang for the Cortex-M3 an IT
# block on r's bit, and a widening multiply by 65537: the mask now passes
# through a volatile object, and 65537 t is a shift and an add. The gcc
# entries rose the same way: m3-gcc from 26 to 33, mips32r2-gcc from 23 to
# 29, mips32r2-gcc-O2 from 26 to 31, and rv32imac-gcc and rv32ic-gcc from
# 27 to 33. The local arm-none-eabi-gcc 16 was read: each new branch closes
# a loop of the blinding. Its first form of the borrow gave an IT block on
# a word of 65537 d - 1, and the borrow is now bitwise logic.
# The entries fell when the PSS encoder moved to rsa_pss_encode.c
# (docs/decisions.md 334): m3 to 32, mips32r2 to 31, rv32imac to 28,
# m3-gcc to 28, arm64's host build to 73 and x86-64's to 63. Each of the
# new file's branches was read on the three clang specs, on m3-gcc and on
# the two host builds.
#
# sha256.c's entries moved when sha256_update, sha256_final and sha256_of
# began to call bodies that are never inlined and then wipe the stack below
# them (docs/decisions.md 268). The two riscv32 gcc entries rose from 15 to
# 16 under the Bootlin gcc 14.3. The new branch was read: a beq in
# sha256_wipe_frame that tests the stack-protector canary this toolchain
# adds to a function holding an array, here the 512 bytes of the wipe. It
# reads no message byte and no state word. The mips gcc entry at -O2 fell
# from 23 to 19: sha256_of inlined sha256_update's and sha256_final's
# loops before, and now calls the two bodies. Every other spec held its
# count.
#
# poly1305.c's entries moved when poly1305_update and poly1305_final began
# to call bodies that are never inlined and then wipe the stack below them
# by the length of the path the body ran (docs/decisions.md 288). The clang
# entries rose by one: m3 from 19 to 20, and mips32r2 and rv32imac from 18
# to 19. The host builds' poly1305.c@host rose on arm64 from 21 to 23 and
# on x86-64 from 19 to 20, and poly1305_native.c from 22 to 25 on both.
# Every new branch was read. Each entry tests the path that update
# returned: none when no block was whole, and in a host object the path
# that ran. The path follows from the length, the count of buffered bytes
# and the kernel that ch_cfg.cpu picks. On arm64 clang also tests the
# count of whole blocks twice in update, once for each value the path
# holds after the buffered block. None reads r, s, the accumulator or a
# message byte. The gcc entries rose too: m3-gcc from 14 to 15 under the
# Arm GNU gcc 15.3, mips32r2-gcc from 14 to 15 and mips32r2-gcc-O2 from 21
# to 22 under Ubuntu 24.04's mips gcc 12.4, and rv32imac-gcc and
# rv32ic-gcc from 15 to 17 under the Bootlin gcc 14.3. Under each the new
# branch in poly1305_update compares the path update returned with the
# loop's, before the call of the wipe. The riscv32 gcc holds one more, in
# wipe_frame_loop: the test of the stack-protector canary that this
# toolchain adds to a function holding an array, here the 640 bytes of
# the wipe. It reads the canary and no byte of the array.
#
# x25519.c's entries under the riscv32 gcc rose by one when x25519 and
# x25519_base began to wipe the stack below clamp_and_ladder
# (docs/decisions.md 289). rv32imac-gcc and rv32ic-gcc rose from 24 to 25
# under the Bootlin gcc 14.3. The new branch is in wipe_frame: the test of
# the stack-protector canary beside the 2,432 bytes of the wipe. It reads
# the canary and no byte of the array. Every other spec held its count:
# each entry calls the wipe after every ladder, so no entry tests a path.
#
# mlkem.c's four entries under Bootlin's gcc 16.2, mips32r2-gcc,
# mips32r2-gcc-O2, rv32imac-gcc and rv32ic-gcc, rose from 19 to 20 when
# mlk_pke_encrypt began to wipe the stack below its frame
# (docs/decisions.md 372). The new branch is in wipe_frame: the test of the
# stack-protector canary beside the 2,048 bytes of the wipe. It reads the
# canary and no byte of the array. Every other spec held its count.
#
# m3-gcc's hkdf.c rose from 19 to 20 when ARM_GNU_VERSION moved from
# 15.3.rel1 to 16.2.rel1. Each of the 20 branches was read: they test
# key_len, hash_len, out_len, info_len, label_len and ctx_len, salt against
# NULL, and the loop counters. None reads a byte of a key, a PRK or a T(i).
#
# Every mips32r2-gcc and mips32r2-gcc-O2 entry, in BRANCH_CEILING and in
# the lists it names, was measured again when CI's mips gcc moved
# from Ubuntu 24.04's gcc 12.4 to Bootlin's gcc 16.2
# (https://github.com/c4milo/chapulin/issues/240). Bootlin's gcc adds the
# stack-protector canary to each function that holds an array, as its
# riscv32 gcc does. Each canary is one beq or bne that compares the saved
# guard word with __stack_chk_guard. For each file the count under
# -fno-stack-protector, plus one for each call of __stack_chk_fail, equals
# the recorded count. Under -fno-stack-protector three counts rose by one
# over gcc 12.4's, and each new branch was read:
#   - x25519.c's carry at -Os tests i == 15, the loop index, with a bne,
#     where gcc 12.4 made a mask of the test;
#   - sha256.c's and sha512.c's update bodies at -O2 test n against the
#     block length once more, a length the caller chose.
# rv32imac-gcc's and rv32ic-gcc's mldsa_signer.c fell from 30 to 26 when
# RV32_TC_VERSION moved from Bootlin's gcc 14.3 to its gcc 16.2.
#
# The entries of the two 64-bit specs -- a host object's vector kernels,
# its RSA on 64-bit words and in vector registers, and the copies of the
# files above that it compiles for itself (WIDE64_HOST_COPIES) -- are read
# in the comment above WIDE64_SPECS, at the flags a host object is
# compiled with.
BRANCH_CEILING := \
  m3/src/ct.c:2 m3/src/ct_wipe.c:7 m3/src/sha256.c:17 m3/src/sha3.c:43 m3/src/hkdf.c:19 m3/src/chacha20.c:9 m3/src/poly1305.c:20 \
  m3/src/aead.c:4 m3/src/x25519.c:33 m3/src/p256_field.c:24 m3/src/mlkem.c:16 m3/src/mlkem_poly.c:37 m3/src/mlkem_sample.c:10 m3/src/drbg.c:9 \
  m3/src/softmul.c:0 m3/src/aes.c:3 m3/src/quic_aes_soft.c:12 m3/src/aes_extern.c:0 \
  m3/src/gcm.c:22 m3/src/rsa_sign.c:32 m3/src/rsa_pss_encode.c:5 mips32r2/src/ct.c:2 mips32r2/src/ct_wipe.c:6 mips32r2/src/sha256.c:16 mips32r2/src/sha3.c:29 \
  mips32r2/src/hkdf.c:16 mips32r2/src/chacha20.c:7 mips32r2/src/poly1305.c:19 mips32r2/src/aead.c:2 \
  mips32r2/src/x25519.c:31 mips32r2/src/p256_field.c:21 mips32r2/src/mlkem.c:11 mips32r2/src/mlkem_poly.c:29 mips32r2/src/mlkem_sample.c:11 \
  mips32r2/src/drbg.c:8 mips32r2/src/softmul.c:0 mips32r2/src/aes.c:2 mips32r2/src/quic_aes_soft.c:12 \
  mips32r2/src/aes_extern.c:0 mips32r2/src/gcm.c:16 mips32r2/src/rsa_sign.c:31 mips32r2/src/rsa_pss_encode.c:4 rv32imac/src/ct.c:2 rv32imac/src/ct_wipe.c:7 \
  rv32imac/src/sha256.c:17 rv32imac/src/sha3.c:36 rv32imac/src/hkdf.c:18 rv32imac/src/chacha20.c:8 \
  rv32imac/src/poly1305.c:19 rv32imac/src/aead.c:2 rv32imac/src/x25519.c:31 rv32imac/src/p256_field.c:21 \
  rv32imac/src/mlkem.c:12 rv32imac/src/mlkem_poly.c:29 rv32imac/src/mlkem_sample.c:11 rv32imac/src/drbg.c:9 rv32imac/src/softmul.c:0 \
  rv32imac/src/aes.c:3 rv32imac/src/quic_aes_soft.c:12 rv32imac/src/aes_extern.c:0 \
  rv32imac/src/gcm.c:20 rv32imac/src/rsa_sign.c:28 rv32imac/src/rsa_pss_encode.c:5 m3-gcc/src/ct.c:1 m3-gcc/src/ct_wipe.c:4 m3-gcc/src/sha256.c:12 \
  m3-gcc/src/sha3.c:25 m3-gcc/src/hkdf.c:20 m3-gcc/src/chacha20.c:7 m3-gcc/src/poly1305.c:15 m3-gcc/src/aead.c:2 \
  m3-gcc/src/x25519.c:23 m3-gcc/src/p256_field.c:14 m3-gcc/src/mlkem.c:12 m3-gcc/src/mlkem_poly.c:29 m3-gcc/src/mlkem_sample.c:12 \
  m3-gcc/src/drbg.c:8 m3-gcc/src/softmul.c:0 m3-gcc/src/aes.c:3 m3-gcc/src/quic_aes_soft.c:9 \
  m3-gcc/src/aes_extern.c:0 m3-gcc/src/gcm.c:15 m3-gcc/src/rsa_sign.c:28 m3-gcc/src/rsa_pss_encode.c:4 mips32r2-gcc/src/ct.c:1 mips32r2-gcc/src/ct_wipe.c:3 \
  mips32r2-gcc/src/sha256.c:16 mips32r2-gcc/src/sha3.c:22 mips32r2-gcc/src/hkdf.c:22 \
  mips32r2-gcc/src/chacha20.c:10 mips32r2-gcc/src/poly1305.c:17 mips32r2-gcc/src/aead.c:4 \
  mips32r2-gcc/src/x25519.c:25 mips32r2-gcc/src/p256_field.c:20 mips32r2-gcc/src/mlkem.c:20 \
  mips32r2-gcc/src/mlkem_poly.c:28 mips32r2-gcc/src/mlkem_sample.c:14 mips32r2-gcc/src/drbg.c:9 mips32r2-gcc/src/softmul.c:0 \
  mips32r2-gcc/src/aes.c:3 mips32r2-gcc/src/quic_aes_soft.c:12 mips32r2-gcc/src/aes_extern.c:0 \
  mips32r2-gcc/src/gcm.c:21 mips32r2-gcc/src/rsa_sign.c:29 mips32r2-gcc/src/rsa_pss_encode.c:4 \
  mips32r2-gcc-O2/src/ct.c:2 mips32r2-gcc-O2/src/ct_wipe.c:6 mips32r2-gcc-O2/src/sha256.c:24 mips32r2-gcc-O2/src/sha3.c:33 \
  mips32r2-gcc-O2/src/hkdf.c:27 mips32r2-gcc-O2/src/chacha20.c:11 mips32r2-gcc-O2/src/poly1305.c:24 \
  mips32r2-gcc-O2/src/aead.c:5 mips32r2-gcc-O2/src/x25519.c:32 mips32r2-gcc-O2/src/p256_field.c:30 \
  mips32r2-gcc-O2/src/mlkem.c:20 \
  mips32r2-gcc-O2/src/mlkem_poly.c:30 mips32r2-gcc-O2/src/mlkem_sample.c:16 mips32r2-gcc-O2/src/drbg.c:10 mips32r2-gcc-O2/src/softmul.c:0 \
  rv32imac-gcc/src/ct.c:1 rv32imac-gcc/src/ct_wipe.c:4 rv32imac-gcc/src/sha256.c:16 rv32imac-gcc/src/sha3.c:25 rv32imac-gcc/src/hkdf.c:23 \
  rv32imac-gcc/src/chacha20.c:11 rv32imac-gcc/src/poly1305.c:17 rv32imac-gcc/src/aead.c:4 \
  rv32imac-gcc/src/x25519.c:25 rv32imac-gcc/src/p256_field.c:20 rv32imac-gcc/src/mlkem.c:20 \
  rv32imac-gcc/src/mlkem_poly.c:29 rv32imac-gcc/src/mlkem_sample.c:14 rv32imac-gcc/src/drbg.c:10 rv32imac-gcc/src/softmul.c:0 \
  rv32imac-gcc/src/aes.c:4 rv32imac-gcc/src/quic_aes_soft.c:12 rv32imac-gcc/src/aes_extern.c:0 \
  rv32imac-gcc/src/gcm.c:23 rv32imac-gcc/src/rsa_sign.c:29 rv32imac-gcc/src/rsa_pss_encode.c:5 \
  rv32ic-gcc/src/ct.c:1 rv32ic-gcc/src/ct_wipe.c:4 \
  rv32ic-gcc/src/sha256.c:16 rv32ic-gcc/src/sha3.c:25 rv32ic-gcc/src/hkdf.c:23 rv32ic-gcc/src/chacha20.c:11 \
  rv32ic-gcc/src/poly1305.c:17 rv32ic-gcc/src/aead.c:4 rv32ic-gcc/src/x25519.c:25 \
  rv32ic-gcc/src/p256_field.c:20 rv32ic-gcc/src/mlkem.c:20 rv32ic-gcc/src/mlkem_poly.c:29 rv32ic-gcc/src/mlkem_sample.c:14 \
  rv32ic-gcc/src/drbg.c:10 rv32ic-gcc/src/softmul.c:2 rv32ic-gcc/src/aes.c:4 \
  rv32ic-gcc/src/quic_aes_soft.c:12 rv32ic-gcc/src/aes_extern.c:0 rv32ic-gcc/src/gcm.c:23 \
  rv32ic-gcc/src/rsa_sign.c:29 rv32ic-gcc/src/rsa_pss_encode.c:5 \
  mips32r2-gcc-O2/src/aes.c:4 mips32r2-gcc-O2/src/quic_aes_soft.c:15 \
  mips32r2-gcc-O2/src/aes_extern.c:0 mips32r2-gcc-O2/src/gcm.c:24 \
  mips32r2-gcc-O2/src/rsa_sign.c:31 mips32r2-gcc-O2/src/rsa_pss_encode.c:5 \
  m3/src/sha512.c:21 m3/src/sha512_compress.c:4 mips32r2/src/sha512.c:18 mips32r2/src/sha512_compress.c:4 \
  rv32imac/src/sha512.c:20 rv32imac/src/sha512_compress.c:4 m3-gcc/src/sha512.c:11 \
  m3-gcc/src/sha512_compress.c:4 mips32r2-gcc/src/sha512.c:14 mips32r2-gcc/src/sha512_compress.c:5 \
  mips32r2-gcc-O2/src/sha512.c:25 mips32r2-gcc-O2/src/sha512_compress.c:5 rv32imac-gcc/src/sha512.c:14 \
  rv32imac-gcc/src/sha512_compress.c:5 rv32ic-gcc/src/sha512.c:14 rv32ic-gcc/src/sha512_compress.c:5 \
  m3/src/base64.c:0 mips32r2/src/base64.c:0 rv32imac/src/base64.c:0 m3-gcc/src/base64.c:0 mips32r2-gcc/src/base64.c:0 \
  mips32r2-gcc-O2/src/base64.c:0 rv32imac-gcc/src/base64.c:0 rv32ic-gcc/src/base64.c:0 \
  arm64/src/x25519_wide.c:8 x86-64/src/x25519_wide.c:9 arm64/src/x25519_adx.c:0 x86-64/src/x25519_adx.c:5 \
  arm64/src/rsa_mont64_adx.c:0 x86-64/src/rsa_mont64_adx.c:32 \
  arm64/src/chacha20_vector.c:45 x86-64/src/chacha20_vector.c:26 \
  arm64/src/chacha20_sve2.c:45 x86-64/src/chacha20_sve2.c:0 \
  arm64/src/chacha20_avx2.c:0 x86-64/src/chacha20_avx2.c:31 \
  arm64/src/chacha20_avx512.c:0 x86-64/src/chacha20_avx512.c:75 \
  arm64/src/poly1305_vector.c:0 x86-64/src/poly1305_vector.c:0 \
  arm64/src/poly1305_avx2.c:0 x86-64/src/poly1305_avx2.c:0 \
  arm64/src/poly1305_ifma.c:0 x86-64/src/poly1305_ifma.c:0 \
  arm64/src/aead_avx2.c:0 x86-64/src/aead_avx2.c:48 \
  arm64/src/aead_avx512.c:0 x86-64/src/aead_avx512.c:58 \
  arm64/src/rsa_mont64.c:97 x86-64/src/rsa_mont64.c:132 \
  arm64/src/rsa_mont64_blocks.c:21 x86-64/src/rsa_mont64_blocks.c:0 \
  arm64/src/rsa_mont64_addcarry.c:11 x86-64/src/rsa_mont64_addcarry.c:23 \
  arm64/src/rsa_sign64.c:31 x86-64/src/rsa_sign64.c:32 \
  arm64/src/rsa_sign64.c@512:35 x86-64/src/rsa_sign64.c@512:32 \
  arm64/src/rsa_sign64_wipe.c:0 x86-64/src/rsa_sign64_wipe.c:0 \
  arm64/src/rsa_ifma.c:0 x86-64/src/rsa_ifma.c:41 arm64/src/rsa_ifma.c@512:0 x86-64/src/rsa_ifma.c@512:45 \
  arm64/src/rsa_avx2.c:0 x86-64/src/rsa_avx2.c:52 arm64/src/rsa_avx2.c@512:0 x86-64/src/rsa_avx2.c@512:92 \
  arm64/src/mlkem_vector.c:15 x86-64/src/mlkem_vector.c:15 \
  arm64/src/mldsa_vector.c:36 x86-64/src/mldsa_vector.c:50 \
  arm64/src/keccak_avx2.c:0 x86-64/src/keccak_avx2.c:12 arm64/src/keccak_avx512.c:0 x86-64/src/keccak_avx512.c:20 \
  arm64/src/mlkem_avx2.c:0 x86-64/src/mlkem_avx2.c:50 \
  arm64/src/mldsa_avx2.c:0 x86-64/src/mldsa_avx2.c:41 \
  arm64/src/keccak_neon.c:13 x86-64/src/keccak_neon.c:0 arm64/src/mlkem_neon.c:13 x86-64/src/mlkem_neon.c:0 \
  arm64/src/mldsa_neon.c:13 x86-64/src/mldsa_neon.c:0 \
  arm64/src/avx512_wipe.c:0 x86-64/src/avx512_wipe.c:0 \
  arm64/src/rsa_ifma_sign.c:0 x86-64/src/rsa_ifma_sign.c:62 arm64/src/rsa_ifma_sign.c@512:0 \
  x86-64/src/rsa_ifma_sign.c@512:65 \
  arm64/src/x25519.c@host:8 x86-64/src/x25519.c@host:12 \
  arm64/src/mlkem_poly.c@host:47 x86-64/src/mlkem_poly.c@host:47 \
  arm64/src/mlkem_sample.c@host:27 x86-64/src/mlkem_sample.c@host:12 \
  arm64/src/ct.c@host:9 x86-64/src/ct.c@host:4 arm64/src/ct_wipe.c@host:5 x86-64/src/ct_wipe.c@host:11 \
  arm64/src/base64.c@host:0 x86-64/src/base64.c@host:0 \
  arm64/src/sha256.c@host:13 x86-64/src/sha256.c@host:16 arm64/src/sha3.c@host:78 x86-64/src/sha3.c@host:84 \
  arm64/src/hkdf.c@host:24 x86-64/src/hkdf.c@host:24 arm64/src/chacha20.c@host:2 x86-64/src/chacha20.c@host:3 \
  arm64/src/poly1305.c@host:23 x86-64/src/poly1305.c@host:20 arm64/src/aead.c@host:4 x86-64/src/aead.c@host:19 \
  arm64/src/mlkem.c@host:25 x86-64/src/mlkem.c@host:16 arm64/src/rsa_sign.c@host:73 x86-64/src/rsa_sign.c@host:63 arm64/src/rsa_pss_encode.c@host:13 x86-64/src/rsa_pss_encode.c@host:12 \
  arm64/src/drbg.c@host:5 x86-64/src/drbg.c@host:5 \
  arm64/src/aes.c@host:20 x86-64/src/aes.c@host:19 arm64/src/gcm.c@host:34 x86-64/src/gcm.c@host:47 \
  arm64/src/p256_field.c@host:4 x86-64/src/p256_field.c@host:4 \
  arm64/src/p256_scalar.c@host:4 x86-64/src/p256_scalar.c@host:4 \
  arm64/src/sha512.c@host:9 x86-64/src/sha512.c@host:9 \
  $(WIDEMUL_NATIVE_BRANCH_CEILING) $(P256_SCALAR_BRANCH_CEILING) $(HASH_HW_BRANCH_CEILING) \
  $(P256_WIDE_BRANCH_CEILING) $(QUIC_PACKET_BRANCH_CEILING) $(MLDSA_SIGN_BRANCH_CEILING) \
  $(P521_BRANCH_CEILING)
# The third count, read from the same assembly: the calls each file makes
# to the compiler runtime's 64-bit shift routines. No 32-bit core here
# shifts a 64-bit value by a register in one instruction. clang writes
# the shift inline for all three targets, and so do the Arm gcc and the
# mips gcc at -O2, with predicated instructions or conditional moves. gcc
# at -Os for mips32 and riscv32 calls libgcc instead: __ashldi3 for a
# left shift, __lshrdi3 for a logical right shift and __ashrdi3 for an
# arithmetic one. Each of the three was disassembled from the libgcc.a of
# the Bootlin mips32 and riscv32 gcc 16.2.0 (MIPS_TC_VERSION and
# RV32_TC_VERSION). Each has two conditional branches, and both read the
# distance alone: one on a distance of zero and one on a distance of 32 or
# more.
# Neither reads the value shifted. So a call is a branch on the distance,
# in code the branch count above does not compile, and INV-16 allows it
# only where the distance is public.
#
# quic_pn_decode called __ashldi3 with 8 * pn_len, the encoded length of
# a packet number, which RFC 9001 §9.5 makes a secret, and no count held
# the call. It builds its window from byte masks now, and shifts by
# constants alone.
# test/violations/inv16-quic-pn-window-64bit-shift.violation writes the
# 64-bit shift back, and quic_packet.c then goes one over its ceiling
# under each of the three specs that record one.
#
# SHIFT_CALLS are the routines, matched as the multiply tokens with a
# leading __ are: every instruction that names one counts, and the
# prefixes take a 64-bit target's 128-bit routines with them. The Arm
# EABI names are listed too, and no spec emits one today. The mips gcc
# compiles for abicalls, so the instruction that names a routine there is
# the load of its address, and each call loads it once today. A compiler
# that kept one address for two calls would count one, and the two
# riscv32 specs, which name the routine in every call, compile the same C.
#
# SHIFT_CALL_CEILING is spec/file:count. A file that a spec does not name
# is held at zero there, which is every file under the three clang specs,
# m3-gcc, mips32r2-gcc-O2 and the two 64-bit specs. The other three specs
# emit the same calls, so SHIFT_CALL_FILES holds their counts once,
# file:count. Going over fails and coming in under prints, as for the
# branch count. Every call recorded was read in the C, and its distance
# is one of two kinds:
#   - a loop counter that steps through the bytes of a 64-bit value:
#     the two lengths in aead.c's mac and in gcm.c's write_length_bits,
#     the bit count in sha256_final, sha512.c's store_be64, the sequence
#     number in record.c's nonce_of, the packet number in quic_nonce, and
#     the instant in quic_token.c's and srv_ticket.c's write_instant;
#   - a byte's position in its lane, 8 * (at % 8): sha3.c's xor_byte, and
#     byte_at, which block_bytes calls twice. The position counts the
#     bytes absorbed or squeezed so far, which is a length.
# quic_nonce's packet number, sha3.c's lane and sha512.c's word can be
# secret. Each is the value shifted, which the routines do not branch on.
# docs/porting.md, "The shift routines gcc calls at -Os", prints the
# sites and what a port checks in its own libgcc.
SHIFT_CALLS := __ashl,__lshr,__ashr,__aeabi_llsl,__aeabi_llsr,__aeabi_lasr
SHIFT_CALL_FILES := src/aead.c:2 src/gcm.c:2 src/quic_packet.c:1 src/quic_token.c:1 src/record.c:1 src/sha256.c:1 src/sha3.c:3 \
                    src/sha512.c:1 src/srv_ticket.c:1
SHIFT_CALL_CEILING := $(foreach s,mips32r2-gcc rv32imac-gcc rv32ic-gcc,$(addprefix $(s)/,$(SHIFT_CALL_FILES)))
# The extended regular expression a comma-separated token list counts: an
# opcode token matches a mnemonic at the start of an instruction, and a
# token with a leading __ matches a routine's name after a space, a comma
# or a parenthesis. An empty list gives an empty expression.
WIDEMUL_TOKEN_PATTERN = awk -F, '{ o = ""; c = ""; for (i = 1; i <= NF; i++) { if ($$i ~ /^__/) c = c (c == "" ? "" : "|") $$i; else if ($$i != "") o = o (o == "" ? "" : "|") $$i } p = ""; if (o != "") p = "^[[:space:]]+(" o ")"; if (c != "") p = p (p == "" ? "" : "|") "[[:space:],(](" c ")"; print p }'
WIDEMUL_RUN ?= clang
WIDEMUL_GCC ?= $(M3_CC)
.PHONY: lint-wide-multiply lint-wide-multiply-gcc lint-wide-multiply-run
# The clang specs, one sub-make each, all at once. Each compiles every
# WIDEMUL_CEILING file for its own target and prints its own verdict, so
# running them together changes the wall time and nothing else. A spec is
# skipped when every .c and .h file, the freestanding headers, the
# Makefile, clang's version and the make variables are what they were
# when it last passed (tools/stamp.py).
WIDEMUL_CLANG = $(foreach s,$(WIDEMUL_SPECS) $(WIDE64_SPECS),$(if $(filter clang,$(word 2,$(subst :, ,$(s)))),$(firstword $(subst :, ,$(s)))))
lint-wide-multiply:
ifeq ($(CLANG_RV),)
	$(call REQUIRE,clang,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else
	$(call REQUIRE_PINNED,lint-wide-multiply,$(CLANG_RV),version $(LLVM_MAJOR)\.,LLVM $(LLVM_MAJOR))
	@$(MAKE) --no-print-directory -j$(words $(WIDEMUL_CLANG)) \
	  $(addprefix lint-wide-multiply-spec-,$(WIDEMUL_CLANG))
endif
lint-wide-multiply-spec-%:
	@python3 tools/stamp.py lint-wide-multiply-$* --content '*.[ch]' --content tools/freestanding \
	  $(STAMP_MAKEFILES) --output '$(CLANG_RV) --version' \
	  -- $(MAKE) --no-print-directory lint-wide-multiply-run WIDEMUL_RUN=clang WIDEMUL_ONLY=$*
# WIDEMUL_ONLY, when set, names the one spec to run.
#
# Each compile's assembly is kept in bin/stamps/asm/, in a file named by a
# SHA-256 over the compiler's --version, the compile line, and the source
# preprocessed under that line, which is every byte the compile reads. A
# compile whose key names a kept file reads the assembly from it instead
# of compiling again. The counts and the verdicts are computed from the
# assembly on every run, so a ceiling edited here applies at once.
# CHECK_NO_STAMPS=1 compiles every file and keeps nothing.
lint-wide-multiply-run:
	@rc=0; ran=""; got=""; \
	 for spec in $(WIDEMUL_SPECS) $(WIDE64_SPECS); do \
	   arch=$${spec%%:*}; rest=$${spec#*:}; \
	   compiler=$${rest%%:*}; rest=$${rest#*:}; \
	   machine=$${rest%%:*}; rest=$${rest#*:}; \
	   flags=$$(echo "$${rest%%:*}" | tr ',' ' '); rest=$${rest#*:}; \
	   tokens=$${rest%%:*}; branches=""; \
	   case "$$rest" in *:*) branches=$${rest#*:} ;; esac; \
	   [ "$$compiler" = "$(WIDEMUL_RUN)" ] || continue; \
	   [ -z "$(WIDEMUL_ONLY)" ] || [ "$$arch" = "$(WIDEMUL_ONLY)" ] || continue; \
	   case "$$compiler" in \
	   clang) \
	     [ -n "$(CLANG_RV)" ] || { echo "lint-wide-multiply: clang is missing, and a linter must not skip. It ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env"; exit 1; }; \
	     cc="$(CLANG_RV) -target $$machine -nostdlibinc -Itools/freestanding" ;; \
	   gcc) \
	     [ -n "$(WIDEMUL_GCC)" ] || { echo "lint-wide-multiply: set WIDEMUL_GCC=<the gcc driver you ship>; there is no gcc to measure"; exit 1; }; \
	     got=$$($(WIDEMUL_GCC) -dumpmachine 2>/dev/null) || { echo "lint-wide-multiply: $(WIDEMUL_GCC) does not answer -dumpmachine"; exit 1; }; \
	     case "$$got" in "$$machine"*) ;; *) continue ;; esac; \
	     cc="$(WIDEMUL_GCC)" ;; \
	   *) echo "lint-wide-multiply: spec $$arch names compiler '$$compiler'; it is clang or gcc"; exit 1 ;; \
	   esac; \
	   ccid=$$($$cc --version 2>&1); \
	   mtokens=""; dtokens=""; \
	   for t in $$(echo "$$tokens" | tr ',' ' '); do \
	     case ",$(DIVIDE_TOKENS)," in *",$$t,"*) dtokens="$$dtokens$${dtokens:+,}$$t" ;; \
	     *) mtokens="$$mtokens$${mtokens:+,}$$t" ;; esac; \
	   done; \
	   pattern=$$(printf '%s\n' "$$mtokens" | $(WIDEMUL_TOKEN_PATTERN)); \
	   dpattern=$$(printf '%s\n' "$$dtokens" | $(WIDEMUL_TOKEN_PATTERN)); \
	   [ -n "$$pattern" ] || { echo "lint-wide-multiply: spec $$arch lists no multiply token to count"; exit 1; }; \
	   [ -n "$$dpattern" ] || { echo "lint-wide-multiply: spec $$arch lists no division token to count; the tokens take the DIVIDE_OPS list of its ISA"; exit 1; }; \
	   [ -n "$$branches" ] || { echo "lint-wide-multiply: spec $$arch lists no conditional branch to count; the sixth field is the branch mnemonics of its ISA (BRANCH_OPS_ARM, BRANCH_OPS_MIPS or BRANCH_OPS_RV)"; exit 1; }; \
	   bpattern="^[[:space:]]+($$(echo "$$branches" | tr ',' '\n' | sed 's/\./\\./g' | paste -sd '|' -))"; \
	   spattern="[[:space:],(]($(subst $(COMMA),|,$(SHIFT_CALLS)))"; \
	   ran="$$ran$$arch "; table=""; btable=""; stable=""; dtable=""; \
	   files="$(WIDEMUL_CEILING)"; level="-Os"; freestanding="-ffreestanding"; \
	   case " $(WIDE64_SPEC_NAMES) " in *" $$arch "*) \
	     files="$(WIDE64_CEILING) $(WIDE64_REBUILT)"; level="-O2"; freestanding="" ;; \
	   esac; \
	   for e in $$files; do \
	     f=$${e%%:*}; cap=$${e##*:}; src=$${f%%@*}; \
	     for o in $(WIDEMUL_CEILING_SPEC); do [ "$${o%%:*}" = "$$arch/$$f" ] && cap=$${o##*:}; done; \
	     extra=""; \
	     for o in $(WIDEMUL_DEFINES); do [ "$${o%%:*}" = "$$f" ] && extra=$$(echo "$${o#*:}" | tr ',' ' '); done; \
	     args="$$level $$flags -std=c11 $$freestanding -D_DEFAULT_SOURCE -DCH_RAND_EXTERN -DCH_KEX_PQ $$extra -Isrc -Iinclude/chapulin -Iinclude -I."; \
	     key=$$( { printf '%s\n' "$$ccid" "$$cc $$args $$src"; $$cc $$args -E $$src 2>&1; echo "status $$?"; } \
	       | $(SHA256) | cut -d' ' -f1); \
	     memo=bin/stamps/asm/$$key.s; \
	     err=$$(mktemp); \
	     if [ "$${CHECK_NO_STAMPS:-0}" = 0 ] && [ -f "$$memo" ]; then asm=$$(cat "$$memo"); \
	     else \
	       asm=$$($$cc $$args -S $$src -o - 2>"$$err") || { \
	         echo "lint-wide-multiply: $$f does not build for $$arch — a count of zero from a failed compile is not a measurement"; \
	         sed -n '1p' "$$err" | sed 's/^/lint-wide-multiply:   /'; \
	         rm -f "$$err"; rc=1; continue; }; \
	       [ "$${CHECK_NO_STAMPS:-0}" != 0 ] || { mkdir -p bin/stamps/asm; \
	         printf '%s\n' "$$asm" > "$$memo.$$$$" && mv "$$memo.$$$$" "$$memo"; }; \
	     fi; \
	     rm -f "$$err"; \
	     [ -n "$$asm" ] || { echo "lint-wide-multiply: $$f produced no assembly for $$arch"; rc=1; continue; }; \
	     asm=$$(printf '%s\n' "$$asm" | grep -vE '^[[:space:]]*\.'); \
	     n=$$(printf '%s\n' "$$asm" | grep -cE "$$pattern"); \
	     [ "$$n" -eq 0 ] || table="$$table $$f=$$n"; \
	     if [ "$$n" -gt "$$cap" ]; then \
	       echo "lint-wide-multiply: $$f emits $$n wide multiplies on $$arch, ceiling is $$cap (see https://github.com/c4milo/chapulin/issues/53)"; \
	       printf '%s\n' "$$asm" | grep -E "$$pattern" | head -5 | sed 's/^[[:space:]]*/lint-wide-multiply:   /'; rc=1; \
	     elif [ "$$n" -lt "$$cap" ]; then \
	       echo "lint-wide-multiply: $$f is down to $$n from $$cap on $$arch — lower the ceiling"; \
	     fi; \
	     d=$$(printf '%s\n' "$$asm" | grep -cE "$$dpattern"); \
	     dcap=0; for o in $(DIVIDE_CEILING); do [ "$${o%%:*}" = "$$f" ] && dcap=$${o##*:}; done; \
	     for o in $(DIVIDE_CEILING_SPEC); do [ "$${o%%:*}" = "$$arch/$$f" ] && dcap=$${o##*:}; done; \
	     [ "$$d" -eq 0 ] || dtable="$$dtable $$f=$$d"; \
	     if [ "$$d" -gt "$$dcap" ]; then \
	       echo "lint-wide-multiply: $$f emits $$d divisions on $$arch, ceiling is $$dcap; a division takes a time that depends on its operands, so read each new one's operands in the C before recording it in DIVIDE_CEILING (docs/decisions.md 156)"; \
	       printf '%s\n' "$$asm" | grep -E "$$dpattern" | head -5 | sed 's/^[[:space:]]*/lint-wide-multiply:   /'; rc=1; \
	     elif [ "$$d" -lt "$$dcap" ]; then \
	       echo "lint-wide-multiply: $$f is down to $$d divisions from $$dcap on $$arch — lower the ceiling"; \
	     fi; \
	     s=$$(printf '%s\n' "$$asm" | grep -cE "$$spattern"); \
	     scap=0; for o in $(SHIFT_CALL_CEILING); do [ "$${o%%:*}" = "$$arch/$$f" ] && scap=$${o##*:}; done; \
	     [ "$$s" -eq 0 ] || stable="$$stable $$f=$$s"; \
	     if [ "$$s" -gt "$$scap" ]; then \
	       echo "lint-wide-multiply: $$f calls a 64-bit shift routine $$s times on $$arch, ceiling is $$scap; the routine branches on the distance, so read each new call's distance in the C before recording it in SHIFT_CALL_CEILING (docs/porting.md)"; \
	       printf '%s\n' "$$asm" | grep -E "$$spattern" | head -5 | sed 's/^[[:space:]]*/lint-wide-multiply:   /'; rc=1; \
	     elif [ "$$s" -lt "$$scap" ]; then \
	       echo "lint-wide-multiply: $$f is down to $$s calls to a 64-bit shift routine from $$scap on $$arch — lower the ceiling"; \
	     fi; \
	     case " $(BRANCH_SRCS) " in *" $$f "*) ;; *) continue ;; esac; \
	     bcap=""; for o in $(BRANCH_CEILING); do [ "$${o%%:*}" = "$$arch/$$f" ] && bcap=$${o##*:}; done; \
	     b=$$(printf '%s\n' "$$asm" | grep -cE "$$bpattern"); \
	     btable="$$btable $$f=$$b"; \
	     if [ -z "$$bcap" ]; then \
	       echo "lint-wide-multiply: $$f has no branch ceiling for $$arch and emits $$b conditional branches; read them, then record $$arch/$$f:$$b in BRANCH_CEILING"; rc=1; \
	     elif [ "$$b" -gt "$$bcap" ]; then \
	       echo "lint-wide-multiply: $$f emits $$b conditional branches on $$arch, ceiling is $$bcap (see https://github.com/c4milo/chapulin/issues/141)"; \
	       printf '%s\n' "$$asm" | grep -E "$$bpattern" | awk '{print $$1}' | sort | uniq -c | awk '{printf " %s=%s", $$2, $$1} END {print ""}' | sed 's/^/lint-wide-multiply:  /'; rc=1; \
	     elif [ "$$b" -lt "$$bcap" ]; then \
	       echo "lint-wide-multiply: $$f is down to $$b conditional branches from $$bcap on $$arch — lower the ceiling"; \
	     fi; \
	   done; \
	   echo "lint-wide-multiply: $$arch, $$($$cc --version 2>/dev/null | head -1):$${table:- every file at 0}; divisions$${dtable:- none}; branches$$btable; shift calls$${stable:- none}"; \
	 done; \
	 [ -n "$$ran" ] || { echo "lint-wide-multiply: no $(WIDEMUL_RUN) spec ran$${got:+ — none matches $(WIDEMUL_GCC) ($$got); add one to WIDEMUL_SPECS}"; exit 1; }; \
	 [ $$rc -eq 0 ] && echo "lint-wide-multiply: every module at its recorded ceiling on $$ran"; exit $$rc

# The same gate under the gcc a firmware tree ships. WIDEMUL_GCC is the
# driver: the spec whose machine prefix matches its -dumpmachine runs, and
# no match fails rather than skips. The m3, mips and riscv32 CI jobs each
# run this with their toolchain; locally it defaults to the Arm GNU release
# the m3 lane uses (M3_CC in test/platforms.mk).
lint-wide-multiply-gcc:
	@$(MAKE) --no-print-directory lint-wide-multiply-run WIDEMUL_RUN=gcc WIDEMUL_GCC="$(WIDEMUL_GCC)"

# A core without the M extension has no hardware multiply, so every `*`
# becomes a libgcc call, and those routines branch on their operands
# (https://github.com/c4milo/chapulin/issues/53). That is a variable-time
# sequence reached from secret data, which INV-23's ban on / and % cannot
# see: it bans source-level division, and this is the compiler emitting a
# routine for multiplication. softmul.c supplies constant-time __mulsi3 and
# __muldi3 under the names the compiler emits, so the branching ones are
# never linked. clang carries the riscv32 target, so this needs no cross
# toolchain.
#
# This gate builds every CODEGEN32_SRCS file for rv32ic and holds two things:
# which runtime routines each file pulls, and that softmul.c still defines
# the ones the list admits. x25519_wide.c is the one CODEGEN_SRCS file it
# leaves out, because rv32ic has no unsigned __int128 to build it with.
#
# RV_ALLOWED is file:symbols, measured under the pinned clang; a file not
# named pulls nothing. It used to be one list for all files, with softmul's
# definitions subtracted from the union of everything undefined -- so a new
# `*` in aead.c resolved to softmul's __mulsi3 and nothing said so, and a
# new `/` anywhere hid behind sha3's __udivsi3
# (https://github.com/c4milo/chapulin/issues/85). Now a symbol is judged in
# the file that pulls it. tls_write.c's __udivsi3 is ch_writable_len's
# two divisions, the caller's buffer length and what it holds after a
# KeyUpdate record, each by the length of a record, all public
# (docs/decisions.md 72 and 138); its __mulsi3 is the
# same call's count of whole records times their plaintext, which
# softmul.c supplies in constant time like every other.
#
# The eight QUIC and AES entries WIDEMUL_CEILING carries -- quic.c,
# quic_keys.c, quic_packet.c, quic_step.c, aes.c, quic_aes_soft.c,
# aes_extern.c and gcm.c -- get no row: measured under the
# pinned clang for rv32ic with their WIDEMUL_DEFINES entry, each pulls
# nothing. A row for a file that pulls nothing is not free,
# because the loop below prints "no longer pulls" for it on every run.
# The decision is recorded here rather than left to a reader of the
# list's absence, and it is re-measured when the stubs among these
# files are implemented.
#
# A host object's native copies are not here: CODEGEN32_SRCS holds none,
# because no rv32ic object holds one (docs/decisions.md 89).
# mldsa_sign_poly.c's __mulsi3 is ct_widemul_s's 16x16 pieces and the
# 32-bit products of its reductions, and mldsa_sign_steps.c's is
# Decompose's product of r1 by constants, over secrets in both, which
# softmul.c supplies in constant time like every other.
RV_ALLOWED := src/poly1305.c:__mulsi3 src/x25519.c:__mulsi3 src/mlkem_poly.c:__mulsi3 \
              src/rsa_sign.c:__mulsi3 src/p256_field.c:__mulsi3 src/p256_scalar.c:__mulsi3 \
              src/mldsa_sign_poly.c:__mulsi3 src/mldsa_sign_steps.c:__mulsi3 \
              src/tls_write.c:__mulsi3,__udivsi3
# What softmul.c must define. The __mul* names RV_ALLOWED admits are
# constant-time only because this file supplies them; if it stopped, the
# admitted calls would bind to libgcc's and the allowlist would keep
# passing. So the definitions are asserted, not assumed.
RV_SOFTMUL := __muldi3 __mulsi3
# The files whose object refers to no function at all: no runtime routine
# and no libc call. ct_wipe.c writes every byte itself through volatile
# lvalues and calls no memset (docs/decisions.md 144). Where a compiler
# reads a loop of stores that are not volatile, it writes a call to
# memset in the loop's place. A hosted compile at -O2 does that, and a
# freestanding one does not, because -ffreestanding implies -fno-builtin.
# So the gate holds these files on rv32ic as above, and also compiles
# them hosted at -O2 for arm64 and x86-64, as a host object compiles them.
CALL_FREE_SRCS := src/ct_wipe.c
CALL_FREE_MACHINES := aarch64-none-elf x86_64-unknown-linux-gnu
.PHONY: lint-runtime-symbols
lint-runtime-symbols:
ifeq ($(CLANG_RV),)
	$(call REQUIRE,clang,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else ifeq ($(LLVM_NM),)
	$(call REQUIRE,llvm-nm,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else
	$(call REQUIRE_PINNED,lint-runtime-symbols,$(CLANG_RV),version $(LLVM_MAJOR)\.,LLVM $(LLVM_MAJOR))
	$(call REQUIRE_PINNED,lint-runtime-symbols,$(LLVM_NM),version $(LLVM_MAJOR)\.,LLVM $(LLVM_MAJOR))
	@python3 tools/stamp.py lint-runtime-symbols --content '*.[ch]' --content tools/freestanding \
	  $(STAMP_MAKEFILES) --output '$(CLANG_RV) --version' --output '$(LLVM_NM) --version' \
	  -- $(MAKE) --no-print-directory lint-runtime-symbols-run
endif
# The run is skipped when every .c and .h file, the freestanding headers,
# the Makefile, clang's and llvm-nm's versions and the make variables are
# what they were when it last passed (tools/stamp.py).
.PHONY: lint-runtime-symbols-run
lint-runtime-symbols-run:
	@d=$$(mktemp -d); mkdir -p $$d/src; rc=0; seen=0; \
	 for f in $(CODEGEN32_SRCS); do \
	   extra=""; \
	   for o in $(WIDEMUL_DEFINES); do [ "$${o%%:*}" = "$$f" ] && extra=$$(echo "$${o#*:}" | tr ',' ' '); done; \
	   $(CLANG_RV) -target riscv32-unknown-elf -march=rv32ic -mabi=ilp32 -Os -std=c11 -ffreestanding \
	     -nostdlibinc -Itools/freestanding -D_DEFAULT_SOURCE -DCH_RAND_EXTERN -DCH_KEX_PQ $$extra -Isrc -Iinclude/chapulin -Iinclude -I. \
	     -c $$f -o $$d/$${f%.c}.o 2>/dev/null \
	     || { echo "lint-runtime-symbols: $$f does not build for rv32ic"; rc=1; continue; }; \
	   allowed=""; \
	   for e in $(RV_ALLOWED); do [ "$${e%%:*}" = "$$f" ] && allowed=$$(echo "$${e#*:}" | tr ',' ' '); done; \
	   got=$$($(LLVM_NM) -u $$d/$${f%.c}.o 2>/dev/null | grep -oE '__[a-z0-9_]+' | sort -u); \
	   for sym in $$got; do \
	     seen=$$((seen + 1)); \
	     echo "$$allowed" | tr ' ' '\n' | grep -qx "$$sym" \
	       || { echo "lint-runtime-symbols: $$f pulls $$sym on rv32ic, a compiler-runtime dependency RV_ALLOWED does not record for it (see https://github.com/c4milo/chapulin/issues/53)"; rc=1; }; \
	   done; \
	   for sym in $$allowed; do \
	     echo "$$got" | grep -qx "$$sym" \
	       || echo "lint-runtime-symbols: $$f no longer pulls $$sym — drop it from RV_ALLOWED"; \
	   done; \
	 done; \
	 [ "$$seen" -gt 0 ] || { echo "lint-runtime-symbols: read no undefined symbol from any object; llvm-nm or the build failed"; rc=1; }; \
	 for f in $(CALL_FREE_SRCS); do \
	   for m in rv32ic $(CALL_FREE_MACHINES); do \
	     o=$$d/$${f%.c}.o; \
	     if [ "$$m" != rv32ic ]; then \
	       o=$$d/$${f%.c}-$$m.o; \
	       $(CLANG_RV) -target $$m -O2 -std=c11 -nostdlibinc -Itools/freestanding -D_DEFAULT_SOURCE \
	         -DCH_RAND_EXTERN -DCH_KEX_PQ -Isrc -Iinclude/chapulin -Iinclude -I. -c $$f -o $$o 2>/dev/null \
	         || { echo "lint-runtime-symbols: $$f does not build for $$m"; rc=1; continue; }; \
	     fi; \
	     [ -f "$$o" ] || { echo "lint-runtime-symbols: no object of $$f for $$m"; rc=1; continue; }; \
	     calls=$$($(LLVM_NM) -u $$o 2>/dev/null | awk '{print $$2}' | tr '\n' ' '); \
	     [ -z "$$calls" ] \
	       || { echo "lint-runtime-symbols: $$f refers to $$calls on $$m; CALL_FREE_SRCS holds it to no call at all (docs/decisions.md 144)"; rc=1; }; \
	   done; \
	 done; \
	 def=$$($(LLVM_NM) --defined-only $$d/src/softmul.o 2>/dev/null | awk '{print $$3}' | grep -E '^__' | sort | tr '\n' ' '); \
	 want=$$(echo $(RV_SOFTMUL) | tr ' ' '\n' | sort | tr '\n' ' '); \
	 [ "$$def" = "$$want" ] \
	   || { echo "lint-runtime-symbols: src/softmul.c defines '$$def' on rv32ic; RV_SOFTMUL expects '$$want'"; rc=1; }; \
	 rm -rf $$d; \
	 [ $$rc -eq 0 ] && echo "lint-runtime-symbols: on rv32ic each file pulls only the runtime calls RV_ALLOWED records, src/softmul.c defines $(RV_SOFTMUL), and $(CALL_FREE_SRCS) calls nothing on rv32ic, arm64 or x86-64"; exit $$rc

.PHONY: lint-bench-numbers
lint-bench-numbers:
	@python3 tools/bench-numbers.py

# The constants of the wide P-256 files and the table of multiples of G
# (docs/decisions.md 94). tools/p256_wide.py recomputes each constant from
# SEC 2's definition of the curve and compares it with the words the
# source carries, so a wrong word fails here and names its file. The same
# script writes p256_wide_table.c, and the second line fails when the
# checked-in file is not what the script prints: a hand edit of the table,
# or an edit of the script without its output. The recipe names the files
# the script reads, which is how make impact selects it for them.
# tools/p256-wide-carry.py then reads which form of p256_wide_word.h's two
# carry steps each compiler reads: the builtins as clang reads the header,
# and as gcc reads it the intrinsics for x86-64 and the 128-bit sums for
# arm64. gcc expands a builtin to a jump on a word's carry, and no lane runs
# a 64-bit gcc through lint-wide-multiply, so this is the check that fails
# when gcc reads one. The script runs clang's preprocessor and no more of
# it, and the text it reads is the header's own, so it asks for no pinned
# version.
lint-p256-wide:
	@python3 tools/p256_wide.py check src/p256_wide_field.h src/p256_wide_field.c src/p256_wide_scalar.c \
	  src/p256_wide_point.c src/p256_wide_inverse.c spec/lean/Spec/P256WideInverse.lean
	@python3 tools/p256_wide.py table | cmp -s - src/p256_wide_table.c \
	  || { echo "lint-p256-wide: src/p256_wide_table.c is not what tools/p256_wide.py table prints;" \
	       "regenerate it with: python3 tools/p256_wide.py table > src/p256_wide_table.c"; exit 1; }
	@echo "lint-p256-wide: src/p256_wide_table.c is what tools/p256_wide.py table prints"
ifeq ($(CLANG_RV),)
	$(call REQUIRE,clang,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else
	@python3 tools/p256-wide-carry.py "$(CLANG_RV)" src/p256_wide_word.h
endif

# The table of multiples of edwards25519's base point that x25519_wide.c's
# key generation reads (docs/decisions.md 148). tools/x25519_wide.py writes
# x25519_wide_table.h from RFC 7748's definition of the curves with
# Python's integers, and this fails when the checked-in file is not what
# the script prints: a hand edit of the table, or an edit of the script
# without its output.
lint-x25519-wide:
	@python3 tools/x25519_wide.py table | cmp -s - src/x25519_wide_table.h \
	  || { echo "lint-x25519-wide: src/x25519_wide_table.h is not what tools/x25519_wide.py table prints;" \
	       "regenerate it with: python3 tools/x25519_wide.py table > src/x25519_wide_table.h"; exit 1; }
	@echo "lint-x25519-wide: src/x25519_wide_table.h is what tools/x25519_wide.py table prints"

# The twiddle factors of ML-KEM's forward NTT in the lanes that mlkem_vector.c's
# butterflies take them (docs/decisions.md 348). tools/mlkem_zetas_lanes.py
# writes mlkem_zetas_lanes.h from FIPS 203's rule with Python's integers, and
# this fails when the checked-in file is not what the script prints: a hand
# edit of the table, or an edit of the script without its output.
lint-mlkem-zetas-lanes:
	@python3 tools/mlkem_zetas_lanes.py | cmp -s - src/mlkem_zetas_lanes.h \
	  || { echo "lint-mlkem-zetas-lanes: src/mlkem_zetas_lanes.h is not what tools/mlkem_zetas_lanes.py prints;" \
	       "regenerate it with: python3 tools/mlkem_zetas_lanes.py > src/mlkem_zetas_lanes.h"; exit 1; }
	@echo "lint-mlkem-zetas-lanes: src/mlkem_zetas_lanes.h is what tools/mlkem_zetas_lanes.py prints"

# chacha20_avx2.c's pass and keccak_avx2.c's permutation hold more 256-bit
# values than AVX2 has registers, so their loops store values to 32-byte
# stack slots and load them back, and each carries the attribute that makes
# clang align its frame to 32 bytes (docs/decisions.md 124, INV-49). gcc
# aligns such a frame on its own, CI compiles with gcc and this machine is
# arm64, so no build check runs executes clang's code for these files.
# tools/frame-align.py compiles them for x86-64 with the pinned clang at
# -O2 and requires, of every function whose loop uses a 256-bit stack slot,
# the instruction that aligns its frame. sha512_avx2.c's kernel stores four
# sums at a time to an array in its frame inside its loop, and the script
# requires the same of it (docs/decisions.md 128). The recipe names the
# files the script reads, which is how make impact selects it for them.
lint-frame-align:
ifeq ($(CLANG_RV),)
	$(call REQUIRE,clang,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else
	@python3 tools/frame-align.py "$(CLANG_RV)" src/chacha20_avx2.c src/keccak_avx2.c src/sha512_avx2.c \
	  src/aead_avx2.c src/aead_avx512.c
endif

# sha512_avx2.c's kernel runs a quarter of a schedule step after each
# round, the order is the source's, and gcc keeps it only with its second
# scheduling pass off (SHA512_AVX2_UNIT above, docs/decisions.md 128,
# INV-51). Every digest is the same in any order, so no test of what the
# kernel computes fails when the order goes. tools/schedule-order.py reads
# the order from assembly, and this target runs it three ways:
#
# - over the file as the pinned clang compiles it for x86-64 at -O2, on
#   every machine, which holds the source's order under the compiler
#   build.zig runs;
# - over the commands of the two rules that compile the file into an
#   object a binary links, the packaged object's and the test binaries',
#   as make prints them for a gcc build of a host object for x86-64 and
#   for any other build: the first must give sha512_avx2.c
#   -fno-schedule-insns2 in both and give sha512.c none, and the second
#   must give it to none. That reads no compiler, so it runs on every
#   machine too;
# - where $(CC) is gcc for x86-64, as CI's is, over the assembly those
#   two commands write with -S in place of -c
#   (lint-schedule-order-gcc). The qemu lane's sha512-avx2 part runs that
#   target under its gcc for x86-64 on every machine.
#
# The recipes name the file the script reads, which is how make impact
# selects the lint for it.
.PHONY: lint-schedule-order-gcc lint-schedule-order-library print-sha512-avx2-commands
print-sha512-avx2-commands:
	@echo $(SHA512_AVX2_UNIT_CC) -c src/sha512_avx2.c
	@echo $(call LIB_UNIT_CC,src/sha512_avx2.c) -c src/sha512_avx2.c
	@echo $(call LIB_UNIT_CC,src/sha512.c) -c src/sha512.c
SCHEDULE_ORDER_OBJECT := TRUST=webpki SUITE=aesgcm ROLE=client
lint-schedule-order:
ifeq ($(CLANG_RV),)
	$(call REQUIRE,clang,it ships with llvm — see the LLVM_MAJOR pin in tools/toolchain.env)
else
	@python3 tools/schedule-order.py clang "$(CLANG_RV)" src/sha512_avx2.c
endif
	@for gcc in yes ""; do \
	  commands=$$($(MAKE) -s --no-print-directory print-sha512-avx2-commands GCC_X86_64_TARGET=$$gcc \
	    HOST_TARGET=yes $(SCHEDULE_ORDER_OBJECT)) || { echo "lint-schedule-order: make print-sha512-avx2-commands failed"; exit 1; }; \
	  flagged=$$(printf '%s\n' "$$commands" | grep -n -e '-fno-schedule-insns2' | cut -d: -f1 | tr '\n' ' '); \
	  want="1 2 "; [ -n "$$gcc" ] || want=""; \
	  [ "$$flagged" = "$$want" ] || { \
	    echo "lint-schedule-order: with GCC_X86_64_TARGET=$$gcc, of the commands that compile src/sha512_avx2.c for the test binaries, src/sha512_avx2.c for the packaged object and src/sha512.c for it, the ones with -fno-schedule-insns2 are [ $$flagged] and not [ $$want]: gcc for x86-64 must compile src/sha512_avx2.c with that flag, and no other compile may carry it (SHA512_AVX2_GCC_CFLAGS, docs/decisions.md 128)"; \
	    exit 1; }; \
	done; \
	echo "lint-schedule-order: a gcc build for x86-64 gives -fno-schedule-insns2 to src/sha512_avx2.c in the packaged object's rule and in the test binaries', and to no other source, and no other build gives it to any"
ifneq ($(GCC_X86_64_TARGET),)
	@$(MAKE) -s --no-print-directory lint-schedule-order-gcc
endif
lint-schedule-order-gcc:
ifeq ($(GCC_X86_64_TARGET),)
	@echo "lint-schedule-order-gcc: $(CC) is not gcc for x86-64, so it compiles src/sha512_avx2.c with no flag of its own and this target has nothing to read"; exit 1
else
	@$(SHA512_AVX2_UNIT_CC) -S -o - src/sha512_avx2.c \
	  | python3 tools/schedule-order.py assembly "$(CC) in the test binaries' rule" src/sha512_avx2.c
	@$(MAKE) -s --no-print-directory lint-schedule-order-library $(SCHEDULE_ORDER_OBJECT)
endif
lint-schedule-order-library:
	@$(call LIB_UNIT_CC,src/sha512_avx2.c) -S -o - src/sha512_avx2.c \
	  | python3 tools/schedule-order.py assembly "$(CC) in the packaged object's rule" src/sha512_avx2.c

# bench/stack.py, which computes the peaks docs/performance.md states,
# reads the call graph from the relocations objdump prints under each call
# and jump, through bench/stack_objects.py, which reads each object.
# test/stack_walk.py compiles a fixture for arm64 and x86-64 Mach-O and as
# ELF for the host's architecture with the pinned clang, and reads it with
# the pinned llvm-nm and llvm-objdump, which read both formats on any
# host. On Linux it compiles the fixture again with cc and reads it with
# the host's nm and objdump, as bench/sram.sh runs the walk there. The
# walk must follow a jump at a function's first instruction, which it once
# dropped. It must follow a call and a jump through a volatile function
# pointer, as the stack wipes make, which it once dropped too. It must
# count the return address an x86-64 call pushes once: clang's figures
# leave it out, and gcc's count it. It must read the addend and the
# section an ELF relocation names, keep apart two static functions of one
# name in two objects, which it once merged, and name the calls it counts
# no frame for. The check also requires the script to compile the sources
# and the defines print-lib-lists prints for the build it walks, and no
# other root source.
.PHONY: lint-stack-walk
lint-stack-walk:
	@CLANG=$(CLANG_RV) STACK_NM=$(LLVM_NM) STACK_OBJDUMP=$(subst llvm-nm,llvm-objdump,$(LLVM_NM)) \
	  python3 test/stack_walk.py bench/stack.py bench/stack_objects.py

# shellcheck -x follows each script's source lines, so the run is skipped
# only when every file git does not ignore and shellcheck's version are
# what they were when it last passed (tools/stamp.py).
.PHONY: lint-shellcheck
lint-shellcheck:
ifeq ($(shell command -v $(SHELLCHECK) 2>/dev/null),)
	$(call REQUIRE,shellcheck,brew install shellcheck — see the SHELLCHECK_VERSION pin in tools/toolchain.env)
else
	@[ -n "$(SH_SRCS)" ] || { \
	  echo "lint-shellcheck: no scripts to check; git ls-files found none, so this is an export without .git rather than a clean tree"; \
	  exit 1; }
	@python3 tools/stamp.py lint-shellcheck --content . --output '$(SHELLCHECK) --version' \
	  -- $(SHELLCHECK) -x -f gcc $(SH_SRCS) \
	  && echo "lint-shellcheck: every shell script clean"
endif

# Every RFC this tree cites by line number, carried in docs/rfcs/ so a
# reader can check a citation without leaving the repository. Line numbers
# are only meaningful against exact bytes, so SHA256SUMS records them and
# this target refuses a file that drifted from the hash.
#
# The second half is what makes vendoring worth its megabyte: a citation
# to an RFC the tree does not carry fails here, so a new citation brings
# its document with it instead of pointing at a file only its author had.
# It reads the files git lists, tracked or untracked but not ignored, so
# the RFC citations in tools/node_modules' own documentation are not the
# tree's.
.PHONY: lint-rfcs
lint-rfcs:
	@cd docs/rfcs && $(SHA256) -c SHA256SUMS >/dev/null \
	  || { echo "lint-rfcs: a vendored RFC does not match SHA256SUMS; line citations are measured against those bytes"; exit 1; }
	@rc=0; \
	cited=$$(git ls-files -z --cached --others --exclude-standard -- '*.c' '*.h' '*.md' '*.sh' \
	  | xargs -0 grep -hoE 'rfc[0-9]{3,5}\.txt' | sort -u); \
	[ -n "$$cited" ] || { echo "lint-rfcs: no citation found at all, so this target would check nothing"; exit 1; }; \
	for f in $$cited; do \
	  [ -f "docs/rfcs/$$f" ] || { echo "lint-rfcs: the tree cites $$f by line number and docs/rfcs/ does not carry it"; rc=1; }; \
	done; \
	[ $$rc -eq 0 ] || exit $$rc; \
	echo "lint-rfcs: $$(printf '%s\n' $$cited | wc -l | tr -d ' ') cited RFCs, all vendored and matching their hashes"

.PHONY: lint-issue-links
lint-issue-links:
	@python3 tools/issue-links.py

# Every code citation in a Markdown file names code that exists where it
# says. Text about the current code cites a name from its file, which
# stays true when lines move. A line citation names the commit it was
# read at, and its range must fit the file at that commit. A line number
# with no commit fails, because it names no fixed text: in 2026-12, 330
# of the docs' 725 line citations named text that was gone
# (docs/decisions.md 341).
#
# The lint reads every file git does not ignore and the commits HEAD
# reaches. So its stamp covers the whole tree, HEAD, and git's and
# Python's versions (tools/stamp.py). The test runs first. It builds a
# small repository of its own and holds the lint to each rule there.
.PHONY: lint-doc-citations
lint-doc-citations:
	@python3 tools/stamp.py lint-doc-citations --content . --output 'git rev-parse HEAD' \
	  --output 'git --version' --output 'python3 --version' \
	  -- sh -c 'python3 test/doc_citations_test.py && python3 tools/doc-citations.py'

# A merge or three-way apply that stops on a conflict writes its markers
# into the file, and when nobody re-reads the file the commit keeps them
# (https://github.com/c4milo/chapulin/issues/130). git writes every
# conflict hunk as a `<<<<<<< label` line, a `=======` line and a
# `>>>>>>> label` line; the diff3 and zdiff3 styles add a `||||||| base`
# line between them, and an empty label (`git merge-file -L ''`) leaves
# the seven characters alone on the line (xdiff/xmerge.c). So matching
# the outer two lines finds every hunk, and the pattern is exactly what
# git writes: seven markers, then a space or the end of the line. The
# `=======` line is not matched on its own, because a bare `=======` is
# also a Markdown setext heading underline; it is a marker only between
# the outer pair, and the outer pair is already caught. -I skips binary
# files: git never merges a binary file three-way, so it never writes
# markers into one.
.PHONY: lint-conflict-markers
lint-conflict-markers:
	@hits=$$(git grep -nIE '^(<<<<<<<|>>>>>>>)( |$$)' -- .); \
	 if [ -n "$$hits" ]; then \
	   printf '%s\n' "$$hits" | sed 's/^/lint-conflict-markers: /'; \
	   echo "lint-conflict-markers: a merge or three-way apply left its markers in a tracked file"; \
	   exit 1; \
	 fi; \
	 echo "lint-conflict-markers: no conflict marker in any tracked file"

# The fuzz job's budget is per target, so adding a target silently
# overruns its timeout. GitHub reports that as cancelled, not failed,
# and a cancelled fuzz job has fuzzed nothing -- which is how two
# nights ran with no fuzzing at all after the fifth target landed.
.PHONY: lint-fuzz-budget
lint-fuzz-budget:
	@n=$$(grep -c '$$(FUZZ_CC) $$(FUZZ_CFLAGS) fuzz/' Makefile); \
	 t=$$(sed -n 's/.*make fuzz .*FUZZ_TIME=\([0-9]*\).*/\1/p' .github/workflows/nightly.yml); \
	 cap=$$(awk '/^  fuzz:/{f=1} f&&/timeout-minutes:/{print $$2; exit}' .github/workflows/nightly.yml); \
	 [ -n "$$t" ] && [ -n "$$cap" ] || { echo "lint-fuzz-budget: cannot read FUZZ_TIME or the job timeout"; exit 1; }; \
	 used=$$(( n * t / 60 )); \
	 if [ "$$used" -ge "$$cap" ]; then \
	   echo "lint-fuzz-budget: $$n targets x $$t s = $$used min, at or over the job's $$cap-minute cap"; \
	   exit 1; \
	 fi; \
	 echo "lint-fuzz-budget: $$n targets x $$t s = $$used min, inside the $$cap-minute cap"

# A commit body citing a hash is only useful while that hash resolves, and
# a history rewrite orphans every one it moved. Nothing warns: the text
# still reads fine, and it fails only for somebody cloning fresh. Matches
# exactly seven hex characters carrying at least one a-f, which is git's
# abbreviation here and keeps job ids and file digests out; an all-digit
# abbreviation would go unchecked, and none exist.
.PHONY: lint-commit-citations
lint-commit-citations:
	@python3 tools/commit-citations.py

# CBMC proofs: memory safety and absence of UB per module, at the bounds
# each harness documents. The fast tier (seconds to a few minutes) gates
# every check; the SAT heavyweights run as prove-slow in CI and
# before a release. prove-all is both.
.PHONY: prove-slow prove-all
prove:
ifeq ($(CBMC),)
	$(call REQUIRE_ON_CI,cbmc)
	@echo "SKIP cbmc: not on PATH (brew install cbmc)"
else
	+./proof/run.sh fast
endif

prove-slow:
ifeq ($(CBMC),)
	$(call REQUIRE_ON_CI,cbmc)
	@echo "SKIP cbmc: not on PATH (brew install cbmc)"
else
	+./proof/run.sh slow
endif

prove-all:
ifeq ($(CBMC),)
	$(call REQUIRE_ON_CI,cbmc)
	@echo "SKIP cbmc: not on PATH (brew install cbmc)"
else
	+./proof/run.sh all
endif

# One harness by name: make prove-one HARNESS=webpki_time. The wrapper
# proof/prove-one.sh already runs a single launch line with that line's
# flags, bounds, weight and solver, so this names it rather than
# composing a second cbmc command that could drift. tools/impact.py
# emits this form, and test/violations.py calls the script directly.
.PHONY: prove-one
prove-one:
	@[ -n "$(HARNESS)" ] || { echo "prove-one: set HARNESS=<name as proof/run.sh spells it>"; exit 1; }
	./proof/prove-one.sh $(HARNESS)

fmt:
ifneq ($(CLANG_FORMAT),)
	$(CLANG_FORMAT) -i $(LINT_C) $(HDRS) $(PROOF_C) $(FUZZ_C) $(BENCH_C) $(QEMU_SMOKE_C) $(TESTH)
endif

# -DCH_CT_WIDEMUL, because the point is to measure what ships. ct.h resolves
# CH_NATIVE_WIDEMUL on any x86-64 or aarch64 development machine, so without
# this flag the t-test times `(uint64_t)a * b` -- one instruction -- while a
# part with no constant-time widening multiply runs the four 16x16 pieces.
# The path the test existed to check was the one path it never ran.
#
# What this does and does not buy: a t-test on a development machine measures
# whether the C has a data-dependent branch, not whether the target's own
# multiply is uniform. That second question belongs to the silicon and to
# ct.h's comment, not to this binary.
#
# Every timing binary links -lm: the t-test calls sqrt, which glibc keeps in
# libm and macOS's libc holds itself.
bin/timing: test/timing_test.c $(CLIENT_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_CT_WIDEMUL -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/timing_test.c $(CLIENT_SRCS) -lm
# The same t-test over the wide X25519 field, built as a host object builds
# its sources, with -DTEST_X25519_WIDE so that the x25519 row calls the
# field's entry. What this binary measures is whether the caller's multiply
# bit would be true on this host: whether the ladder's time moves with the
# scalar while the 64x64->128 multiply runs in the mode the host runs it
# in. It cannot say what another part does, which is ct.h's point.
bin/timing_x25519_wide: test/timing_test.c $(call host_srcs,$(CLIENT_SRCS)) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CT_WIDEMUL -DCH_CPU_RUNTIME -DTEST_X25519_WIDE -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/timing_test.c \
	  $(call host_srcs,$(CLIENT_SRCS)) -lm
# The same t-test over the wide P-256 files and the table of multiples of
# G (docs/decisions.md 94), with -DTEST_P256_WIDE: a key generation, a key
# exchange and a signature under the constant-time answer, each a fixed
# scalar against fresh random ones. The sources are the equivalence
# binary's, less the stack helper it alone calls.
P256_TIMING_SRCS := $(filter-out test/stack_residue.c,$(P256_EQUIV_TEST_SRCS))
bin/timing_p256_wide: test/timing_test.c $(P256_TIMING_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DTEST_P256_WIDE -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/timing_test.c $(P256_TIMING_SRCS) -lm

# The same t-test over the host object's RSA arithmetic, with
# -DTEST_RSA_SIGN64 so that the binary runs that file's two rows: the
# 64-bit Montgomery multiplication over operands that do and do not need
# its last subtraction, and the windowed exponentiation over an exponent of
# zeros and random ones (docs/decisions.md 95). Like the wide field's, it
# measures this host in the mode it runs the multiply in. CLIENT_SRCS holds
# rsa_sign.c, so host_srcs already adds RSA_SIGN64_SRCS.
bin/timing_rsa_sign64: test/timing_test.c $(call host_srcs,$(CLIENT_SRCS)) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(HOST_CFLAGS) -DCH_CT_WIDEMUL -DCH_CPU_RUNTIME -DTEST_RSA_SIGN64 -Isrc -Iinclude/chapulin -Iinclude -I. -o $@ test/timing_test.c \
	  $(call host_srcs,$(CLIENT_SRCS)) -lm

# The same t-test over ML-DSA-87's signer (docs/decisions.md 159), with
# -DTEST_MLDSA so that the binary runs test/timing_mldsa.h's two rows: key
# generation for a fixed seed against fresh ones, and one round of
# signing for one key and rnd against other pairs that sign in one round.
# It builds on the decomposition, as bin/timing does, and takes
# -DCH_MLDSA_SIGN_TEST for mldsa87_sign_mu, which reports the count of
# rounds.
TIMING_MLDSA_SRCS := $(MLDSA_SIGN_SRCS) src/mldsa.c src/mldsa_poly.c src/sha3.c src/ct.c src/ct_wipe.c
bin/timing_mldsa: test/timing_test.c $(TIMING_MLDSA_SRCS) $(HDRS) $(TESTH)
	@mkdir -p bin
	$(CC) $(CFLAGS) -DCH_CT_WIDEMUL -DCH_MLDSA_SIGN_TEST -DTEST_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o $@ \
	  test/timing_test.c $(TIMING_MLDSA_SRCS) -lm

# Constant-time check (Welch's t over interleaved input classes). Load-
# sensitive, so it is not part of check; run it on an otherwise idle box.
.PHONY: timing
timing: bin/timing bin/timing_mldsa \
        $(if $(HOST_TARGET),bin/timing_x25519_wide bin/timing_p256_wide bin/timing_rsa_sign64)
	./bin/timing
	./bin/timing_mldsa
ifneq ($(HOST_TARGET),)
	./bin/timing_x25519_wide
	./bin/timing_p256_wide
	./bin/timing_rsa_sign64
else
	@echo "SKIP timing of the wide X25519 field, the wide P-256 files and RSA on 64-bit words: $(CC) fails the host test"
endif

# libFuzzer harnesses for the attacker-facing parsers in fuzz/. Each target
# #includes the translation unit holding its statics, so the .c that
# defines them is left off the link line. Needs a clang with libFuzzer;
# skipped with a message otherwise. New corpus units and crash repros land
# under bin/ (gitignored); fuzz/corpus/* stays read-only seed input.
FUZZ_CC ?= $(shell command -v $(LLVM_BIN)/clang || command -v clang)
FUZZ_CFLAGS := -std=c11 -O1 -g -fsanitize=fuzzer,address -D_DEFAULT_SOURCE $(HOST_RAND_DEF) -Isrc -Iinclude/chapulin -Iinclude -I.
FUZZ_TIME ?= 30
FUZZ_RECORD_LINK := src/record.c src/ct.c src/ct_wipe.c src/sha256.c src/hkdf.c src/chacha20.c src/poly1305.c src/aead.c
FUZZ_HANDSHAKE_PARSER_LINK := src/handshake_parser.c src/handshake_parser_ee.c src/buf.c
# handshake_post.c needs handshake.c, and handshake.c needs most of the
# client, so this list is SRCS less the file the harness includes. A
# hand-kept list lost the link when 33978f6 moved the flight handlers
# into handshake_flight.c; SRCS gains every such file. The build names no
# pin, so it is a raw-rsa client, which presents with rsa_sign.c
# (docs/decisions.md 257).
FUZZ_HANDSHAKE_POST_LINK := $(filter-out src/handshake_post.c,$(SRCS)) $(CLIENT_SIGN_RSA_SRCS)
FUZZ_X509_LINK := src/x509.c src/x509_der.c src/buf.c src/ct.c src/ct_wipe.c src/sha256.c src/rsa.c src/rsa_mont.c
# The TRUST=webpki walk and every file under it. -DCH_TRUST_WEBPKI is
# not optional here: ch_cfg declares the anchors, the hostname and the
# clock only there, and it widens the modulus gate to the RSA-4096 a
# public root carries.
FUZZ_WEBPKI_LINK := -DCH_TRUST_WEBPKI src/webpki.c src/webpki_cert.c src/webpki_ext.c src/webpki_name.c src/webpki_sigalg.c \
                    src/webpki_spki.c src/webpki_time.c src/x509_der.c src/buf.c src/ct.c src/ct_wipe.c src/sha256.c src/sha512.c \
                    src/sha512_compress.c src/p256.c src/p384.c src/p384_field.c src/rsa.c src/rsa_mont.c src/rsa_pkcs1.c \
                    src/webpki_values.c $(WEBPKI_VALUES_SRCS)
# The two rules SPKI pins run (webpki_pin.c), on a raw public key and on a
# chain under pins alone, over the walk's files, which hold their entry
# framing (webpki.c), the raw key's reader (webpki_spki.c) and the leaf's
# key reader (webpki_cert.c).
FUZZ_WEBPKI_PIN_LINK := $(FUZZ_WEBPKI_LINK) src/webpki_pin.c
# The server's ClientHello reader. -DCH_ROLE_SERVER declares the parser and
# the ALPN offer it takes.
FUZZ_SRV_CLIENT_HELLO_LINK := -DCH_ROLE_SERVER src/srv_parser.c src/srv_parser_ext.c src/buf.c src/ct.c src/ct_wipe.c \
                    src/sha256.c
FUZZ_HANDSHAKE_RECORD_LINK := src/handshake_record.c src/io.c src/record.c src/buf.c src/ct.c src/ct_wipe.c src/sha256.c src/hkdf.c \
                    src/chacha20.c src/poly1305.c src/aead.c

.PHONY: fuzz
fuzz:
	@set -e; \
	probe='int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long n){(void)d;(void)n;return 0;}'; \
	tmp=$$(mktemp); \
	if ! printf '%s\n' "$$probe" | $(FUZZ_CC) -fsanitize=fuzzer,address -x c - -o "$$tmp" 2>/dev/null; then \
	  rm -f "$$tmp"; \
	  [ -n "$$CI" ] && { echo "$(FUZZ_CC): missing on CI; the gate must not skip"; exit 1; }; \
	  echo "SKIP fuzz: $(FUZZ_CC) lacks libFuzzer (install llvm: brew install llvm)"; \
	  exit 0; \
	fi; \
	rm -f "$$tmp"; \
	for t in record handshake_parser handshake_record handshake_post x509 webpki webpki_leaf_pin \
	    webpki_raw_key srv_client_hello; do \
	  mkdir -p bin/fuzz/work_$$t; \
	done; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_record.c  $(FUZZ_RECORD_LINK)  -o bin/fuzz/fuzz_record; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_handshake_parser.c $(FUZZ_HANDSHAKE_PARSER_LINK) -o bin/fuzz/fuzz_handshake_parser; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_handshake_record.c $(FUZZ_HANDSHAKE_RECORD_LINK) -o bin/fuzz/fuzz_handshake_record; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_handshake_post.c  $(FUZZ_HANDSHAKE_POST_LINK)  -o bin/fuzz/fuzz_handshake_post; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_x509.c    $(FUZZ_X509_LINK)    -o bin/fuzz/fuzz_x509; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_webpki.c $(FUZZ_WEBPKI_LINK) -o bin/fuzz/fuzz_webpki; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_webpki_leaf_pin.c $(FUZZ_WEBPKI_PIN_LINK) \
	  -o bin/fuzz/fuzz_webpki_leaf_pin; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_webpki_raw_key.c $(FUZZ_WEBPKI_PIN_LINK) \
	  -o bin/fuzz/fuzz_webpki_raw_key; \
	$(FUZZ_CC) $(FUZZ_CFLAGS) fuzz/fuzz_srv_client_hello.c $(FUZZ_SRV_CLIENT_HELLO_LINK) \
	  -o bin/fuzz/fuzz_srv_client_hello; \
	for t in record handshake_parser handshake_record handshake_post x509 webpki webpki_leaf_pin \
	    webpki_raw_key srv_client_hello; do \
	  ./bin/fuzz/fuzz_$$t bin/fuzz/work_$$t fuzz/corpus/fuzz_$$t \
	    -artifact_prefix=bin/fuzz/ -max_total_time=$(FUZZ_TIME); \
	done

# CI range lint: only the commits under review when a base exists; on main
# (or with no origin/main) fall back to the full history.
.PHONY: lint-commits-range
lint-commits-range:
	@if git rev-parse -q --verify origin/main >/dev/null && \
	    ! git merge-base --is-ancestor HEAD origin/main; then \
	    $(COMMITLINT) --from origin/main --to HEAD; \
	else \
	    $(COMMITLINT) --from "$$(git rev-list --max-parents=0 HEAD)" --to HEAD; \
	fi

clean:
	rm -rf bin

# What the TRANSPORT=quic-nonblocking mode covers, read from the tree: the files and
# their line counts, the mode's text inside the CH_TRANSPORT_QUIC_NONBLOCKING arms of
# files a TCP build compiles too, the mode's share of the library, how
# many declared functions have a definition, the ch_quic_ surface against
# the interface table in docs/quic.md, and the standards the headers cite
# section by section. It is a report, so it is not in `lint` and not in `check`, and
# it reaches no verdict: it exits 0 on every count it prints, and stops
# with a message only when something it reads is not there. The one
# comparison in it that is a verdict, quic.h against docs/quic.md's
# interface table, runs in `lint` under lint-quic-surface.
.PHONY: quic-footprint
quic-footprint:
	@python3 tools/quic-footprint.py

# ChaCha20-Poly1305 against AES-128-GCM, timed per byte on this machine,
# with each AEAD split into its cipher and its hash, under AES=soft and in
# a host object. bench/aead.sh states what it builds and writes
# bench/results-aead-<arch>.csv. It is a measurement, so `check` does not
# run it: its numbers belong to the machine that ran them, and a run
# takes about half a minute. `bench/aead.sh --quick` builds every variant
# and writes nothing, which is the form for an emulated machine, and
# check-script-builds runs `bench/aead.sh --build`, which builds every
# variant and runs none.
# .github/workflows/bench.yml runs the full form on an x86-64 runner when
# someone starts it by hand.
.PHONY: bench-aead
bench-aead:
	CC='$(CC)' bench/aead.sh

# One TLS record's protection, split into its stages and timed on this
# machine: rec_seal and rec_open, the AEAD entries record.c calls, and each
# AEAD's stages, for AES-128-GCM and AES-256-GCM in a host object and for
# ChaCha20-Poly1305, with the OpenSSL test/e2e.sh takes and Zig's
# std.crypto beside them. bench/record.sh builds with the flags make lib uses,
# where the host test passes, states what it builds, and writes
# bench/results-record-<os>-<arch>-<compiler>.csv, which docs/performance.md
# reads. `check` does not run it, for the reason it does not run
# bench-aead, and a run takes about a minute. `bench/record.sh --quick`
# runs every row once and writes nothing, and check-script-builds runs
# `bench/record.sh --build`, which builds every binary and runs none.
.PHONY: bench-record
bench-record:
	CC='$(CC)' bench/record.sh

# The connected read and write through the calls that copy, ch_read and
# ch_write over callbacks in a TRANSPORT=tcp-blocking object, and through
# the calls that work in place, ch_read_in_place and ch_seal_in_place in a
# TRANSPORT=tcp-nonblocking one (docs/decisions.md 247 and 248).
# bench/inplace.sh links both programs against the objects print-lib-objs
# names, times each at every 16-byte stack position of a page where
# setarch exists, and writes
# bench/results-inplace-<os>-<arch>-<compiler>.csv, which
# tools/inplace_chart.py draws for docs/performance.md. `check` does not
# run it, for the reason it does not run bench-record, and a run takes
# about three minutes. `bench/inplace.sh --build` builds both programs,
# and check-script-builds runs it.
.PHONY: bench-inplace
bench-inplace:
	CC='$(CC)' bench/inplace.sh

# Every primitive the tree ships, per byte or per operation, and whole
# handshakes between this tree's client and server, on this machine, in a
# host object under the ch_cfg.cpu value a caller on this CPU states and
# under CH_CPU_PROBED alone, with `openssl speed` beside each primitive
# OpenSSL has. bench/primitives.sh states what it builds and writes
# bench/results-primitives-<os>-<arch>-<compiler>.csv and the handshake
# call counts beside it. docs/performance-openssl.md renders its table
# from those files and bench-record's,
# tools/bench_scoreboard.py prints the table a run gives, and
# bench/notes-primitives.md reads the other rows.
# `check` does not run it, for the reason it does not run bench-aead, and
# a run took 8 min 41 s on an M1 Pro. `bench/primitives.sh --quick` builds
# every program, checks every known answer and writes nothing, and
# check-script-builds runs `bench/primitives.sh --build`, which builds
# every program and runs none.
.PHONY: bench-primitives
bench-primitives:
	CC='$(CC)' bench/primitives.sh

# The sources bench/insn-m3.sh, bench/insn-mips.sh and bench/insn-rv32.sh
# link beside bench/insn_driver.c to count each operation's instructions
# on a device core, and the defines every one of their builds takes: the
# extern entropy pattern, which cfg.h requires a build to declare and the
# driver never draws from. The three scripts read both from here, sources
# first, and test/script-builds.sh, which check runs, builds the driver
# from the same two lines with this host's compiler. So a call one of
# these sources gains into a file the list leaves out, or a define a
# header comes to require, fails check (docs/decisions.md 88).
INSN_SRCS := src/ct.c src/ct_wipe.c src/sha256.c src/hkdf.c src/chacha20.c src/poly1305.c src/aead.c src/x25519.c src/p256.c src/rsa.c src/rsa_mont.c \
             src/buf.c src/keysched.c src/record.c src/sha3.c src/mlkem.c src/mlkem_poly.c src/mlkem_sample.c
INSN_DEF := -DCH_RAND_EXTERN
.PHONY: print-insn-lists
print-insn-lists:
	@echo $(INSN_SRCS)
	@echo $(INSN_DEF)

# The instruction gate (docs/decisions.md 235). Each target counts again
# into bin/insn-gate/ through INSN_OUT and holds the fresh count to the
# recorded CSV with tools/insn-gate.py: a count above its recorded value
# fails, and one below it prints a line, so the commit that lowered it
# records the new value. The recipe empties the fresh file first, so a
# script that skips for a missing tool leaves an empty file, and the gate
# then fails: a CI job that lost its tool cannot pass. The device counts
# run on QEMU and take 13 to 21 minutes each on a runner, and the host
# counts run under valgrind's callgrind, so no target runs in check.
# check.yml runs each one in the job that holds its tools.
define insn_gate
	@mkdir -p bin/insn-gate && : > bin/insn-gate/$(1).csv \
	  && INSN_OUT=bin/insn-gate/$(1).csv $(3) \
	  && python3 tools/insn-gate.py $(2) bin/insn-gate/$(1).csv
endef
INSN_HOST_ARCH := $(subst aarch64,arm64,$(shell uname -m))
.PHONY: insn-gate-m3 insn-gate-rv32 insn-gate-mips insn-gate-host
insn-gate-m3:
	$(call insn_gate,m3,bench/results-insn-m3.csv,./bench/insn-m3.sh)
insn-gate-rv32:
	$(call insn_gate,rv32,bench/results-insn-rv32.csv,./bench/insn-rv32.sh)
insn-gate-mips:
	$(call insn_gate,mips,bench/results-insn.csv,./bench/insn-mips.sh)
# The kernels valgrind does not run, counted under Intel SDE, which SDE64
# names (test/platforms.mk): bench/insn-sde.sh writes the primitive rows
# and the record rows, and the gate reads both before it fails. The
# nightly's insn-sde job runs it.
.PHONY: insn-gate-sde
insn-gate-sde:
	@mkdir -p bin/insn-gate && : > bin/insn-gate/sde.csv && : > bin/insn-gate/sde-record.csv \
	  && INSN_OUT=bin/insn-gate/sde.csv INSN_RECORD_OUT=bin/insn-gate/sde-record.csv \
	     SDE64="$(SDE64)" ./bench/insn-sde.sh \
	  && { python3 tools/insn-gate.py bench/results-insn-sde-x86_64.csv \
	         bin/insn-gate/sde.csv; primitives=$$?; \
	       python3 tools/insn-gate.py bench/results-insn-sde-record-x86_64.csv \
	         bin/insn-gate/sde-record.csv; record=$$?; \
	       [ $$primitives -eq 0 ] && [ $$record -eq 0 ]; }
# bench/insn-host.sh writes two files, the primitives and handshakes and
# the record rows, and the gate reads both before it fails.
insn-gate-host:
	@mkdir -p bin/insn-gate && : > bin/insn-gate/host.csv && : > bin/insn-gate/record.csv \
	  && INSN_OUT=bin/insn-gate/host.csv INSN_RECORD_OUT=bin/insn-gate/record.csv \
	     ./bench/insn-host.sh \
	  && { python3 tools/insn-gate.py bench/results-insn-host-$(INSN_HOST_ARCH).csv \
	         bin/insn-gate/host.csv; host=$$?; \
	       python3 tools/insn-gate.py bench/results-insn-record-$(INSN_HOST_ARCH).csv \
	         bin/insn-gate/record.csv; record=$$?; \
	       [ $$host -eq 0 ] && [ $$record -eq 0 ]; }
