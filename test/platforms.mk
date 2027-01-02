# The platform test lanes: the native suite roster for parity jobs,
# the bare-metal Cortex-M3 lane, and the FreeRTOS lane. Included by the
# root Makefile; everything here builds test images and runs them, and
# none of it is part of the library build.

# Prefer the Arm GNU toolchain release the CI pin names (the macOS cask
# installs it under /Applications, off PATH) over whatever PATH carries:
# Homebrew's arm-none-eabi-gcc formula is a bare compiler without
# newlib's rdimon.specs, and it shadows the cask when both exist.
M3_CC ?= $(shell command -v \
  /Applications/ArmGNUToolchain/$(ARM_GNU_VERSION)/arm-none-eabi/bin/arm-none-eabi-gcc \
  || command -v arm-none-eabi-gcc)
M3_QEMU ?= $(shell command -v qemu-system-arm)
M3_FLAGS = -mcpu=cortex-m3 -mthumb --specs=rdimon.specs $(CFLAGS) \
           -Wl,--no-warn-rwx-segments -T test/qemu/m3_semi.ld test/qemu/m3_start.c
M3_RUN = $(M3_QEMU) -M mps2-an385 -cpu cortex-m3 -nographic -semihosting -kernel
FREERTOS_KERNEL_DIR ?= bin/freertos-kernel
FREERTOS_TCP_DIR ?= bin/freertos-plus-tcp
# The sources this device build links: every source in SRCS except the
# webpki chain verifier, which reads a clock and a hostname the device
# does not have. Derived from SRCS rather than retyped, because a copy
# drifts: this list was written out by hand and never gained
# handshake_flight.c when that file was split out of handshake.c, so the
# link failed on eight hsf_ symbols until the count was compared. The
# build names no pin, so it is a raw-rsa client, which presents with
# rsa_sign.c (docs/decisions.md 257).
FREERTOS_SRCS = $(filter-out src/webpki_%.c,$(SRCS)) $(CLIENT_SIGN_RSA_SRCS)

# Every deterministic suite, built and run natively — the tests-only
# half of check, for platform-parity jobs (linux arm64 today) where
# re-building the whole lint toolchain buys nothing. The roster is
# check's own prerequisite list.
.PHONY: suite-check
suite-check: bin/unit bin/unit_ca bin/unit_pq bin/tlsclient bin/tlsclient_ecdsa bin/tlsclient_ca bin/tlsclient_ca_ecdsa bin/tlsclient_pq bin/drbg_test bin/chacha20_wipe_test bin/poly1305_wipe_test bin/x25519_wipe_test bin/p256_ecdh_wipe_test bin/sha256_wipe_test bin/residue_diff_test bin/softmul_test bin/rsa_test bin/sha3_test bin/sha512_test bin/p384_test bin/rsa_pkcs1_test bin/webpki_time_test bin/webpki_name_test bin/webpki_spki_test bin/webpki_sigalg_test bin/webpki_cert_test bin/mlkem_test bin/mldsa_test bin/handshake_strict_test bin/handshake_strict_pq bin/x509strict bin/x509strict_ecdsa $(X86_KERNEL_BINS) \
             $(HOST_BINS) $(HOST_VECTOR_BINS)
	@set -e; for b in unit unit_ca unit_pq drbg_test chacha20_wipe_test poly1305_wipe_test x25519_wipe_test p256_ecdh_wipe_test sha256_wipe_test residue_diff_test softmul_test rsa_test sha3_test sha512_test p384_test rsa_pkcs1_test webpki_time_test webpki_name_test webpki_spki_test webpki_sigalg_test webpki_cert_test mlkem_test mldsa_test \
	  handshake_strict_test handshake_strict_pq x509strict x509strict_ecdsa; do \
	  echo "== $$b (native)"; ./bin/$$b; done
	@set -e; for b in $(notdir $(X86_KERNEL_BINS) $(HOST_BINS)); do echo "== $$b (host object)"; ./bin/$$b; done
	@set -e; for b in $(notdir $(HOST_VECTOR_BINS)); do for bits in $(HOST_VECTOR_CPU); do \
	  echo "== $$b $$bits (host object)"; ./bin/$$b $$bits; done; done
	@set -e; for b in $(if $(HOST_VECTOR_BINS),$(X86_VECTOR_HOST)); do for bits in $(X86_UNIT_CPU); do \
	  echo "== $$b $$bits (host object)"; ./bin/$$b $$bits; done; done
	@set -e; for bits in $(if $(HOST_VECTOR_BINS),$(HASH_UNIT_CPU) $(SVE2_UNIT_CPU)); do \
	  echo "== unit_host $$bits (host object)"; ./bin/unit_host $$bits; done
	@set -e; for b in $(if $(HOST_VECTOR_BINS),$(HASH_VECTOR_HOST)); do for bits in $(HASH512_UNIT_CPU); do \
	  echo "== $$b $$bits (host object)"; ./bin/$$b $$bits; done; done
	$(MAKE) wycheproof


# The x86-64 kernels, for CI's x86-64-kernels job: chacha20_avx2.c's AVX2
# ChaCha20 and gcm_vaes.c's VAES and VPCLMULQDQ kernels
# (docs/decisions.md 90), keccak_avx2.c's four-way Keccak, on which
# mlkem_avx2.c samples ML-KEM's matrix (107), and poly1305_avx2.c's AVX2
# Poly1305 (110). Every x86-64 host object carries them, built
# with no instruction flag, and a session runs one where its ch_cfg.cpu
# names it. The equivalence binaries call the kernels directly,
# bin/quic_test_hw and bin/ghash_equiv_test run a pass of their vectors
# and cases on the VAES kernels, and bin/unit_host and the host Wycheproof
# test run under the values that name a kernel (X86_UNIT_CPU,
# X86_WYCHEPROOF_CPU). Each skips a kernel on a CPU without its
# instructions, in check and everywhere else; this target runs them under
# CH_REQUIRE_X86_KERNELS=1, so on such a CPU it fails instead, after
# x86-64-kernels-cpu names the CPU. bin/x86_kernels_test, which counts
# the calls into the kernels and runs none of their instructions, runs
# here too. AVX-512 IFMA, which the values with CH_CPU_AVX512_IFMA name,
# is absent from some of the job's runners, so CH_REQUIRE_X86_KERNELS=1
# leaves those values skipping there (test/x86_kernels_cpu.h).
#
# The same job holds sha256_hw.c's x86-64 arm on the SHA extensions
# (docs/decisions.md 93), which a CPU with the kernels' instructions has:
# bin/sha2_equiv_test, bin/unit_host under HASH_UNIT_CPU and the host Wycheproof
# test run under CH_REQUIRE_HASH_INSTRUCTIONS=1, so a CPU without the
# extensions fails them too.
#
# It holds sha512_avx2.c's kernel too, SHA-512's compression function with
# its message schedule in AVX2 registers (docs/decisions.md 128):
# bin/sha2_equiv_test runs under CH_REQUIRE_X86_KERNELS=1 as well, so its
# cases of sha512_hw.c, its search of the stack and its read of ymm0 to
# ymm15 cannot skip, the two SHA-512 vector binaries run under
# HASH512_UNIT_CPU, which names CH_CPU_AVX2, and the host Wycheproof test
# runs its HMAC-SHA-384 and HKDF-SHA-384 suites on the kernel under
# X86_WYCHEPROOF_CPU's values.
#
# bin/gcm_avx512_equiv_test, the 512-bit AES-GCM kernel's equivalence,
# page-end and residue checks (docs/decisions.md 130), runs here too. What
# CH_CPU_AVX512 names is absent from some of the job's runners, so it skips
# there, as the values with CH_CPU_AVX512 do; CH_REQUIRE_AVX512=1 makes it
# fail, and rsa-ifma-sde-check below runs it under Intel SDE with that set.
X86_KERNEL_RUNS := chacha20_equiv_test aes_equiv_test ghash_equiv_test quic_test_hw x86_kernels_test \
                   mlkem_avx2_equiv_test poly1305_equiv_test gcm_avx512_equiv_test \
                   aead_avx512_equiv_test

# AVX-512 IFMA, for the nightly's rsa-ifma-sde job: rsa_ifma.c runs RSA's
# public operation on it for a session whose ch_cfg.cpu holds
# CH_CPU_AVX512_IFMA, and rsa_ifma_sign.c runs RSA signing's two
# exponentiations on it for a session whose value holds that bit and
# CH_CPU_CONSTANT_TIME_MULTIPLY. Some hosted runners lack the instructions, an AMD
# EPYC 7763 among them, and QEMU's TCG implements no AVX-512 instruction,
# so this target runs the binaries under Intel's Software Development
# Emulator: SDE64 is the path of its sde64, and SDE_CPU the emulated CPU
# model, -icx (Ice Lake server) by default, which has AVX-512 IFMA. The same
# job runs the 512-bit AES-GCM kernel, which CH_CPU_AVX512 picks and which
# needs AVX-512F, AVX-512BW, AVX-512VL, VAES and VPCLMULQDQ, all of which
# -icx has (docs/decisions.md 130).
#
#   - bin/rsa_ifma_equiv_test holds each lane operation to the scalar
#     model of its instruction, and then each product, rsa_ifma_public
#     and rsa_vp1_cpu.
#   - bin/rsa_ifma_sign_equiv_test and its _384 twin hold the signer's
#     exponentiations to rsa_sign64.c's window, and rsa_sign64_sp1 on the
#     instructions to the same call on the window.
#     bin/rsa_ifma_sign_residue_test and its twin measure how far below
#     their caller the kernel calls write and search the stack and the
#     vector registers each leaves after the two wipes.
#     bin/rsa_sign_equiv_test runs its residue and differential stack runs
#     over signatures on the instructions, after its pass on the window.
#   - bin/x86_kernels_test counts the calls each ch_cfg.cpu value sends to
#     rsa_ifma_public, to the signer's kernels and wipes, and to the other
#     kernels.
#   - bin/avx512_wipe_test requires every vector register and k1 to k7 to
#     hold zero after avx512_wipe_registers.
#   - bin/gcm_avx512_equiv_test holds the 512-bit AES-GCM kernel, which
#     CH_CPU_AVX512 picks beside CH_CPU_VAES and CH_CPU_CONSTANT_TIME_AES,
#     to gcm.c's 128-bit loops, at the ends of guarded pages, and measures
#     its depth and searches the stack and the registers its entries leave
#     (docs/decisions.md 130). bin/quic_test_hw runs RFC 9001's and RFC
#     9369's Initial packets and SP 800-38D's cases on the kernel in its
#     last pass.
#   - bin/chacha20_equiv_test holds chacha20_avx512.c's kernel, which
#     CH_CPU_AVX512_IFMA picks, to chacha20.c's loop, and
#     bin/poly1305_equiv_test poly1305_ifma.c's kernel, which it picks
#     beside the multiply bit, to poly1305.c's, and searches the stack
#     below each call for the powers of r. bin/aead_avx512_equiv_test holds
#     aead_avx512.c's one pass on both kernels to the two-pass AEAD, and
#     searches the stack and the registers its entries leave
#     (docs/decisions.md 226).
#   - bin/rsa_test_host and bin/rsa_pkcs1_test_host, under 0x10d, the
#     second value of X86_UNIT_CPU, run the openssl-minted RSA-PSS and
#     PKCS#1 v1.5 vectors and every refusal on the kernel.
#   - the host Wycheproof binary, under 0x31f, the last value of
#     X86_WYCHEPROOF_CPU, runs the RSA-PSS and PKCS#1 v1.5 suites on the
#     kernel, the RSA signing suite on the signer's kernels, whose value
#     holds the multiply bit too, the AES-GCM suites on the 512-bit
#     kernel, which CH_CPU_AVX512 picks, and every other suite under the
#     other bits of that value.
#     It needs the vectors, so it fetches them as the wycheproof target
#     does.
#   - bin/webpki_loop_aes, with both ends stating 0x101, the bit beside
#     the probe's, and then 0x33f, every bit an x86-64 object defines,
#     boots a server whose ch_srv_check verifies an RSA-PSS signature on
#     the kernel, and then runs a handshake (test/webpki_loop_runtime.h).
#
# Each runs under CH_REQUIRE_AVX512_IFMA=1 and CH_REQUIRE_AVX512=1, so a
# binary that finds no AVX-512 IFMA, or not what CH_CPU_AVX512 names, fails
# instead of skipping. The vector and Wycheproof
# binaries also run under CH_REQUIRE_X86_KERNELS=1: their values name
# AVX2, and 0x11f names VAES, and a binary that finds either missing would
# otherwise skip the whole value before it asks for AVX-512 IFMA
# (test/test_cpu.h). SDE is an emulator: it shows what the instructions
# compute and nothing about how long they take on any CPU, so this target
# checks the kernel's results and none of its timing.
#
# An sde64 that exits 0 without starting the program would pass a check
# that read its exit status alone. So each run must also print the line
# its binary prints when every check passed, RSA_IFMA_SDE_PASS_ and the
# binary's name. RSA_IFMA_SDE_EXPECT defines the shell function
# sde_expect PASS COMMAND..., which runs COMMAND, prints its output, and
# fails when COMMAND fails or when no line of the output starts with PASS,
# a basic regular expression.
SDE64 ?= sde64
SDE_CPU ?= -icx
RSA_IFMA_SDE_RUNS := rsa_ifma_equiv_test x86_kernels_test avx512_wipe_test chacha20_equiv_test \
                     poly1305_equiv_test rsa_ifma_sign_equiv_test rsa_ifma_sign_equiv_test_384 \
                     rsa_ifma_sign_residue_test rsa_ifma_sign_residue_test_384 rsa_sign_equiv_test \
                     gcm_avx512_equiv_test quic_test_hw aead_avx512_equiv_test mlkem_avx2_equiv_test \
                     mlkem_avx2_equiv_test_1024 mldsa_avx2_equiv_test mldsa_vector_equiv_test \
                     chacha20_equiv_test_os poly1305_equiv_test_os aead_avx512_equiv_test_os
RSA_IFMA_SDE_VECTOR_HOST := rsa_test_host rsa_pkcs1_test_host
RSA_IFMA_SDE_VECTOR_CPU := 0x10d
RSA_IFMA_SDE_WYCHEPROOF_CPU := 0x31f
RSA_IFMA_SDE_LOOP_CPU := 0x101 0x33f
RSA_IFMA_SDE_PASS_rsa_ifma_equiv_test := rsa_ifma equivalence: [0-9]* comparisons agree
RSA_IFMA_SDE_PASS_x86_kernels_test := x86 kernels: under each of [0-9]* ch_cfg.cpu values
RSA_IFMA_SDE_PASS_avx512_wipe_test := avx512_wipe: zmm0 to zmm31 and k1 to k7 hold zero
RSA_IFMA_SDE_PASS_chacha20_equiv_test := chacha20 equivalence: [0-9]* cases agree between the portable loop and the AVX-512 kernel
RSA_IFMA_SDE_PASS_poly1305_equiv_test := poly1305 equivalence: [0-9]* cases agree between the portable loop and the AVX-512 IFMA kernel
RSA_IFMA_SDE_PASS_rsa_ifma_sign_equiv_test := rsa_ifma_sign (instructions): [0-9]* comparisons pass
RSA_IFMA_SDE_PASS_rsa_ifma_sign_equiv_test_384 := rsa_ifma_sign (instructions): [0-9]* comparisons pass
RSA_IFMA_SDE_PASS_rsa_ifma_sign_residue_test := rsa_ifma_sign residue: [0-9]* checks pass
RSA_IFMA_SDE_PASS_rsa_ifma_sign_residue_test_384 := rsa_ifma_sign residue: [0-9]* checks pass
RSA_IFMA_SDE_PASS_rsa_sign_equiv_test := rsa_sign_equiv_test: the private operation on AVX-512 IFMA ran
RSA_IFMA_SDE_PASS_gcm_avx512_equiv_test := gcm_avx512 equivalence: [0-9]* cases agree
RSA_IFMA_SDE_PASS_quic_test_hw := quic vectors: FIPS 197, SP 800-38D, RFC 9001 Appendix A
RSA_IFMA_SDE_PASS_aead_avx512_equiv_test := aead avx512 equivalence: [0-9]* checks of the model and [0-9]* of the instructions agree
RSA_IFMA_SDE_PASS_rsa_test_host := rsa_test: all checks passed
RSA_IFMA_SDE_PASS_rsa_pkcs1_test_host := rsa_pkcs1_test: all checks passed
RSA_IFMA_SDE_PASS_wycheproof_test_host := wycheproof: all suites passed
RSA_IFMA_SDE_PASS_webpki_loop_aes := webpki_loop: the server.s ch_srv_check passed
# The same tests at -Os, which measure how deep each kernel writes there
# (docs/decisions.md 377).
RSA_IFMA_SDE_PASS_chacha20_equiv_test_os := $(RSA_IFMA_SDE_PASS_chacha20_equiv_test)
RSA_IFMA_SDE_PASS_poly1305_equiv_test_os := $(RSA_IFMA_SDE_PASS_poly1305_equiv_test)
RSA_IFMA_SDE_PASS_aead_avx512_equiv_test_os := $(RSA_IFMA_SDE_PASS_aead_avx512_equiv_test)
# The two forms of the four-way Keccak: AVX2, and AVX-512VL under CH_CPU_AVX512
# (docs/decisions.md 311).
RSA_IFMA_SDE_PASS_mlkem_avx2_equiv_test := mlkem avx2 equivalence: [0-9]* comparisons under 2 forms
RSA_IFMA_SDE_PASS_mlkem_avx2_equiv_test_1024 := mlkem avx2 equivalence: [0-9]* comparisons under 2 forms
RSA_IFMA_SDE_PASS_mldsa_avx2_equiv_test := mldsa avx2 equivalence: [0-9]* comparisons of the four-way sampler, the keys, the signatures and the verdicts under 2 forms
# ML-DSA-87's transforms and products on sixteen lanes under CH_CPU_AVX512
# (docs/decisions.md 318).
RSA_IFMA_SDE_PASS_mldsa_vector_equiv_test := mldsa vector equivalence: [0-9]* transforms and products, the same coefficients on the sixteen lanes
RSA_IFMA_SDE_EXPECT = sde_expect() { \
	  pass=$$1; shift; rc=0; out=$$("$$@" 2>&1) || rc=$$?; printf '%s\n' "$$out"; \
	  [ "$$rc" -eq 0 ] || return "$$rc"; \
	  printf '%s\n' "$$out" | grep -q "^$$pass" && return 0; \
	  echo "rsa-ifma-sde-check: no line of the output starts '$$pass', so the program ran no check"; \
	  return 1; }
# The AVX-512 residue tests under the pinned clang (docs/decisions.md 228).
# Every other run of them in CI builds with gcc, and a Zig project runs the
# code clang 21 and 23 emit: clang 23 left the ChaCha20 key in a frame of
# chacha20_avx512_xor that gcc 15 did not, and only a lab run on a runner
# with AVX-512 IFMA found it. Each binary is built into bin/clang/ from its
# own rule's sources and flags, as san-check builds bin/san/. Where SDE64
# names an sde64 the binaries run under it, AVX-512 IFMA and what
# CH_CPU_AVX512 names required, and each must print its pass line, as
# rsa-ifma-sde-check requires; the nightly's rsa-ifma-sde job runs it so.
# Without SDE they run on this CPU, and a CPU without AVX-512 IFMA runs
# their models alone, as the x86-64-kernels job may draw.
AVX512_RESIDUE_CLANG_RUNS := aead_avx512_equiv_test gcm_avx512_equiv_test rsa_ifma_sign_residue_test \
                             mldsa_avx2_equiv_test
.PHONY: avx512-residue-clang-check
avx512-residue-clang-check:
	@[ -n "$(CLANG_RV)" ] || \
	  { echo "avx512-residue-clang-check: the pinned clang-$(LLVM_MAJOR) is missing"; exit 1; }
	@mkdir -p bin/clang
	$(CLANG_RV) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o bin/clang/aead_avx512_equiv_test test/aead_avx512_equiv_test.c $(AEAD_AVX512_EQUIV_TEST_SRCS)
	$(CLANG_RV) $(HOST_CFLAGS) $(HOST_SUITE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o bin/clang/gcm_avx512_equiv_test test/gcm_avx512_equiv_test.c $(GCM_AVX512_EQUIV_SRCS)
	$(CLANG_RV) $(HOST_CFLAGS) -DCH_CPU_RUNTIME $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest \
	  -o bin/clang/rsa_ifma_sign_residue_test test/rsa_ifma_sign_residue_test.c $(RSA_IFMA_SIGN_RESIDUE_SRCS)
	$(CLANG_RV) $(HOST_CFLAGS) -DCH_CPU_RUNTIME -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -Itest -o bin/clang/mldsa_avx2_equiv_test test/mldsa_avx2_equiv_test.c $(MLDSA_AVX2_EQUIV_TEST_SRCS)
	@set -e; $(RSA_IFMA_SDE_EXPECT); \
	if command -v "$(SDE64)" > /dev/null; then \
	  $(foreach b,$(AVX512_RESIDUE_CLANG_RUNS), \
	    echo "== $(b) under $(CLANG_RV) (sde64 $(SDE_CPU), AVX-512 IFMA required)"; \
	    sde_expect '$(RSA_IFMA_SDE_PASS_$(b))' \
	      env CH_REQUIRE_AVX512_IFMA=1 CH_REQUIRE_AVX512=1 "$(SDE64)" $(SDE_CPU) -- ./bin/clang/$(b);) \
	else \
	  $(foreach b,$(AVX512_RESIDUE_CLANG_RUNS), \
	    echo "== $(b) under $(CLANG_RV) (this CPU)"; ./bin/clang/$(b);) \
	fi
.PHONY: rsa-ifma-sde-check
rsa-ifma-sde-check: $(addprefix bin/,$(RSA_IFMA_SDE_RUNS) $(RSA_IFMA_SDE_VECTOR_HOST)) bin/webpki_loop_aes
	@[ -n "$(X86_KERNEL_BINS)" ] || \
	  { echo "rsa-ifma-sde-check: $(CC) does not build a host object for x86-64"; exit 1; }
	@command -v "$(SDE64)" > /dev/null || \
	  { echo "rsa-ifma-sde-check: $(SDE64) is missing; set SDE64 to the path of Intel SDE's sde64"; exit 1; }
	@set -e; $(RSA_IFMA_SDE_EXPECT); \
	$(foreach b,$(RSA_IFMA_SDE_RUNS), \
	  echo "== $(b) (sde64 $(SDE_CPU), AVX-512 IFMA required)"; \
	  sde_expect '$(RSA_IFMA_SDE_PASS_$(b))' \
	    env CH_REQUIRE_AVX512_IFMA=1 CH_REQUIRE_AVX512=1 "$(SDE64)" $(SDE_CPU) -- ./bin/$(b);)
	@set -e; $(RSA_IFMA_SDE_EXPECT); \
	$(foreach b,$(RSA_IFMA_SDE_VECTOR_HOST), \
	  echo "== $(b) $(RSA_IFMA_SDE_VECTOR_CPU) (sde64 $(SDE_CPU), AVX-512 IFMA required)"; \
	  sde_expect '$(RSA_IFMA_SDE_PASS_$(b))' env CH_REQUIRE_AVX512_IFMA=1 CH_REQUIRE_AVX512=1 \
	    CH_REQUIRE_X86_KERNELS=1 "$(SDE64)" $(SDE_CPU) -- ./bin/$(b) $(RSA_IFMA_SDE_VECTOR_CPU);)
	@$(call wycheproof_fetch,rsa-ifma-sde-check); \
	$(RSA_IFMA_SDE_EXPECT); \
	python3 test/gen_wycheproof.py $(WYCHEPROOF_DIR) bin/wycheproof_vectors.h && \
	$(WYCHEPROOF_HOST) -o bin/wycheproof_test_host && \
	echo "== wycheproof_test_host $(RSA_IFMA_SDE_WYCHEPROOF_CPU) (sde64 $(SDE_CPU), AVX-512 IFMA required)" && \
	sde_expect '$(RSA_IFMA_SDE_PASS_wycheproof_test_host)' env CH_REQUIRE_AVX512_IFMA=1 CH_REQUIRE_AVX512=1 \
	  CH_REQUIRE_X86_KERNELS=1 "$(SDE64)" $(SDE_CPU) -- ./bin/wycheproof_test_host $(RSA_IFMA_SDE_WYCHEPROOF_CPU)
	@set -e; $(RSA_IFMA_SDE_EXPECT); \
	$(foreach bits,$(RSA_IFMA_SDE_LOOP_CPU), \
	  echo "== webpki_loop_aes cpu $(bits) $(bits) (sde64 $(SDE_CPU))"; \
	  sde_expect '$(RSA_IFMA_SDE_PASS_webpki_loop_aes)' \
	    env CH_REQUIRE_AVX512_IFMA=1 CH_REQUIRE_AVX512=1 "$(SDE64)" $(SDE_CPU) -- \
	    ./bin/webpki_loop_aes cpu $(bits) $(bits);)
.PHONY: x86-64-kernels-check x86-64-kernels-cpu
x86-64-kernels-check: x86-64-kernels-cpu $(addprefix bin/,$(X86_KERNEL_RUNS)) \
                      $(addprefix bin/,$(X86_VECTOR_HOST) $(HASH_VECTOR_HOST)) bin/sha2_equiv_test
	@[ -n "$(X86_KERNEL_BINS)" ] || \
	  { echo "x86-64-kernels-check: $(CC) does not build a host object for x86-64"; exit 1; }
	@set -e; for b in $(X86_KERNEL_RUNS); do \
	  echo "== $$b (the x86-64 kernels required)"; CH_REQUIRE_X86_KERNELS=1 ./bin/$$b; done
	@set -e; for b in $(X86_VECTOR_HOST); do for bits in $(X86_UNIT_CPU); do \
	  echo "== $$b $$bits (the x86-64 kernels required)"; CH_REQUIRE_X86_KERNELS=1 ./bin/$$b $$bits; done; done
	@echo "== sha2_equiv_test (the SHA extensions and the x86-64 kernels required)"; \
	  CH_REQUIRE_HASH_INSTRUCTIONS=1 CH_REQUIRE_X86_KERNELS=1 ./bin/sha2_equiv_test
	@set -e; for b in $(HASH_VECTOR_HOST); do for bits in $(HASH512_UNIT_CPU); do \
	  echo "== $$b $$bits (the x86-64 kernels required)"; CH_REQUIRE_X86_KERNELS=1 ./bin/$$b $$bits; done; done
	@set -e; for bits in $(HASH_UNIT_CPU); do \
	  echo "== unit_host $$bits (the SHA extensions required)"; CH_REQUIRE_HASH_INSTRUCTIONS=1 ./bin/unit_host $$bits; done
	CH_REQUIRE_X86_KERNELS=1 CH_REQUIRE_HASH_INSTRUCTIONS=1 $(MAKE) --no-print-directory wycheproof

# Keccak on arm64's SHA-3 instructions, which sha3_hw.c holds under clang
# alone (docs/decisions.md 99). A job whose compiler is gcc builds the file
# with no body, so suite-check there runs none of it. This target builds
# the two equivalence tests with KECCAK_CC, the pinned clang unless the
# caller names another, and runs them under CH_REQUIRE_HASH_INSTRUCTIONS=1,
# so a CPU without FEAT_SHA3 fails it, and so does a compiler under which
# the object holds no such path. It removes the two binaries before and
# after: make would take one that another compiler built for the one the
# next goal wants.
KECCAK_CC ?= $(CLANG_RV)
KECCAK_INSTRUCTION_RUNS := sha3_hw_equiv_test mlkem_hw_equiv_test
.PHONY: keccak-instructions-check
keccak-instructions-check:
	@rm -f $(addprefix bin/,$(KECCAK_INSTRUCTION_RUNS))
	@$(MAKE) --no-print-directory CC=$(KECCAK_CC) $(addprefix bin/,$(KECCAK_INSTRUCTION_RUNS))
	@set -e; for b in $(KECCAK_INSTRUCTION_RUNS); do \
	  echo "== $$b ($(KECCAK_CC), FEAT_SHA3 required)"; CH_REQUIRE_HASH_INSTRUCTIONS=1 ./bin/$$b; done
	@rm -f $(addprefix bin/,$(KECCAK_INSTRUCTION_RUNS))

# Whether this machine's CPU has what the x86-64 kernels and sha256_hw.c
# run: AES-NI, PCLMULQDQ, AVX2, VAES and VPCLMULQDQ, and the SHA
# extensions with SSSE3 and SSE4.1, read from /proc/cpuinfo. It names the
# CPU, and fails where one is missing.
x86-64-kernels-cpu:
	@[ -r /proc/cpuinfo ] || { echo "x86-64-kernels-cpu: no /proc/cpuinfo; this target runs on Linux x86-64"; exit 1; }
	@cpu=$$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1); \
	for f in aes pclmulqdq avx2 vaes vpclmulqdq sha_ni ssse3 sse4_1; do grep -qw "$$f" /proc/cpuinfo || \
	  { echo "x86-64-kernels-cpu: $$cpu lacks $$f"; exit 1; }; done; \
	echo "x86-64-kernels-cpu: $$cpu has AES-NI, PCLMULQDQ, AVX2, VAES, VPCLMULQDQ, the SHA extensions, SSSE3 and SSE4.1"

# test/aes-runtime-qemu.sh: bin/aes_runtime_test and the two suite loop
# binaries, host objects, built for x86-64 and run under qemu-x86_64 on a
# CPU model with AES-NI and PCLMULQDQ turned off. Their rows without the
# CH_CPU_CONSTANT_TIME_AES bit must pass there, and the rows with it and
# bin/quic_test_hw's vectors must die of SIGILL. It does the same for
# CH_CPU_CONSTANT_TIME_SHA256 on a model without the SHA extensions, and
# runs bin/sha2_equiv_test on the model that has them. Linux only, with
# qemu-user; X86_CC names a cross compiler on a host of another
# architecture (docs/decisions.md 81, 89 and 93).
# test/docker-aes-runtime-qemu.sh runs it in a container on any host with
# docker, and CI's mips job runs it that way.
.PHONY: aes-runtime-qemu
aes-runtime-qemu:
	./test/aes-runtime-qemu.sh

# test/aes-runtime-disasm.sh: three host objects, built with this host's
# compiler and disassembled, hold the AES and carry-less multiply
# instructions in aes_hw.c's, ghash_hw.c's, gcm_hw.c's and gcm_vaes.c's
# functions and nowhere else, and the SHA-256 instructions in
# sha256_hw.c's. CI's arm64 job runs it, because no QEMU arm64 model can
# turn the AES or the SHA-256 extension off (docs/decisions.md 81 and
# 93). The recipe starts with + so the builds the script runs take this
# make's job slots.
.PHONY: aes-runtime-disasm
aes-runtime-disasm:
	+./test/aes-runtime-disasm.sh

# The Cortex-M3 lane: the cross-check suite roster, built with the Arm
# GNU toolchain (newlib + rdimon semihosting) and run one binary at a
# time on QEMU's MPS2-AN385 — the same core lint-wide-multiply checks by
# disassembly, executing instead of being read. drbg_test is one of two
# roster differences from the mips lane: it drives a diffspec child
# over pipe/dup2, which bare metal has no words for, and
# handshake_sequence_test forks the same child; every Linux lane runs
# both. Each line takes its sources from the variable the binary's own
# rule in the Makefile reads, as san-check does.
.PHONY: m3-check
m3-check:
	@[ -n "$(M3_CC)" ] || { \
	  [ -n "$$CI" ] && { echo "m3-check: arm-none-eabi-gcc missing on CI; the check must not skip"; exit 1; }; \
	  echo "SKIP m3-check: no arm-none-eabi-gcc (see ARM_GNU_VERSION in tools/toolchain.env)"; exit 0; }
	@[ -n "$(M3_QEMU)" ] || { \
	  [ -n "$$CI" ] && { echo "m3-check: qemu-system-arm missing on CI; the check must not skip"; exit 1; }; \
	  echo "SKIP m3-check: no qemu-system-arm"; exit 0; }
	@mkdir -p bin/m3
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/unit test/unit_test.c $(CLIENT_SRCS)
	$(M3_CC) $(M3_FLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/rsa_test test/rsa_test.c $(RSA_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/sha3_test test/sha3_test.c $(SHA3_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/sha3_equiv_test $(SHA3_EQUIV_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/chacha20_wipe_test $(CHACHA20_WIPE_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/poly1305_wipe_test $(POLY1305_WIPE_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/x25519_wipe_test $(X25519_WIPE_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/p256_ecdh_wipe_test $(P256_ECDH_WIPE_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/sha256_wipe_test $(SHA256_WIPE_SRCS)
	$(M3_CC) $(M3_FLAGS) $(RESIDUE_DIFF_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/m3/residue_diff_test \
	  $(RESIDUE_DIFF_SRCS) $(RESIDUE_DIFF_LIB)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/sha512_test test/sha512_test.c $(SHA512_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/p384_test test/p384_test.c $(P384_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/p256_ecdh_test test/p256_ecdh_test.c $(P256_ECDH_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/rsa_pkcs1_test test/rsa_pkcs1_test.c $(RSA_PKCS1_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/webpki_time_test test/webpki_time_test.c $(WEBPKI_TIME_SRC)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/webpki_name_test test/webpki_name_test.c $(WEBPKI_NAME_SRC)
	$(M3_CC) $(M3_FLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/webpki_spki_test test/webpki_spki_test.c $(WEBPKI_SPKI_SRC)
	$(M3_CC) $(M3_FLAGS) $(RSA_WIDE_DEF) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/webpki_sigalg_test test/webpki_sigalg_test.c $(WEBPKI_SIGALG_SRC)
	$(M3_CC) $(M3_FLAGS) $(RSA_WIDE_DEF) -DCH_TRUST_WEBPKI -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/webpki_cert_test test/webpki_cert_test.c $(WEBPKI_CERT_SRC)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/m3/p256_sign_test test/p256_sign_test.c $(P256_SIGN_SRC)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/mlkem_test test/mlkem_test.c $(MLKEM_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/mldsa_test test/mldsa_test.c $(MLDSA_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -DCH_MLDSA_SIGN_TEST -Isrc -Iinclude/chapulin -Iinclude -I. -Itest -o bin/m3/mldsa_signer_test test/mldsa_signer_test.c \
	  $(MLDSA_SIGNER_TEST_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/handshake_strict_test test/handshake_strict_test.c $(HANDSHAKE_STRICT_SRCS)
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/x509strict_test $(X509STRICT_RSA_SRCS)
	$(M3_CC) $(M3_FLAGS) -DCH_PIN_ECDSA -Isrc -Iinclude/chapulin -Iinclude -I. -o bin/m3/x509strict_ecdsa $(X509STRICT_ECDSA_SRCS)
	# No QUIC transport is defined here, so test/wycheproof_test.c runs no
	# AES-GCM suite and the line leaves aes.c and gcm.c out. The 4 MB image
	# cannot hold every suite at once, so the ML-DSA-87 suites run in a
	# binary of their own (docs/decisions.md 154).
	@$(call wycheproof_fetch,m3 wycheproof); \
	python3 test/gen_wycheproof.py $(WYCHEPROOF_DIR) bin/wycheproof_vectors.h && \
	$(M3_CC) $(M3_FLAGS) $(RSA_WIDE_DEF) -DCH_HASH_SHA384 -DWYCHEPROOF_NO_MLDSA -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin \
	  -o bin/m3/wycheproof_test test/wycheproof_test.c $(filter-out src/aes.c src/gcm.c,$(WYCHEPROOF_SRCS)) && \
	$(M3_CC) $(M3_FLAGS) -Isrc -Iinclude/chapulin -Iinclude -I. -Ibin -Itest -o bin/m3/wycheproof_mldsa_test test/wycheproof_mldsa_test.c \
	  $(MLDSA_TEST_SRCS)
	@set -e; for b in unit rsa_test sha3_test sha3_equiv_test chacha20_wipe_test poly1305_wipe_test x25519_wipe_test p256_ecdh_wipe_test sha256_wipe_test residue_diff_test sha512_test p384_test p256_ecdh_test p256_sign_test rsa_pkcs1_test webpki_time_test webpki_name_test webpki_spki_test webpki_sigalg_test webpki_cert_test mlkem_test mldsa_test mldsa_signer_test handshake_strict_test x509strict_test x509strict_ecdsa; do \
	  echo "== $$b (m3/qemu)"; $(M3_RUN) bin/m3/$$b; done; \
	if [ -x bin/m3/wycheproof_test ]; then echo "== wycheproof_test (m3/qemu)"; $(M3_RUN) bin/m3/wycheproof_test; fi; \
	if [ -x bin/m3/wycheproof_mldsa_test ]; then echo "== wycheproof_mldsa_test (m3/qemu)"; \
	  $(M3_RUN) bin/m3/wycheproof_mldsa_test; fi



# The FreeRTOS lane, two rungs. The pinned kernel boots with two
# statically allocated tasks that must interleave before PASS — the
# scheduler, SysTick and PendSV proven. Then a task completes a
# TLS 1.3 handshake through FreeRTOS+TCP to a live openssl s_server,
# application data verified (test/qemu-freertos-tls.sh owns the server).
# Kernel and Plus-TCP arrive by commit hash — tools/toolchain.env says
# why never by ref — into gitignored checkouts, reused when at the pin.
.PHONY: freertos-check
freertos-check:
	@[ -n "$(M3_CC)" ] || { \
	  [ -n "$$CI" ] && { echo "freertos-check: arm-none-eabi-gcc missing on CI; the check must not skip"; exit 1; }; \
	  echo "SKIP freertos-check: no arm-none-eabi-gcc (see ARM_GNU_VERSION in tools/toolchain.env)"; exit 0; }
	@[ -n "$(M3_QEMU)" ] || { \
	  [ -n "$$CI" ] && { echo "freertos-check: qemu-system-arm missing on CI; the check must not skip"; exit 1; }; \
	  echo "SKIP freertos-check: no qemu-system-arm"; exit 0; }
	@if [ "$$(git -C $(FREERTOS_KERNEL_DIR) rev-parse HEAD 2>/dev/null)" != "$(FREERTOS_KERNEL_COMMIT)" ]; then \
	  rm -rf $(FREERTOS_KERNEL_DIR); mkdir -p $(FREERTOS_KERNEL_DIR); \
	  git -C $(FREERTOS_KERNEL_DIR) init -q; \
	  git -C $(FREERTOS_KERNEL_DIR) fetch -q --depth 1 \
	    https://github.com/FreeRTOS/FreeRTOS-Kernel.git $(FREERTOS_KERNEL_COMMIT); \
	  git -C $(FREERTOS_KERNEL_DIR) -c advice.detachedHead=false checkout -q $(FREERTOS_KERNEL_COMMIT); \
	fi
	@[ "$$(git -C $(FREERTOS_KERNEL_DIR) rev-parse HEAD)" = "$(FREERTOS_KERNEL_COMMIT)" ] \
	  || { echo "freertos-check: kernel checkout is not the pinned commit"; exit 1; }
	@mkdir -p bin/freertos
	$(M3_CC) -mcpu=cortex-m3 -mthumb -Os -std=c11 -ffreestanding -nostdlib \
	  -Wall -Wextra -Wpedantic -Werror -Wl,--no-warn-rwx-segments -Wl,--entry=reset_handler \
	  -Itest/freertos -I$(FREERTOS_KERNEL_DIR)/include -I$(FREERTOS_KERNEL_DIR)/portable/GCC/ARM_CM3 \
	  -T test/qemu/m3.ld -o bin/freertos/boot_test test/freertos/boot_test.c \
	  $(FREERTOS_KERNEL_DIR)/tasks.c $(FREERTOS_KERNEL_DIR)/list.c \
	  $(FREERTOS_KERNEL_DIR)/portable/GCC/ARM_CM3/port.c $(FREERTOS_KERNEL_DIR)/portable/MemMang/heap_4.c
	@echo "== freertos boot_test (m3/qemu)"; \
	 $(M3_RUN) bin/freertos/boot_test
	@if [ "$$(git -C $(FREERTOS_TCP_DIR) rev-parse HEAD 2>/dev/null)" != "$(FREERTOS_PLUS_TCP_COMMIT)" ]; then \
	  rm -rf $(FREERTOS_TCP_DIR); mkdir -p $(FREERTOS_TCP_DIR); \
	  git -C $(FREERTOS_TCP_DIR) init -q; \
	  git -C $(FREERTOS_TCP_DIR) fetch -q --depth 1 \
	    https://github.com/FreeRTOS/FreeRTOS-Plus-TCP.git $(FREERTOS_PLUS_TCP_COMMIT); \
	  git -C $(FREERTOS_TCP_DIR) -c advice.detachedHead=false checkout -q $(FREERTOS_PLUS_TCP_COMMIT); \
	fi
	@[ "$$(git -C $(FREERTOS_TCP_DIR) rev-parse HEAD)" = "$(FREERTOS_PLUS_TCP_COMMIT)" ] \
	  || { echo "freertos-check: Plus-TCP checkout is not the pinned commit"; exit 1; }
	# Both test programs go through clang-tidy with the lane's flags and
	# headers ($(M3_CC) supplies the newlib include path). Beyond
	# lint-tidy's three freestanding drops (reserved identifiers,
	# internal linkage, assembler -- the reasons live in the root
	# Makefile), two more are off here: performance-no-int-to-ptr,
	# because the NVIC and the ethernet MMIO live at integer addresses,
	# and misc-header-include-cycle, because the cycles are in the
	# vendor's own headers.
	@if [ -n "$(CLANG_TIDY)" ]; then \
	  $(CLANG_TIDY) --quiet --header-filter='test/freertos/.*' \
	    --checks='-bugprone-reserved-identifier,-cert-dcl37-c,-cert-dcl51-cpp,-misc-use-internal-linkage,-portability-no-assembler,-performance-no-int-to-ptr,-misc-header-include-cycle' \
	    test/freertos/boot_test.c test/freertos/tls_test.c -- \
	    -std=c11 --target=armv7m-none-eabi -ffreestanding -DCH_RAND_EXTERN \
	    -isystem "$$($(M3_CC) -print-sysroot)/include" \
	    -Isrc -Iinclude/chapulin -Iinclude -I. -Itest/freertos \
	    -I$(FREERTOS_KERNEL_DIR)/include -I$(FREERTOS_KERNEL_DIR)/portable/GCC/ARM_CM3 \
	    -I$(FREERTOS_TCP_DIR)/source/include -I$(FREERTOS_TCP_DIR)/source/portable/Compiler/GCC \
	    -I$(FREERTOS_TCP_DIR)/source/portable/NetworkInterface/MPS2_AN385/ether_lan9118; \
	elif [ -n "$$CI" ]; then \
	  echo "freertos-check: clang-tidy missing on CI; the lint must not skip"; exit 1; \
	else echo "SKIP freertos tidy: no clang-tidy (see LLVM_MAJOR in tools/toolchain.env)"; fi
	$(M3_CC) -mcpu=cortex-m3 -mthumb -Os -std=c11 -ffreestanding -nostdlib \
	  -Wall -Wextra -Wl,--no-warn-rwx-segments -Wl,--entry=reset_handler \
	  -DCH_RAND_EXTERN \
	  -Itest/freertos -I$(FREERTOS_KERNEL_DIR)/include -I$(FREERTOS_KERNEL_DIR)/portable/GCC/ARM_CM3 \
	  -I$(FREERTOS_TCP_DIR)/source/include -I$(FREERTOS_TCP_DIR)/source/portable/Compiler/GCC \
	  -I$(FREERTOS_TCP_DIR)/source/portable/NetworkInterface/MPS2_AN385/ether_lan9118 -Isrc -Iinclude/chapulin -Iinclude -I. \
	  -T test/qemu/m3.ld -o bin/freertos/tls_test test/freertos/tls_test.c \
	  $(FREERTOS_KERNEL_DIR)/tasks.c $(FREERTOS_KERNEL_DIR)/list.c $(FREERTOS_KERNEL_DIR)/queue.c \
	  $(FREERTOS_KERNEL_DIR)/event_groups.c $(FREERTOS_KERNEL_DIR)/portable/GCC/ARM_CM3/port.c \
	  $(FREERTOS_KERNEL_DIR)/portable/MemMang/heap_4.c \
	  $(addprefix $(FREERTOS_TCP_DIR)/source/,FreeRTOS_IP.c FreeRTOS_IP_Timers.c FreeRTOS_IP_Utils.c \
	    FreeRTOS_ARP.c FreeRTOS_ICMP.c FreeRTOS_Sockets.c FreeRTOS_Stream_Buffer.c FreeRTOS_TCP_IP.c \
	    FreeRTOS_TCP_Reception.c FreeRTOS_TCP_State_Handling.c FreeRTOS_TCP_Transmission.c \
	    FreeRTOS_TCP_Utils.c FreeRTOS_TCP_WIN.c FreeRTOS_UDP_IP.c FreeRTOS_IPv4.c FreeRTOS_IPv4_Utils.c \
	    FreeRTOS_IPv4_Sockets.c FreeRTOS_TCP_IP_IPv4.c FreeRTOS_TCP_Transmission_IPv4.c \
	    FreeRTOS_TCP_State_Handling_IPv4.c FreeRTOS_TCP_Utils_IPv4.c FreeRTOS_UDP_IPv4.c \
	    FreeRTOS_Routing.c portable/BufferManagement/BufferAllocation_2.c \
	    portable/NetworkInterface/MPS2_AN385/NetworkInterface.c \
	    portable/NetworkInterface/MPS2_AN385/ether_lan9118/smsc9220_eth_drv.c) \
	  $(FREERTOS_SRCS)
	QEMU="$(M3_QEMU)" ./test/qemu-freertos-tls.sh bin/freertos/tls_test

