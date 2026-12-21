#!/usr/bin/env python3
"""Check that a full harness or an audit covers every shipped source's text.

.clang-tidy disables bugprone-signed-bitwise, and that disable rests on the
claim INV-47 in docs/invariants.md states. Every shipped source is compiled by
a CBMC harness launched with the `full` check set, which proves the calls it
drives free of signed overflow and bad shifts at its bound, or it is a copy of
such a source or of an audited one, or someone read it and recorded what holds
its signed arithmetic. Nothing enforced the claim, so it could rot four ways --
a new source arrives with no harness, the Makefile adds a source to an object
on a line this script does not read, a launch line drops from the `full` check
set to a narrower one, or one of the hand-audited files gains a signed operand.

This fails when a shipped source is neither compiled by a harness running the
`full` set, nor listed in AUDITED below, nor a copy COPIES names of a source
that passes, nor still a stub carrying the CH_QUIC_STUB or CH_SRV_STUB marker.
Growing AUDITED is deliberate: it means someone read the file and wrote down
what they found. The stub exemption is not another way to grow: it holds only
while a file has no implementation at all, and it ends on the commit that
deletes that file's last marker. A COPIES entry holds only while its file is
nothing but the text of the source it copies.

The shipped sources are the ones make packages, which the Makefile's
print-lib-srcs prints for each build in tools/shipped_sources.py's BUILDS,
and the sources their text includes. tools/impact_map.py reads the same set.
A .c file in src/ outside that set fails as well, because a list of builds can
leave out the one that packages a new source.

Run through `make lint-proof-cover`.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

from shipped_sources import INCLUDED_SOURCE, shipped_sources

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"

# Sources with no `full` harness, read by hand instead. Each entry carries what
# the reader established. Re-audit an entry when its file changes shape, and
# delete it once the file gains a harness.
AUDITED = {
    "build.c": (
        "the build record, one const ch_build_info and no function. Every "
        "initializer is a constant expression build.h writes: an integer "
        "constant, a sizeof cast to uint32_t, or CH_BUILD_AXES, an or of "
        "unsigned constants. No operand in the file is signed and nothing "
        "runs at run time, so there is no path for a harness to drive and "
        "no arithmetic for bugprone-signed-bitwise to judge. lib-check links "
        "test/build_test.c against every object it checks and reads each "
        "field back. Delete this entry if the file ever gains a function."
    ),
    "session_report.c": (
        "the fourteen read calls of session_report.h (docs/decisions.md "
        "185). ch_peer_certificate, the header's one call that does more, "
        "is peer_chain.c's, which a harness compiles. "
        "Each converts the caller's ch_tls storage with tls_priv_const and "
        "returns one field of it, and ch_suite returns the constant "
        "CH_TLS_CHACHA20_POLY1305_SHA256 outside SUITE=aesgcm. No call "
        "branches, indexes or computes, so there is no arithmetic for "
        "bugprone-signed-bitwise to judge and no bound for a harness to "
        "prove. The loop tests read each call against the field after a "
        "handshake. Delete this entry if a call ever does more than read."
    ),
    "tls.c": (
        "the public calls tls.h declares beside the send path: ch_connect and "
        "the client configuration rules, ch_read, ch_close, ch_export and the "
        "two alert calls. Two bitwise operators in the file, the `& 1` at "
        ":133 and :135 that reads the low bit of a pinned RSA modulus's last "
        "byte: the uint8_t widens to int and holds 0 to 255, so the operand "
        "is never negative and bugprone-signed-bitwise has nothing to say "
        "about it. No shift. No harness runs this file. "
        "proof/writable_len_harness.c included it until ch_write and "
        "ch_writable_len moved to tls_write.c, and drove those two calls "
        "alone; it includes tls_write.c now. bin/unit and the loop tests "
        "test every call left here. Delete this entry when tls.c gets a "
        "harness of its own."
    ),
    "chacha20_vector.c": (
        "a host object's ChaCha20, written in NEON or SSE2 intrinsics, which "
        "CBMC cannot read, so no harness compiles the file. Every bitwise "
        "operator takes unsigned operands: the lane operations run on "
        "uint32x4_t or __m128i values through the intrinsics, load32, the "
        "block in general registers and lanes_of shift, add and XOR "
        "uint32_t and uint64_t values, and the last group's XOR takes two uint8_t bytes, "
        "which widen to int and hold 0 to 255. The SSE2 arm's two (int) "
        "casts hand a uint32_t word to _mm_set1_epi32, a conversion gcc and "
        "clang define as keeping its 32 bits, and no arithmetic runs on the "
        "int. bin/chacha20_equiv_test holds the file to chacha20.c's proven "
        "loop, and bin/unit_host and the host Wycheproof test run the "
        "published vectors on it. Delete this entry if a harness can ever "
        "compile the file."
    ),
    "chacha20_sve2.c": (
        "chacha20_vector.c compiled once more for an arm64 host object, with "
        "each quarter round's XOR-and-rotate step on SVE2's XAR through "
        "<arm_sve.h> and <arm_neon_sve_bridge.h>, which CBMC cannot read, so no "
        "harness compiles the file. Its own text is one macro and the "
        "include: the macro's 32 - (r) is a constant of 16, 20, 24 or 25, and "
        "every other operator is chacha20_vector.c's, which that file's entry "
        "covers. bin/chacha20_equiv_test holds the copy to chacha20.c's "
        "proven loop on a CPU with SVE2, CI's Neoverse N2, and under QEMU at "
        "each SVE vector length, and bin/unit_host and the host Wycheproof "
        "test run the published vectors on it there, under a ch_cfg.cpu value "
        "with CH_CPU_SVE2. Delete this entry if a harness can ever compile "
        "the file."
    ),
    "chacha20_avx2.c": (
        "a host object's AVX2 ChaCha20 kernel on x86-64, written in AVX2 intrinsics, "
        "which CBMC cannot read, so no harness compiles the file. Every "
        "bitwise operator takes unsigned operands: the lane operations run on "
        "__m256i values through the intrinsics, load32 shifts uint32_t "
        "values, and the last row's XOR takes two uint8_t bytes, which widen "
        "to int and hold 0 to 255. The (int) casts hand a uint32_t word to "
        "_mm256_set1_epi32, a conversion gcc and clang define as keeping its "
        "32 bits, and no arithmetic runs on the int. bin/chacha20_equiv_test "
        "holds the kernel to chacha20.c's proven loop on a CPU with AVX2, and "
        "bin/unit_host and the host Wycheproof test run the published vectors "
        "on it there, under a ch_cfg.cpu value with CH_CPU_AVX2. Delete this "
        "entry if a harness can ever compile the file."
    ),
    "avx512_wipe.c": (
        "the wipe of the AVX-512 registers in an x86-64 host object: one "
        "function, avx512_wipe_registers, whose body is one block of inline "
        "assembly: 32 VPXORD, one for each of xmm0 to xmm31, whose EVEX form "
        "clears the whole 512-bit register, and 7 KXORW, one for each of k1 "
        "to k7. CBMC reads no instruction in an assembly string, so no "
        "harness compiles the file, and there would be nothing else to drive: "
        "the C holds no operator, no variable, no argument and no memory "
        "access, and the block reads and writes no memory and branches "
        "nowhere. Its clobber list names those 39 registers, so the compiler "
        "keeps no live value in one across the call. It compiles to nothing "
        "outside an x86-64 host object. On a CPU with AVX-512F, "
        "bin/avx512_wipe_test sets every bit of each of those registers, "
        "calls the function, and requires each of them to read back as zero; "
        "the nightly's rsa-ifma-sde job runs it under Intel SDE. Delete this "
        "entry if the file ever holds C that a harness could drive."
    ),
    "poly1305_vector.c": (
        "the vector Poly1305 of a host object's native copy, written in NEON or SSE2 intrinsics, "
        "which CBMC cannot read, so no harness compiles the file. Every "
        "bitwise operator takes unsigned operands: the lane operations run on "
        "uint32x2_t, uint64x2_t or __m128i values through the intrinsics, "
        "WORD_MASK is 0x3ffffffU and HIGH_BIT a uint32_t, and carry_scalar "
        "and multiply_scalar, which poly1305_scalar.h holds, and "
        "multiplier_set shift, mask and multiply uint32_t and uint64_t "
        "values, where the constant 5 converts to unsigned, and "
        "load_blocks_split shifts and masks uint64_t values. The "
        "SSE2 arm's (int) casts hand _mm_set_epi32 a word, 5 times a word, "
        "WORD_MASK or HIGH_BIT, each below 2^31, and no arithmetic runs on "
        "the int. bin/poly1305_equiv_test holds the file to poly1305.c's "
        "proven loop, bin/diff_poly1305_vector holds its entry to the Lean "
        "model whose bounds spec/lean/Spec/Poly1305Vector.lean proves, and "
        "bin/unit_host and the host Wycheproof test run the "
        "published vectors on it, under a ch_cfg.cpu value with the multiply "
        "bit. Delete this entry if a harness can ever compile the file."
    ),
    "poly1305_avx2.c": (
        "the AVX2 Poly1305 of an x86-64 host object's native copy, written in "
        "AVX2 intrinsics, which CBMC cannot read, so no harness compiles the "
        "file. Every bitwise operator takes unsigned operands: the lane "
        "operations run on __m256i values through the intrinsics, WORD_MASK "
        "is 0x3ffffffU and HIGH_BIT a uint32_t, and poly1305_scalar.h's "
        "carry_scalar and multiply_scalar and the file's word_lanes shift, "
        "mask and multiply uint32_t and uint64_t values, where the constants "
        "1 and 5 convert to unsigned. The (int) casts hand _mm256_set_epi32 "
        "a word or 5 times a word, each below 2^31, and _mm256_set1_epi64x "
        "takes WORD_MASK and HIGH_BIT, which a long long holds; no arithmetic "
        "runs on the int. The rest is size_t: the byte count n, a positive "
        "multiple of 128 by the CH_ASSERT at the entry, which the group loop "
        "lowers by 128 while it is above 128, and word indices below 5. "
        "bin/poly1305_equiv_test holds the file to poly1305.c's proven loop "
        "on a CPU with AVX2, and the host Wycheproof test runs the published "
        "vectors whose messages hold 512 bytes of whole blocks on it there, "
        "under a ch_cfg.cpu value with the multiply bit and CH_CPU_AVX2. "
        "Delete this entry if a harness can ever compile the file."
    ),
    "aead_avx2.c": (
        "the one-pass ChaCha20-Poly1305 seal and open of an x86-64 host object, "
        "over chacha20_avx2_lanes.h's intrinsics, the text the chacha20_avx2.c "
        "entry reads, which CBMC cannot read, so no harness compiles the file. "
        "Its Poly1305 step is poly1305_wide.h's, which the poly1305_wide "
        "harnesses prove in portable C. Its own code adds "
        "no bitwise operator: it computes byte offsets and pass counts as "
        "size_t from n, at least AEAD_AVX2_MIN by the CH_ASSERT at each entry, "
        "and pass_counter converts 1 + 8 times a pass index to uint32_t, "
        "which wraps modulo 2^32 as chacha20.c's counter does. "
        "bin/aead_avx2_equiv_test holds both entries to the two-pass AEAD on "
        "every length to 3,072 bytes and at 16 KiB, on a CPU with AVX2. "
        "Delete this entry if a harness can ever compile the file."
    ),
    "mlkem_vector.c": (
        "a host object's ML-KEM NTT, inverse NTT, and the row sums of its "
        "base multiplication with their reduction, on eight 16-bit lanes, "
        "written in NEON or SSE2 intrinsics through mlkem_lanes.h and "
        "mlkem_lanes_sums.h, which CBMC cannot read, so no harness compiles the "
        "file. Every session of a host object runs it, and no ch_cfg.cpu bit "
        "picks it. Neither file holds a bitwise operator. The signed "
        "arithmetic is in the lanes, on NEON vectors of 16-bit and 32-bit "
        "lanes or on __m128i values: each add, subtract and low multiply wraps "
        "modulo 2^16 as the instruction defines it, which C's rule for signed "
        "overflow does not govern, and that wrap is what mlkem_poly.c's "
        "(int16_t) casts compute. NEON's SQDMULH saturates only when both its "
        "operands are -32768. Each call passes it a constant or a twiddle "
        "factor, none of them -32768, beside one lane of data, and a product "
        "of two coefficients goes to mlkem_lanes_sums.h, which forms it in 32 "
        "bits with SMULL and SMLAL or PMADDWD and PADDD, each of which "
        "wraps modulo 2^32 and none of which saturates. The sums of a row stay "
        "below 2^31 for the operands mlkem.c passes, which "
        "mlk_poly_basemul_sums's harness states (docs/decisions.md 344). The lane constants, 20159, 1024, 512, MLK_INVNTT_FACTOR, MLK_INVNTT_FACTOR_TWISTED and MLKEM_Q, "
        "lie inside int16's range, the SSE2 row sums' mask 0xffff inside "
        "int32's, the byte constants of lanes_noise, 0x55 "
        "and 0x03, inside int8's, and the shift counts, 1, 2, 4, 6, 8, 10, 11 "
        "and 16, and the shuffle immediates are int constants below 256. "
        "lanes_noise's byte subtractions take counts from 0 to 2 and give -2 "
        "to 2. The C arithmetic is "
        "the negations that write those constants and the zeta tables, "
        "MLK_LANES_TWISTED's double on SSE2 of a twisted value of at most "
        "16251 in magnitude, which fits int16, and "
        "size_t loop counters, offsets and table indices: the largest index is "
        "127, the largest index of mlkem_zetas_lanes.h is 17 + 3*15 = 62, its "
        "last of 63 entries, the last eight-lane access starts at coefficient 248 and ends at "
        "255, mlk_vector_noise's last 16-byte load starts at byte 112 of 128 "
        "and its last store at coefficient 2*112 + 8*3 = 248, "
        "and the subtractions 124 - 4*block, 62 - 2*block, 31 - block, "
        "15 - 2*block, 14 - 2*block and 7 - block leave 64, 32, 16, 9, 8 and "
        "4 at the largest block each loop reaches. bin/mlkem_vector_equiv_test "
        "holds the file to mlkem_poly.c's proven loops over inputs drawn from "
        "all of int16, the row sums over the operands that harness states, "
        "and the noise to mlk_sample_cbd's over every byte "
        "value at every position, test/aes-runtime-qemu.sh mlkem-vector runs that test on "
        "the arm the machine's own compiler does not read, and "
        "bin/mlkem_test_host and the host Wycheproof test run the published "
        "ML-KEM vectors on it. Delete this entry if a harness can ever compile "
        "the file."
    ),
    "mldsa_vector.c": (
        "a host object's ML-DSA-87 NTT, inverse NTT and two NTT-domain "
        "products on 32-bit lanes: four in NEON intrinsics for arm64 and "
        "eight in AVX2 intrinsics for x86-64, which CBMC cannot read, so no "
        "harness compiles the file. It has a body under MLD_VECTOR alone, "
        "which mldsa_vector.h sets for a host object with NEON or for x86-64. "
        "The file holds no C bitwise operator: the AND that takes bit 22 of "
        "each lane is vandq_u32 on unsigned lanes and _mm256_and_si256, and "
        "the ANDs of the eta entries are NEON ANDs on unsigned lanes. "
        "The signed arithmetic is in the lanes: each add, subtract, low "
        "multiply and multiply-subtract wraps modulo 2^32 as the instruction "
        "defines it, which C's rule for signed overflow does not govern, and "
        "that wrap is what mldsa_poly.c's int32 sums compute for every input "
        "its harnesses take. SQDMULH saturates only when both its operands are "
        "INT32_MIN, and each call passes it q or a reduced coefficient as one "
        "operand. SQRDMULH saturates there alone too, and each call passes it "
        "the half of a twisted value, at most 2^30 in size. VPMULDQ's 64-bit "
        "products and differences are exact for every int32 operand. The shift "
        "counts, 22, "
        "23 and 32, are constants. The C arithmetic is the negation and the "
        "product by 1 or -1 that write twiddle factors under (q - 1) / 2 in "
        "size, the conversion of MLD_QINV, 58728449, which int32 holds, and "
        "unsigned loop counters and table indices. On arm64 the transforms "
        "sit in mldsa_neon_ntt.h, which mldsa_vector.c alone includes. Each "
        "read of mldsa_zetas_halved.h takes the index of the MLD_ZETAS read "
        "beside it. The indices 248 - 8*b and 124 - 4*b leave 128 and 64 at b = 15, "
        "the last block of 16, 56 - 2*f and 28 - f leave 32 and 16 at f = 12, "
        "the last group of four blocks, and the forward reads end at index "
        "255, 128 + 8*15 + 7. On arm64 mld_vector_eta_entries compares, adds, "
        "subtracts and shifts 8-bit and 16-bit lanes, by the constants 3, 4 "
        "and 7, and each step reads 8 bytes and writes 16 entries below "
        "2 * bytes, where bytes is a multiple of 8. On arm64 "
        "mldsa_eta_neon.h's passes test, AND, OR, shift and narrow lanes, "
        "and each step reads 8 16-bit entries or 16 bytes at most 512 "
        "positions up, inside the 992 entries, whose bounds static "
        "assertions state. mldsa_round_neon.h's lanes add, subtract, shift "
        "and compare by constants, run reduce32's product, and read and "
        "write four coefficients a step below MLD_N, or 16 bytes from "
        "offset 20g and 20g + 4 of a 640-byte input for g below 32. On "
        "x86-64, in "
        "mldsa_avx2_lanes.h, a twiddle factor is negated with "
        "_mm256_sub_epi32 from zero, and the conversion of MLD_QINV and the "
        "remainders and twisted values of the last layer are int32 values. The "
        "table indices are "
        "unsigned and constant in each pass: 16 + k, 32 + 2*k, 64 + 4*k and "
        "128 + 8*k at k = 15, the last block of 16, give 31 and reads of 8 "
        "entries that end at 69, 131 and 255; 248 - 8*k, 120 - 4*k, 56 - 2*k "
        "and 31 - k give 128, 60, 26 and 16 at k = 15; and 4 + s, 8 + 2*s, "
        "9 + 2*s, 15 - 2*s, 14 - 2*s and 7 - s stay from 4 to 15 for s below "
        "4. Each read of MLD_ZETAS_TWISTED takes the index of the "
        "MLD_ZETAS_REMAINDER read beside it. "
        "bin/mldsa_vector_equiv_test holds the file to mldsa_poly.c's and "
        "mldsa_sign_poly.c's proven loops over inputs drawn from all of int32, "
        "and reads ymm0 to ymm15 back as zero after each AVX2 entry, "
        "Spec.MlDsaLanes.lane_eq proves that the AVX2 Montgomery product "
        "writes mld_montgomery_reduce's value for all operands, "
        "Spec.MlDsaBarrett.vpmuldq_lane_eq and neon_lane_eq prove that the "
        "lanes' product by a twiddle factor writes mld_barrett_mul's value, and "
        "bin/mldsa_runtime_test counts which calls run it. Delete this entry "
        "if a harness can ever compile the file."
    ),
    "keccak_avx2.c": (
        "a host object's four-way Keccak on x86-64, written in AVX2 "
        "intrinsics, which CBMC cannot read, so no harness compiles the file. "
        "Every bitwise operator takes unsigned operands: the round runs on "
        "__m256i values through the intrinsics, lane_from_bytes and the start "
        "shift uint64_t values left by constants up to 56 and OR them, and "
        "keccak_avx2_block shifts a uint64_t lane right by the same constants "
        "and narrows each byte to uint8_t. lanes_rotate_left hands the shift "
        "intrinsics r and 64 - r for an r from 1 to 63. The (long long) cast "
        "hands a round constant to _mm256_set1_epi64x, a conversion gcc and "
        "clang define as keeping its 64 bits, and no arithmetic runs on it. "
        "The rest is size_t loop counters bounded by constants: 25 lanes, 24 "
        "rounds, four states, 21 lanes a block, so the largest offset is 160 "
        "into a 168-byte block and 24 into the 32-byte seed. "
        "bin/mlkem_avx2_equiv_test holds the four streams to sha3.c's "
        "SHAKE128 for ten blocks on a CPU with AVX2. Delete this entry if a "
        "harness can ever compile the file."
    ),
    "keccak_avx512.c": (
        "keccak_avx2.c's four-way Keccak on the 256-bit forms of AVX-512F's "
        "instructions, which AVX-512VL gives, for a host object on x86-64, "
        "written in intrinsics, which CBMC cannot read, so no harness compiles "
        "the file. Its code holds no C bitwise operator: theta's exclusive ORs "
        "and chi run in VPTERNLOGQ through _mm256_ternarylogic_epi64 under the "
        "constant immediates 0x96 and 0xd2, and each rotation is "
        "_mm256_rol_epi64 by a constant from 1 to 63. The (long long) cast "
        "hands a round constant to _mm256_set1_epi64x, a conversion gcc and "
        "clang define as keeping its 64 bits, and no arithmetic runs on it. "
        "The rest is size_t loop counters bounded by constants: 25 lanes and "
        "24 rounds, each lane a 32-byte load and store of the aligned "
        "keccak_x4. bin/mlkem_avx2_equiv_test and bin/mldsa_avx2_equiv_test "
        "hold the four streams to sha3.c's on a CPU with what CH_CPU_AVX512 "
        "names, and the nightly runs them under Intel SDE. Delete this entry "
        "if a harness can ever compile the file."
    ),
    "mlkem_avx2.c": (
        "mlkem.c compiled once more for an x86-64 host object, beside the row "
        "sampler that calls keccak_avx2.c's AVX2 entries, so the file has a "
        "body on x86-64 alone and no harness compiles it. The mlkem harness "
        "proves mlkem.c's text but for mlk_matvec_row, which this file "
        "supplies. Its two bitwise operators take unsigned operands: "
        "mlk_sample_groups_avx2 takes bits 0 to 7 and 16 to 23 of the "
        "unsigned value VPMOVMSKB gives, with & 0xffU and a shift right by "
        "16, so each table index is below 256. The candidates' bits are read "
        "in AVX2 intrinsics on 16-bit lanes, and in mlk_sample_groups, which "
        "the mlkem_poly harness proves inside mlk_sample_ntt, for the groups "
        "a step leaves. Its arithmetic is unsigned: read grows by "
        "56 to at most 560 and stops the loop at 512 before the subtraction "
        "512 - read can run, so groups stays from 8 to 56, each entry's count "
        "is mlk_sample_groups's return, at most 256, and the indices are "
        "below 3 or 4. A step of mlk_sample_groups_avx2 runs where group + 8 "
        "is at most groups and j at most 240, so its two loads read bytes "
        "3*group to 3*group + 23 of the block, below 168, its two eight-lane "
        "stores start at j and at j + at most 8 and end by coefficient 255, "
        "and j grows by at most 16. bin/mlkem_avx2_equiv_test holds the "
        "copy's keys, ciphertexts and secrets to mlkem.c's and the step to "
        "mlk_sample_groups over every pattern of kept candidates, and "
        "test/mlkem-builds.sh requires its rows to call the four-way Keccak "
        "and the step. Delete this entry if a harness can ever compile the "
        "file."
    ),
    "mldsa_avx2.c": (
        "ML-DSA-87's sampler of up to four entries of a row of A for an x86-64 "
        "host object, which calls keccak_avx2.c's AVX2 entries, so the file "
        "has a body on x86-64 alone and no harness compiles it. Its code holds "
        "no C bitwise operator: mld_sample_groups_avx2 reads the candidates' "
        "bits in AVX2 intrinsics, and in mld_sample_groups, which the "
        "mldsa_poly harness proves inside mld_sample_ntt, for the groups a "
        "step leaves. VMOVMSKPS gives a value below 256, so each table index "
        "is in range. A step runs where group + 8 is at most groups and j at "
        "most 248, so its two loads read bytes 3*group to 3*group + 23 of the "
        "block, below 168, its eight-lane store ends by coefficient 255, and "
        "j grows by MLD_REJECTION_COUNT's entry, at most 8. Its other "
        "arithmetic is unsigned: k runs below 4 and below "
        "count, which its callers pass from 1 to 4, so count - 1 does not "
        "wrap and first + k is at most 6 before the cast to uint8_t; n runs "
        "below MLD_SAMPLE_BLOCKS; each entry's count is mld_sample_groups's "
        "return, at most 256; and sampled counts at most 4 entries. "
        "bin/mldsa_avx2_equiv_test holds each entry to mld_sample_ntt's for "
        "every row, first entry and count, the step to mld_sample_groups over "
        "every pattern of kept candidates, and each table entry to its rule, "
        "and test/mlkem-builds.sh requires "
        "the file to call the four-way Keccak and its two callers to call it. "
        "Delete this entry if a harness can ever compile the file."
    ),
    "keccak_neon.c": (
        "a host object's two-way and three-way Keccak on arm64, written in NEON "
        "and FEAT_SHA3 intrinsics, which CBMC cannot read, so no harness "
        "compiles the file. "
        "Every bitwise operator takes unsigned operands: the rounds run on "
        "uint64x2_t values through the intrinsics, whose shift immediates are "
        "r and 64 - r for an r from 1 to 63; lane_from_bytes and "
        "keccak_neon_shake128_absorb shift uint64_t values left by constants up "
        "to 56 and OR them; and keccak_neon_block shifts a uint64_t lane right "
        "by the same constants and narrows each byte to uint8_t. The rest is "
        "size_t loop counters bounded by constants: 25 lanes, 24 rounds, three "
        "states, 21 lanes a SHAKE128 block and 17 a SHAKE256 block, so the "
        "largest offset is 160 into a 168-byte block and 24 into the 32-byte "
        "seed, and the absorb of a secret reads n bytes, below SHAKE256_RATE. "
        "bin/keccak_neon_equiv_test holds both forms' streams to sha3.c's "
        "SHAKE128 for ten blocks, the two forms to each other on random "
        "states, both forms of the three states to the plain pair, and the "
        "secret streams of each form to sha3.c's SHAKE256. Delete this entry "
        "if a harness can ever compile the file."
    ),
    "mlkem_neon.c": (
        "ML-KEM's sampler of two entries of a row of the matrix for an arm64 "
        "host object, which calls keccak_neon.c's NEON entries, so the file has "
        "a body on arm64 alone and no harness compiles it. Its code holds no "
        "bitwise operator: the candidates' bits are read in mlk_sample_groups, "
        "which the mlkem_poly harness proves inside mlk_sample_ntt. Its "
        "arithmetic is size_t and unsigned: read grows by 56 to at most 560 "
        "and stops the loop at 512 before the subtraction 512 - read can run, "
        "so groups stays from 8 to 56; each entry's count is "
        "mlk_sample_groups's return, at most 256; k runs below 2; and first + "
        "k is at most 3 before the cast to uint8_t, for the callers' first, "
        "which leaves two entries in a row of rank 3 or 4. "
        "bin/keccak_neon_equiv_test holds each entry to mlk_sample_ntt's for "
        "every row, first entry and transpose at ranks 3 and 4. Delete this "
        "entry if a harness can ever compile the file."
    ),
    "mldsa_neon.c": (
        "ML-DSA-87's sampler of one or two entries of a row of A for an arm64 "
        "host object, which calls keccak_neon.c's NEON entries, so the file has "
        "a body on arm64 alone and no harness compiles it. Its code holds no "
        "bitwise operator: the candidates' bits are read in mld_sample_groups, "
        "which the mldsa_poly harness proves inside mld_sample_ntt. Its "
        "arithmetic is unsigned: k runs below 2; first + 1 is at most 6 before "
        "the cast to uint8_t, because the callers pass a first that leaves "
        "count entries in the row; n runs below MLD_SAMPLE_BLOCKS; each "
        "entry's count is mld_sample_groups's return, at most 256; and sampled "
        "counts at most 2 entries. A count of 1 runs mld_sample_ntt_cpu, which "
        "the harness proves. bin/keccak_neon_equiv_test holds each entry and "
        "each result to mld_sample_ntt's for every row, first entry and count. "
        "Delete this entry if a harness can ever compile the file."
    ),
    "sha256_hw.c": (
        "a host object's SHA-256 on the CPU's SHA-256 instructions, written in "
        "the FEAT_SHA256 and SHA-extension intrinsics, which CBMC cannot read, "
        "so no harness compiles the file. Every bitwise operator takes "
        "unsigned operands: the rounds and the schedule run on uint32x4_t or "
        "__m128i values through the intrinsics, sha256_final_hw shifts a "
        "uint64_t bit count and the uint32_t words of the state, and each "
        "result narrows to uint8_t. The x86-64 arm's byte-order constant is "
        "two long long literals _mm_set_epi64x takes, each positive, and the "
        "shuffle and blend immediates are int constants below 256; no "
        "arithmetic runs on a signed value. The framing adds and subtracts "
        "size_t byte counts that the context's fill, below 64, bounds. "
        "bin/sha2_equiv_test holds the file to sha256.c's proven code, and "
        "bin/unit_host and the host Wycheproof test run the published vectors "
        "on it, under a ch_cfg.cpu value with the SHA-256 bit. Delete this "
        "entry if a harness can ever compile the file."
    ),
    "sha512_hw.c": (
        "a host object's SHA-512 and SHA-384 for a session whose ch_cfg.cpu "
        "names the architecture's faster compression function, in one arm for "
        "each architecture. The arm64 arm runs FEAT_SHA512's instructions, "
        "written in intrinsics CBMC cannot read, so no harness compiles it. "
        "Every bitwise operator there takes unsigned operands: the rounds and "
        "the schedule run on uint64x2_t values through the intrinsics, "
        "finalize shifts the uint64_t byte count and store_digest the uint64_t "
        "words of the state, and each result narrows to uint8_t. The framing "
        "adds and subtracts size_t byte counts that the context's fill, below "
        "128, bounds, and the round loop's size_t counters stop at 40. The "
        "x86-64 arm holds no text of its own: it includes hash_hw.h and then "
        "sha512.c, whose first arm the sha512_host harness proves over "
        "sha512_compress_blocks.c, and compiles that arm under the _hw names "
        "over sha512_avx2.c's kernel, which has its own entry here. "
        "bin/sha2_equiv_test holds both arms to the proven code of sha512.c's "
        "second arm and sha512_compress.c, and bin/sha512_test_host, "
        "bin/hkdf384_test_host and the host Wycheproof test run the published "
        "vectors on them, under a ch_cfg.cpu value with the SHA-512 bit on "
        "arm64 and with CH_CPU_AVX2 on x86-64. Delete this entry if a harness "
        "can ever compile the file."
    ),
    "sha512_avx2.c": (
        "an x86-64 host object's SHA-512 compression function with its "
        "message schedule in AVX2 intrinsics, which CBMC cannot read, so no "
        "harness compiles the file, and with no body on any other target. "
        "Every bitwise operator takes unsigned operands: rotate_right, the two "
        "upper sigma functions, choice and majority run on uint64_t values, "
        "with shift counts that are unsigned constants from 14 to 50, and the "
        "schedule runs on __m256i and __m128i values through the intrinsics. "
        "The intrinsics' shift counts are int constants from 1 to 63, the "
        "blend, permute and insert immediates are int constants below 256, "
        "the two byte orders are _mm256_setr_epi8's 32 constants below 16 and "
        "two positive long long literals _mm256_set_epi64x takes twice, and no "
        "arithmetic runs on a signed value. The rest is size_t: a register's "
        "index 4 * j for j below 4, (j + 1) % 4 and its two neighbors, the "
        "offset 4 * from for from 0 or 2, the round constants' index, which "
        "runs from 16 to 64 in steps of 16 and is 79 at most with the "
        "register's offset, and the count of blocks, which the loop takes down "
        "to 0. "
        "bin/sha2_equiv_test holds the function, under sha512_hw.c's five "
        "calls, to the proven code of sha512.c's second arm and "
        "sha512_compress.c on a CPU with AVX2, and bin/sha512_test_host, "
        "bin/hkdf384_test_host and the host Wycheproof test run the published "
        "vectors on it under a ch_cfg.cpu value with CH_CPU_AVX2. Delete this "
        "entry if a harness can ever compile the file."
    ),
    "sha3_hw.c": (
        "an arm64 host object's Keccak-f[1600] on FEAT_SHA3's instructions, "
        "which only clang compiles, so that arm has no body under gcc, and an "
        "x86-64 host object's copy of sha3.c under target(\"bmi,bmi2\"), whose "
        "permutation is sha3_andn.h's C, which the sha3_round harness proves "
        "(docs/decisions.md 217). No harness compiles the file itself: its "
        "x86-64 arm is sha3.c's text, and its arm64 arm runs intrinsics CBMC "
        "cannot read. The arm64 sponge is sha3.c's text compiled once more "
        "under keccak_hw.h's names, and the sha3, sha3_stream and sha3_round "
        "harnesses prove that text. The rest of the arm64 arm, the permutation "
        "and absorb_whole_blocks, holds no bitwise operator on a scalar: every "
        "round runs on uint64x2_t values "
        "through veor3q_u64, vrax1q_u64, vxarq_u64 and vbcaxq_u64, whose "
        "rotation counts are int constant expressions such as 64 - 44, each "
        "from 2 to 63. The round counter is an int that stops at 24 and "
        "indexes sha3.c's constant table, and absorb_whole_blocks counts whole "
        "blocks by subtraction in size_t, so the product it subtracts is at "
        "most the length it was given. bin/sha3_hw_equiv_test holds the file "
        "to sha3.c's proven code and to FIPS 202 as proof/sha3_reference.h "
        "writes it, under a ch_cfg.cpu value with the SHA-3 bit, and the "
        "x86-64 arm the same way on a CPU with BMI1 and BMI2. Delete this "
        "entry if a harness can ever compile the file."
    ),
    "aes_hw.c": (
        "a host object's AES-128 and AES-256 on the AES instructions, written "
        "in the Arm and x86-64 AES intrinsics, which CBMC cannot read, so no "
        "harness compiles the file. The rounds run on uint8x16_t or __m128i "
        "values through the intrinsics. The scalar bitwise operators are "
        "xtime's and the key expansion's. xtime shifts b, a uint8_t that "
        "widens to int and holds 0 to 255, right by the constant 7, subtracts "
        "that bit from 0U to make a mask, and exclusive-ors (unsigned)b << 1 "
        "with 0x1bU under the mask; the expansion exclusive-ors two uint8_t "
        "bytes. The x86-64 arm's (int) cast hands a uint32_t word to "
        "_mm_set1_epi32, a conversion gcc and clang define as keeping its 32 "
        "bits, and no arithmetic runs on the int. The indices are size_t "
        "counters that each entry's constant key size and round count bound. "
        "bin/aes_equiv_test holds the file to quic_aes_soft.c, which the aes "
        "and aes256 harnesses prove, and bin/quic_test_hw and the host "
        "Wycheproof test run the published vectors on it, under a ch_cfg.cpu value "
        "with the AES bit. Delete this entry if a harness can ever compile the "
        "file."
    ),
    "ghash_hw.c": (
        "a host object's GHASH on the carry-less multiply, PMULL or PCLMULQDQ, "
        "through ghash_vector.h's intrinsics, which CBMC cannot read, so no "
        "harness compiles the file. Neither file holds a bitwise operator on a "
        "scalar: every exclusive-or, shift and mask runs on uint64x2_t or "
        "__m128i values through the intrinsics, with int constants below 256 "
        "for the shift counts and lane selectors, and the shift that spreads "
        "bit 127 into a mask is vshrq_n_s64 or _mm_srai_epi32, an arithmetic "
        "shift the instruction defines for every lane value. ghash_vector_of's "
        "two (long long) casts hand _mm_set_epi64x a uint64_t word, a "
        "conversion gcc and clang define as keeping its 64 bits. The block "
        "counts, the offsets and the wipe's length are size_t values that n, "
        "GHASH_PASS_BLOCKS and sizeof the state bound. bin/ghash_equiv_test "
        "holds the file to gcm.c's portable multiply, which the ghash harness "
        "proves, under a ch_cfg.cpu value with the AES bit. Delete this entry "
        "if a harness can ever compile the file."
    ),
    "gcm_hw.c": (
        "a host object's AES-GCM over whole blocks: counter mode and the "
        "seal's and the open's one-pass loops, on the AES and carry-less "
        "multiply intrinsics, which CBMC cannot read, so no harness compiles "
        "the file. The rounds and the hashing run on vector values through the "
        "intrinsics and ghash_vector.h's functions, which hold no bitwise "
        "operator on a scalar. The scalar ones move the count into and out of "
        "the counter's last four bytes: big_endian_word, counter_count and "
        "set_counter_count shift uint32_t values by the constants 8, 16 and "
        "24, and the uint8_t counter_count ors in last widens to int and holds "
        "0 to 255. The x86-64 arm's (int) cast hands a uint32_t word to "
        "_mm_cvtsi32_si128, a conversion gcc and clang define as keeping its "
        "32 bits. The counts add as uint32_t, which wraps modulo 2^32 as GCM's "
        "inc32 does, and the offsets are size_t products of an index below the "
        "caller's count. bin/aes_equiv_test holds the counter mode to "
        "quic_aes_soft.c, and bin/ghash_equiv_test holds the seal and the open "
        "to gcm.c's one-block counter loop and portable GHASH, which the "
        "gcm_safety and ghash harnesses prove, under a ch_cfg.cpu value with "
        "the AES bit. Delete this entry if a harness can ever compile the "
        "file."
    ),
    "gcm_arm64.c": (
        "an arm64 host object's whole AES-GCM seal and open: one batch of AES "
        "rounds on the intrinsics, GHASH through ghash_vector.h's functions, "
        "and the passes in gcm_arm64_passes.h's inline assembly, which CBMC "
        "cannot read, so no harness compiles the file, and with no body on any "
        "other target. The rounds and the hashing run on vector values. The "
        "scalar bitwise operators take unsigned operands: counter_block shifts "
        "a uint32_t count by the constants 8, 16 and 24, blocks_of tests a "
        "size_t remainder, passes_counters shifts a uint32_t count, widened to "
        "uint64_t, left by 32, and aead_finish multiplies size_t lengths, "
        "widened to uint64_t, by 8 and reverses their bytes. The counts add as "
        "uint32_t, which wraps modulo 2^32 as GCM's inc32 does, and the "
        "offsets are size_t products of an index below the caller's count. The "
        "assembly branches on nothing and addresses memory at a pointer the C "
        "passes plus a constant. bin/aes_equiv_test holds both copies to "
        "SP 800-38D computed on quic_aes_soft.c and a bitwise GHASH, under "
        "AES-128 and AES-256, and bin/ghash_equiv_test holds them to gcm.c's "
        "portable AEAD, which the gcm_safety and ghash harnesses prove. Delete "
        "this entry if a harness can ever compile the file."
    ),
    "gcm_arm64_eor3.c": (
        "gcm_arm64.c compiled once more with GCM_ARM64_EOR3, which changes "
        "the assembly's exclusive-ors to EOR3 and the entries' names and adds "
        "no C line: the entry for gcm_arm64.c holds for it. Delete this entry "
        "with that one."
    ),
    "gcm_vaes.c": (
        "an x86-64 host object's AES-GCM kernels, gcm_hw.c's three loops two "
        "blocks to a 256-bit register on the VAES, VPCLMULQDQ and AVX2 "
        "intrinsics, which CBMC cannot read, so no harness compiles the file, "
        "and with no body on any other target. The rounds, the byte shuffles "
        "and the hashing run on __m256i and __m128i values through the "
        "intrinsics and ghash_vector.h's functions, with int constants below "
        "256 for the shuffle orders and immediates. The scalar bitwise "
        "operators are counter_count's and set_counter_count's, which shift "
        "uint32_t values by the constants 8, 16 and 24, and the uint8_t "
        "counter_count ors in last widens to int and holds 0 to 255. "
        "fill_counters' (int) casts hand _mm256_setr_epi32 a uint32_t count, a "
        "conversion gcc and clang define as keeping its 32 bits, and no "
        "arithmetic runs on the int. The counts add as uint32_t, which wraps "
        "modulo 2^32 as GCM's inc32 does, and the offsets are size_t products "
        "of an index below the caller's count. On a CPU with VAES and "
        "VPCLMULQDQ, bin/aes_equiv_test holds the counter mode to "
        "quic_aes_soft.c, bin/ghash_equiv_test holds the seal and the open to "
        "gcm.c's proven one-block loop and portable GHASH, and "
        "bin/x86_kernels_test counts which calls run the kernels, under a "
        "ch_cfg.cpu value with the AES and VAES bits. Delete this entry if a "
        "harness can ever compile the file."
    ),
    "gcm_avx512_kernel.c": (
        "an x86-64 host object's 512-bit AES-GCM kernel, the whole seal and open "
        "four blocks to a register on the VAES, VPCLMULQDQ, AVX-512F and "
        "AVX-512BW intrinsics, which CBMC cannot read, so no harness compiles the "
        "file, and with no body on any other target. The rounds, the byte "
        "shuffles and GHASH run on __m512i and __m128i values through the "
        "intrinsics and gcm_avx512_ghash.h's functions, with int constants below "
        "256 for the shuffle orders, the immediates and the ternary-logic table. "
        "The scalar bitwise operators take unsigned operands: register_mask "
        "shifts a __mmask64 one by a count below 64 and inverts a __mmask64 "
        "zero, hash_last_group shifts the unsigned 0xf by four times a count "
        "below 4, hash_associated_data shifts a __mmask64 one by a count of at "
        "most 16, and lengths_block multiplies uint64_t lengths by 8 and "
        "reverses their bytes. first_blocks' (int) cast hands "
        "_mm512_setr_epi32 a uint32_t count, and the (long long) casts hand "
        "_mm_set_epi64x uint64_t constants, conversions gcc and clang define as "
        "keeping every bit. The counts add as uint32_t lanes, which wrap modulo "
        "2^32 as GCM's inc32 does, and the offsets are size_t products of an "
        "index below the caller's count. On a CPU with what CH_CPU_AVX512 "
        "names, bin/gcm_avx512_equiv_test holds the seal and the open to gcm.c's "
        "path on gcm_hw.c's loops, which bin/ghash_equiv_test holds to the "
        "portable GHASH the gcm_safety and ghash harnesses prove, and "
        "bin/quic_test_hw and the host Wycheproof binary run the published "
        "vectors on it. Delete this entry if a harness can ever compile the file."
    ),
}


# Sources that are another source's text compiled once more, each under a
# header of renames, and nothing else: `<file>_native.c` on the native multiply
# (widemul_native.h) and `<file>_hw.c` on a hash's instructions (hash_hw.h,
# keccak_hw.h). No harness compiles a copy, and none needs to. The harnesses of
# the source it copies prove the same text under other names, or its AUDITED
# entry reads that text, and an equivalence test holds the copy's output to
# the source's. So a copy passes when the source it copies does. Each entry
# names that source and says where the copy's text differs from what those
# harnesses compile. main() reads each copy's file on every run and fails the
# entry once the file holds anything but comments, preprocessor conditionals
# and includes, or includes a .c other than the one named here.
COPIES = {
    "poly1305_native.c": (
        "poly1305.c",
        "poly1305.c on the native multiply, under widemul_native.h's names. "
        "The poly1305 harness compiles that text on the native multiply too, "
        "because proof/run.sh passes it CH_NATIVE_WIDEMUL, except "
        "whole_blocks' arms for the vector paths and, on x86-64, "
        "poly1305_update_avx2 and poly1305_update_ifma, which only this copy "
        "compiles: size_t arithmetic on a byte count and a call of update "
        "with a constant, with no bitwise operator, which "
        "bin/poly1305_equiv_test runs."
    ),
    "mlkem_poly_native.c": (
        "mlkem_poly.c",
        "mlkem_poly.c on the native multiply, under widemul_native.h's names: "
        "the text the mlkem_poly harnesses compile, because proof/run.sh "
        "passes them CH_NATIVE_WIDEMUL."
    ),
    "p521_field_native.c": (
        "p521_field.c",
        "p521_field.c on the native multiply, under widemul_native.h's names: "
        "the text the p521_field harness compiles, because proof/run.sh "
        "passes it CH_NATIVE_WIDEMUL (docs/decisions.md 261)."
    ),
    "p521_point_native.c": (
        "p521_point.c",
        "p521_point.c under widemul_native.h's names: the text the p521_point "
        "and p521_point_ladder harnesses compile. It multiplies only through "
        "p521_field.c's calls."
    ),
    "p521_ecdh_native.c": (
        "p521_ecdh.c",
        "p521_ecdh.c under widemul_native.h's names: the text the p521_ecdh "
        "harness compiles. It multiplies only through p521_point.c's calls."
    ),
    "poly1305_vector_native.c": (
        "poly1305_vector.c",
        "poly1305_vector.c's intrinsics under widemul_native.h's names: the "
        "text its AUDITED entry reads."
    ),
    "poly1305_avx2_native.c": (
        "poly1305_avx2.c",
        "poly1305_avx2.c's intrinsics under widemul_native.h's names: the "
        "text its AUDITED entry reads."
    ),
    "poly1305_ifma_native.c": (
        "poly1305_ifma.c",
        "poly1305_ifma.c under widemul_native.h's names, over the intrinsics "
        "in poly1305_ifma_lanes.h. The poly1305_ifma harnesses compile the "
        "same text over test/poly1305_ifma_model_lanes.h, the model of each "
        "instruction, and bin/poly1305_equiv_test holds the copy to "
        "poly1305.c's proven loop on a CPU with AVX-512 IFMA."
    ),
    "p256_adx_point.c": (
        "p256_wide_point.c",
        "p256_wide_point.c under p256_adx_names.h's names, whose products and "
        "squares are p256_adx_field_inline.h's. The p256_wide_point harness proves "
        "that text over the field's stubs, which state the contract both "
        "fields keep, and bin/p256_adx_equiv_test holds the copy to the files "
        "under their own names on a CPU with BMI2 and ADX."
    ),
    "p256_adx_mul.c": (
        "p256_wide_mul.c",
        "p256_wide_mul.c under p256_adx_names.h's names, over the copy's "
        "points. The p256_wide_mul harness proves that text over the points' "
        "stubs, and bin/p256_adx_equiv_test holds the copy's two scalar "
        "multiplications to p256_point.c's."
    ),
    "p256_adx_verify_point.c": (
        "p256_wide_verify_point.c",
        "p256_wide_verify_point.c under p256_adx_names.h's names, whose "
        "products and squares are p256_adx_field_inline.h's. The "
        "p256_wide_verify_point harness proves that text over the field's "
        "stubs, and bin/p256_adx_verify_equiv_test holds the copy's verdicts "
        "to the 32-bit verifier's."
    ),
    "p256_adx_verify.c": (
        "p256_wide_verify.c",
        "p256_wide_verify.c under p256_adx_names.h's names, over the copy's "
        "points. The p256_wide_verify harness proves that text, and "
        "bin/p256_adx_verify_equiv_test holds the copy's verdicts to the "
        "32-bit verifier's."
    ),
    "p256_arm64_point.c": (
        "p256_wide_point.c",
        "p256_wide_point.c under p256_arm64_names.h's names, whose products and "
        "squares are p256_arm64_field_inline.h's. The p256_wide_point harness "
        "proves that text over the field's stubs, which state the contract both "
        "fields keep, and bin/p256_arm64_equiv_test holds the copy to the files "
        "under their own names on arm64."
    ),
    "p256_arm64_mul.c": (
        "p256_wide_mul.c",
        "p256_wide_mul.c under p256_arm64_names.h's names, over the copy's "
        "points. The p256_wide_mul harness proves that text over the points' "
        "stubs, and bin/p256_arm64_equiv_test holds the copy's two scalar "
        "multiplications to p256_point.c's."
    ),
    "p256_arm64_verify_point.c": (
        "p256_wide_verify_point.c",
        "p256_wide_verify_point.c under p256_arm64_names.h's names, whose "
        "products and squares are p256_arm64_field_inline.h's. The "
        "p256_wide_verify_point harness proves that text over the field's "
        "stubs, and bin/p256_arm64_verify_equiv_test holds the copy's verdicts "
        "to the 32-bit verifier's."
    ),
    "p256_arm64_verify.c": (
        "p256_wide_verify.c",
        "p256_wide_verify.c under p256_arm64_names.h's names, over the copy's "
        "points. The p256_wide_verify harness proves that text, and "
        "bin/p256_arm64_verify_equiv_test holds the copy's verdicts to the "
        "32-bit verifier's."
    ),
    "hkdf_hw.c": (
        "hkdf.c",
        "hkdf.c under hash_hw.h's names, which send its hash calls to "
        "sha256_hw.c and to sha512_hw.c. The hkdf and hkdf384 "
        "harnesses prove that text over the hashes' contracts, and "
        "bin/sha2_equiv_test holds the copy's output to hkdf.c's."
    ),
    "keysched_hw.c": (
        "keysched.c",
        "keysched.c under hash_hw.h's names, over hkdf_hw.c. The keysched and "
        "keysched384 harnesses prove that text but for the exporter's two "
        "calls, which no launch line proves for keysched.c either "
        "(docs/verification.md, keysched_exporter), and bin/sha2_equiv_test "
        "holds the copy's output to keysched.c's."
    ),
}


# Root sources that no build packages yet, each with the commit that will
# package it. The check that every library source is shipped skips them, and
# each must still be compiled by a harness under the `full` check set. An
# entry is stale, and fails, once a build in BUILDS packages its file. The
# PROFILE=cnsa2 server packages the five ML-DSA-87 signer files
# (docs/decisions.md 162), so the map is empty.
NOT_YET_PACKAGED = {}


# The two forms a stub body's marker takes, and the same pattern the
# Makefile's SRV_STUB_SRCS greps for; QUIC_STUB_SRCS read the other one
# until the TRANSPORT=quic-nonblocking mode was implemented. A file that still
# carries one holds no implementation to prove, so STUBBED below exempts
# it and the exemption ends on the commit that deletes the last marker in
# that file. The two build axes stub independently, which is why there
# are two names and not one. AUDITED would not retire that way: an entry
# there is checked only for presence, so it would outlive its reason.
STUB_MARKER = re.compile(r"(?m)^[ \t]*// CH_(QUIC|SRV)_STUB: ")


def root_sources():
    """The .c files git tracks in src/, where every library source sits, by
    name: the tests, proofs, examples and tools sit in directories of their
    own."""
    r = subprocess.run(["git", "ls-files", "-z", "--", "*.c"], cwd=SRC, capture_output=True)
    names = {os.fsdecode(p) for p in r.stdout.split(b"\0") if p and b"/" not in p}
    if r.returncode != 0 or not names:
        sys.exit("lint-proof-cover: git lists no .c file in src/, so the check that "
                 "every library source is shipped would check nothing")
    return names


def stubbed_sources(sources):
    """The shipped sources whose text still carries the stub marker.

    A stub returns the refusal its header documents and writes nothing,
    so it holds no arithmetic to prove absence of overflow over. The
    commit that implements the file deletes its last marker, and this
    set shrinks by itself on that commit, which is the retirement
    docs/quic.md and docs/server.md state for the markers."""
    return {s for s in sources
            if STUB_MARKER.search((SRC / s).read_text())}


def harness_compiles(name):
    """Sources a harness pulls in: its own #include of a .c, plus its deps."""
    h = ROOT / "proof" / f"{name}_harness.c"
    if not h.exists():
        return set()
    return set(re.findall(r'#include\s+"([^"]+\.c)"', h.read_text()))


def full_covered():
    run = (ROOT / "proof" / "run.sh").read_text()
    covered = set()
    for m in re.finditer(r"^launch\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S*(.*)$", run, re.M):
        _tier, checks, name, rest = m.groups()
        if checks != "full":
            continue
        covered |= harness_compiles(name)
        covered |= {t.removeprefix("src/") for t in re.split(r"\s+", rest) if t.endswith(".c")}
    return covered


# What a copy's file may hold once its comments are gone: includes, and the
# conditionals that guard them, one directive to a line. A #define is not
# among them, because it could change which arms of the copied text compile.
COPY_DIRECTIVE = re.compile(r"#[ \t]*(include|if|ifdef|ifndef|else|endif)\b")
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def copy_problem(copy, original):
    """Why copy is no longer original's text compiled once more, or None."""
    text = COMMENT.sub("", (SRC / copy).read_text())
    for line in text.splitlines():
        if line.strip() and not COPY_DIRECTIVE.match(line.strip()):
            return f"holds a line of its own, `{line.strip()}`"
    included = INCLUDED_SOURCE.findall(text)
    if included != [original]:
        return f"includes {', '.join(included) or 'no .c file'} where COPIES names {original}"
    return None


def source_problem(src, covered, stubs):
    """Why src breaks the claim .clang-tidy's entry rests on, or None."""
    script = Path(__file__).name
    if src in covered:
        for table, names in (("AUDITED", AUDITED), ("COPIES", COPIES)):
            if src in names:
                return (f"{src} now has a full harness, so its {table} entry in {script} is "
                        f"stale. Delete it.")
        return None
    if src in stubs:
        return None
    if src in COPIES:
        original = COPIES[src][0]
        why = copy_problem(src, original)
        if why:
            return (f"{src} is in COPIES as {original}'s text compiled once more, but it "
                    f"{why}. Give it a harness, or read it and record what you found in "
                    f"AUDITED in {script}.")
        if original not in covered and original not in AUDITED:
            return (f"{src} is {original}'s text, and {original} has neither a full harness "
                    f"nor an AUDITED entry, so nothing covers the copy either.")
        return None
    if src not in AUDITED:
        return (f"{src} is shipped, no harness runs it under the `full` check set, and it is "
                f"not in AUDITED. Either give it a harness, or read it and record what you "
                f"found in {script}. .clang-tidy's bugprone-signed-bitwise entry rests on one "
                f"of those two being true for every shipped source.")
    return None


def main():
    sources = {s.removeprefix("src/") for s in shipped_sources("lint-proof-cover")}
    covered = full_covered()
    stubs = stubbed_sources(sources)
    problems = []

    unpackaged = root_sources() - sources
    for name in sorted(set(NOT_YET_PACKAGED) & sources):
        problems.append(f"{name} is packaged now, so its NOT_YET_PACKAGED entry in "
                        f"{Path(__file__).name} is stale. Delete it.")
    for name in sorted(unpackaged & set(NOT_YET_PACKAGED)):
        if name not in covered:
            problems.append(f"{name} is in NOT_YET_PACKAGED, and no harness compiles it under "
                            f"the `full` check set.")
    unpackaged -= set(NOT_YET_PACKAGED)
    for name in sorted(unpackaged):
        problems.append(
            f"{name} is a library source, and no build in BUILDS packages it or a source that "
            f"includes it. Name a build that packages it in tools/shipped_sources.py's BUILDS, "
            f"or move a file no object packages out of the root."
        )

    for src in sorted(sources):
        problem = source_problem(src, covered, stubs)
        if problem:
            problems.append(problem)

    for name in sorted(set(AUDITED) & set(COPIES)):
        problems.append(f"{name} is in both AUDITED and COPIES. Keep one entry.")
    # A library source outside the shipped set is the build list's gap, which
    # the first loop names, so its entry is not reported as stale as well.
    for table, names in (("AUDITED", AUDITED), ("COPIES", COPIES)):
        for name in sorted(set(names) - sources - unpackaged):
            problems.append(f"{table} lists {name}, which is not a shipped source. Delete it.")

    if problems:
        for p in problems:
            print(f"lint-proof-cover: {p}")
        return 1

    line = (f"lint-proof-cover: {len(sources - set(AUDITED) - set(COPIES) - stubs)} shipped "
            f"sources compiled by a harness with the signed-overflow class on, "
            f"{len(COPIES)} copies of such a source or an audited one, "
            f"{len(AUDITED)} audited by hand")
    if NOT_YET_PACKAGED:
        line += (f", {len(NOT_YET_PACKAGED)} not yet packaged and compiled by such a "
                 f"harness")
    if stubs:
        line += (f", {len(stubs)} still stubs that carry a stub marker "
                 f"and hold no code to prove")
    print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
