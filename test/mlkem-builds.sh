#!/usr/bin/env bash
# The calls that make a host object run the vector NTT, checked the way
# test/chacha-builds.sh checks the vector ChaCha20's. `make check` runs
# it, and it is the catch target of the violations that drop a call
# (docs/decisions.md 101):
#
#   - a device object's mlkem.c, compiled without -DCH_CPU_RUNTIME, must
#     call mlkem_poly.c's two transforms, its cache of b1·zeta, its row
#     sums of base products and their reduction (docs/decisions.md 344),
#     its sum, its noise sampler, its reduction and its message expansion
#     and no vector entry;
#   - a host object's mlkem.c, for x86-64 and for arm64, must call
#     mlk_vector_ntt, mlk_vector_invntt, mlk_vector_mulcache_compute,
#     mlk_vector_basemul_sums, mlk_vector_sums_reduce, mlk_vector_add
#     (docs/decisions.md 214), mlk_vector_noise (docs/decisions.md 225),
#     mlk_vector_reduce and mlk_vector_frommsg (docs/decisions.md 232) and
#     none of mlkem_poly.c's nine, so every session runs the vector path;
#     and so must mlkem_avx2.c, its copy for the four-way Keccak, for
#     x86-64, the one target where that copy has a body;
#   - mlkem_avx2.c for x86-64 must call keccak_avx2.c's three entries and
#     not mlk_sample_ntt, so its rows run on the four-way Keccak, and it
#     must call mlk_sample_groups_avx2, its rejection step on AVX2
#     (docs/decisions.md 225), mlk_poly_frombytes_avx2 and
#     mlk_field_at_or_above_q_avx2, its ByteDecode12 and its modulus check
#     on AVX2, and not mlk_poly_frombytes, and mlk_poly_compress_10_avx2
#     and mlk_poly_compress_4_avx2, its compressions on AVX2
#     (docs/decisions.md 232), and
#     keccak_avx2.c must define the three; it must also call
#     keccak_avx2_shake256, so its noise runs on the four-way Keccak, and a
#     host object's mlkem.c for x86-64 must not (docs/decisions.md 312);
#     keccak_avx2.c and mlkem_avx2.c for x86-64 must call
#     both forms of the permutation, keccak_avx2_permute and
#     keccak_avx512_permute, which keccak_avx512.c must define, so the
#     choice on CH_CPU_AVX512 is in each (docs/decisions.md 311);
#     mldsa_avx2.c for x86-64 must call keccak_avx512.c's eight-way start
#     and permutation, which keccak_avx512.c must define, so a session
#     with CH_CPU_AVX512 samples A on eight states (docs/decisions.md 318),
#     and its entry for secret streams, keccak_avx512_shake256_x8, which
#     keccak_avx512.c must define too (docs/decisions.md 337);
#     for arm64 the three files of the four-way Keccak must
#     define no symbol; and no other source in src/ may include
#     keccak_avx2.h or call its entries (docs/decisions.md 107);
#   - mldsa_avx2.c for x86-64, ML-DSA-87's four-way sampler of A, must
#     call keccak_avx2.c's three entries, and mldsa.c and
#     mldsa_sign_steps.c for x86-64 must call it; for arm64 it must
#     define no symbol, and it is the one other source that may reach the
#     four-way Keccak (docs/decisions.md 178). Its entry must read the
#     lane orders of mldsa_rejection_table.h, so it keeps candidates on
#     AVX2 (docs/decisions.md 314). It must also call
#     keccak_avx2_shake256, the entry for the signer's secret streams, which
#     keccak_avx2.c must define, and mldsa_sign_steps.c for x86-64 must call
#     mlds_shake256_avx2 (docs/decisions.md 309);
#   - for arm64, mlkem.c must call mlk_sample_x3_neon, which samples the
#     rows of a session whose value states FEAT_SHA3 on three Keccak
#     states, and mlk_sample_ntt, which samples one entry at a time for any
#     other session (docs/decisions.md 309, 339 and 343),
#     mlkem_neon.c and mldsa_neon.c must call the entries of the three
#     states, which keccak_neon.c must define, and
#     mldsa.c and mldsa_sign_steps.c must call mld_sample_ntt_neon, and
#     mldsa_neon.c must call keccak_neon_shake256, which keccak_neon.c must
#     define, and mldsa_sign_steps.c must call mlds_shake256_neon
#     (docs/decisions.md 309 and 347), and mlkem_neon.c must call it too, and
#     mlkem.c must call mlk_shake256_neon for its noise (docs/decisions.md
#     357); keccak_neon_shake256's body must call
#     the three forms of the three states, and the form of EOR3 and plain NEON
#     must run EOR3 and no RAX1, XAR or BCAX (docs/decisions.md 244 and
#     347), and the SHA-3 form must run 12 lanes of chi as BCAX and 13 as
#     BIC and EOR (docs/decisions.md 358), and the SVE2 form must run 24
#     XAR and 12 BCAX on SVE registers, 13 lanes of chi as BIC and EOR,
#     EOR3 on NEON and no other SHA-3 or SVE instruction, and keep no SVE
#     register in memory (docs/decisions.md 359); for x86-64 the three files of the multi-state Keccak must
#     define no symbol;
#     and no other source in src/ may include keccak_neon.h or call its
#     entries (docs/decisions.md 198 and 343);
#   - for arm64, mlkem_sample.c must define mlk_sample_groups_neon, its
#     rejection step on NEON, and its mlk_sample_ntt must call it or hold
#     its TBL, so the entries keep their candidates on NEON, and
#     mlkem_neon.c must call it; for x86-64 mlkem_sample.c must define no
#     such symbol (docs/decisions.md 342);
#   - for arm64, mldsa_poly.c must define mld_sample_groups_neon, ML-DSA-87's
#     rejection step on NEON, and its mld_sample_ntt_cpu must call it or hold
#     its TBL, and mldsa_neon.c must call it; for x86-64 mldsa_poly.c must
#     define no such symbol (docs/decisions.md 346).
#
# The cross targets use the pinned clang, which make resolves, with no
# toolchain beside it, the way lint-wide-multiply compiles for them.
cd "$(dirname "$0")/.." || exit 1

work=$(mktemp -d -t chapulin_mlkem_XXXXXX)
trap 'rm -rf "$work"' EXIT
cc=${CC:-cc}

fail() {
    echo "mlkem-builds: $*" >&2
    exit 1
}

clang_rv=$(make -s --no-print-directory print-clang-rv)
[ -n "$clang_rv" ] || fail "no clang to cross-compile with; see the LLVM_MAJOR pin in tools/toolchain.env"

# The undefined symbols of one object, one name a line, with the leading
# underscore of a Mach-O name taken off.
undefined() { # $1 = object
    nm -u "$1" | awk '{ print $NF }' | sed 's/^_//'
}

# A device object's mlkem.c, on the host's own compiler.
"$cc" -std=c11 -O2 -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I. -c src/mlkem.c -o "$work/device.o" ||
    fail "src/mlkem.c does not compile without -DCH_CPU_RUNTIME"
calls=$(undefined "$work/device.o")
for symbol in mlk_poly_ntt mlk_poly_invntt mlk_poly_mulcache_compute mlk_poly_basemul_sums mlk_poly_sums_reduce mlk_poly_add \
    mlk_sample_cbd mlk_poly_reduce mlk_poly_frommsg; do
    grep -qx "$symbol" <<< "$calls" ||
        fail "src/mlkem.c without -DCH_CPU_RUNTIME does not call $symbol; a device object runs src/mlkem_poly.c's loops"
done
for symbol in mlk_vector_ntt mlk_vector_invntt mlk_vector_mulcache_compute mlk_vector_basemul_sums mlk_vector_sums_reduce mlk_vector_add \
    mlk_vector_noise mlk_vector_reduce mlk_vector_frommsg; do
    grep -qx "$symbol" <<< "$calls" &&
        fail "src/mlkem.c without -DCH_CPU_RUNTIME calls $symbol; a device object holds no vector path"
done

# A host object's source, asked of the pinned clang for x86-64 and arm64
# targets whatever the host. It writes $work/cross.o.
cross_object() { # $1 = target, $2 = source
    "$clang_rv" -target "$1" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. \
        -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -c "$2" -o "$work/cross.o" ||
        fail "$2 does not compile for a host object on $1"
}

# Whether the object in $work/cross.o calls the nine vector entries and
# none of the loops named by its arguments.
calls_vector_alone() { # $1 = what, then the loops' names in that object
    local what=$1
    shift
    calls=$(undefined "$work/cross.o")
    for symbol in mlk_vector_ntt mlk_vector_invntt mlk_vector_mulcache_compute mlk_vector_basemul_sums mlk_vector_sums_reduce \
        mlk_vector_add mlk_vector_noise mlk_vector_reduce mlk_vector_frommsg; do
        grep -qx "$symbol" <<< "$calls" ||
            fail "$what does not call $symbol; every session of a host object runs the vector NTT"
    done
    for symbol in "$@"; do
        grep -qx "$symbol" <<< "$calls" &&
            fail "$what calls $symbol; a host object runs the vector NTT in its place"
    done
    return 0
}

for target in x86_64-unknown-linux-gnu aarch64-none-elf; do
    cross_object "$target" src/mlkem.c
    calls_vector_alone "src/mlkem.c for $target" mlk_poly_ntt mlk_poly_invntt mlk_poly_mulcache_compute mlk_poly_basemul_sums \
        mlk_poly_sums_reduce mlk_poly_add mlk_sample_cbd mlk_poly_reduce mlk_poly_frommsg
done

# The copy for the four-way Keccak, and the Keccak it samples the matrix on.
keccak_avx2_entries=(keccak_avx2_shake128_start keccak_avx2_permute keccak_avx2_block)
cross_object x86_64-unknown-linux-gnu src/mlkem_avx2.c
calls_vector_alone "src/mlkem_avx2.c for x86-64" mlk_poly_ntt mlk_poly_invntt mlk_poly_mulcache_compute mlk_poly_basemul_sums \
    mlk_poly_sums_reduce mlk_poly_add mlk_sample_cbd mlk_poly_reduce mlk_poly_frommsg
grep -qx mlk_poly_frombytes <<< "$calls" &&
    fail "src/mlkem_avx2.c for x86-64 calls mlk_poly_frombytes; its ByteDecode12 runs on AVX2"
# The rows call the rejection step on AVX2, which the same object defines, so no undefined symbol
# names it. The pinned clang's assembly of the copy names the call, on any host: an objdump built
# for arm64 reads no x86-64 object.
"$clang_rv" -target x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 \
    -Isrc -Iinclude/chapulin -Iinclude -I. -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -S src/mlkem_avx2.c \
    -o "$work/cross.s" || fail "src/mlkem_avx2.c does not compile to assembly for x86-64"
grep -qE '^[[:space:]]+callq?[[:space:]]+mlk_sample_groups_avx2' "$work/cross.s" ||
    fail "src/mlkem_avx2.c for x86-64 does not call mlk_sample_groups_avx2; its rows keep candidates on AVX2"
grep -qE '^[[:space:]]+(callq?|jmp)[[:space:]]+mlk_poly_frombytes_avx2' "$work/cross.s" ||
    fail "src/mlkem_avx2.c for x86-64 does not call mlk_poly_frombytes_avx2; its ByteDecode12 runs on AVX2"
grep -qE '^[[:space:]]+(callq?|jmp)[[:space:]]+mlk_field_at_or_above_q_avx2' "$work/cross.s" ||
    fail "src/mlkem_avx2.c for x86-64 does not call mlk_field_at_or_above_q_avx2; its modulus check runs on AVX2"
for symbol in mlk_poly_compress_10_avx2 mlk_poly_compress_4_avx2; do
    grep -qE "^[[:space:]]+(callq?|jmp)[[:space:]]+$symbol" "$work/cross.s" ||
        fail "src/mlkem_avx2.c for x86-64 does not call $symbol; its compressions run on AVX2"
done
for symbol in "${keccak_avx2_entries[@]}"; do
    grep -qx "$symbol" <<< "$calls" ||
        fail "src/mlkem_avx2.c for x86-64 does not call $symbol; its rows run on the four-way Keccak"
done
# The copy's noise on the four-way Keccak, and mlkem.c's on one state (docs/decisions.md 312).
grep -qx keccak_avx2_shake256 <<< "$calls" ||
    fail "src/mlkem_avx2.c for x86-64 does not call keccak_avx2_shake256; its noise runs on the four-way Keccak"
cross_object x86_64-unknown-linux-gnu src/mlkem.c
undefined "$work/cross.o" | grep -qx keccak_avx2_shake256 &&
    fail "src/mlkem.c for x86-64 calls keccak_avx2_shake256; mlkem.c's noise runs on one state"
grep -qx mlk_sample_ntt <<< "$calls" &&
    fail "src/mlkem_avx2.c for x86-64 calls mlk_sample_ntt; its rows run on the four-way Keccak"
cross_object x86_64-unknown-linux-gnu src/keccak_avx2.c
defined=$(nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | sed 's/^_//')
for symbol in "${keccak_avx2_entries[@]}"; do
    grep -qx "$symbol" <<< "$defined" || fail "src/keccak_avx2.c for x86-64 does not define $symbol"
done
# ML-DSA-87's sampler of A on the four-way Keccak, and its two callers.
cross_object x86_64-unknown-linux-gnu src/mldsa_avx2.c
calls=$(undefined "$work/cross.o")
for symbol in "${keccak_avx2_entries[@]}"; do
    grep -qx "$symbol" <<< "$calls" ||
        fail "src/mldsa_avx2.c for x86-64 does not call $symbol; its entries of A run on the four-way Keccak"
done
# The entry keeps candidates on AVX2: clang inlines mld_sample_groups_avx2 into it, so its body reads
# the lane orders of mldsa_rejection_table.h (docs/decisions.md 314).
"$clang_rv" -target x86_64-unknown-linux-gnu -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 \
    -Isrc -Iinclude/chapulin -Iinclude -I. -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -S src/mldsa_avx2.c \
    -o "$work/cross.s" || fail "src/mldsa_avx2.c does not compile to assembly for x86-64"
awk '/^mld_sample_ntt_avx2:/ { on = 1 } on && /^\.Lfunc_end/ { on = 0 } on' "$work/cross.s" |
    grep -q MLD_REJECTION_ORDER ||
    fail "src/mldsa_avx2.c for x86-64 does not read MLD_REJECTION_ORDER in mld_sample_ntt_avx2; its entries keep candidates on AVX2"
for src in src/mldsa.c src/mldsa_sign_steps.c; do
    cross_object x86_64-unknown-linux-gnu "$src"
    undefined "$work/cross.o" | grep -qx mld_sample_ntt_avx2 ||
        fail "$src for x86-64 does not call mld_sample_ntt_avx2; a session with CH_CPU_AVX2 samples A on the four-way Keccak"
done
# The signer's secret streams on the four-way Keccak (docs/decisions.md 309).
cross_object x86_64-unknown-linux-gnu src/mldsa_avx2.c
undefined "$work/cross.o" | grep -qx keccak_avx2_shake256 ||
    fail "src/mldsa_avx2.c for x86-64 does not call keccak_avx2_shake256; the signer's secret streams run on the four-way Keccak"
cross_object x86_64-unknown-linux-gnu src/keccak_avx2.c
nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | sed 's/^_//' | grep -qx keccak_avx2_shake256 ||
    fail "src/keccak_avx2.c for x86-64 does not define keccak_avx2_shake256"
cross_object x86_64-unknown-linux-gnu src/mldsa_sign_steps.c
undefined "$work/cross.o" | grep -qx mlds_shake256_avx2 ||
    fail "src/mldsa_sign_steps.c for x86-64 does not call mlds_shake256_avx2; a session with CH_CPU_AVX2 squeezes y, s1 and s2 four or eight streams at a time"
# Both forms of the four-way permutation, chosen on CH_CPU_AVX512 inside each caller's object
# (docs/decisions.md 311). keccak_avx2.h's keccak_avx2_permute_cpu holds the one branch, so each
# object that inlines it names both kernels.
# mldsa_avx2.c runs the four-way form for a value without CH_CPU_AVX512 alone, so its object
# names the AVX2 form and the eight-way form (below).
for src in src/keccak_avx2.c src/mlkem_avx2.c; do
    cross_object x86_64-unknown-linux-gnu "$src"
    calls=$(undefined "$work/cross.o")
    grep -qx keccak_avx512_permute <<< "$calls" ||
        fail "$src for x86-64 does not call keccak_avx512_permute; a session with CH_CPU_AVX512 runs the AVX-512VL form"
done
cross_object x86_64-unknown-linux-gnu src/keccak_avx512.c
defined=$(nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | sed 's/^_//')
grep -qx keccak_avx512_permute <<< "$defined" ||
    fail "src/keccak_avx512.c for x86-64 does not define keccak_avx512_permute"
grep -qx keccak_avx512_permute_x8 <<< "$defined" ||
    fail "src/keccak_avx512.c for x86-64 does not define keccak_avx512_permute_x8"
# The sampler of A runs the eight-way Keccak under CH_CPU_AVX512 (docs/decisions.md 318).
cross_object x86_64-unknown-linux-gnu src/mldsa_avx2.c
calls=$(undefined "$work/cross.o")
for kernel in keccak_avx512_shake128_start_x8 keccak_avx512_permute_x8; do
    grep -qx "$kernel" <<< "$calls" ||
        fail "src/mldsa_avx2.c for x86-64 does not call $kernel; a session with CH_CPU_AVX512 samples A on the eight-way Keccak"
done
# The signer's secret streams on the eight-way Keccak under CH_CPU_AVX512 (docs/decisions.md 337).
grep -qx keccak_avx512_shake256_x8 <<< "$calls" ||
    fail "src/mldsa_avx2.c for x86-64 does not call keccak_avx512_shake256_x8; a session with CH_CPU_AVX512 squeezes y, s1 and s2 eight streams at a time"
grep -qx keccak_avx512_shake256_x8 <<< "$defined" ||
    fail "src/keccak_avx512.c for x86-64 does not define keccak_avx512_shake256_x8"
for src in src/mlkem_avx2.c src/keccak_avx2.c src/keccak_avx512.c src/mldsa_avx2.c; do
    cross_object aarch64-none-elf "$src"
    nm "$work/cross.o" | grep -qE '[[:space:]][A-TV-Z][[:space:]]' &&
        fail "$src for arm64 defines a symbol; an arm64 object holds no four-way Keccak"
done
# The multi-state Keccak of an arm64 host object, its two samplers, and
# their callers (docs/decisions.md 198 and 343). keccak_neon.h's inline
# entries call the ones below, the three states' for ML-KEM's matrix and
# ML-DSA-87's A.
keccak_neon_x3_entries=(keccak_neon_shake128_absorb_x3 keccak_neon_permute_x3 keccak_neon_block_x3)
cross_object aarch64-none-elf src/mlkem.c
undefined "$work/cross.o" | grep -qx mlk_sample_x3_neon ||
    fail "src/mlkem.c for arm64 does not call mlk_sample_x3_neon; a session whose value states FEAT_SHA3 samples its rows on the three Keccak states"
undefined "$work/cross.o" | grep -qx mlk_sample_ntt ||
    fail "src/mlkem.c for arm64 does not call mlk_sample_ntt; without the SHA-3 instructions its rows sample one entry at a time (docs/decisions.md 309)"
for src in src/mldsa.c src/mldsa_sign_steps.c; do
    cross_object aarch64-none-elf "$src"
    undefined "$work/cross.o" | grep -qx mld_sample_ntt_neon ||
        fail "$src for arm64 does not call mld_sample_ntt_neon; a session whose value states FEAT_SHA3 samples A on the three Keccak states"
done
# The signer's secret streams on the three Keccak states (docs/decisions.md 309 and 347).
cross_object aarch64-none-elf src/mldsa_sign_steps.c
undefined "$work/cross.o" | grep -qx mlds_shake256_neon ||
    fail "src/mldsa_sign_steps.c for arm64 does not call mlds_shake256_neon; the signer squeezes y, s1 and s2 three streams at a time"
cross_object aarch64-none-elf src/mldsa_neon.c
undefined "$work/cross.o" | grep -qx keccak_neon_shake256 ||
    fail "src/mldsa_neon.c for arm64 does not call keccak_neon_shake256; the signer's secret streams run on the three Keccak states"
# K-PKE's noise on the three Keccak states (docs/decisions.md 357).
cross_object aarch64-none-elf src/mlkem.c
undefined "$work/cross.o" | grep -qx mlk_shake256_neon ||
    fail "src/mlkem.c for arm64 does not call mlk_shake256_neon; K-PKE draws its noise three streams at a time"
cross_object aarch64-none-elf src/mlkem_neon.c
undefined "$work/cross.o" | grep -qx keccak_neon_shake256 ||
    fail "src/mlkem_neon.c for arm64 does not call keccak_neon_shake256; K-PKE's noise streams run on the three Keccak states"
for src in src/mldsa_neon.c src/mlkem_neon.c; do
    cross_object aarch64-none-elf "$src"
    calls=$(undefined "$work/cross.o")
    for symbol in "${keccak_neon_x3_entries[@]}"; do
        grep -qx "$symbol" <<< "$calls" ||
            fail "$src for arm64 does not call $symbol; its entries run on the three Keccak states"
    done
done
# The rejection step on NEON (docs/decisions.md 342). mlk_sample_ntt's stream may hold the step
# inline, so the check reads mlk_sample_ntt's assembly for the call or for TBL, which only the step
# runs there.
cross_object aarch64-none-elf src/mlkem_neon.c
undefined "$work/cross.o" | grep -qx mlk_sample_groups_neon ||
    fail "src/mlkem_neon.c for arm64 does not call mlk_sample_groups_neon; its blocks keep their candidates on NEON"
cross_object aarch64-none-elf src/mlkem_sample.c
nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | grep -qx mlk_sample_groups_neon ||
    fail "src/mlkem_sample.c for arm64 does not define mlk_sample_groups_neon"
"$clang_rv" -target aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 \
    -Isrc -Iinclude/chapulin -Iinclude -I. -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -S src/mlkem_sample.c \
    -o "$work/cross.s" || fail "src/mlkem_sample.c does not compile to assembly for arm64"
awk '/^mlk_sample_ntt:/ { body = 1 } body && /^\.Lfunc_end/ { exit } body' "$work/cross.s" |
    grep -qE '^[[:space:]]+(bl[[:space:]]+mlk_sample_groups_neon|tbl[[:space:]])' ||
    fail "src/mlkem_sample.c's mlk_sample_ntt for arm64 runs no step of mlk_sample_groups_neon; its entries keep their candidates on NEON"
cross_object x86_64-unknown-linux-gnu src/mlkem_sample.c
nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | grep -qx mlk_sample_groups_neon &&
    fail "src/mlkem_sample.c for x86-64 defines mlk_sample_groups_neon; an x86-64 object holds no NEON step"
# ML-DSA-87's step on its A, by the same rules (docs/decisions.md 346).
cross_object aarch64-none-elf src/mldsa_neon.c
undefined "$work/cross.o" | grep -qx mld_sample_groups_neon ||
    fail "src/mldsa_neon.c for arm64 does not call mld_sample_groups_neon; its blocks keep their candidates on NEON"
cross_object aarch64-none-elf src/mldsa_poly.c
nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | grep -qx mld_sample_groups_neon ||
    fail "src/mldsa_poly.c for arm64 does not define mld_sample_groups_neon"
"$clang_rv" -target aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 \
    -Isrc -Iinclude/chapulin -Iinclude -I. -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -S src/mldsa_poly.c \
    -o "$work/cross.s" || fail "src/mldsa_poly.c does not compile to assembly for arm64"
awk '/^mld_sample_ntt_cpu:/ { body = 1 } body && /^\.Lfunc_end/ { exit } body' "$work/cross.s" |
    grep -qE '^[[:space:]]+(bl[[:space:]]+mld_sample_groups_neon|tbl[[:space:]])' ||
    fail "src/mldsa_poly.c's mld_sample_ntt_cpu for arm64 runs no step of mld_sample_groups_neon; its entries keep their candidates on NEON"
cross_object x86_64-unknown-linux-gnu src/mldsa_poly.c
nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | grep -qx mld_sample_groups_neon &&
    fail "src/mldsa_poly.c for x86-64 defines mld_sample_groups_neon; an x86-64 object holds no NEON step"
cross_object aarch64-none-elf src/keccak_neon.c
defined=$(nm "$work/cross.o" | awk '$2 == "T" { print $3 }' | sed 's/^_//')
for symbol in keccak_neon_shake128_absorb keccak_neon_permute keccak_neon_permute_sha3 \
    "${keccak_neon_x3_entries[@]}" keccak_neon_permute_x3_eor3 keccak_neon_permute_x3_sve2 keccak_neon_block \
    keccak_neon_shake256; do
    grep -qx "$symbol" <<< "$defined" || fail "src/keccak_neon.c for arm64 does not define $symbol"
done
# The secret streams' forms (docs/decisions.md 347 and 359). CH_CPU_CONSTANT_TIME_EOR3 states the timing
# of EOR3 alone (docs/decisions.md 244), so the form it picks runs no other SHA-3 instruction, and
# the body reaches each form through keccak_neon_permute_x3_cpu's one branch.
"$clang_rv" -target aarch64-none-elf -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 \
    -Isrc -Iinclude/chapulin -Iinclude -I. -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -S src/keccak_neon.c \
    -o "$work/cross.s" || fail "src/keccak_neon.c does not compile to assembly for arm64"
function_body() { # $1 = a function of $work/cross.s
    awk -v name="$1:" '$1 == name { body = 1; next } body && /^\.Lfunc_end/ { exit } body' "$work/cross.s"
}
squeeze=$(function_body keccak_neon_shake256_squeeze)
for symbol in keccak_neon_permute_x3 keccak_neon_permute_x3_eor3 keccak_neon_permute_x3_sve2; do
    grep -qE "^[[:space:]]+bl[[:space:]]+$symbol\$" <<< "$squeeze" ||
        fail "src/keccak_neon.c's keccak_neon_shake256_squeeze for arm64 does not call $symbol; the secret streams run the form each bit states"
done
eor3_form=$(function_body keccak_neon_permute_x3_eor3)
grep -qE '^[[:space:]]+eor3[[:space:]]' <<< "$eor3_form" ||
    fail "src/keccak_neon.c's keccak_neon_permute_x3_eor3 for arm64 runs no EOR3"
grep -qE '^[[:space:]]+(rax1|xar|bcax)[[:space:]]' <<< "$eor3_form" &&
    fail "src/keccak_neon.c's keccak_neon_permute_x3_eor3 for arm64 runs RAX1, XAR or BCAX, whose timing CH_CPU_CONSTANT_TIME_EOR3 does not state"
# The SHA-3 form runs chi's 12 odd lanes as BCAX, which a Neoverse N2 runs on V0 alone, and its 13
# even lanes as BIC and EOR, which it runs on V0 or V1 (docs/decisions.md 358). A compiler that
# joins a held BIC and its EOR into BCAX leaves every stream the same, so the script counts both.
sha3_form=$(function_body keccak_neon_permute_x3)
{ [ "$(grep -cE '^[[:space:]]+bcax[[:space:]]' <<< "$sha3_form")" = 12 ] &&
    [ "$(grep -cE '^[[:space:]]+bic[[:space:]]+v' <<< "$sha3_form")" = 13 ]; } ||
    fail "src/keccak_neon.c's keccak_neon_permute_x3 for arm64 does not run 12 lanes of chi as BCAX and 13 as BIC and EOR"
# The SVE2 form (docs/decisions.md 359) runs rho's 24 lanes as XAR and chi's 12 odd lanes as BCAX
# on SVE registers, and chi's 13 even lanes as BIC and EOR. Its EOR3 is NEON's, the one SHA-3
# instruction CH_CPU_CONSTANT_TIME_EOR3 states the timing of, and it runs no other on NEON. It
# runs no SVE instruction but those two, and keeps no SVE register in memory, so no slot of its
# frame grows with the vector length.
sve2_form=$(function_body keccak_neon_permute_x3_sve2)
{ [ "$(grep -cE '^[[:space:]]+xar[[:space:]]+z[0-9]+\.d' <<< "$sve2_form")" = 24 ] &&
    [ "$(grep -cE '^[[:space:]]+bcax[[:space:]]+z[0-9]+\.d' <<< "$sve2_form")" = 12 ] &&
    [ "$(grep -cE '^[[:space:]]+bic[[:space:]]+v' <<< "$sve2_form")" = 13 ]; } ||
    fail "src/keccak_neon.c's keccak_neon_permute_x3_sve2 for arm64 does not run 24 lanes of rho as XAR and 12 of chi as BCAX on SVE registers, and 13 of chi as BIC and EOR"
grep -qE '^[[:space:]]+eor3[[:space:]]+v' <<< "$sve2_form" ||
    fail "src/keccak_neon.c's keccak_neon_permute_x3_sve2 for arm64 runs no EOR3 on NEON"
grep -qE '^[[:space:]]+(rax1|xar|bcax)[[:space:]]+v' <<< "$sve2_form" &&
    fail "src/keccak_neon.c's keccak_neon_permute_x3_sve2 for arm64 runs RAX1, XAR or BCAX on NEON, whose timing CH_CPU_CONSTANT_TIME_EOR3 does not state"
grep -vE '^[[:space:]]+(xar|bcax)[[:space:]]+z' <<< "$sve2_form" |
    grep -qE '[[:space:],]([zp][0-9]+(\.[bhsdq])?|addvl|addpl|rdvl)([[:space:],]|$)' &&
    fail "src/keccak_neon.c's keccak_neon_permute_x3_sve2 for arm64 runs an SVE instruction other than XAR and BCAX, or keeps an SVE register in memory"
for src in src/keccak_neon.c src/mlkem_neon.c src/mldsa_neon.c; do
    cross_object x86_64-unknown-linux-gnu "$src"
    nm "$work/cross.o" | grep -qE '[[:space:]][A-TV-Z][[:space:]]' &&
        fail "$src for x86-64 defines a symbol; an x86-64 object holds no NEON Keccak"
done
# The two samplers alone reach the multi-state Keccak. Its entries take
# public input alone, but keccak_neon_shake256, which wipes what a secret
# leaves (keccak_neon.h, docs/decisions.md 309 and 347).
others=$(cd src && git ls-files -- '*.c' '*.h' | grep -vxE 'keccak_neon(_round|_round_steps|_x3)?\.[ch]|mlkem_neon\.[ch]|mldsa_neon\.[ch]' |
    xargs grep -lE '#[[:space:]]*include[[:space:]]*"keccak_neon\.h"|keccak_neon_[a-z0-9_]+[[:space:]]*\(' || true)
[ -z "$others" ] ||
    fail "$(tr '\n' ' ' <<< "$others")reach the multi-state Keccak, which src/mlkem_neon.[ch] and src/mldsa_neon.[ch] alone may call: its entries but one take public input alone"
# The copy and mldsa_avx2.c alone reach the four-way Keccak: no other
# source in src/ includes its header or calls its entries. Its lanes stay in
# stack slots no wipe clears, so its entries take public input alone, but
# keccak_avx2_shake256, which wipes them (keccak_avx2.h, docs/decisions.md
# 309).
others=$(cd src && git ls-files -- '*.c' '*.h' | grep -vxE 'keccak_avx2\.[ch]|keccak_avx512\.c|mlkem_avx2\.c|mldsa_avx2\.c' |
    xargs grep -lE '#[[:space:]]*include[[:space:]]*"keccak_avx2\.h"|keccak_avx2_[a-z0-9_]+[[:space:]]*\(' || true)
[ -z "$others" ] ||
    fail "$(tr '\n' ' ' <<< "$others")reach the four-way Keccak, which src/mlkem_avx2.c's row sampler and src/mldsa_avx2.c alone may call: its entries but one take public input alone"

echo "mlkem-builds: a device object's src/mlkem.c calls src/mlkem_poly.c's loops alone, a host object's src/mlkem.c and its copy call the eight vector entries and none of the loops, and the x86-64 copy and ML-DSA-87's matrix sample their rows on the four-way Keccak, in either of its forms, which an arm64 object does not hold, the copy squeezes its noise on it, both keep their candidates on AVX2, the copy reads its ByteDecode12 fields on AVX2, an arm64 object samples ML-KEM's matrix and ML-DSA-87's A on the three Keccak states and squeezes the signer's secret streams and K-PKE's noise on them, whose form for the EOR3 bit runs EOR3 alone of the SHA-3 instructions, whose SHA-3 form runs 12 lanes of chi as BCAX and 13 as BIC and EOR, and whose SVE2 form runs XAR and BCAX on SVE registers and keeps none in memory, and its samplers keep ML-KEM's and ML-DSA-87's candidates on NEON"
