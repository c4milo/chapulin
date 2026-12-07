#!/usr/bin/env bash
# chacha20_vector.h's two refusals, the calls that make a host object run
# the vector ChaCha20, and the x86-64 kernel's instructions in its own
# file, checked the way test/widemul-builds.sh checks ct.h's rules for a
# host object. `make check` runs it, and it is the catch target of the
# violations that drop a refusal or a call
# (https://github.com/c4milo/chapulin/issues/181, docs/decisions.md 89).
#
# Each rule is checked on its own, beside a build the same compiler must
# accept, so a failure here is the rule and not a missing header:
#
#   - for the Cortex-M3, which has neither NEON nor SSE2, the header must
#     not compile;
#   - for big-endian AArch64, which has NEON, the header must not compile,
#     and for little-endian AArch64 it must;
#   - a device object's chacha20.c, compiled without -DCH_CPU_RUNTIME,
#     must call no vector path, and its poly1305.c must call no vector
#     Poly1305, with -DCH_NATIVE_WIDEMUL and without it: a device object
#     holds the portable loops alone (docs/decisions.md 83 and 89).
#     test/widemul-builds.sh holds a host object's Poly1305;
#   - in a host object, chacha20_xor must call chacha20_vector_xor, so no
#     session runs the portable loop under the vector name, and on x86-64
#     it must call neither kernel: it takes no description of the CPU, so
#     it runs the path every CPU has. chacha20_xor_cpu, which takes a
#     session's ch_cfg.cpu, must call chacha20_vector_xor, on x86-64 both
#     kernels too, and on arm64 no kernel. A use_avx2 or use_avx512 that
#     answers one value for every session leaves one of the calls out, so
#     this holds both answers; bin/x86_kernels_test holds which bit gives
#     which;
#   - for x86-64, with no instruction flag, chacha20_avx2.c must define
#     chacha20_avx2_xor and hold 256-bit instructions, which its target
#     attribute turns on, and chacha20_avx512.c must define
#     chacha20_avx512_xor on 512-bit registers and call
#     avx512_wipe_registers, row_pass and pass_with_rows, so the key the
#     entry loads is dead once it is stored (docs/decisions.md 228), while
#     chacha20.c and chacha20_vector.c hold
#     neither, so the rest of the object runs on any x86-64 CPU; and for
#     arm64, the two kernels' files must define nothing (docs/decisions.md
#     90);
#   - for arm64, chacha20_xor_cpu must call chacha20_sve2_xor, the
#     128-bit path's SVE2 copy, and chacha20_xor must not, since it takes
#     no description of the CPU; chacha20_sve2.c must define
#     chacha20_sve2_xor and hold XAR on SVE registers, which its target
#     attribute turns on, while chacha20.c and chacha20_vector.c hold no
#     SVE instruction; and for x86-64 the copy's file must define nothing
#     and chacha20_xor_cpu call nothing of it (docs/decisions.md 242);
#   - the same for the AVX2 Poly1305, the AEAD's other half
#     (docs/decisions.md 110): for x86-64, poly1305_avx2_native.c must
#     define poly1305_avx2_blocks_native on 256-bit registers, and
#     poly1305_native.c must call it and hold no 256-bit instruction
#     itself, as poly1305_vector_native.c must hold none; for arm64,
#     poly1305_avx2_native.c must define nothing and poly1305_native.c call
#     nothing of it; and poly1305.c under its own names, and its native copy
#     under -DCH_CT_WIDEMUL, which turns the vector paths off, must call
#     no AVX2 entry on either target;
#   - the same for the AVX-512 IFMA Poly1305: for x86-64,
#     poly1305_ifma_native.c must define poly1305_ifma_blocks_native on
#     512-bit registers and call avx512_wipe_registers, poly1305_native.c
#     must call it, and aead.c, whose MAC runs widemul.h's dispatcher, must
#     call poly1305_update_ifma_native and poly1305_update_avx2_native, so a
#     predicate that answers one value for every session leaves one out,
#     and under -DCH_CT_WIDEMUL must compile and call neither, since the
#     native copy then defines neither;
#     for arm64 the file must define nothing and nothing call it, and
#     poly1305.c under its own names, and its native copy under
#     -DCH_CT_WIDEMUL, must call no IFMA entry on either target;
#   - for x86-64, each Poly1305 entry that wipes the stack below its own
#     frame must write zero to the word of that frame, under its own names
#     and in the native copy, so the frame keeps no register that the
#     compiler pushes to align it; and rec_seal and rec_open must call
#     nonce_of, on x86-64 and arm64, so neither reads a byte of the nonce
#     (docs/decisions.md 292);
#   - for x86-64, each other entry that calls its body and then the wipe
#     below must write zero to the same word: the entries of chacha20.c,
#     sha256.c, sha512.c, sha3.c, x25519.c and its wide copy, gcm_hw.c and
#     gcm_vaes.c, in a device object and in a host object
#     (docs/decisions.md 293);
#   - for x86-64, avx512_wipe.c must define avx512_wipe_registers, whose
#     body zeros each of the 32 vector registers with a VPXORD of the
#     register with itself and each of k1 to k7 with a KXORW, and for
#     arm64 it must define nothing.
#
# The cross targets use the pinned clang, which make resolves, with no
# toolchain beside it, the way lint-wide-multiply compiles for them.
cd "$(dirname "$0")/.." || exit 1

work=$(mktemp -d -t chapulin_chacha_XXXXXX)
trap 'rm -rf "$work"' EXIT
tu=$work/header.c
printf '#define CH_CPU_RUNTIME\n#include "src/chacha20_vector.h"\n' > "$tu"
cc=${CC:-cc}

clang_rv=$(make -s --no-print-directory print-clang-rv)
if [ -z "$clang_rv" ]; then
    echo "chacha-builds: no clang to cross-compile with; see the LLVM_MAJOR pin in tools/toolchain.env" >&2
    exit 1
fi

# One compile of the header for a target, syntax only.
header_builds() { # $1... = target flags
    "$clang_rv" "$@" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. \
        -fsyntax-only "$tu" 2>/dev/null
}

if header_builds -target thumbv7m-none-eabi -mcpu=cortex-m3; then
    echo "chacha-builds: src/chacha20_vector.h compiled for the Cortex-M3; it must refuse a target with neither NEON nor SSE2" >&2
    exit 1
fi
if ! header_builds -target aarch64-none-elf -march=armv8-a; then
    echo "chacha-builds: src/chacha20_vector.h must compile for little-endian AArch64" >&2
    exit 1
fi
if header_builds -target aarch64_be-none-elf -march=armv8-a; then
    echo "chacha-builds: src/chacha20_vector.h compiled for big-endian AArch64; it must refuse a big-endian target" >&2
    exit 1
fi

# Whether a device object's source calls a symbol, read from the undefined
# symbols nm lists. Mach-O names carry a leading underscore.
device_calls() { # $1 = source, $2 = symbol, $3... = extra flags
    local src=$1 symbol=$2
    shift 2
    "$cc" -std=c11 -O2 -DCH_RAND_EXTERN -Isrc -Iinclude/chapulin -Iinclude -I. "$@" -c "$src" -o "$work/device.o" || exit 1
    nm -u "$work/device.o" | grep -qE "(^|[[:space:]_])$symbol\$"
}

for symbol in chacha20_vector_xor chacha20_avx2_xor; do
    if device_calls src/chacha20.c "$symbol"; then
        echo "chacha-builds: src/chacha20.c without -DCH_CPU_RUNTIME calls $symbol; a device object runs the portable loop alone" >&2
        exit 1
    fi
done
for symbol in poly1305_vector_blocks poly1305_vector_blocks_native; do
    if device_calls src/poly1305.c "$symbol" || device_calls src/poly1305.c "$symbol" -DCH_NATIVE_WIDEMUL; then
        echo "chacha-builds: src/poly1305.c without -DCH_CPU_RUNTIME calls $symbol; a device object runs the portable loop alone" >&2
        exit 1
    fi
done

# A host object's source, asked of the pinned clang for x86-64 and arm64
# targets whatever the host, as the header checks above are.
cross_object() { # $1 = target, $2 = source, $3... = extra flags; writes $work/cross.o and $work/cross.s
    local target=$1 src=$2
    shift 2
    "$clang_rv" -target "$target" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. \
        -DCH_CPU_RUNTIME "$@" -c "$src" -o "$work/cross.o" || exit 1
    "$clang_rv" -target "$target" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. \
        -DCH_CPU_RUNTIME "$@" -S "$src" -o "$work/cross.s" || exit 1
}

# Whether the body of one function in $work/cross.s names a symbol: the
# lines from the function's label to its .size directive, which clang
# writes for these ELF targets. It fails the script when the function has
# no body there, so a renamed function cannot pass by being absent.
body_names() { # $1 = function, $2 = symbol
    awk -v f="$1" -v s="$2" '
        $0 ~ "^" f ":" { inside = 1; seen = 1; next }
        inside && $0 ~ "^[[:space:]]*\\.size[[:space:]]+" f "," { inside = 0 }
        inside && index($0, s) { found = 1 }
        END { if (!seen) exit 2; exit !found }' "$work/cross.s"
    case $? in
    0) return 0 ;;
    1) return 1 ;;
    *)
        echo "chacha-builds: src/chacha20.c for a host object defines no $1" >&2
        exit 1
        ;;
    esac
}

# Whether a line of one function's body in $work/cross.s matches an
# extended regular expression, by body_names' rule for the body.
body_matches() { # $1 = function, $2 = expression
    awk -v f="$1" -v r="$2" '
        $0 ~ "^" f ":" { inside = 1; seen = 1; next }
        inside && $0 ~ "^[[:space:]]*\\.size[[:space:]]+" f "," { inside = 0 }
        inside && $0 ~ r { found = 1 }
        END { if (!seen) exit 2; exit !found }' "$work/cross.s"
    case $? in
    0) return 0 ;;
    1) return 1 ;;
    *)
        echo "chacha-builds: the object for a host object defines no $1" >&2
        exit 1
        ;;
    esac
}

x86=x86_64-unknown-linux-gnu
arm64=aarch64-none-elf
for target in "$x86" "$arm64"; do
    cross_object "$target" src/chacha20.c
    if ! body_names chacha20_xor chacha20_vector_xor; then
        echo "chacha-builds: chacha20_xor for a host object on $target does not call chacha20_vector_xor" >&2
        exit 1
    fi
    for kernel in chacha20_avx2_xor chacha20_avx512_xor; do
        if body_names chacha20_xor "$kernel"; then
            echo "chacha-builds: chacha20_xor for a host object on $target calls $kernel; it takes no description of the CPU" >&2
            exit 1
        fi
    done
    if ! body_names chacha20_xor_cpu chacha20_vector_xor; then
        echo "chacha-builds: chacha20_xor_cpu on $target does not call chacha20_vector_xor; a session without CH_CPU_AVX2 runs it" >&2
        exit 1
    fi
done
cross_object "$x86" src/chacha20.c
if ! body_names chacha20_xor_cpu chacha20_avx2_xor; then
    echo "chacha-builds: chacha20_xor_cpu for x86-64 does not call the AVX2 kernel; a session with CH_CPU_AVX2 runs it" >&2
    exit 1
fi
if ! body_names chacha20_xor_cpu chacha20_avx512_xor; then
    echo "chacha-builds: chacha20_xor_cpu for x86-64 does not call the AVX-512 kernel; a session with CH_CPU_AVX512_IFMA runs it" >&2
    exit 1
fi
cross_object "$arm64" src/chacha20.c
for kernel in chacha20_avx2_xor chacha20_avx512_xor; do
    if body_names chacha20_xor_cpu "$kernel"; then
        echo "chacha-builds: chacha20_xor_cpu for arm64 calls $kernel, which has a body on x86-64 alone" >&2
        exit 1
    fi
done

# The SVE2 copy of the 128-bit path, which a session with CH_CPU_SVE2
# runs on arm64. An SVE register is z0 to z31 and a predicate p0 to p15;
# the NEON path names its registers v0 to v31.
cross_object "$arm64" src/chacha20.c
if ! body_names chacha20_xor_cpu chacha20_sve2_xor; then
    echo "chacha-builds: chacha20_xor_cpu for arm64 does not call chacha20_sve2_xor; a session with CH_CPU_SVE2 runs it" >&2
    exit 1
fi
if body_names chacha20_xor chacha20_sve2_xor; then
    echo "chacha-builds: chacha20_xor for arm64 calls chacha20_sve2_xor; it takes no description of the CPU" >&2
    exit 1
fi
cross_object "$x86" src/chacha20.c
if body_names chacha20_xor_cpu chacha20_sve2_xor; then
    echo "chacha-builds: chacha20_xor_cpu for x86-64 calls chacha20_sve2_xor, which has a body on arm64 alone" >&2
    exit 1
fi
cross_object "$arm64" src/chacha20_sve2.c
if ! nm "$work/cross.o" | grep -qE '[[:space:]]T[[:space:]]_?chacha20_sve2_xor$' ||
    ! grep -qE '[[:space:]]xar[[:space:]]+z[0-9]+\.s' "$work/cross.s"; then
    echo "chacha-builds: src/chacha20_sve2.c for arm64 must define chacha20_sve2_xor with XAR on SVE registers" >&2
    exit 1
fi
for src in src/chacha20.c src/chacha20_vector.c; do
    cross_object "$arm64" "$src"
    if grep -qE '[[:space:],]([zp][0-9]+\.[bhsdq]|xar)([[:space:],]|$)' "$work/cross.s"; then
        echo "chacha-builds: $src for arm64 holds an SVE instruction; only src/chacha20_sve2.c may" >&2
        exit 1
    fi
done
cross_object "$x86" src/chacha20_sve2.c
if nm "$work/cross.o" | grep -q chacha20_sve2_xor; then
    echo "chacha-builds: src/chacha20_sve2.c for x86-64 defines chacha20_sve2_xor; it has a body on arm64 alone" >&2
    exit 1
fi

# The AVX2 kernel's instructions.
cross_object "$x86" src/chacha20_avx2.c
if ! nm "$work/cross.o" | grep -qE '[[:space:]]T[[:space:]]_?chacha20_avx2_xor$' ||
    ! grep -q '%ymm' "$work/cross.s"; then
    echo "chacha-builds: src/chacha20_avx2.c for x86-64 must define chacha20_avx2_xor on 256-bit registers" >&2
    exit 1
fi
for src in src/chacha20.c src/chacha20_vector.c; do
    cross_object "$x86" "$src"
    if grep -qE '%[yz]mm' "$work/cross.s"; then
        echo "chacha-builds: $src for x86-64 holds a 256-bit or 512-bit instruction; only the kernels' files may" >&2
        exit 1
    fi
done
cross_object "$arm64" src/chacha20_avx2.c
if nm "$work/cross.o" | grep -q chacha20_avx2_xor; then
    echo "chacha-builds: src/chacha20_avx2.c for arm64 defines chacha20_avx2_xor; it has a body on x86-64 alone" >&2
    exit 1
fi

# The AVX-512 kernel's instructions, and the wipe of the registers it ran
# the key through, which it calls before it returns.
cross_object "$x86" src/chacha20_avx512.c
if ! nm "$work/cross.o" | grep -qE '[[:space:]]T[[:space:]]_?chacha20_avx512_xor$' ||
    ! grep -q '%zmm' "$work/cross.s"; then
    echo "chacha-builds: src/chacha20_avx512.c for x86-64 must define chacha20_avx512_xor on 512-bit registers" >&2
    exit 1
fi
if ! body_names chacha20_avx512_xor avx512_wipe_registers; then
    echo "chacha-builds: chacha20_avx512_xor for x86-64 does not call avx512_wipe_registers, so the key stays in the vector registers" >&2
    exit 1
fi
# The functions that read the input words run out of line, so the entry
# reads none of them. Where clang inlined row_pass and pass_with_rows, it
# kept the key the entry loaded in a register for their reads, and saved
# a copy of it in the entry's frame across the calls of pass
# (docs/decisions.md 228).
for reader in row_pass pass_with_rows; do
    if ! body_names chacha20_avx512_xor "$reader"; then
        echo "chacha-builds: chacha20_avx512_xor for x86-64 does not call $reader; inlined, its reads of the words let the compiler keep the key in a register and save it in the entry's frame" >&2
        exit 1
    fi
done
# The AVX-512 one pass (docs/decisions.md 226): its seal ends with the
# wipe of the registers, and its open ends on chacha20_avx512_xor, which
# ends with it.
cross_object "$x86" src/aead_avx512.c
if ! grep -q '%zmm' "$work/cross.s" || ! body_names aead_avx512_seal avx512_wipe_registers ||
    ! body_names aead_avx512_open chacha20_avx512_xor; then
    echo "chacha-builds: src/aead_avx512.c for x86-64 must run on 512-bit registers, its seal must call avx512_wipe_registers and its open chacha20_avx512_xor, so the key leaves the vector registers" >&2
    exit 1
fi
cross_object "$arm64" src/aead_avx512.c
if nm "$work/cross.o" | grep -q aead_avx512; then
    echo "chacha-builds: src/aead_avx512.c for arm64 defines the AVX-512 one pass; it has a body on x86-64 alone" >&2
    exit 1
fi
cross_object "$arm64" src/chacha20_avx512.c
if nm "$work/cross.o" | grep -q chacha20_avx512_xor; then
    echo "chacha-builds: src/chacha20_avx512.c for arm64 defines chacha20_avx512_xor; it has a body on x86-64 alone" >&2
    exit 1
fi

# The AVX2 Poly1305's instructions, and the one copy that calls it.
cross_object "$x86" src/poly1305_avx2_native.c
if ! nm "$work/cross.o" | grep -qE '[[:space:]]T[[:space:]]_?poly1305_avx2_blocks_native$' ||
    ! grep -q '%ymm' "$work/cross.s"; then
    echo "chacha-builds: src/poly1305_avx2_native.c for x86-64 must define poly1305_avx2_blocks_native on 256-bit registers" >&2
    exit 1
fi
cross_object "$x86" src/poly1305_native.c
if ! nm -u "$work/cross.o" | grep -qE '(^|[[:space:]_])poly1305_avx2_blocks_native$'; then
    echo "chacha-builds: src/poly1305_native.c for x86-64 does not call poly1305_avx2_blocks_native; a session with CH_CPU_AVX2 and the multiply bit runs it" >&2
    exit 1
fi
for src in src/poly1305_native.c src/poly1305_vector_native.c; do
    cross_object "$x86" "$src"
    if grep -qE '%[yz]mm' "$work/cross.s"; then
        echo "chacha-builds: $src for x86-64 holds a 256-bit or 512-bit instruction; only the kernels' copies may" >&2
        exit 1
    fi
done
cross_object "$arm64" src/poly1305_avx2_native.c
if nm "$work/cross.o" | grep -q poly1305_avx2; then
    echo "chacha-builds: src/poly1305_avx2_native.c for arm64 defines the AVX2 Poly1305; it has a body on x86-64 alone" >&2
    exit 1
fi
for target in "$x86" "$arm64"; do
    for build in "src/poly1305.c" "src/poly1305_native.c -DCH_CT_WIDEMUL"; do
        # shellcheck disable=SC2086
        "$clang_rv" -target "$target" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 \
            -Isrc -Iinclude/chapulin -Iinclude -I. -DCH_CPU_RUNTIME -c $build -o "$work/cross.o" || exit 1
        if nm "$work/cross.o" | grep -qE 'poly1305_avx2|poly1305_ifma'; then
            echo "chacha-builds: $build for $target defines or calls an AVX2 or IFMA Poly1305 entry; only the native copy on x86-64 may" >&2
            exit 1
        fi
    done
done
cross_object "$arm64" src/poly1305_native.c
if nm "$work/cross.o" | grep -qE 'poly1305_avx2|poly1305_ifma'; then
    echo "chacha-builds: src/poly1305_native.c for arm64 defines or calls an AVX2 or IFMA Poly1305 entry; the kernels have a body on x86-64 alone" >&2
    exit 1
fi

# The AVX-512 IFMA Poly1305's instructions, the wipe of the registers it
# ran the powers of r through, the one copy that calls it, and the
# dispatcher that runs that copy's update.
cross_object "$x86" src/poly1305_ifma_native.c
if ! nm "$work/cross.o" | grep -qE '[[:space:]]T[[:space:]]_?poly1305_ifma_blocks_native$' ||
    ! grep -q '%zmm' "$work/cross.s"; then
    echo "chacha-builds: src/poly1305_ifma_native.c for x86-64 must define poly1305_ifma_blocks_native on 512-bit registers" >&2
    exit 1
fi
if ! body_names poly1305_ifma_blocks_native avx512_wipe_registers; then
    echo "chacha-builds: poly1305_ifma_blocks_native for x86-64 does not call avx512_wipe_registers, so the powers of r stay in the vector registers" >&2
    exit 1
fi
cross_object "$x86" src/poly1305_native.c
if ! nm -u "$work/cross.o" | grep -qE '(^|[[:space:]_])poly1305_ifma_blocks_native$'; then
    echo "chacha-builds: src/poly1305_native.c for x86-64 does not call poly1305_ifma_blocks_native; a session with CH_CPU_AVX512_IFMA and the multiply bit runs it" >&2
    exit 1
fi
# aead.c reads cfg.h through widemul.h, which needs an entropy pattern.
"$clang_rv" -target "$x86" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. \
    -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -c src/aead.c -o "$work/cross.o" || exit 1
for update in poly1305_update_ifma_native poly1305_update_avx2_native; do
    if ! nm -u "$work/cross.o" | grep -qE "(^|[[:space:]_])$update\$"; then
        echo "chacha-builds: src/aead.c for x86-64 does not call $update; src/widemul.h's dispatcher runs it for a session whose bits name it" >&2
        exit 1
    fi
done
# Under -DCH_CT_WIDEMUL the native copy defines neither update, so aead.c
# must compile and call neither: bin/timing_x25519_wide and
# bin/timing_rsa_sign64 link it so, and no other build of check does.
"$clang_rv" -target "$x86" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. \
    -DCH_CPU_RUNTIME -DCH_RAND_EXTERN -DCH_CT_WIDEMUL -c src/aead.c -o "$work/cross.o" || {
    echo "chacha-builds: src/aead.c for x86-64 does not compile under -DCH_CT_WIDEMUL" >&2
    exit 1
}
for update in poly1305_update_ifma_native poly1305_update_avx2_native; do
    if nm -u "$work/cross.o" | grep -qE "(^|[[:space:]_])$update\$"; then
        echo "chacha-builds: src/aead.c for x86-64 under -DCH_CT_WIDEMUL calls $update, which the native copy defines only without that define" >&2
        exit 1
    fi
done
cross_object "$arm64" src/poly1305_ifma_native.c
if nm "$work/cross.o" | grep -q poly1305_ifma; then
    echo "chacha-builds: src/poly1305_ifma_native.c for arm64 defines the IFMA Poly1305; it has a body on x86-64 alone" >&2
    exit 1
fi

# The word of each Poly1305 entry's own frame (docs/decisions.md 292). An
# entry's frame is live while its wipe runs, so no wipe covers it. For
# x86-64, clang aligns a frame of one word with a push of rax, which the
# entry did not set and which holds what the call before left. The entry's
# word takes that place, and each entry must write zero to it. The copy
# under its own names holds the two entries on the decomposition, and the
# native copy holds four.
frame_word='movq[[:space:]]+[$]0, [0-9]*[(]%rsp[)]'
require_frame_word() { # $1 = the object, $2... = entries of $work/cross.s
    local object=$1 entry
    shift
    for entry in "$@"; do
        if ! body_matches "$entry" "$frame_word"; then
            echo "chacha-builds: $entry in $object for x86-64 does not write zero to the word of its own frame, so the frame keeps the register clang pushes to align it" >&2
            exit 1
        fi
    done
}
cross_object "$x86" src/poly1305.c
require_frame_word "a host object's poly1305.c" poly1305_update poly1305_final
cross_object "$x86" src/poly1305_native.c
require_frame_word "poly1305.c's native copy" poly1305_update_native poly1305_update_avx2_native poly1305_update_ifma_native \
    poly1305_final_native

# The same word in each other entry that calls its body and then the wipe
# below (docs/decisions.md 293). clang for x86-64 aligns each of their
# frames with the same push. A device object and a host object compile the
# same entry of chacha20.c, sha256.c and x25519.c, so the script reads
# both. sha512.c and sha3.c hold these entries in a device object alone. A
# host object alone holds chacha20_xor_cpu, x25519.c's wide copy and the
# AES-GCM passes, whose files read cfg.h and so need an entropy pattern.
# -UCH_CPU_RUNTIME takes cross_object's define away, which leaves a device
# object's source.
cross_object "$x86" src/chacha20.c
require_frame_word "a host object's chacha20.c" chacha20_block chacha20_xor chacha20_xor_cpu
cross_object "$x86" src/chacha20.c -UCH_CPU_RUNTIME
require_frame_word "a device object's chacha20.c" chacha20_block chacha20_xor
cross_object "$x86" src/sha256.c
require_frame_word "a host object's sha256.c" sha256_update sha256_final
cross_object "$x86" src/sha256.c -UCH_CPU_RUNTIME
require_frame_word "a device object's sha256.c" sha256_update sha256_final
cross_object "$x86" src/sha512.c -UCH_CPU_RUNTIME
require_frame_word "a device object's sha512.c" sha512_update sha512_final sha384_final sha512_256_final
cross_object "$x86" src/sha3.c -UCH_CPU_RUNTIME
require_frame_word "a device object's sha3.c" sha3_256 sha3_512
cross_object "$x86" src/x25519.c
require_frame_word "a host object's x25519.c" x25519_base
cross_object "$x86" src/x25519.c -UCH_CPU_RUNTIME
require_frame_word "a device object's x25519.c" x25519_base
cross_object "$x86" src/x25519_wide.c
require_frame_word "x25519.c's wide copy" x25519_wide_base
cross_object "$x86" src/gcm_hw.c -DCH_SUITE_AES_GCM -DCH_RAND_EXTERN
require_frame_word "a host object's gcm_hw.c" gcm_seal_passes_hw gcm_open_passes_hw
cross_object "$x86" src/gcm_vaes.c -DCH_SUITE_AES_GCM -DCH_RAND_EXTERN
require_frame_word "a host object's gcm_vaes.c" gcm_seal_passes_vaes gcm_open_passes_vaes

# The record layer's nonce (docs/decisions.md 292). nonce_of runs out of
# line, so rec_seal and rec_open read no byte of the nonce. Where clang
# inlined it, the entry kept bytes of the nonce in registers that a callee
# saves, and the AEAD's entry stored them in its own frame, which no wipe
# names. record.c reads cfg.h, which needs an entropy pattern.
for target in "$x86" "$arm64"; do
    cross_object "$target" src/record.c -DCH_RAND_EXTERN
    for entry in rec_seal rec_open; do
        if ! body_names "$entry" nonce_of; then
            echo "chacha-builds: $entry for a host object on $target does not call nonce_of; inlined, its bytes are the entry's own values, and the compiler can keep them in registers that the AEAD's entry saves in its frame" >&2
            exit 1
        fi
    done
done

# The wipe of the AVX-512 registers: one VPXORD for each of xmm0 to xmm31,
# which zeros the whole 512-bit register, and one KXORW for each of k1 to
# k7, in the one function the file defines for x86-64.
cross_object "$x86" src/avx512_wipe.c
if ! nm "$work/cross.o" | grep -qE '[[:space:]]T[[:space:]]_?avx512_wipe_registers$'; then
    echo "chacha-builds: src/avx512_wipe.c for x86-64 must define avx512_wipe_registers" >&2
    exit 1
fi
for n in $(seq 0 31); do
    if ! grep -qE "^[[:space:]]*vpxord[[:space:]]+%xmm$n, %xmm$n, %xmm$n$" "$work/cross.s"; then
        echo "chacha-builds: avx512_wipe_registers for x86-64 does not zero zmm$n" >&2
        exit 1
    fi
done
for n in $(seq 1 7); do
    if ! grep -qE "^[[:space:]]*kxorw[[:space:]]+%k$n, %k$n, %k$n$" "$work/cross.s"; then
        echo "chacha-builds: avx512_wipe_registers for x86-64 does not zero k$n" >&2
        exit 1
    fi
done
cross_object "$arm64" src/avx512_wipe.c
if nm "$work/cross.o" | grep -q avx512_wipe_registers; then
    echo "chacha-builds: src/avx512_wipe.c for arm64 defines avx512_wipe_registers; it has a body on x86-64 alone" >&2
    exit 1
fi

echo "chacha-builds: src/chacha20_vector.h admits NEON or SSE2 on a little-endian target alone, a device object calls no vector path, a host object's chacha20_xor calls the 128-bit path and no kernel, chacha20_xor_cpu calls the 128-bit path, on arm64 its SVE2 copy, whose XAR stays in src/chacha20_sve2.c, and on x86-64 both kernels, the kernels' 256-bit and 512-bit instructions stay in src/chacha20_avx2.c and src/chacha20_avx512.c, which calls avx512_wipe_registers, the AVX2 and IFMA Poly1305s' stay in their native copies, which only src/poly1305.c's native copy on x86-64 calls, the IFMA one calls avx512_wipe_registers, src/aead.c runs both kernels' updates on x86-64 and neither under -DCH_CT_WIDEMUL, each entry that calls its body and then the wipe below writes zero to the word of its own frame on x86-64, rec_seal and rec_open call nonce_of, and avx512_wipe_registers zeros zmm0 to zmm31 and k1 to k7 on x86-64 alone"
