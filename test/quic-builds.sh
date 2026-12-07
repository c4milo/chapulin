#!/usr/bin/env bash
# The catch target for the INV-26 violations the compiler refuses rather
# than a lint. test/violations.py runs a script by path with no
# arguments and reads its exit status, and a make target is not a path,
# so this is the path.
#
# bin/quic_driver_test compiles every QUIC_SRCS file and the handshake
# sources the driver calls, so it is the target that fails when a QUIC
# source stops compiling. INV-26 turns a whole class of edit into that
# failure: ch_quic stores no aes_public_key, aes.h leaves the type
# incomplete, and only aes.c, quic_initial.c and quic_retry.c
# include aes_public_key.h, so a write to a field of a key anywhere else
# names a member that does not exist.
#
# test/violations.py counts a build failure under a 'builds' line as
# unguarded rather than caught, because an edit that will not compile
# proves nothing about the tests. A script target builds nothing of its
# own, so here the compiler's refusal is the script's exit status and
# the verdict reads correctly.
#
# It carries a second check for the same reason: ct.h refuses
# -DCH_SUITE_AES_GCM unless the build is a host object (-DCH_CPU_RUNTIME),
# whose caller states the AES instructions' timing in ch_cfg.cpu, or takes
# AES=extern and asserts CH_AES_EXTERN_CONSTANT_TIME, and an #error is a
# compiler refusal rather than a lint. INV-26 states what that build would
# hand AES and why the AES=soft S-box may not be underneath it.
cd "$(dirname "$0")/.." || exit 1

make -s bin/quic_driver_test || exit 1

# One translation unit that reads ct.h and nothing else, so what passes or
# fails is the preprocessor rule and not some later compile error. The
# second name is the object the GHASH check below reads.
tu=$(mktemp -t chapulin_cfg_XXXXXX).c
gcm_obj=$(mktemp -t chapulin_gcm_XXXXXX).o
trap 'rm -f "$tu" "$tu.s" "${tu%.c}" "$gcm_obj" "${gcm_obj%.o}"' EXIT
echo '#include "src/ct.h"' > "$tu"
cc=${CC:-cc}

# The suite in a host object: it compiles, on this host compiler.
if ! "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME "$tu"; then
    echo "quic-builds: -DCH_SUITE_AES_GCM in a host object must compile" >&2
    exit 1
fi

# The suite build that takes the AES=soft table a device object defaults
# to: it does not.
if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_SUITE_AES_GCM "$tu" 2>/dev/null; then
    echo "quic-builds: -DCH_SUITE_AES_GCM on AES=soft compiled; src/ct.h must refuse it" >&2
    exit 1
fi

# CH_NATIVE_AES, the build's statement before docs/decisions.md 89, stops
# every build that still writes it, a host suite build among them.
for defs in "-DCH_NATIVE_AES" "-DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -DCH_NATIVE_AES"; do
    # shellcheck disable=SC2086 # one define per word
    if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only $defs "$tu" 2>/dev/null; then
        echo "quic-builds: $defs compiled; src/ct.h must refuse CH_NATIVE_AES" >&2
        exit 1
    fi
done

# The suite on AES=extern: the image's ch_aes_block gets the traffic keys,
# so the build states the peripheral's timing with
# CH_AES_EXTERN_CONSTANT_TIME (docs/decisions.md 68). With it the build
# compiles. Without it ct.h refuses the build. The extern statement
# without AES=extern is the AES=soft build, which no statement admits.
if ! "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only \
    -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME "$tu"; then
    echo "quic-builds: -DCH_SUITE_AES_GCM with AES=extern and CH_AES_EXTERN_CONSTANT_TIME must compile" >&2
    exit 1
fi
if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only \
    -DCH_SUITE_AES_GCM -DCH_AES_EXTERN "$tu" 2>/dev/null; then
    echo "quic-builds: -DCH_SUITE_AES_GCM on AES=extern without CH_AES_EXTERN_CONSTANT_TIME compiled;" \
        "src/ct.h must refuse it" >&2
    exit 1
fi
if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only \
    -DCH_SUITE_AES_GCM -DCH_AES_EXTERN_CONSTANT_TIME "$tu" 2>/dev/null; then
    echo "quic-builds: -DCH_SUITE_AES_GCM on AES=soft compiled with CH_AES_EXTERN_CONSTANT_TIME;" \
        "src/ct.h must refuse it" >&2
    exit 1
fi

# The suite over QUIC: quic_packet.c protects Handshake and 1-RTT packets
# and their headers with the suite TLS negotiated (RFC 9001 sections 5.3
# and 5.4.3), so under -DCH_SUITE_AES_GCM it hands AES traffic keys. It
# compiles in a host object, and on the AES=soft table ct.h refuses it, as
# it refuses every suite build: the file itself, not only ct.h's own
# translation unit above, is what is checked.
if ! "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING \
    -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME src/quic_packet.c; then
    echo "quic-builds: src/quic_packet.c under the suite in a host object must compile" >&2
    exit 1
fi
if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING \
    -DCH_SUITE_AES_GCM src/quic_packet.c 2>/dev/null; then
    echo "quic-builds: a QUIC suite build on AES=soft compiled; src/ct.h must refuse it" >&2
    exit 1
fi
# The same pair on AES=extern, where the image's ch_aes_block gets those
# keys.
if ! "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING \
    -DCH_SUITE_AES_GCM -DCH_AES_EXTERN -DCH_AES_EXTERN_CONSTANT_TIME src/quic_packet.c; then
    echo "quic-builds: src/quic_packet.c under the suite with AES=extern and CH_AES_EXTERN_CONSTANT_TIME" \
        "must compile" >&2
    exit 1
fi
if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING \
    -DCH_SUITE_AES_GCM -DCH_AES_EXTERN src/quic_packet.c 2>/dev/null; then
    echo "quic-builds: a QUIC suite build on AES=extern without CH_AES_EXTERN_CONSTANT_TIME compiled;" \
        "src/ct.h must refuse it" >&2
    exit 1
fi

# The AES=soft cipher under the suite define: quic_aes_soft.c refuses it
# itself, beside ct.h's refusal, because its S-box is indexed with the key
# and a suite build hands AES a traffic key. The file reads no ct.h, so
# this is the one line that stops a tree with its own build system from
# pairing them. Without the suite the same file compiles, AES-256
# reference included, so what fails is the refusal and nothing else.
if ! "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_AES_256_TEST \
    src/quic_aes_soft.c; then
    echo "quic-builds: src/quic_aes_soft.c with its AES-256 reference must compile" >&2
    exit 1
fi
if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_SUITE_AES_GCM \
    src/quic_aes_soft.c 2>/dev/null; then
    echo "quic-builds: src/quic_aes_soft.c under -DCH_SUITE_AES_GCM compiled; it must refuse the suite" >&2
    exit 1
fi

# The suite in a raw or ca client: handshake_message.c refuses it, because
# that client offers ChaCha20 alone (docs/decisions.md entry 45). The
# same flags compile for a TRUST=webpki client, which offers both suites,
# and for a build with a server role, whose server selects AES.
suite_flags=(-std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME)
if "$cc" "${suite_flags[@]}" src/handshake_message.c 2>/dev/null; then
    echo "quic-builds: -DCH_SUITE_AES_GCM in a raw client compiled; src/handshake_message.c must refuse it" >&2
    exit 1
fi
for role in -DCH_TRUST_WEBPKI -DCH_ROLE_SERVER; do
    if ! "$cc" "${suite_flags[@]}" "$role" src/handshake_message.c; then
        echo "quic-builds: src/handshake_message.c with the suite and $role must compile" >&2
        exit 1
    fi
done

# The defines that chose the AES instructions when the object was built
# are gone, and aes_block.h stops a build that still writes one rather
# than compile the table in its place. A host object beside AES=extern is
# refused there too: aes_hw.c and aes_extern.c define the same entries. A
# host object compiles over QUIC and under the suite.
block_tu() { # $@ = defines: compiles one file that reads include/chapulin/cfg.h and src/aes_block.h
    printf '#include "include/chapulin/cfg.h"\n#include "src/aes_block.h"\n' > "$tu"
    "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN "$@" "$tu"
}
for gone in -DCH_AES_HW -DCH_AES_RUNTIME; do
    if block_tu -DCH_TRANSPORT_QUIC_NONBLOCKING "$gone" 2>/dev/null; then
        echo "quic-builds: $gone compiled; src/aes_block.h must refuse it" >&2
        exit 1
    fi
done
if block_tu -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME -DCH_AES_EXTERN 2>/dev/null; then
    echo "quic-builds: a host object beside AES=extern compiled; src/aes_block.h must refuse it" >&2
    exit 1
fi
if ! block_tu -DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME ||
    ! block_tu -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME; then
    echo "quic-builds: a host object over QUIC and under the suite must compile" >&2
    exit 1
fi

# The table beside the instructions. quic_aes_soft.c compiles in a QUIC
# host object, with the suite and without it, where it defines the two
# aes_soft_ entries and neither of aes_block.h's own, which aes_hw.c holds
# there, and no AES-256. A TCP suite host object holds no table, and the
# file refuses the suite there as it does on AES=soft.
for defs in "-DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME" \
    "-DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM"; do
    # shellcheck disable=SC2086 # one define per word
    if ! "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -c -o "$gcm_obj" -DCH_RAND_EXTERN $defs src/quic_aes_soft.c; then
        echo "quic-builds: src/quic_aes_soft.c in a QUIC host object under $defs must compile" >&2
        exit 1
    fi
    soft_defs=$(nm -g "$gcm_obj" | awk '$2 == "T" {print $3}' | sed 's/^_//' | sort | tr '\n' ' ')
    if [ "$soft_defs" != "aes_soft_cipher_block aes_soft_expand_round_keys " ]; then
        echo "quic-builds: src/quic_aes_soft.c under $defs defines [$soft_defs];" \
            "it must define aes_soft_cipher_block and aes_soft_expand_round_keys alone" >&2
        exit 1
    fi
done
if "$cc" -std=c11 -Isrc -Iinclude/chapulin -Iinclude -I. -fsyntax-only -DCH_RAND_EXTERN -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME \
    src/quic_aes_soft.c 2>/dev/null; then
    echo "quic-builds: src/quic_aes_soft.c in a TCP suite host object compiled; it must refuse the suite" >&2
    exit 1
fi

# The host object's GHASH and counter mode. gcm.c must call the two
# entries ghash_hw.c defines and the three gcm_hw.c defines, counter mode
# over whole blocks several at a time and the seal's and the open's
# counter mode and GHASH in one loop, in each host object: a QUIC one,
# which holds the table too and runs a schedule on the cipher it records,
# with and without the suite, and the TCP suite one, which holds no table
# and runs every schedule on the instructions. Compiled for a device
# object it must call none of them. The first half is what refuses a host
# object that runs the portable multiply, the one-block counter loop or
# the two-pass seal on a schedule the instructions run: the instruction
# entries would still link, and bin/ghash_equiv_test would still pass,
# because the portable paths compute the same bytes.
# On arm64, gcm_arm64.c or its EOR3 copy runs a whole seal or open of a
# schedule on the instructions, in place of the two pass entries
# (docs/decisions.md 158). The TCP suite object runs every schedule there,
# so it calls no counter mode entry. The compiler's own defines name its
# target, so the list follows the target, not the machine.
# gcm.c names no intrinsic, so it compiles here without the flags
# that turn the instructions on. It compiles at -O2, as make lib compiles
# it, because gcc at -O0 still emits a static function that nothing
# calls, and the calls inside it with it. nm lists an object's undefined
# symbols, and the match is anchored at the end of the line because a
# Mach-O object prefixes each name with an underscore.
hw_entries='gcm_(multiply_by_subkey|hash_data|counter_blocks|seal_passes|open_passes)_hw$|gcm_(seal|open)_arm64(_eor3)?$'
if "$cc" -dM -E -x c /dev/null | grep -q '__aarch64__'; then
    aead_want="gcm_open_arm64 gcm_open_arm64_eor3 gcm_seal_arm64 gcm_seal_arm64_eor3 "
    suite_counter=""
else
    aead_want="gcm_open_passes_hw gcm_seal_passes_hw "
    suite_counter="gcm_counter_blocks_hw "
fi
quic_want="gcm_counter_blocks_hw gcm_hash_data_hw gcm_multiply_by_subkey_hw $aead_want"
suite_want="${suite_counter}gcm_hash_data_hw gcm_multiply_by_subkey_hw $aead_want"
ghash_calls() { # $@ = defines: the instruction entries src/gcm.c calls, on one line
    "$cc" -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. -c -o "$gcm_obj" -DCH_RAND_EXTERN "$@" src/gcm.c || return 1
    nm -u "$gcm_obj" | grep -oE "$hw_entries" | sort -u | tr '\n' ' '
}
for row in "$quic_want|-DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME" \
    "$quic_want|-DCH_TRANSPORT_QUIC_NONBLOCKING -DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM" \
    "$suite_want|-DCH_CPU_RUNTIME -DCH_SUITE_AES_GCM"; do
    want=${row%%|*}
    defs=${row#*|}
    # shellcheck disable=SC2086 # one define per word
    if ! host_calls=$(ghash_calls $defs); then
        echo "quic-builds: src/gcm.c under $defs must compile" >&2
        exit 1
    fi
    if [ "$host_calls" != "$want" ]; then
        echo "quic-builds: src/gcm.c under $defs calls [$host_calls] of the instruction entries;" \
            "it must call [$want]" >&2
        exit 1
    fi
done
if ! soft_calls=$(ghash_calls -DCH_TRANSPORT_QUIC_NONBLOCKING); then
    echo "quic-builds: src/gcm.c in a device QUIC object must compile" >&2
    exit 1
fi
if [ -n "$soft_calls" ]; then
    echo "quic-builds: src/gcm.c in a device QUIC object calls $soft_calls;" \
        "only a host object carries src/ghash_hw.c and src/gcm_hw.c" >&2
    exit 1
fi

# gcm_vaes.c's kernels (docs/decisions.md 90), asked of the pinned clang
# for x86-64 and arm64 targets whatever the host, freestanding, as
# test/chacha-builds.sh asks its cross questions, with no flag beyond the
# host object's define:
#
#   - for x86-64, gcm_vaes.c must define the three kernels and run 256-bit
#     VAESENC and VPCLMULQDQ, which its target attribute turns on, while
#     gcm_hw.c holds no 256-bit register, so the rest of the object runs on
#     any x86-64 CPU with AES-NI and PCLMULQDQ;
#   - gcm_hw.c must call none of the kernels: it is the 128-bit path
#     alone, and gcm.c picks between it and the kernels for each key;
#   - gcm.c for x86-64 must call each of the three kernels and each of
#     gcm_hw.c's three entries, and hold no 256-bit register itself. A
#     gcm_use_vaes that answers one value for every key leaves three of the
#     six calls out, so this holds both answers; bin/x86_kernels_test holds
#     which bits give which;
#   - for arm64, gcm_vaes.c must define nothing and gcm.c must call no
#     kernel.
clang_rv=$(make -s --no-print-directory print-clang-rv)
if [ -z "$clang_rv" ]; then
    echo "quic-builds: no clang to cross-compile with; see the LLVM_MAJOR pin in tools/toolchain.env" >&2
    exit 1
fi
cross_gcm() { # $1 = target, $2 = source; writes $gcm_obj and $tu.s
    local target=$1 source=$2
    "$clang_rv" -target "$target" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. \
        -DCH_RAND_EXTERN -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -c "$source" -o "$gcm_obj" || exit 1
    "$clang_rv" -target "$target" -ffreestanding -nostdlibinc -Itools/freestanding -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. \
        -DCH_RAND_EXTERN -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -S "$source" -o "$tu.s" || exit 1
}
vaes_kernels="gcm_counter_blocks_vaes gcm_open_passes_vaes gcm_seal_passes_vaes "
cross_gcm x86_64-unknown-linux-gnu src/gcm_vaes.c
defined=$(nm "$gcm_obj" | awk '$2 == "T" {print $3}' | sed 's/^_//' | grep _vaes | sort | tr '\n' ' ')
if [ "$defined" != "$vaes_kernels" ] ||
    ! grep -qE 'vaesenc[[:space:]]+%ymm' "$tu.s" || ! grep -qE 'vpclmulqdq[[:space:]].*%ymm' "$tu.s"; then
    echo "quic-builds: src/gcm_vaes.c for x86-64 defines [$defined]; it must define" \
        "[$vaes_kernels] on 256-bit VAESENC and VPCLMULQDQ" >&2
    exit 1
fi
cross_gcm x86_64-unknown-linux-gnu src/gcm_hw.c
if grep -q '%ymm' "$tu.s"; then
    echo "quic-builds: src/gcm_hw.c for x86-64 holds a 256-bit instruction; only src/gcm_vaes.c may" >&2
    exit 1
fi
if nm -u "$gcm_obj" | grep -q '_vaes$'; then
    echo "quic-builds: src/gcm_hw.c for x86-64 calls a VAES kernel; src/gcm.c alone picks one" >&2
    exit 1
fi
cross_gcm x86_64-unknown-linux-gnu src/gcm.c
if grep -q '%ymm' "$tu.s"; then
    echo "quic-builds: src/gcm.c for x86-64 holds a 256-bit instruction; only src/gcm_vaes.c may" >&2
    exit 1
fi
gcm_entries="gcm_counter_blocks_hw gcm_counter_blocks_vaes gcm_open_passes_hw gcm_open_passes_vaes gcm_seal_passes_hw gcm_seal_passes_vaes "
called=$(nm -u "$gcm_obj" | awk '{print $NF}' | sed 's/^_//' | grep -E '^gcm_(counter_blocks|open_passes|seal_passes)_(hw|vaes)$' | sort | tr '\n' ' ')
if [ "$called" != "$gcm_entries" ]; then
    echo "quic-builds: src/gcm.c for x86-64 calls [$called]; it must call [$gcm_entries]," \
        "the 128-bit entries for a key without CH_CPU_VAES and the kernels for one with it" >&2
    exit 1
fi
cross_gcm aarch64-none-elf src/gcm_vaes.c
if nm "$gcm_obj" | grep -q '_vaes$'; then
    echo "quic-builds: src/gcm_vaes.c for arm64 defines a kernel; it has a body on x86-64 alone" >&2
    exit 1
fi
cross_gcm aarch64-none-elf src/gcm.c
if nm -u "$gcm_obj" | grep -q '_vaes$'; then
    echo "quic-builds: src/gcm.c for arm64 calls a VAES kernel, which has a body on x86-64 alone" >&2
    exit 1
fi

# The 512-bit kernel (docs/decisions.md 130), asked of the same clang:
#
#   - for x86-64, gcm_avx512_kernel.c must define its four functions and
#     run 512-bit VAESENC and VPCLMULQDQ, and every frame it compiles to
#     must lie under STACK_BUDGET_GCM_AVX512, the ceiling lint-stack holds
#     it to, which the Makefile computes from GCM_AVX512_BELOW_LEN, the
#     length the entries wipe, for the baseline target and for x86-64-v4,
#     the target with AVX-512 that a build for a native AVX-512 CPU
#     compiles for. A wipe shortened below the frames fails here on any
#     machine, where lint-stack reads the file for x86-64 in CI and in
#     test/docker-check.sh's image alone;
#   - the kernel's object must define no function beside the four and make
#     no call: every other function in the file and in gcm_avx512_ghash.h
#     carries always_inline, so a kernel's frame is all the stack it
#     writes, and the ceiling on that frame bounds the depth the wipe has
#     to cover;
#   - gcm_avx512.c must define the two entries and hold no 256-bit or
#     512-bit register, and each entry must call the kernel, call
#     wipe_frame through its pointer, which wipes the stack below the
#     entry, and then call avx512_wipe_registers, which zeros the vector
#     and mask registers. No vector shows either wipe missing;
#   - gcm.c, gcm_hw.c and gcm_vaes.c hold no 512-bit register, and gcm.c
#     calls the two entries;
#   - for arm64, neither file defines anything and gcm.c calls no entry.
budget=$(make -s --no-print-directory print-stack-budget-gcm-avx512)
for march in -march=x86-64 -march=x86-64-v4; do
    "$clang_rv" -target x86_64-unknown-linux-gnu "$march" -ffreestanding -nostdlibinc -Itools/freestanding \
        -std=c11 -O2 -Isrc -Iinclude/chapulin -Iinclude -I. -DCH_RAND_EXTERN -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME "-Wframe-larger-than=$budget" \
        -Werror -c src/gcm_avx512_kernel.c -o "$gcm_obj" || {
        echo "quic-builds: src/gcm_avx512_kernel.c for x86-64 ($march) has a frame over $budget bytes," \
            "the ceiling GCM_AVX512_BELOW_LEN leaves it; the entries' wipe would leave part of it" >&2
        exit 1
    }
done
cross_gcm x86_64-unknown-linux-gnu src/gcm_avx512_kernel.c
local_functions=$(nm "$gcm_obj" | awk '$2 == "t" {print $3}' | tr '\n' ' ')
if [ -n "$local_functions" ] || grep -E '^[[:space:]]+call' "$tu.s" >/dev/null; then
    echo "quic-builds: src/gcm_avx512_kernel.c for x86-64 defines [$local_functions] beside its four" \
        "functions or makes a call; a kernel must call nothing, so that its frame is all the stack" \
        "it writes and the wipe's length bounds it" >&2
    exit 1
fi
avx512_kernels="gcm_avx512_open_128 gcm_avx512_open_256 gcm_avx512_seal_128 gcm_avx512_seal_256 "
defined=$(nm "$gcm_obj" | awk '$2 == "T" {print $3}' | sed 's/^_//' | grep '^gcm_avx512_' | sort | tr '\n' ' ')
if [ "$defined" != "$avx512_kernels" ] ||
    ! grep -qE 'vaesenc[[:space:]]+%zmm' "$tu.s" || ! grep -qE 'vpclmulqdq[[:space:]].*%zmm' "$tu.s"; then
    echo "quic-builds: src/gcm_avx512_kernel.c for x86-64 defines [$defined]; it must define" \
        "[$avx512_kernels] on 512-bit VAESENC and VPCLMULQDQ" >&2
    exit 1
fi
cross_gcm x86_64-unknown-linux-gnu src/gcm_avx512.c
defined=$(nm "$gcm_obj" | awk '$2 == "T" {print $3}' | sed 's/^_//' | sort | tr '\n' ' ')
if [ "$defined" != "gcm_open_avx512 gcm_seal_avx512 " ] || grep -qE '%[yz]mm' "$tu.s"; then
    echo "quic-builds: src/gcm_avx512.c for x86-64 defines [$defined] or holds a vector register;" \
        "it must define the two entries alone and hold none" >&2
    exit 1
fi
for entry in gcm_seal_avx512 gcm_open_avx512; do
    body=$(awk -v f="$entry:" '$1 == f {on = 1; next} on && /^\.Lfunc_end/ {exit} on {print}' "$tu.s")
    if ! printf '%s\n' "$body" | grep -E 'call[a-z]*[[:space:]]+gcm_avx512_(seal|open)_' >/dev/null ||
        ! printf '%s\n' "$body" | grep -E 'wipe_frame_call' >/dev/null ||
        ! printf '%s\n' "$body" | grep -E 'call[a-z]*[[:space:]]+\*' >/dev/null ||
        ! printf '%s\n' "$body" | grep -E '(call|jmp)[a-z]*[[:space:]]+avx512_wipe_registers' >/dev/null; then
        echo "quic-builds: $entry for x86-64 must call the kernel, wipe_frame through its pointer and" \
            "avx512_wipe_registers" >&2
        exit 1
    fi
done
for source in src/gcm.c src/gcm_hw.c src/gcm_vaes.c; do
    cross_gcm x86_64-unknown-linux-gnu "$source"
    if grep -q '%zmm' "$tu.s"; then
        echo "quic-builds: $source for x86-64 holds a 512-bit register; only src/gcm_avx512_kernel.c may" >&2
        exit 1
    fi
done
cross_gcm x86_64-unknown-linux-gnu src/gcm.c
called=$(nm -u "$gcm_obj" | awk '{print $NF}' | sed 's/^_//' | grep -E '^gcm_(seal|open)_avx512$' | sort | tr '\n' ' ')
if [ "$called" != "gcm_open_avx512 gcm_seal_avx512 " ]; then
    echo "quic-builds: src/gcm.c for x86-64 calls [$called]; it must call both of src/gcm_avx512.c's entries" >&2
    exit 1
fi
for source in src/gcm_avx512.c src/gcm_avx512_kernel.c; do
    cross_gcm aarch64-none-elf "$source"
    if nm "$gcm_obj" | grep -q 'avx512'; then
        echo "quic-builds: $source for arm64 defines a function; it has a body on x86-64 alone" >&2
        exit 1
    fi
done
cross_gcm aarch64-none-elf src/gcm.c
if nm -u "$gcm_obj" | grep -q 'avx512'; then
    echo "quic-builds: src/gcm.c for arm64 calls the 512-bit kernel, which has a body on x86-64 alone" >&2
    exit 1
fi
