#!/usr/bin/env bash
# Times one TLS record's protection on this machine, split into its stages,
# for https://github.com/c4milo/chapulin/issues/184 (AES-GCM) and
# https://github.com/c4milo/chapulin/issues/181 (ChaCha20-Poly1305), and
# writes bench/results-record-<os>-<arch>-<compiler>.csv, the compiler being
# clang or gcc. `make bench-record` runs it. BENCH_MACHINE names a class of
# CPU in the file name, as bench/primitives.sh's does.
#
# It asks make for the flags the library's objects compile with, LIB_CFLAGS,
# and whether this compiler passes the host test, so the bench compiles the
# library sources as make lib does. CC picks the compiler (default cc). It
# builds bench/record.c with the sources and defines of a SUITE=aesgcm host
# object, -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME, which holds every path
# (docs/decisions.md 89), once for each ch_cfg.cpu value it times. The
# value is -DBENCH_CPU on the compile line, every row hands it to the calls
# a session hands its own to, and the build column names it:
#
#   0x3, the probe's bit and the AES bit: the AES-128-GCM and AES-256-GCM
#   rows on the AES instructions' 128-bit loops, and the
#   ChaCha20-Poly1305 rows on the vector ChaCha20, NEON or SSE2, and
#   Poly1305's loop on the 16x16 decomposition
#
#   0x7, those and the multiply bit: the ChaCha20-Poly1305 rows again,
#   whose Poly1305 then runs the vector path on the native multiply
#   (docs/decisions.md 83), because Poly1305 is the one stage the bit
#   changes
#
#   0x1f, those and the two kernel bits, on an x86-64 CPU with AVX2, VAES and VPCLMULQDQ:
#   every row again, with the ChaCha20 keystream on chacha20_avx2.c's
#   kernel, Poly1305's long updates on poly1305_avx2.c's and AES-GCM's
#   whole blocks on gcm_vaes.c's (docs/decisions.md 90 and 110). --build compiles this one for every x86-64
#   target, and a run takes its rows only where /proc/cpuinfo names the
#   instructions
#
#   0x11f, those and CH_CPU_AVX512_IFMA, on an x86-64 CPU with AVX-512
#   IFMA as well: the ChaCha20-Poly1305 rows again, with the keystream on
#   chacha20_avx512.c's kernel and Poly1305's long updates on
#   poly1305_ifma.c's. --build compiles it for every x86-64 target, and a
#   run takes its rows only where /proc/cpuinfo names avx512ifma
#
#   0x83, the probe's bit, the AES bit and CH_CPU_CONSTANT_TIME_SHA3, on an
#   arm64 CPU with FEAT_SHA3: the AES-128-GCM and AES-256-GCM rows again,
#   whose seal and open passes run on gcm_arm64_eor3.c, with EOR3
#   (docs/decisions.md 158). On an Arm Neoverse N2 the value is 0x2003, the
#   probe's bit, the AES bit and CH_CPU_CONSTANT_TIME_EOR3, which runs the
#   same passes while Keccak stays off the SHA-3 instructions
#   (bench/neoverse.sh, docs/decisions.md 244). --build compiles it for
#   every arm64 target, and a run takes its rows only where the CPU reports
#   FEAT_SHA3
#
#   0x1007, 0x7's bits and CH_CPU_SVE2, on an arm64 CPU with SVE2: the
#   ChaCha20-Poly1305 rows again, with the keystream on chacha20_sve2.c's
#   copy of the NEON path (docs/decisions.md 242). --build compiles it for
#   every arm64 target, and a run takes its rows only where the CPU reports
#   SVE2
#
#   0x31f, those and CH_CPU_AVX512, on an x86-64 CPU with AVX-512F,
#   AVX-512BW and AVX-512VL as well: the AES-128-GCM and AES-256-GCM rows
#   again, whose whole AEADs, and the records and keyed AEADs over them,
#   run on gcm_avx512_kernel.c (docs/decisions.md 130). The kernel calls
#   none of gcm_vaes.c's loops, so the rows that time one of those alone
#   time a path the whole rows do not take. --build compiles it for every
#   x86-64 target, and a run takes its rows only where /proc/cpuinfo names
#   avx512f, avx512bw and avx512vl
#
# A host object never runs chacha20.c's portable loop, so no row here
# times it; bench/aead.sh times it in a device object's sources.
#
# Each library source compiles as its own translation unit, as make lib
# compiles it, so no call the library makes across sources is inlined
# here either. -DCH_RAND_EXTERN names the entropy pattern cfg.h demands;
# nothing timed draws randomness.
#
# Two other libraries on the same machine follow when their tools are
# present. `openssl speed -aead` runs over 16 KiB, and for AES-GCM over 16
# bytes and 1 KiB too, and with -decrypt the other way, in five one-second
# runs of each; OpenSSL divides by the user
# CPU time its process took. The binary is the one bench/openssl.sh
# finds. What one operation of `speed -aead` holds depends on
# the release, so each OpenSSL row's stage is openssl_ and the name of the
# stage here that times the same operation (openssl_stage below).
# bench/record_zig.zig times Zig's std.crypto over the same records by
# bench/record.c's method, built ReleaseFast for this CPU, when zig is the
# version tools/toolchain.env pins.
#
# Timings belong to the machine that ran them. `bench/record.sh --quick`
# builds every binary, runs every row once and writes nothing, which is
# the form for an emulated machine.
#
# The AES instructions' sources come from the Makefile's AES_HW_SRCS,
# through `make print-aes-hw-srcs`. The rest of the list is this script's own, so `make
# check` runs `bench/record.sh --build`, which builds every binary above
# and stops before the first row: a call one of these sources gains into a
# file the list leaves out fails check (docs/decisions.md 88).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=bench/openssl.sh
. bench/openssl.sh
# shellcheck source=bench/neoverse.sh
. bench/neoverse.sh

QUICK=""
BUILD_ONLY=""
case "${1:-}" in
--quick) QUICK=--quick ;;
--build) BUILD_ONLY=yes ;;
esac

CC=${CC:-cc}
# CC may carry flags of its own, such as -arch x86_64, as it may for make.
read -r -a CC_WORDS <<<"$CC"
LIB_CFLAGS=$(make -s --no-print-directory print-lib-cflags CC="$CC")
HOST_TARGET=$(make -s --no-print-directory print-host-target CC="$CC")
if [ -z "$LIB_CFLAGS" ]; then
    echo "FAIL record bench: make print-lib-cflags returned no flags" >&2
    exit 1
fi
# The AES rows run in a host object, which a compiler that fails the host
# test cannot build (cpu_cfg.h).
if [ -z "$HOST_TARGET" ]; then
    echo "FAIL record bench: $CC fails the host test, so the AES-GCM rows cannot build" >&2
    exit 1
fi

case "$(uname -m)" in
arm64 | aarch64) ARCH=arm64 ;;
x86_64 | amd64) ARCH=x86_64 ;;
*)
    echo "SKIP record bench: $(uname -m) has no AES or carry-less multiply path here" >&2
    exit 0
    ;;
esac
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
# The two compilers vectorize the record path's byte loops differently, so
# each writes a file of its own.
if grep -qi clang < <("${CC_WORDS[@]}" --version 2>/dev/null | head -1); then
    FAMILY=clang
else
    FAMILY=gcc
fi
OUT=bench/results-record-$OS-$ARCH${BENCH_MACHINE:+-$BENCH_MACHINE}-$FAMILY.csv

read -r -a AES_HW_SRCS <<<"$(make -s --no-print-directory print-aes-hw-srcs)"
if [ "${#AES_HW_SRCS[@]}" -eq 0 ]; then
    echo "FAIL record bench: make print-aes-hw-srcs returned no sources" >&2
    exit 1
fi

# BENCH_BUILD_DIR names a directory that keeps the binaries after --build,
# and RECORD_EXTRA_FLAGS adds flags to every build. bench/insn-host.sh sets
# both to count the binaries under callgrind (docs/decisions.md 235).
if [ -n "${BENCH_BUILD_DIR:-}" ]; then
    W=$BENCH_BUILD_DIR
    mkdir -p "$W"
else
    W=$(mktemp -d)
    trap 'rm -rf "$W"' EXIT
fi

# sha512_avx2.c compiles apart from every other source: where gcc compiles
# for x86-64 the Makefile gives that file a flag no other file gets
# (SHA512_AVX2_UNIT there, docs/decisions.md 128). So the binaries link the
# object make's rule builds under this compiler, in this run's directory.
SHA512_AVX2_UNIT=$(make -s --no-print-directory sha512-avx2-unit CC="$CC" SHA512_AVX2_UNIT_DIR="$W")
if [ ! -f "$SHA512_AVX2_UNIT" ]; then
    echo "FAIL record bench: make sha512-avx2-unit built no object" >&2
    exit 1
fi

# LIB_CFLAGS is a list of flags, so it splits on spaces.
# shellcheck disable=SC2206
FLAGS=($LIB_CFLAGS -DCH_RAND_EXTERN -DCH_SUITE_AES_GCM -DCH_CPU_RUNTIME -Isrc -Iinclude/chapulin -Iinclude -I. -Ibench
    ${RECORD_EXTRA_FLAGS:-})
SRCS=(bench/record.c bench/record_rows.c bench/record_gcm.c bench/record_layer.c
    bench/record_chacha_vector.c bench/record_aead.c bench/record_stub.c
    src/record.c src/gcm.c src/aes.c "${AES_HW_SRCS[@]}" src/aead.c src/aead_avx2.c src/aead_avx512.c src/chacha20.c src/chacha20_vector.c src/chacha20_sve2.c src/chacha20_avx2.c
    src/chacha20_avx512.c src/poly1305.c src/poly1305_native.c src/poly1305_vector_native.c src/poly1305_avx2_native.c
    src/poly1305_ifma_native.c src/ct.c src/ct_wipe.c
    src/hkdf.c src/hkdf_hw.c src/sha256.c src/sha256_hw.c src/sha512.c src/sha512_compress_blocks.c src/sha512_hw.c
    "$SHA512_AVX2_UNIT")
# Whether the compiler targets x86-64. grep reads every line the compiler
# writes: with -q it exits at the first match, the compiler may then write
# to a closed pipe and fail, and under pipefail the test reads false. In the
# check image under load, 3 of 400 such pipelines failed that way, and one
# left avx512_wipe.c out of a link.
X86_64=""
if "${CC_WORDS[@]}" -dM -E -x c /dev/null | grep -w __x86_64__ >/dev/null; then
    X86_64=yes
fi
# avx512_wipe.c, which the AVX-512 kernels call before they return, has a
# body on x86-64 alone, and -Wpedantic refuses a translation unit with no
# declaration, so the list names it on x86-64 alone, as the Makefile does.
if [ -n "$X86_64" ]; then
    SRCS+=(src/avx512_wipe.c)
fi
"${CC_WORDS[@]}" "${FLAGS[@]}" -DBENCH_CPU=0x3 -o "$W/record" "${SRCS[@]}"
"${CC_WORDS[@]}" "${FLAGS[@]}" -DBENCH_CPU=0x7 -o "$W/record_multiply" "${SRCS[@]}"
# The x86-64 kernels' build. It compiles for every x86-64 target, and its
# rows run only where this CPU has the kernels' instructions.
KERNELS=""
IFMA=""
AVX512=""
KERNELS_NOTE="no ch_cfg.cpu 0x1f rows: this CPU is not x86-64 with AVX2, VAES and VPCLMULQDQ"
if [ -n "$X86_64" ]; then
    "${CC_WORDS[@]}" "${FLAGS[@]}" -DBENCH_CPU=0x1f -o "$W/record_kernels" "${SRCS[@]}"
    "${CC_WORDS[@]}" "${FLAGS[@]}" -DBENCH_CPU=0x11f -o "$W/record_ifma" "${SRCS[@]}"
    "${CC_WORDS[@]}" "${FLAGS[@]}" -DBENCH_CPU=0x31f -o "$W/record_avx512" "${SRCS[@]}"
    if [ -r /proc/cpuinfo ] && grep -qw avx2 /proc/cpuinfo && grep -qw vaes /proc/cpuinfo &&
        grep -qw vpclmulqdq /proc/cpuinfo; then
        KERNELS=yes
        KERNELS_NOTE="ch_cfg.cpu 0x1f adds CH_CPU_AVX2 and CH_CPU_VAES, the AVX2 ChaCha20 and Poly1305 and the VAES AES-GCM"
        if grep -qw avx512ifma /proc/cpuinfo; then
            IFMA=yes
            KERNELS_NOTE="$KERNELS_NOTE; ch_cfg.cpu 0x11f adds CH_CPU_AVX512_IFMA, the AVX-512 ChaCha20 and the IFMA Poly1305"
        fi
        if grep -qw avx512f /proc/cpuinfo && grep -qw avx512bw /proc/cpuinfo &&
            grep -qw avx512vl /proc/cpuinfo; then
            AVX512=yes
            KERNELS_NOTE="$KERNELS_NOTE; ch_cfg.cpu 0x31f adds CH_CPU_AVX512, the 512-bit AES-GCM kernel, which runs the whole AEAD and none of the stages timed alone"
        fi
    fi
fi
# The arm64 EOR3 build. It compiles for every arm64 target, and its rows
# run only where this CPU has FEAT_SHA3, which Linux names sha3 in
# /proc/cpuinfo and macOS reports as hw.optional.arm.FEAT_SHA3.
SHA3=""
EOR3_VALUE=0x83
EOR3_BIT=CH_CPU_CONSTANT_TIME_SHA3
if neoverse_n2; then
    EOR3_VALUE=0x2003
    EOR3_BIT=CH_CPU_CONSTANT_TIME_EOR3
fi
if [ -z "$X86_64" ]; then
    "${CC_WORDS[@]}" "${FLAGS[@]}" -DBENCH_CPU="$EOR3_VALUE" -o "$W/record_sha3" "${SRCS[@]}"
    KERNELS_NOTE="no ch_cfg.cpu $EOR3_VALUE rows: this CPU is not arm64 with FEAT_SHA3"
    if [ "$(uname -s)" = Darwin ]; then
        if [ "$(sysctl -n hw.optional.arm.FEAT_SHA3 2>/dev/null)" = 1 ]; then
            SHA3=yes
        fi
    elif [ -r /proc/cpuinfo ] && grep -qw sha3 < <(grep -m1 '^Features' /proc/cpuinfo); then
        SHA3=yes
    fi
    if [ -n "$SHA3" ]; then
        KERNELS_NOTE="ch_cfg.cpu $EOR3_VALUE adds $EOR3_BIT to 0x3, the AES-GCM passes with EOR3"
    fi
fi
# The arm64 SVE2 build. It compiles for every arm64 target, and its rows
# run only where this CPU has SVE2, which Linux names sve2 in /proc/cpuinfo.
SVE2=""
if [ -z "$X86_64" ]; then
    "${CC_WORDS[@]}" "${FLAGS[@]}" -DBENCH_CPU=0x1007 -o "$W/record_sve2" "${SRCS[@]}"
    if [ "$(uname -s)" = Darwin ]; then
        if [ "$(sysctl -n hw.optional.arm.FEAT_SVE2 2>/dev/null)" = 1 ]; then
            SVE2=yes
        fi
    elif [ -r /proc/cpuinfo ] && grep -qw sve2 < <(grep -m1 '^Features' /proc/cpuinfo); then
        SVE2=yes
    fi
    if [ -n "$SVE2" ]; then
        KERNELS_NOTE="$KERNELS_NOTE; ch_cfg.cpu 0x1007 adds CH_CPU_SVE2 to 0x7, the ChaCha20 keystream on chacha20_sve2.c's copy"
    else
        KERNELS_NOTE="$KERNELS_NOTE; no ch_cfg.cpu 0x1007 rows: this CPU is not arm64 with SVE2"
    fi
fi
if [ -n "$BUILD_ONLY" ]; then
    echo "record bench: --build built every binary and ran nothing" >&2
    exit 0
fi

load() { # the three load averages, space separated
    uptime | sed -e 's/.*load average[s]*: //' -e 's/,//g'
}

cpu() {
    if [ "$(uname -s)" = Darwin ]; then
        sysctl -n machdep.cpu.brand_string
    elif grep -q '^model name' /proc/cpuinfo; then
        sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1
    else
        # arm64 Linux names the core by its implementer and part numbers.
        # lscpu names the vendor and the model of a part it knows, such as
        # ARM Neoverse-N2. Its output goes to a variable first, so no pipe
        # ends before lscpu writes all of it.
        local info model
        info=$(lscpu 2>/dev/null || true)
        model=$(sed -n '/^Model name:/{s/^Model name:[[:space:]]*//p;q;}' <<<"$info")
        if [ -n "$model" ] && [ "$model" != "-" ]; then
            printf '%s %s' "$(sed -n '/^Vendor ID:/{s/^Vendor ID:[[:space:]]*//p;q;}' <<<"$info")" "$model"
        else
            printf 'implementer %s part %s' \
                "$(sed -n 's/^CPU implementer[[:space:]]*: //p' /proc/cpuinfo | head -1)" \
                "$(sed -n 's/^CPU part[[:space:]]*: //p' /proc/cpuinfo | head -1)"
        fi
    fi
}

# The stage an OpenSSL row carries: openssl_ and the stage of this bench
# that times what one operation of that release's `speed -aead` holds.
# apps/speed.c of each release states it, and the time of a 16-byte
# operation on an M1 Pro agrees: 155 ns under either AES key length on
# 3.0.13 against 136 and 144 ns on 3.6.5, and for ChaCha20-Poly1305 386 ns
# on 3.0.13 against 45 ns on 3.6.5.
#
#   OpenSSL 3.0 sets the IV, hashes 13 bytes of associated data, encrypts
#   the 16 KiB and computes the tag, under a key set before the loop:
#   aead_seal and aead_open, for the three AEADs. Its open decrypts and
#   then checks a tag that does not match.
#
#   OpenSSL 3.6 does the same for AES-GCM and sets the key as well, for
#   every operation: seal_aes_gcm and open_aes_gcm, the AEAD under a key
#   expanded for the record, as record.c runs it. For ChaCha20-Poly1305 it
#   runs one update over the 16 KiB, with no nonce, associated data or tag:
#   aead_seal_data and aead_open_data, the AEAD less its tag's fixed work.
#
#   OpenSSL 4.0 and 4.1 run the loops of 3.6. The code of 4.0.4's and
#   4.1.1's apps/speed.c differs from 3.6.5's in its error messages alone
#   (docs/decisions.md 302).
#
# For a release this script has not read, the stage is the command's name,
# which no stage here carries, so nothing sets its figure beside one.
openssl_stage() { # $1 = aes or chacha, $2 = seal or open
    case "$OPENSSL_LABEL $1" in
    "OpenSSL 3.0."*) echo "openssl_aead_$2" ;;
    "OpenSSL 3.6."*" aes" | "OpenSSL 4.0."*" aes" | "OpenSSL 4.1."*" aes")
        echo "openssl_${2}_aes_gcm"
        ;;
    "OpenSSL 3.6."*" chacha" | "OpenSSL 4.0."*" chacha" | "OpenSSL 4.1."*" chacha")
        echo "openssl_aead_${2}_data"
        ;;
    *) echo "openssl_speed_aead_$2" ;;
    esac
}

# One `openssl speed -aead` figure: bytes per second over $3 bytes.
openssl_rate() { # $1 = cipher, $2 = empty or -decrypt, $3 = bytes
    "$OPENSSL_BIN" speed -mr -seconds 1 -bytes "$3" -aead -evp "$1" ${2:+"$2"} 2>/dev/null |
        awk -F: '/^\+F:/ { print $4 }'
}

# The median of five runs and their spread, as bench/record.c writes a row.
# $1 = cipher, $2 = the aead column, $3 = the stage, $4 = bytes, $5 = empty or -decrypt
openssl_rows() {
    local rates=()
    for _ in 1 2 3 4 5; do
        rates+=("$(openssl_rate "$1" "${5:-}" "$4")")
    done
    printf '%s\n' "${rates[@]}" | sort -g |
        awk -v aead="$2" -v stage="$3" -v build="$OPENSSL_LABEL" -v bytes="$4" '
        { rate[NR] = $1 }
        END {
            ns = bytes * 1e9 / rate[3]
            spread = 100 * (bytes * 1e9 / rate[1] - bytes * 1e9 / rate[5]) / ns
            printf "%s,%s,%s,%d,%.1f,%.4f,%.1f,%.1f,,\n", aead, build, stage, bytes, ns,
                ns / bytes, rate[3] / 1e6, spread
        }'
}

ZIG_PIN=$(sed -n 's/^ZIG_VERSION=//p' tools/toolchain.env)
ZIG_NOTE="no zig row: zig $ZIG_PIN is not on PATH"
if [ -z "$QUICK" ] && [ "$(zig version 2>/dev/null)" = "$ZIG_PIN" ]; then
    zig build-exe -O ReleaseFast --cache-dir "$W/zig-cache" -femit-bin="$W/record_zig" \
        bench/record_zig.zig
    ZIG_NOTE="zig $ZIG_PIN rows: bench/record_zig.zig, ReleaseFast, for this CPU"
fi

OPENSSL_BIN=""
OPENSSL_LABEL=""
if [ -z "$QUICK" ]; then
    OPENSSL_BIN=$(openssl_find)
fi
if [ -n "$OPENSSL_BIN" ]; then
    OPENSSL_LABEL=$(openssl_label "$OPENSSL_BIN")
fi

LOAD_BEFORE=$(load)
{
    "$W/record" ${QUICK:+"$QUICK"} aes128gcm aes256gcm chacha20poly1305
    "$W/record_multiply" ${QUICK:+"$QUICK"} chacha20poly1305
    if [ -n "$KERNELS" ]; then
        "$W/record_kernels" ${QUICK:+"$QUICK"} aes128gcm aes256gcm chacha20poly1305
    fi
    if [ -n "$IFMA" ]; then
        "$W/record_ifma" ${QUICK:+"$QUICK"} chacha20poly1305
    fi
    if [ -n "$AVX512" ]; then
        "$W/record_avx512" ${QUICK:+"$QUICK"} aes128gcm aes256gcm
    fi
    if [ -n "$SHA3" ]; then
        "$W/record_sha3" ${QUICK:+"$QUICK"} aes128gcm aes256gcm
    fi
    if [ -n "$SVE2" ]; then
        "$W/record_sve2" ${QUICK:+"$QUICK"} chacha20poly1305
    fi
    if [ -x "$W/record_zig" ]; then
        "$W/record_zig"
    fi
    if [ -n "$OPENSSL_BIN" ]; then
        # AES-GCM at three of the record sizes, so that the fixed work of
        # one operation shows beside the work on the bytes.
        for bytes in 16 1024 16384; do
            openssl_rows aes-128-gcm aes128gcm "$(openssl_stage aes seal)" "$bytes"
            openssl_rows aes-128-gcm aes128gcm "$(openssl_stage aes open)" "$bytes" -decrypt
            openssl_rows aes-256-gcm aes256gcm "$(openssl_stage aes seal)" "$bytes"
            openssl_rows aes-256-gcm aes256gcm "$(openssl_stage aes open)" "$bytes" -decrypt
        done
        openssl_rows chacha20-poly1305 chacha20poly1305 "$(openssl_stage chacha seal)" 16384
        openssl_rows chacha20-poly1305 chacha20poly1305 "$(openssl_stage chacha open)" 16384 \
            -decrypt
    fi
} >"$W/rows"
LOAD_AFTER=$(load)

if [ -n "$QUICK" ]; then
    cat "$W/rows"
    echo "record bench: --quick ran every row and wrote nothing" >&2
    exit 0
fi

# rec_seal and rec_open each run the AEAD that their check line's last part
# times alone, on the same record, at another stack depth. So one that
# differs from its parts by more than a tenth is a row one process read slow
# or fast. Each binary above is one process, a process has one stack address
# and one set of physical pages, and the spread between its runs sees
# neither: under clang a ChaCha20 rec_seal once read 1.54 times its figure by
# where the stack was (docs/performance-pitfalls.md). The other
# check lines are left out: a 1 KiB AEAD's whole reads 12% to 19% over its
# stages on every machine in every run. The CSV keeps the rows, and each
# check line states its difference.
MISSED=$(awk -F, '/^# check,/ {
    difference = $NF
    sub(/%$/, "", difference)
    whole = $5
    sub(/ =.*/, "", whole)
    if (whole ~ /^rec_/ && (difference + 0 > 10 || difference + 0 < -10)) {
        printf " %s %s %s %s (%s)", $2, $3, $4, whole, $NF
    }
}' "$W/rows")
if [ -n "$MISSED" ]; then
    echo "record bench: these record rows differ from the sum of their parts by more than a" \
        "tenth, so this process read one of them slow or fast; run again before" \
        "recording:$MISSED" >&2
fi

# The tree is named before the CSV is opened: the redirect below truncates
# a tracked file, and a later describe would call every tree dirty. A copy
# of the tree without git, such as a container's, names it in BENCH_TREE.
TREE=$(git describe --always --dirty 2>/dev/null || echo "${BENCH_TREE:-unknown}")
{
    echo "# bench/record.sh on $(cpu) ($ARCH)${BENCH_HOST:+, $BENCH_HOST}, $(uname -s)" \
        "$(uname -r), $(date -u +%Y-%m-%d), tree $TREE"
    echo "# $("${CC_WORDS[@]}" --version | head -1); $CC ${FLAGS[*]}; the build column is the ch_cfg.cpu value the rows run under, -DBENCH_CPU: 0x3 states the AES instructions, and 0x7 adds CH_CPU_CONSTANT_TIME_MULTIPLY, the vector Poly1305;" \
        "$KERNELS_NOTE"
    echo "# $ZIG_NOTE; ${OPENSSL_LABEL:-no OpenSSL 3 found}, whose rows' stages are openssl_" \
        "and the stage here that times one operation of its \`speed -aead\`"
    echo "# load average (1, 5, 15 min) before: $LOAD_BEFORE; after: $LOAD_AFTER"
    echo "# ns: per record, the median of 5 runs, each the median of 15 batches of at least" \
        "1 ms; ns_per_byte and mb_per_s: per byte of the record's plaintext; spread_pct: the" \
        "slowest run less the fastest, percent of ns; p10_ns and p90_ns: the batches at the" \
        "10th and 90th percentile over every run; # check lines: aead, build, record_bytes," \
        "a whole and its parts, the whole's ns, the parts' summed ns, and their difference"
    echo "aead,build,stage,record_bytes,ns,ns_per_byte,mb_per_s,spread_pct,p10_ns,p90_ns"
    cat "$W/rows"
} >"$OUT"
cat "$OUT"
echo "record bench: wrote $OUT" >&2
