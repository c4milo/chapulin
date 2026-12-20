#!/bin/sh
# Runs BINSEC's checkct on the binaries of test/binsec (docs/decisions.md
# 350): test/ct-binsec.sh [row...] runs the rows named, or every row.
#
# Each row builds a driver of test/binsec with the pinned clang and its
# ld.lld for one target, as a firmware tree or a host object builds the
# sources, and runs BINSEC in the image that tools/toolchain.env pins by
# digest. checkct holds two copies of each secret global apart and reports
# each branch and each memory address that differs between them, for every
# value of the secrets and the public inputs that the driver fixes.
#
# A row passes when its verdict is the one it expects and the exploration
# is whole: no path cut at an instruction BINSEC does not lift, no warning
# that the exploration is incomplete, and no run past its time limit. The
# rows named leak-* are controls: memcmp reads its secret in a branch, so
# each must be insecure. The rows named arm64-* hold the lines that
# tools/binsec_arm64.py writes for an arm64 binary to the Arm
# Architecture Reference Manual's values, with those lines and, as the
# control of BINSEC's two faults, without them.
#
# Needs docker, clang with the riscv32, Arm, AArch64 and x86 backends, its
# ld.lld and its llvm-objdump and llvm-nm, python3 and a host cc. On a
# development machine it skips, with the reason, when one is missing. On
# CI it fails instead.
set -eu
cd "$(dirname "$0")/.."

OUT=${BINSEC_OUT:-bin/binsec}
# The seconds and the memory a row's run may take. The slowest row took
# 49 s on a 4-core x86-64 container, and the runner is slower.
LIMIT_SECONDS=${BINSEC_LIMIT_SECONDS:-900}
LIMIT_MEMORY=${BINSEC_LIMIT_MEMORY:-6g}

missing() { # $1 = what is missing
    if [ -n "${CI:-}" ]; then
        echo "FAIL ct-binsec: $1, and CI must run this check" >&2
        exit 1
    fi
    echo "SKIP ct-binsec: $1" >&2
    exit 0
}

CLANG=${CLANG:-$(make -s --no-print-directory print-clang-rv)}
[ -n "$CLANG" ] || missing "no clang"
# apt.llvm.org names each tool for the major, ld.lld-23 beside clang-23,
# so the text after "clang" in $CLANG names the tools that match it.
SUFFIX=${CLANG##*clang}
tool() { # $1 = the tool's name
    command -v "$1$SUFFIX" || command -v "$(dirname "$CLANG")/$1" || command -v "$1" || true
}
LLD=${LLD:-$(tool ld.lld)}
LLVM_OBJDUMP=${LLVM_OBJDUMP:-$(tool llvm-objdump)}
LLVM_NM=${LLVM_NM:-$(tool llvm-nm)}
DOCKER=${DOCKER:-docker}
HOST_CC=${HOST_CC:-cc}
[ -n "$LLD" ] || missing "no ld.lld beside $CLANG"
[ -n "$LLVM_OBJDUMP" ] || missing "no llvm-objdump beside $CLANG"
[ -n "$LLVM_NM" ] || missing "no llvm-nm beside $CLANG"
command -v "$DOCKER" >/dev/null || missing "no docker"
"$DOCKER" info >/dev/null 2>&1 || missing "docker does not answer"
command -v python3 >/dev/null || missing "no python3"

# shellcheck source=tools/toolchain.env
. tools/toolchain.env
IMAGE="binsec/binsec@$BINSEC_DIGEST"

# The Makefile holds the source lists: the device sources of X25519 and of
# ML-KEM, and the host object's ML-KEM sources, which host_srcs gives.
LISTS=$(make -s --no-print-directory print-binsec-srcs)
X25519_SRCS=$(echo "$LISTS" | sed -n 1p)
MLKEM_SRCS=$(echo "$LISTS" | sed -n 2p)
MLKEM_HOST_SRCS=$(echo "$LISTS" | sed -n 3p)

DEFINES="-D_DEFAULT_SOURCE -DCH_RAND_EXTERN -DCH_KEX_PQ"
INCLUDES="-Isrc -Iinclude/chapulin -Iinclude -I. -I$OUT -Itest/binsec"
# The device flags are lint-wide-multiply's for each core: freestanding at
# -Os, as a firmware tree builds. rv32im has no compressed loads, which
# BINSEC dfe4739 decodes wrong (docs/decisions.md 350). -msmall-data-limit=0
# and --no-relax keep every address out of gp, which no startup code sets.
DEVICE_FLAGS="-Os -std=c11 -ffreestanding -nostdlibinc -Itools/freestanding"
# A host object's library sources compile hosted at -O2, as make lib does,
# and the drivers freestanding, so clang writes no call for their loops.
# The stack protector and CET's markers read state that no loader sets.
HOST_FLAGS="-O2 -std=c11 -fno-strict-aliasing -nostdlibinc -Itools/freestanding -DCH_CPU_RUNTIME"
HOST_DRIVER_FLAGS="-O2 -std=c11 -ffreestanding -nostdlibinc -Itools/freestanding -DCH_CPU_RUNTIME -DDRIVER_CPU=0x1"

target_flags() { # $1 = target
    case $1 in
        rv32im) echo "--target=riscv32-unknown-elf -march=rv32im -mabi=ilp32 -msmall-data-limit=0" ;;
        m3) echo "--target=thumbv7m-none-eabi -mcpu=cortex-m3" ;;
        x86-64) echo "--target=x86_64-unknown-linux-gnu -march=x86-64 -fno-pic -fno-stack-protector -fcf-protection=none" ;;
        arm64) echo "--target=aarch64-none-elf -march=armv8-a" ;;
    esac
}

compile() { # $1 = target, $2 = flags, $3 = object folder, $4... = sources
    target=$1 flags=$2 folder=$3
    shift 3
    for source in "$@"; do
        # The flags are words for the compiler, which the shell must split.
        # shellcheck disable=SC2046,SC2086
        "$CLANG" $(target_flags "$target") $flags $DEFINES $INCLUDES -c "$source" \
            -o "$folder/$(basename "$source" .c).o"
    done
}

# Builds $OUT/<target>-<driver>.elf once.
build() { # $1 = target, $2 = driver
    elf=$OUT/$1-$2.elf
    [ -f "$elf" ] && return 0
    folder=$OUT/$1-$2.o
    rm -rf "$folder" && mkdir -p "$folder"
    case $1 in
        rv32im | m3) library=$DEVICE_FLAGS driver=$DEVICE_FLAGS ;;
        *) library=$HOST_FLAGS driver=$HOST_DRIVER_FLAGS ;;
    esac
    case $2 in
        x25519) sources=$X25519_SRCS main=test/binsec/x25519_main.c extra= ;;
        mlkem) sources=$MLKEM_SRCS main=test/binsec/mlkem_decaps_main.c extra= ;;
        mlkem-refused) sources=$MLKEM_SRCS main=test/binsec/mlkem_decaps_main.c extra=-DMLKEM_REFUSED ;;
        leak) sources='' main=test/binsec/leak_main.c extra='' ;;
    esac
    case $1 in x86-64 | arm64) [ "$2" = leak ] || sources=$MLKEM_HOST_SRCS ;; esac
    # shellcheck disable=SC2086
    compile "$1" "$library" "$folder" $sources
    compile "$1" "$driver $extra" "$folder" "$main" test/binsec/runtime.c
    relax=
    [ "$1" = rv32im ] && relax=--no-relax
    # shellcheck disable=SC2086
    "$LLD" -static -e _start $relax -o "$elf" "$folder"/*.o
}

# The address of a symbol, with a Thumb function's low bit cleared.
address() { # $1 = binary, $2 = symbol
    value=$("$LLVM_NM" "$1" | awk -v name="$2" '$3 == name { print $1 }')
    [ -n "$value" ] || { echo "FAIL ct-binsec: $1 has no $2" >&2; exit 1; }
    printf '0x%x\n' $((0x$value & ~1))
}

# The script of a checkct run: load every section of code and constants
# from the file, so a read of them is concrete, start at _start and halt
# at done. The reach line makes BINSEC print that a path got to done.
checkct_script() { # $1 = binary, $2 = secrets
    sections=$("$LLVM_OBJDUMP" -h "$1" | awk '$2 ~ /^\.(text|rodata|data|sdata|srodata)$/ && $3 !~ /^0+$/ { printf "%s%s", sep, $2; sep = ", " }')
    case $1 in *arm64-*) python3 tools/binsec_arm64.py < "$1.dis" ;; esac
    echo "load sections $sections from file"
    echo "starting from $(address "$1" _start)"
    echo "with concrete stack pointer"
    echo "secret global $(echo "$2" | sed "s/,/, /g")"
    echo "reach $(address "$1" "done")"
    echo "halt at $(address "$1" "done")"
    echo "explore all"
}

run_binsec() { # $1 = row folder, $2 = binary, $3... = options
    folder=$1 binary=$2
    shift 2
    "$DOCKER" run --rm --platform linux/amd64 --network none --memory "$LIMIT_MEMORY" \
        -v "$PWD/$OUT:/w:ro" -w /w "$IMAGE" \
        timeout "$LIMIT_SECONDS" binsec "$@" -sse-script "$folder/script.ini" "$binary" \
        > "$OUT/$folder/run.log" 2>&1 || echo "exit $?" >> "$OUT/$folder/run.log"
}

# Prints the verdict of a run: secure, insecure, passes, fails or none.
verdict() { # $1 = log, $2 = kind of row
    log=$1
    if grep -qE '^exit 124$' "$log"; then echo "none: past ${LIMIT_SECONDS} s"; return; fi
    if [ "$2" = check ]; then
        if grep -qE 'Cut path|Assertion failed' "$log"; then echo fails; return; fi
        grep -qE 'failed assertions +0$' "$log" && grep -q 'Empty path worklist' "$log" && { echo passes; return; }
        echo none
        return
    fi
    status=$(sed -n 's/.*Program status is : \([a-z]*\).*/\1/p' "$log")
    # A run stops at its first leak, so an insecure verdict ends the
    # exploration early. A secure one must have read every path whole.
    if [ "$status" = insecure ]; then echo insecure; return; fi
    if grep -qE 'Cut path|Exploration is incomplete|\[(sse|checkct):(warning|error)\]|^exit ' "$log"; then
        echo "none: the exploration is not whole"
        return
    fi
    if [ "$status" = secure ] && ! grep -q 'reached address' "$log"; then
        echo "none: no path reached done"
        return
    fi
    echo "${status:-none}"
}

# Each row: its name, its target, its driver, its secrets and its verdict.
# The check rows run test/binsec/arm64_check.S's entries, whose drivers
# name the script of asserts, with tools/binsec_arm64.py's lines or alone.
ROWS="
x25519-rv32im rv32im x25519 scalar secure
x25519-m3 m3 x25519 scalar secure
mlkem-rv32im rv32im mlkem s,z secure
mlkem-refused-rv32im rv32im mlkem-refused s,z secure
mlkem-m3 m3 mlkem s,z secure
mlkem-refused-m3 m3 mlkem-refused s,z secure
mlkem-x86-64 x86-64 mlkem s,z secure
mlkem-refused-x86-64 x86-64 mlkem-refused s,z secure
mlkem-arm64 arm64 mlkem s,z secure
mlkem-refused-arm64 arm64 mlkem-refused s,z secure
leak-rv32im rv32im leak secret insecure
leak-m3 m3 leak secret insecure
leak-x86-64 x86-64 leak secret insecure
leak-arm64 arm64 leak secret insecure
arm64-tbl arm64 check-tbl stubs passes
arm64-upper arm64 check-upper stubs passes
arm64-tbl-unstubbed arm64 check-tbl none fails
arm64-upper-unstubbed arm64 check-upper none fails
"

build_check() {
    elf=$OUT/arm64-check.elf
    [ -f "$elf" ] && return 0
    # shellcheck disable=SC2046
    "$CLANG" $(target_flags arm64) -c test/binsec/arm64_check.S -o "$OUT/arm64-check.o"
    "$LLD" -static -e tbl_start -o "$elf" "$OUT/arm64-check.o"
    "$LLVM_OBJDUMP" -d "$elf" > "$elf.dis"
}

run_row() { # $1 = name, $2 = target, $3 = driver, $4 = secrets, $5 = verdict
    rm -rf "${OUT:?}/$1" && mkdir -p "$OUT/$1"
    start=$(date +%s)
    case $3 in
        check-*)
            build_check
            entry=${3#check-}
            { [ "$4" = stubs ] && python3 tools/binsec_arm64.py < "$OUT/arm64-check.elf.dis"
              cat "test/binsec/arm64_check_$entry.ini"; } > "$OUT/$1/script.ini"
            run_binsec "$1" arm64-check.elf -sse
            got=$(verdict "$OUT/$1/run.log" check) ;;
        *)
            build "$2" "$3"
            elf=$OUT/$2-$3.elf
            [ "$2" = arm64 ] && "$LLVM_OBJDUMP" -d "$elf" > "$elf.dis"
            checkct_script "$elf" "$4" > "$OUT/$1/script.ini"
            run_binsec "$1" "$2-$3.elf" -sse -checkct -checkct-leak-info halt -sse-depth 1000000000
            got=$(verdict "$OUT/$1/run.log" checkct) ;;
    esac
    seconds=$(( $(date +%s) - start ))
    if [ "$got" = "$5" ]; then
        echo "ct-binsec: $1: $got, as expected, in $seconds s"
        return 0
    fi
    echo "FAIL ct-binsec: $1: $got, where the row expects $5 ($OUT/$1/run.log):" >&2
    grep -E 'checkct:|sse:error|Cut path|incomplete|^exit' "$OUT/$1/run.log" | head -8 >&2
    return 1
}

mkdir -p "$OUT"
# The public inputs of the ML-KEM rows, which a host build of the portable
# sources writes. Every binary is built again from the sources as they are.
# shellcheck disable=SC2086
"$HOST_CC" -std=c11 -O1 $DEFINES -DCH_NATIVE_WIDEMUL $INCLUDES -o "$OUT/mlkem_vectors_gen" \
    test/binsec/mlkem_vectors_gen.c $MLKEM_SRCS
"$OUT/mlkem_vectors_gen" > "$OUT/mlkem_vectors.h"
rm -f "$OUT"/*.elf "$OUT/failed"

echo "ct-binsec: $("$DOCKER" run --rm --platform linux/amd64 "$IMAGE" binsec -version 2>&1 | head -1), $("$CLANG" --version | head -1)"
echo "$ROWS" | while read -r name target driver secrets expected; do
    [ -n "$name" ] || continue
    if [ $# -gt 0 ]; then
        case " $* " in *" $name "*) ;; *) continue ;; esac
    fi
    run_row "$name" "$target" "$driver" "$secrets" "$expected" || echo "$name" >> "$OUT/failed"
done
if [ -s "$OUT/failed" ]; then
    echo "FAIL ct-binsec: $(tr '\n' ' ' < "$OUT/failed")" >&2
    rm -f "$OUT/failed"
    exit 1
fi
echo "ct-binsec: every row gave its verdict"
