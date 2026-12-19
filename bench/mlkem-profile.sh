#!/usr/bin/env bash
# Profiles ML-KEM-768 on this machine, or ML-DSA-87 where PROFILE_PRIMITIVE
# names mldsa87: chapulin's, and mlkem-native's or mldsa-native's at the
# commit that tools/toolchain.env pins, each through its SUPERCOP adapter
# in bench/supercop/ (docs/decisions.md 310). For each compiler it builds
# bench/mlkem_profile.c or bench/mldsa_profile.c over each adapter. It runs
# each operation under perf stat, for the cycles and the instructions of
# one operation, and under perf record, for the functions that took the
# cycles. It writes summary.md and each run's perf report to the output
# directory. .github/workflows/supercop.yml runs it on the Neoverse N2
# runner when a person sets the workflow's input profile.
#
# Usage: bench/mlkem-profile.sh <output directory>
#
# PROFILE_PRIMITIVE is mlkem768, the default, or mldsa87. PROFILE_CC names
# the compilers, cc by default. Each build takes the flags that SUPERCOP
# kept for both implementations: -O3 -fwrapv, with -march=native
# -mtune=native under gcc and -mcpu=native under clang, and -g and
# -fno-omit-frame-pointer for perf. chapulin runs under the ch_cfg.cpu
# value of bench/cpu_value.sh, and once more under each value that
# PROFILE_CPU names. PROFILE_BASE names a checkout of another chapulin
# commit. Its rows follow each of this tree's, from its own sources and
# adapter, so that one machine times both. PROFILE_COUNT sets the
# operations of each run, 100000 by default for ML-KEM-768 and 2000 for
# ML-DSA-87. Without perf, or where the kernel refuses its cycles event,
# the report gives the nanoseconds of each operation alone, or samples the
# cpu-clock event in place of the cycles.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

if [ $# -ne 1 ]; then
    echo "usage: bench/mlkem-profile.sh <output directory>" >&2
    exit 2
fi
OUT=${1%/}
BENCH_NAME=mlkem-profile
COMPILERS=${PROFILE_CC:-cc}
PRIMITIVE=${PROFILE_PRIMITIVE:-mlkem768}
# What each primitive takes: its operations, its name in the report, its
# library's directory in a native checkout and its own config prefix, its
# SUPERCOP adapters' directory, its driver, the native backends' file, and
# the operations of a run by default.
case "$PRIMITIVE" in
mlkem768)
    OPERATIONS=(keygen encaps decaps)
    TITLE=ML-KEM-768 LIBRARY=mlkem PREFIX=MLK ADAPTERS=bench/supercop/crypto_kem/mlkem768
    DRIVER=bench/mlkem_profile.c BACKEND=supercop_mlkn_backend.h COUNT=${PROFILE_COUNT:-100000}
    ;;
mldsa87)
    OPERATIONS=(keygen sign verify)
    TITLE=ML-DSA-87 LIBRARY=mldsa PREFIX=MLD ADAPTERS=bench/supercop/crypto_sign/mldsa87
    DRIVER=bench/mldsa_profile.c BACKEND=supercop_mldn_backend.h COUNT=${PROFILE_COUNT:-2000}
    ;;
*)
    echo "FAIL $BENCH_NAME: PROFILE_PRIMITIVE is mlkem768 or mldsa87, not $PRIMITIVE" >&2
    exit 2
    ;;
esac
NATIVE=$LIBRARY-native
BASE=${PROFILE_BASE:-}
if [ -n "$BASE" ] && [ ! -f "$BASE/src/$LIBRARY.c" ]; then
    echo "FAIL $BENCH_NAME: PROFILE_BASE names $BASE, which holds no chapulin tree" >&2
    exit 2
fi
# The least share of the samples that a function needs to get a line.
PERCENT_LIMIT=0.5

# shellcheck source=tools/toolchain.env
. tools/toolchain.env
case "$(uname -m)" in
arm64 | aarch64) ARCH=arm64 ;;
x86_64 | amd64) ARCH=x86_64 ;;
*)
    echo "FAIL $BENCH_NAME: chapulin's host object runs on arm64 and x86-64, not $(uname -m)" >&2
    exit 1
    ;;
esac
# shellcheck source=bench/cpu_value.sh
. bench/cpu_value.sh

# The primitive's sources of a tree's host object, as bench/supercop.sh
# lists them.
primitive_srcs_of() { # $1 = tree
    local src
    local -a bench_srcs srcs
    read -r -a bench_srcs <<<"$(make -C "$1" -s --no-print-directory print-bench-primitive-srcs)"
    srcs=(src/ct.c src/ct_wipe.c src/sha3.c)
    for src in "${bench_srcs[@]}"; do
        case "$src" in
        src/"$LIBRARY"*.c) srcs+=("$src") ;;
        esac
    done
    make -C "$1" -s --no-print-directory print-host-srcs HOST_SRCS_OF="${srcs[*]}"
}

rm -rf "$OUT"
mkdir -p "$OUT/build"
case "$PRIMITIVE" in
mlkem768) NATIVE_COMMIT=$MLKEM_NATIVE_COMMIT ;;
mldsa87) NATIVE_COMMIT=$MLDSA_NATIVE_COMMIT ;;
esac
NATIVE_CHECKOUT=$OUT/build/$NATIVE-$NATIVE_COMMIT
# A commit id is the hash of what it names, so the fetch checks itself.
mkdir -p "$NATIVE_CHECKOUT"
git -C "$NATIVE_CHECKOUT" init -q
git -C "$NATIVE_CHECKOUT" fetch -q --depth 1 "https://github.com/pq-code-package/$NATIVE.git" \
    "$NATIVE_COMMIT"
git -C "$NATIVE_CHECKOUT" -c advice.detachedHead=false checkout -q FETCH_HEAD

# The flags SUPERCOP kept for each implementation, by compiler family.
flags_of() { # $1 = compiler
    if grep -qi clang <<<"$("$1" --version 2>/dev/null)"; then
        echo "-mcpu=native -O3 -fwrapv -g -fno-omit-frame-pointer"
    else
        echo "-march=native -mtune=native -O3 -fwrapv -g -fno-omit-frame-pointer"
    fi
}

# Builds the driver over a tree's chapulin adapter, as bench/supercop.sh
# installs it: the library's headers in a chapulin directory, and each
# source through a file that includes chapulin_build.h first.
build_chapulin() { # $1 = compiler; $2 = program; $3 = tree
    local dir src base tree=$3
    local -a flags srcs
    read -r -a srcs <<<"$(primitive_srcs_of "$tree")"
    dir=$(mktemp -d "$OUT/build/chapulin.XXXXXX")
    mkdir -p "$dir/chapulin"
    cp "$tree/$ADAPTERS"/chapulin/* "$tree/bench/supercop/cpu_value.h" \
        "$tree/bench/supercop/chapulin_build.h" "$dir/"
    cp "$tree"/src/*.h "$tree"/include/chapulin/*.h "$dir/chapulin/"
    for src in "${srcs[@]}"; do
        base=$(basename "$src" .c)
        cp "$tree/$src" "$dir/chapulin/"
        printf '#include "chapulin_build.h"\n#include "chapulin/%s.c"\n' "$base" >"$dir/ch_$base.c"
    done
    read -r -a flags <<<"$(flags_of "$1")"
    (cd "$dir" && "$1" "${flags[@]}" -I. -I"$ROOT/bench/supercop/stand-in" -o "$2" ./*.c \
        "$ROOT/$DRIVER")
}

# Builds the driver over mlkem-native's or mldsa-native's adapter, with its
# native backends.
build_native() { # $1 = compiler; $2 = program
    local dir flags
    dir=$(mktemp -d "$OUT/build/$NATIVE.XXXXXX")
    mkdir -p "$dir/$LIBRARY"
    cp -R "$NATIVE_CHECKOUT/$LIBRARY/." "$dir/$LIBRARY/"
    cp "$ADAPTERS/$NATIVE"/* "$dir/"
    printf '#define %s_CONFIG_USE_NATIVE_BACKEND_ARITH\n#define %s_CONFIG_USE_NATIVE_BACKEND_FIPS202\n' \
        "$PREFIX" "$PREFIX" >"$dir/$BACKEND"
    read -r -a flags <<<"$(flags_of "$1")"
    (cd "$dir" && "$1" "${flags[@]}" -I. -I"$ROOT/bench/supercop/stand-in" -o "$2" ./*.c ./*.S \
        "$ROOT/$DRIVER")
}

# The event perf samples: cycles where the kernel gives it, else
# cpu-clock, or none where perf cannot run.
EVENT=none
if command -v perf >/dev/null 2>&1; then
    if grep -q '^[0-9][0-9]*,' <<<"$(perf stat -x, -e cycles -- true 2>&1)"; then
        EVENT=cycles
    elif perf stat -x, -e cpu-clock -- true >/dev/null 2>&1; then
        EVENT=cpu-clock
    fi
fi

# The value of one event in a perf stat CSV, or nothing.
stat_value() { # $1 = CSV; $2 = event
    awk -F, -v event="$2" '$3 == event && $1 ~ /^[0-9.]+$/ { print $1; exit }' "$1"
}

# Runs one operation of one program: the time, then the counts, then the
# samples. Writes one table row to rows.txt, and the functions to its own
# file, each with its share of the samples and of one operation's cycles.
profile_run() { # $1 = label; $2 = program; $3 = operation; $4 = ch_cfg.cpu value or ""
    local label=$1 program=$2 op=$3 name ns cycles="-" insns="-" ipc="-"
    name=$(printf '%s-%s' "$label" "$op" | tr ' /' '__')
    ns=$(BENCH_CPU=$4 "$program" "$op" "$COUNT" | awk '{ printf "%.1f", $3 / $2 }')
    if [ "$EVENT" = cycles ]; then
        BENCH_CPU=$4 perf stat -x, -e cycles,instructions -o "$OUT/$name.stat" -- \
            "$program" "$op" "$COUNT" >/dev/null
        cycles=$(awk -v c="$(stat_value "$OUT/$name.stat" cycles)" -v n="$COUNT" \
            'BEGIN { printf "%.0f", c / n }')
        insns=$(awk -v c="$(stat_value "$OUT/$name.stat" instructions)" -v n="$COUNT" \
            'BEGIN { printf "%.0f", c / n }')
        ipc=$(awk -v c="$cycles" -v i="$insns" 'BEGIN { printf "%.2f", i / c }')
    fi
    printf '| %s | %s | %s | %s | %s | %s |\n' "$label" "$op" "$ns" "$cycles" "$insns" "$ipc" \
        >>"$OUT/rows.txt"
    if [ "$EVENT" = none ]; then
        return
    fi
    BENCH_CPU=$4 perf record -q -e "$EVENT" -o "$OUT/$name.data" -- "$program" "$op" "$COUNT" \
        >/dev/null
    perf report -i "$OUT/$name.data" --stdio --no-children --sort symbol -F overhead,sym \
        --percent-limit "$PERCENT_LIMIT" 2>/dev/null >"$OUT/$name.report"
    {
        echo "#### $label, $op"
        echo
        echo '```text'
        awk -v cycles="$cycles" '
            /^ *[0-9.]+%/ {
                share = $1; sub(/%/, "", share)
                symbol = "?"
                for (i = 2; i < NF; i++) if ($i ~ /^\[.\]$/) { symbol = $(i + 1); break }
                if (cycles ~ /^[0-9]+$/) printf "%6.2f%%  %8.0f cycles  %s\n", share, cycles * share / 100, symbol
                else printf "%6.2f%%  %s\n", share, symbol
            }' "$OUT/$name.report" | sort -rn
        echo '```'
        echo
    } >>"$OUT/functions.md"
}

# Runs one operation of this tree's program, then of the base's, under
# one ch_cfg.cpu value.
profile_chapulin() { # $1 = compiler tag; $2 = operation; $3 = ch_cfg.cpu value
    profile_run "chapulin $1 $3" "$OUT/build/chapulin-$1" "$2" "$3"
    if [ -n "$BASE" ]; then
        profile_run "base $1 $3" "$OUT/build/base-$1" "$2" "$3"
    fi
}

CPU=$(cpu_value)
: >"$OUT/rows.txt"
: >"$OUT/functions.md"
for cc in $COMPILERS; do
    tag=$(basename "$cc")
    build_chapulin "$cc" "$OUT/build/chapulin-$tag" "$ROOT"
    if [ -n "$BASE" ]; then
        build_chapulin "$cc" "$OUT/build/base-$tag" "$BASE"
    fi
    build_native "$cc" "$OUT/build/$NATIVE-$tag"
    for op in "${OPERATIONS[@]}"; do
        profile_chapulin "$tag" "$op" "$CPU"
        for value in ${PROFILE_CPU:-}; do
            profile_chapulin "$tag" "$op" "$value"
        done
        profile_run "$NATIVE $tag" "$OUT/build/$NATIVE-$tag" "$op" ""
    done
done

{
    echo "## $TITLE profile"
    echo
    echo "$(uname -m), $(uname -s) $(uname -r); load average $(uptime | sed 's/.*load averages*: //')"
    echo "chapulin $(git rev-parse --short HEAD); $NATIVE $NATIVE_COMMIT"
    if [ -n "$BASE" ]; then
        echo "base $(git -C "$BASE" rev-parse --short HEAD)"
    fi
    echo "ch_cfg.cpu $CPU: $(cpu_names "$CPU"); $COUNT operations a run; perf event: $EVENT"
    for cc in $COMPILERS; do
        echo "$cc: $("$cc" --version | head -1)"
    done
    echo
    echo "| build | operation | ns | cycles | instructions | IPC |"
    echo "|---|---|---|---|---|---|"
    cat "$OUT/rows.txt"
    echo
    echo "### Functions by share of the samples"
    echo
    cat "$OUT/functions.md"
} | tee "$OUT/summary.md"
