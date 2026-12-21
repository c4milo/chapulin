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
# the compilers, cc by default. Each build of chapulin takes its tree's
# library object's flags, as make print-lib-cflags prints them, without
# the warnings and with -g for perf, so a row times what make lib ships.
# The other library takes the flags that SUPERCOP kept for it: -O3
# -fwrapv, with -march=native -mtune=native under gcc and -mcpu=native
# under clang, and -g and -fno-omit-frame-pointer. PROFILE_FLAGS=supercop
# builds chapulin with SUPERCOP's flags too. chapulin runs under the ch_cfg.cpu
# value of bench/cpu_value.sh, and once more under each value that
# PROFILE_CPU names. PROFILE_BASE names a checkout of another chapulin
# commit. Its rows follow each of this tree's, from its own sources and
# adapter, so that one machine times both. PROFILE_COUNT sets the
# operations of each run, 100000 by default for ML-KEM-768 and 2000 for
# ML-DSA-87. Without perf, or where the kernel refuses its cycles event,
# the report gives the nanoseconds of each operation alone, or samples the
# cpu-clock event in place of the cycles.
#
# PROFILE_ANNOTATE names functions as shell patterns, such as
# mld_vector_ntt or Lmld_intt_*. In each run of PROFILE_ANNOTATE_OPERATION,
# sign for ML-DSA-87 and decaps for ML-KEM-768 by default, perf annotate
# prints each instruction of each function whose name matches and whose
# share of the samples reaches PERCENT_LIMIT. Only the runs of this tree
# and of PROFILE_BASE under bench/cpu_value.sh's value and the native runs
# are annotated, so a base's code reads beside this tree's. The
# annotations go to annotations.md and to standard output, after the
# summary. PROFILE_STALLS=1 adds the stall events of the core to perf stat,
# each where the kernel counts it, and the summary gives them for each
# operation in a table of their own.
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
    ANNOTATE_OPERATION=${PROFILE_ANNOTATE_OPERATION:-decaps}
    ;;
mldsa87)
    OPERATIONS=(keygen sign verify)
    TITLE=ML-DSA-87 LIBRARY=mldsa PREFIX=MLD ADAPTERS=bench/supercop/crypto_sign/mldsa87
    DRIVER=bench/mldsa_profile.c BACKEND=supercop_mldn_backend.h COUNT=${PROFILE_COUNT:-2000}
    ANNOTATE_OPERATION=${PROFILE_ANNOTATE_OPERATION:-sign}
    ;;
*)
    echo "FAIL $BENCH_NAME: PROFILE_PRIMITIVE is mlkem768 or mldsa87, not $PRIMITIVE" >&2
    exit 2
    ;;
esac
NATIVE=$LIBRARY-native
BASE=${PROFILE_BASE:-}
FLAGS=${PROFILE_FLAGS:-library}
if [ "$FLAGS" != supercop ] && [ "$FLAGS" != library ]; then
    echo "FAIL $BENCH_NAME: PROFILE_FLAGS is supercop or library, not $FLAGS" >&2
    exit 2
fi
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

# The flags that the Makefile of a tree gives its library object, without
# the warnings, which change no code and which the driver and the
# adapters need not meet, and with -g for perf annotate.
library_flags_of() { # $1 = tree
    local flag
    local -a flags
    read -r -a flags <<<"$(make -s --no-print-directory -C "$1" print-lib-cflags)"
    for flag in "${flags[@]}"; do
        case $flag in
        -W*) ;;
        *) printf '%s ' "$flag" ;;
        esac
    done
    echo -g
}

# The flags of a chapulin build: SUPERCOP's, or the library object's.
chapulin_flags_of() { # $1 = compiler; $2 = tree
    if [ "$FLAGS" = library ]; then
        library_flags_of "$2"
    else
        flags_of "$1"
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
    read -r -a flags <<<"$(chapulin_flags_of "$1" "$tree")"
    # EXPERIMENT, not for main: the NEON forward NTT on Barrett's product. A tree without the
    # experiment ignores the define.
    flags+=(-DMLD_NEON_BARRETT_EXPERIMENT)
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

# The stall events of PROFILE_STALLS, one for each column, each the first
# of its names that perf counts here. The Arm names come first: on a
# Neoverse core STALL_FRONTEND and STALL_BACKEND count the cycles in which
# no operation left the front end or the back end took none, and
# STALL_BACKEND_MEM the backend's cycles that wait on memory. ASE_SPEC
# counts the Advanced SIMD operations that the core executed. A name
# counts here when perf gives it a count above 0 over true, since a kernel
# can accept an event that the core does not count and read 0 for it. A
# column with no such name is left out, and the summary says so.
STALL_COLUMNS=(
    "frontend stalls:stall_frontend,stalled-cycles-frontend"
    "backend stalls:stall_backend,stalled-cycles-backend"
    "backend memory stalls:stall_backend_mem"
    "SIMD operations:ase_spec"
)
STALL_EVENTS=()
STALL_HEADERS=()
STALL_REFUSED=()
if [ "${PROFILE_STALLS:-}" = 1 ] && [ "$EVENT" = cycles ]; then
    for column in "${STALL_COLUMNS[@]}"; do
        found=""
        IFS=, read -r -a names <<<"${column#*:}"
        for event in "${names[@]}"; do
            if grep -q '^[1-9][0-9]*,' <<<"$(perf stat -x, -e "$event" -- true 2>&1)"; then
                found=$event
                break
            fi
        done
        if [ -n "$found" ]; then
            STALL_EVENTS+=("$found")
            STALL_HEADERS+=("${column%%:*} ($found)")
        else
            STALL_REFUSED+=("${column%%:*} (${column#*:})")
        fi
    done
fi

# The value of one event in a perf stat CSV, or nothing.
stat_value() { # $1 = CSV; $2 = event
    awk -F, -v event="$2" '$3 == event && $1 ~ /^[0-9.]+$/ { print $1; exit }' "$1"
}

# One operation's count of each stall event, as a table row.
stall_row() { # $1 = label; $2 = operation; $3 = perf stat CSV
    local event row="| $1 | $2 |"
    for event in "${STALL_EVENTS[@]}"; do
        row="$row $(awk -v c="$(stat_value "$3" "$event")" -v n="$COUNT" \
            'BEGIN { if (c == "") print "-"; else printf "%.0f", c / n }') |"
    done
    echo "$row"
}

# perf annotate of each function of a run's report that a pattern of
# PROFILE_ANNOTATE matches, into annotations.md.
annotate_run() { # $1 = label; $2 = operation; $3 = run's file name
    local symbol pattern
    local -a patterns
    read -r -a patterns <<<"$PROFILE_ANNOTATE"
    while read -r symbol; do
        for pattern in "${patterns[@]}"; do
            # shellcheck disable=SC2254 # each pattern is a glob on purpose
            case "$symbol" in
            $pattern)
                perf annotate -i "$OUT/$3.data" --stdio --no-source -s "$symbol" 2>/dev/null \
                    >"$OUT/$3.$symbol.annotate" || true
                {
                    echo "#### $1, $2: $symbol"
                    echo
                    echo '```text'
                    cat "$OUT/$3.$symbol.annotate"
                    echo '```'
                    echo
                } >>"$OUT/annotations.md"
                break
                ;;
            esac
        done
    done < <(awk '/^ *[0-9.]+%/ { for (i = 2; i < NF; i++) if ($i ~ /^\[.\]$/) { print $(i + 1); break } }' \
        "$OUT/$3.report")
}

# Runs one operation of one program: the time, then the counts, then the
# samples. Writes one table row to rows.txt, and the functions to its own
# file, each with its share of the samples and of one operation's cycles.
# A run whose last argument is 1 is annotated where PROFILE_ANNOTATE asks.
profile_run() { # $1 = label; $2 = program; $3 = operation; $4 = ch_cfg.cpu value or ""; $5 = 1 to annotate
    local label=$1 program=$2 op=$3 name ns cycles="-" insns="-" ipc="-" events
    name=$(printf '%s-%s' "$label" "$op" | tr ' /' '__')
    ns=$(BENCH_CPU=$4 "$program" "$op" "$COUNT" | awk '{ printf "%.1f", $3 / $2 }')
    if [ "$EVENT" = cycles ]; then
        events=cycles,instructions
        if [ ${#STALL_EVENTS[@]} -gt 0 ]; then
            events="$events,$(IFS=,; echo "${STALL_EVENTS[*]}")"
        fi
        BENCH_CPU=$4 perf stat -x, -e "$events" -o "$OUT/$name.stat" -- \
            "$program" "$op" "$COUNT" >/dev/null
        cycles=$(awk -v c="$(stat_value "$OUT/$name.stat" cycles)" -v n="$COUNT" \
            'BEGIN { printf "%.0f", c / n }')
        insns=$(awk -v c="$(stat_value "$OUT/$name.stat" instructions)" -v n="$COUNT" \
            'BEGIN { printf "%.0f", c / n }')
        ipc=$(awk -v c="$cycles" -v i="$insns" 'BEGIN { printf "%.2f", i / c }')
    fi
    printf '| %s | %s | %s | %s | %s | %s |\n' "$label" "$op" "$ns" "$cycles" "$insns" "$ipc" \
        >>"$OUT/rows.txt"
    if [ ${#STALL_EVENTS[@]} -gt 0 ]; then
        stall_row "$label" "$op" "$OUT/$name.stat" >>"$OUT/stalls.txt"
    fi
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
    if [ -n "${PROFILE_ANNOTATE:-}" ] && [ "${5:-}" = 1 ] && [ "$op" = "$ANNOTATE_OPERATION" ]; then
        annotate_run "$label" "$op" "$name"
    fi
}

# Runs one operation of this tree's program, then of the base's, under
# one ch_cfg.cpu value.
profile_chapulin() { # $1 = compiler tag; $2 = operation; $3 = ch_cfg.cpu value; $4 = 1 to annotate
    profile_run "chapulin $1 $3" "$OUT/build/chapulin-$1" "$2" "$3" "${4:-}"
    if [ -n "$BASE" ]; then
        profile_run "base $1 $3" "$OUT/build/base-$1" "$2" "$3" "${4:-}"
    fi
}

CPU=$(cpu_value)
: >"$OUT/rows.txt"
: >"$OUT/functions.md"
: >"$OUT/stalls.txt"
: >"$OUT/annotations.md"
for cc in $COMPILERS; do
    tag=$(basename "$cc")
    build_chapulin "$cc" "$OUT/build/chapulin-$tag" "$ROOT"
    if [ -n "$BASE" ]; then
        build_chapulin "$cc" "$OUT/build/base-$tag" "$BASE"
    fi
    build_native "$cc" "$OUT/build/$NATIVE-$tag"
    for op in "${OPERATIONS[@]}"; do
        profile_chapulin "$tag" "$op" "$CPU" 1
        for value in ${PROFILE_CPU:-}; do
            profile_chapulin "$tag" "$op" "$value"
        done
        profile_run "$NATIVE $tag" "$OUT/build/$NATIVE-$tag" "$op" "" 1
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
        echo "$cc flags: chapulin $(chapulin_flags_of "$cc" "$ROOT"); $NATIVE $(flags_of "$cc")"
    done
    echo
    echo "| build | operation | ns | cycles | instructions | IPC |"
    echo "|---|---|---|---|---|---|"
    cat "$OUT/rows.txt"
    echo
    if [ "${PROFILE_STALLS:-}" = 1 ]; then
        echo "### Stall counts of one operation"
        echo
        if [ ${#STALL_EVENTS[@]} -gt 0 ]; then
            header="| build | operation |" rule="|---|---|"
            for column in "${STALL_HEADERS[@]}"; do
                header="$header $column |" rule="$rule---|"
            done
            echo "$header"
            echo "$rule"
            cat "$OUT/stalls.txt"
        else
            echo "perf counts no stall event here (perf event: $EVENT)."
        fi
        for column in "${STALL_REFUSED[@]}"; do
            echo
            echo "perf refused every name of $column, or counted 0 for it."
        done
        echo
    fi
    echo "### Functions by share of the samples"
    echo
    cat "$OUT/functions.md"
    if [ -n "${PROFILE_ANNOTATE:-}" ]; then
        echo "### Annotations"
        echo
        echo "annotations.md holds $(grep -c '^#### ' "$OUT/annotations.md") functions of $ANNOTATE_OPERATION that match: $PROFILE_ANNOTATE"
    fi
} | tee "$OUT/summary.md"
if [ -s "$OUT/annotations.md" ]; then
    cat "$OUT/annotations.md"
fi
