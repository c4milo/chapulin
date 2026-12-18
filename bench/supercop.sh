#!/usr/bin/env bash
# Times chapulin's ML-KEM-768 and ML-DSA-87 inside SUPERCOP, the benchmark
# harness of bench.cr.yp.to, beside the other implementations of each
# primitive, and prints the cycles of each operation for each one.
# docs/performance.md, "chapulin inside SUPERCOP", states what SUPERCOP measures and how
# its figures differ from bench/primitives.sh's (docs/decisions.md 310).
#
# Usage: bench/supercop.sh [--build]
#
# The script does these steps:
#
#   1. It downloads the SUPERCOP release that tools/toolchain.env pins and
#      checks the tarball's hash. It fetches mldsa-native and mlkem-native
#      at their pinned commits.
#   2. It adds three implementations to crypto_kem/mlkem768: chapulin,
#      mlkem-native and mlkem-native-c, the last without its native
#      backends. They sit beside the older copy of mlkem-native that
#      SUPERCOP carries. SUPERCOP carries no ML-DSA-87, so the script adds
#      the primitive crypto_sign/mldsa87 with three implementations:
#      chapulin, mldsa-native and mldsa-native-c, the last without its
#      native backends. bench/supercop/ holds the adapters.
#   3. It runs SUPERCOP's do-part for these two primitives alone, once for
#      each implementation. SUPERCOP's measure program times only the
#      fastest implementation of a run, so each run holds one.
#   4. It prints one row for each implementation: SUPERCOP's checksum
#      verdict, the median cycles of each operation, and the compiler and
#      flags that SUPERCOP chose.
#
# SUPERCOP compiles each implementation under each compiler and flag set
# that it finds, and times the fastest one that passes its checksums. Its
# measure program prints three medians of 32 runs for each operation (16
# for crypto_sign), and a row here gives the median of the three. The
# signature rows sign SIGN_MESSAGE_LEN bytes.
#
# SUPERCOP_WORK names the directory of the download and the build, by
# default $TMPDIR/chapulin-supercop. The table and SUPERCOP's data go to
# $SUPERCOP_WORK/results. SUPERCOP_ONLY limits the runs to the
# implementations it names, such as "crypto_kem/mlkem768/chapulin".
# BENCH_CPU states the ch_cfg.cpu value, as it does for
# bench/primitives.sh. --build times nothing (below).
#
# TIMECOP, a loop count such as 1, turns on SUPERCOP's TIMECOP check, which
# reads it too. SUPERCOP then runs its try program under Valgrind's
# Memcheck with every byte from randombytes marked secret, and reports a
# branch or an address that a secret decides. The run needs valgrind on
# PATH and its headers on the compiler's search path. chapulin's sources
# then compile with CH_CT_TAINT, so each CT_DECLASSIFY marks its bytes
# public, as it does in make ct-taint. mldsa-native and mlkem-native then
# compile with MLD_CONFIG_CT_TESTING_ENABLED and
# MLK_CONFIG_CT_TESTING_ENABLED, their own switches for the same marks. Each
# row gives the TIMECOP verdict of each compiler that SUPERCOP tried, and
# the table goes to $SUPERCOP_WORK/timecop, so a run without TIMECOP keeps
# its own. The script fails when a chapulin row does not pass under each
# compiler. The rows of the other implementations fail nothing.
#
# Valgrind 3.27.1 runs no AVX-512 and no SVE, and SUPERCOP's compilers
# target the build machine with -march=native or -mcpu=native. So under
# TIMECOP the script gives each compiler line TIMECOP_TARGET in their
# place: -march=x86-64-v3 or -march=armv8.2-a+crypto. The kernels that
# need more stay unchecked, as in make ct-taint. The cycles of that run
# come from those targets, so they do not compare with a run without
# TIMECOP.
set -euo pipefail
cd "$(dirname "$0")/.."
# SUPERCOP runs TIMECOP when the variable is set, even to the empty
# string, so an empty value is removed.
if [ -z "${TIMECOP:-}" ]; then
    unset TIMECOP
fi

BENCH_NAME=supercop
# The length of the message each signature row signs: the length in
# SUPERCOP's sequence nearest the 32 bytes bench/primitives.sh signs. With
# tr and the empty context, both messages fit one SHAKE256 block.
SIGN_MESSAGE_LEN=29

# shellcheck source=tools/toolchain.env
. tools/toolchain.env
case "$(uname -m)" in
arm64 | aarch64)
    ARCH=arm64
    ABI=aarch64
    TIMECOP_TARGET=-march=armv8.2-a+crypto
    ;;
x86_64 | amd64)
    ARCH=x86_64
    ABI=amd64
    TIMECOP_TARGET=-march=x86-64-v3
    ;;
*)
    echo "FAIL supercop bench: chapulin's host object runs on arm64 and x86-64, not $(uname -m)" >&2
    exit 1
    ;;
esac
# shellcheck source=bench/cpu_value.sh
. bench/cpu_value.sh

# The sources of each primitive: the files of bench/primitives.sh's program
# that hold it, as a host object holds them (print-host-srcs).
read -r -a BENCH_SRCS <<<"$(make -s --no-print-directory print-bench-primitive-srcs)"
KEM_SRCS=(src/ct.c src/ct_wipe.c src/sha3.c)
SIGN_SRCS=(src/ct.c src/ct_wipe.c src/sha3.c)
for src in "${BENCH_SRCS[@]}"; do
    case "$src" in
    src/mlkem*.c) KEM_SRCS+=("$src") ;;
    src/mldsa*.c) SIGN_SRCS+=("$src") ;;
    esac
done
read -r -a KEM_SRCS <<<"$(make -s --no-print-directory print-host-srcs HOST_SRCS_OF="${KEM_SRCS[*]}")"
read -r -a SIGN_SRCS <<<"$(make -s --no-print-directory print-host-srcs HOST_SRCS_OF="${SIGN_SRCS[*]}")"

# Writes chapulin into an implementation directory: the adapter, the
# library's headers and sources in a chapulin directory, and for each
# source a file that compiles it under chapulin_build.h's defines.
# SUPERCOP compiles the .c files at the top of the directory alone, with
# flags of its own.
install_chapulin() { # $1 = implementation directory; $2 = adapter directory; the rest = sources
    local dir=$1 adapter=$2 src base
    shift 2
    mkdir -p "$dir/chapulin"
    cp "$adapter"/* bench/supercop/cpu_value.h bench/supercop/chapulin_build.h "$dir/"
    if [ -n "${TIMECOP:-}" ]; then
        printf '#define CH_CT_TAINT 1\n' >>"$dir/chapulin_build.h"
    fi
    cp src/*.h include/chapulin/*.h "$dir/chapulin/"
    for src in "$@"; do
        base=$(basename "$src" .c)
        cp "$src" "$dir/chapulin/"
        printf '#include "chapulin_build.h"\n#include "chapulin/%s.c"\n' "$base" >"$dir/ch_$base.c"
    done
    touch "$dir/goal-constbranch" "$dir/goal-constindex"
    printf 'amd64\naarch64\n' >"$dir/architectures"
}

# --build times nothing and fetches nothing. It writes chapulin's two
# implementations as a run does, compiles them over bench/supercop/stand-in,
# the declarations of SUPERCOP's headers, under the library's flags, and
# links each with a main that it does not run. test/script-builds.sh runs
# it, so a source that the ML-KEM or ML-DSA code gains and the lists above
# leave out fails make check.
if [ "${1:-}" = --build ]; then
    BUILD=$(mktemp -d -t chapulin_supercop_XXXXXX)
    trap 'rm -rf "$BUILD"' EXIT
    read -r -a LIB_CFLAGS <<<"$(make -s --no-print-directory print-lib-cflags CC="${CC:-cc}")"
    install_chapulin "$BUILD/kem" bench/supercop/crypto_kem/mlkem768/chapulin "${KEM_SRCS[@]}"
    install_chapulin "$BUILD/sign" bench/supercop/crypto_sign/mldsa87/chapulin "${SIGN_SRCS[@]}"
    for kind in kem sign; do
        (cd "$BUILD/$kind" && "${CC:-cc}" "${LIB_CFLAGS[@]}" -I. -I"$OLDPWD/bench/supercop/stand-in" \
            -o "$BUILD/$kind.out" ./*.c "$OLDPWD/bench/supercop/stand-in/randombytes.c" \
            "$OLDPWD/bench/supercop/stand-in/${kind}_main.c")
    done
    "${CC:-cc}" "${LIB_CFLAGS[@]}" -Iinclude -Ibench/supercop -o "$BUILD/cpu_value" bench/supercop/cpu_value.c
    echo "supercop bench: built chapulin's crypto_kem/mlkem768 and crypto_sign/mldsa87 implementations"
    exit 0
fi

WORK=${SUPERCOP_WORK:-${TMPDIR:-/tmp}/chapulin-supercop}
WORK=${WORK%/}
TARBALL=$WORK/supercop-$SUPERCOP_VERSION.tar.xz
TREE=$WORK/supercop-$SUPERCOP_VERSION
MLDSA_NATIVE=$WORK/mldsa-native-$MLDSA_NATIVE_COMMIT
MLKEM_NATIVE=$WORK/mlkem-native-$MLKEM_NATIVE_COMMIT
RESULTS=$WORK/results
if [ -n "${TIMECOP:-}" ]; then
    RESULTS=$WORK/timecop
    # VEX translates at most 24 guest instructions into one block, as in
    # make ct-taint: a longer block of clang's NEON inverse NTT needs more
    # spill slots than VEX has (docs/decisions.md 313). do-part passes
    # no such option, and Valgrind reads VALGRIND_OPTS.
    export VALGRIND_OPTS="--vex-guest-max-insns=24${VALGRIND_OPTS:+ $VALGRIND_OPTS}"
fi
mkdir -p "$WORK"
rm -rf "$RESULTS"
mkdir -p "$RESULTS"
# do-part runs "valgrind pwd" to decide whether to build TIMECOP's
# cpucycles. Where that fails, every try-timecop fails to compile, and
# SUPERCOP builds no implementation at all. So the script runs the same
# command first and shows its error.
if [ -n "${TIMECOP:-}" ] && ! valgrind pwd >/dev/null 2>"$RESULTS/valgrind.log"; then
    echo "FAIL supercop bench: TIMECOP needs valgrind on PATH, and \"valgrind pwd\" failed:" >&2
    cat "$RESULTS/valgrind.log" >&2
    exit 1
fi

# The adapters state the value that cpu_value states (cpu_value.h). A
# program over the adapters' probe prints it, and the two must agree.
CPU=$(cpu_value)
PROBE=$WORK/cpu_value
${CC:-cc} -O2 -Iinclude -Ibench/supercop -o "$PROBE" bench/supercop/cpu_value.c
PROBED=$("$PROBE")
if [ "$PROBED" != "$CPU" ]; then
    echo "FAIL supercop bench: the adapters state ch_cfg.cpu $PROBED, and cpu_value states $CPU" >&2
    exit 1
fi

if [ ! -f "$TARBALL" ]; then
    curl -fsSL --retry 3 -o "$TARBALL.part" "https://bench.cr.yp.to/supercop/supercop-$SUPERCOP_VERSION.tar.xz"
    mv "$TARBALL.part" "$TARBALL"
fi
if command -v sha256sum >/dev/null 2>&1; then
    echo "${SUPERCOP_SHA256:?}  $TARBALL" | sha256sum -c - >&2 || { rm -f "$TARBALL"; exit 1; }
else
    echo "${SUPERCOP_SHA256:?}  $TARBALL" | shasum -a 256 -c - >&2 || { rm -f "$TARBALL"; exit 1; }
fi

# Fetches one commit into a directory that lacks the file $4 names. A
# commit id is the hash of what it names, so the fetch checks itself.
fetch_commit() { # $1 = directory; $2 = repository; $3 = commit; $4 = a file of the checkout
    if [ -f "$1/$4" ]; then
        return
    fi
    rm -rf "$1"
    mkdir -p "$1"
    git -C "$1" init -q
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
fetch_commit "$MLDSA_NATIVE" https://github.com/pq-code-package/mldsa-native.git \
    "$MLDSA_NATIVE_COMMIT" mldsa/mldsa_native.c
fetch_commit "$MLKEM_NATIVE" https://github.com/pq-code-package/mlkem-native.git \
    "$MLKEM_NATIVE_COMMIT" mlkem/mlkem_native.c

# A fresh tree each run: do-part writes its build into the tree.
rm -rf "$TREE"
tar -xJf "$TARBALL" -C "$WORK"
# Under TIMECOP each C compiler line targets what Valgrind runs (above).
# Two lines that become one are kept once.
if [ -n "${TIMECOP:-}" ]; then
    sed -e "s/-march=native/$TIMECOP_TARGET/" -e "s/-mcpu=native/$TIMECOP_TARGET/" \
        "$TREE/okcompilers/c" | awk '!seen[$0]++' >"$TREE/okcompilers/c.timecop"
    mv "$TREE/okcompilers/c.timecop" "$TREE/okcompilers/c"
fi

# Writes mldsa-native or mlkem-native into an implementation directory:
# the library's own files in its mldsa or mlkem directory, and the adapter
# beside them. $2 says whether the native backends are on. Under TIMECOP
# the library's own switch, MLD_CONFIG_CT_TESTING_ENABLED or
# MLK_CONFIG_CT_TESTING_ENABLED, is on too. The library then marks with
# Valgrind's requests the values it holds to be public, such as rho, pk,
# the public parts of a secret key, a signature and the verdict of each
# rejection step. A run without TIMECOP compiles no mark.
install_native() { # $1 = implementation directory; $2 = native or c; $3 = mldsa or mlkem
    local dir=$1 library=$3 checkout adapter prefix backend
    case "$library" in
    mldsa)
        checkout=$MLDSA_NATIVE adapter=bench/supercop/crypto_sign/mldsa87/mldsa-native
        prefix=MLD backend=supercop_mldn_backend.h
        ;;
    mlkem)
        checkout=$MLKEM_NATIVE adapter=bench/supercop/crypto_kem/mlkem768/mlkem-native
        prefix=MLK backend=supercop_mlkn_backend.h
        ;;
    esac
    mkdir -p "$dir/$library"
    cp -R "$checkout/$library/." "$dir/$library/"
    cp "$adapter"/* "$dir/"
    if [ "$2" = native ]; then
        printf '#define %s_CONFIG_USE_NATIVE_BACKEND_ARITH\n#define %s_CONFIG_USE_NATIVE_BACKEND_FIPS202\n' \
            "$prefix" "$prefix" >"$dir/$backend"
    else
        printf '/* The portable C code alone. */\n' >"$dir/$backend"
    fi
    if [ -n "${TIMECOP:-}" ]; then
        printf '#define %s_CONFIG_CT_TESTING_ENABLED\n' "$prefix" >>"$dir/$backend"
    fi
    touch "$dir/goal-constbranch" "$dir/goal-constindex"
}

install_chapulin "$TREE/crypto_kem/mlkem768/chapulin" bench/supercop/crypto_kem/mlkem768/chapulin \
    "${KEM_SRCS[@]}"
install_native "$TREE/crypto_kem/mlkem768/mlkem-native" native mlkem
install_native "$TREE/crypto_kem/mlkem768/mlkem-native-c" c mlkem
mkdir -p "$TREE/crypto_sign/mldsa87"
cp bench/supercop/crypto_sign/mldsa87/checksumsmall bench/supercop/crypto_sign/mldsa87/checksumbig \
    "$TREE/crypto_sign/mldsa87/"
install_chapulin "$TREE/crypto_sign/mldsa87/chapulin" bench/supercop/crypto_sign/mldsa87/chapulin \
    "${SIGN_SRCS[@]}"
install_native "$TREE/crypto_sign/mldsa87/mldsa-native" native mldsa
install_native "$TREE/crypto_sign/mldsa87/mldsa-native-c" c mldsa

# Sets SUPERCOP's sticky bit, its mark for "skip", on every implementation
# of a primitive but one.
only() { # $1 = primitive directory; $2 = the implementation directory to keep
    local doth dir
    while IFS= read -r doth; do
        dir=$(dirname "$doth")
        if [ "$dir" = "$2" ]; then
            chmod -t "$dir"
        else
            chmod +t "$dir"
        fi
    done < <(find "$1" -name api.h)
}

# The implementations of a primitive that run on this ABI, one a line, as
# paths under the primitive's directory. An api.h inside an implementation
# names no implementation: mldsa-native and mlkem-native each hold two of
# their own. only() sets the sticky bit on their directories, so do-part
# skips them too.
implementations() { # $1 = primitive directory
    local doth dir parent inside
    while IFS= read -r doth; do
        dir=$(dirname "$doth")
        inside=""
        parent=$(dirname "$dir")
        while [ "$parent" != "$1" ] && [ "$parent" != . ] && [ "$parent" != / ]; do
            [ -f "$parent/api.h" ] && inside=yes
            parent=$(dirname "$parent")
        done
        if [ -n "$inside" ]; then
            continue
        fi
        if [ -f "$dir/architectures" ] && ! grep -qw "$ABI" "$dir/architectures"; then
            continue
        fi
        printf '%s\n' "${dir#"$1"/}"
    done < <(find "$1" -name api.h | LC_ALL=C sort)
}

load_average() {
    uptime | sed 's/.*load averages*: //'
}
LOAD_BEFORE=$(load_average)

# do-part ends with a cat of its file of errors, which a step with no error
# does not write, so its exit status tells nothing about the step. The
# script reads what each step writes instead.
do_part() { # $1 = log file; the rest = do-part's arguments
    local log=$1
    shift
    sh do-part "$@" >"$log" 2>&1 || true
}

# SUPERCOP's cpuid step writes a header from the columns of GNU od, and
# macOS's od spaces its columns in another way. On macOS the run takes
# GNU coreutils' commands under their own names.
if [ "$(uname -s)" = Darwin ]; then
    GNUBIN=$(brew --prefix coreutils 2>/dev/null)/libexec/gnubin
    if [ ! -x "$GNUBIN/od" ]; then
        echo "FAIL supercop bench: SUPERCOP needs GNU od on macOS; run brew install coreutils" >&2
        exit 1
    fi
    PATH=$GNUBIN:$PATH
fi

cd "$TREE"
echo "supercop bench: SUPERCOP $SUPERCOP_VERSION, ch_cfg.cpu $CPU ($(cpu_names "$CPU"))" >&2
echo "supercop bench: do-part init" >&2
do_part "$RESULTS/init.log" init
TOP=$(find "$TREE/bench" -mindepth 1 -maxdepth 1 -type d | head -1)
# knownrandombytes and fastrandombytes, the randombytes of SUPERCOP's
# programs, run ChaCha20 through crypto_rng/chacha20, which runs
# crypto_stream/chacha20. The portable implementation is enough.
only crypto_stream/chacha20 crypto_stream/chacha20/e/ref
echo "supercop bench: do-part crypto_stream chacha20 and crypto_rng chacha20" >&2
do_part "$RESULTS/crypto_stream_chacha20.log" crypto_stream chacha20
do_part "$RESULTS/crypto_rng_chacha20.log" crypto_rng chacha20
if [ ! -f "$TOP/lib/$ABI/knownrandombytes.o" ] || [ ! -f "$TOP/lib/$ABI/fastrandombytes.o" ]; then
    echo "FAIL supercop bench: SUPERCOP built no randombytes; see $RESULTS/crypto_rng_chacha20.log" >&2
    exit 1
fi

for primitive in crypto_kem/mlkem768 crypto_sign/mldsa87; do
    while IFS= read -r implementation; do
        name=$primitive/$implementation
        if [ -n "${SUPERCOP_ONLY:-}" ] && [[ " $SUPERCOP_ONLY " != *" $name "* ]]; then
            continue
        fi
        echo "supercop bench: do-part ${primitive%/*} ${primitive#*/}, implementation $implementation" >&2
        only "$primitive" "$primitive/$implementation"
        log=$RESULTS/$(printf '%s' "$name" | tr / _)
        do_part "$log.log" "${primitive%/*}" "${primitive#*/}"
        cp "$TOP/data" "$log.data"
    done < <(implementations "$primitive")
done

# One row for each implementation that SUPERCOP timed. A data line is
# "version host abi date operation primitive/class" and then the words of
# one measure line or one try line. The row takes the constbranchindex
# class where SUPERCOP timed it. Under TIMECOP each compiler that SUPERCOP
# tried adds a timecop_pass line, or a timecop_fail or timecop_error line
# that ends "error" and the exit status, and then Valgrind's output. The
# timecop column counts those verdicts, and the first lines of Valgrind's
# output follow the table for each implementation that did not pass.
summarize() { # the .data files
    awk -v message_len="$SIGN_MESSAGE_LEN" '
    function timecop_word(key) {
        if (!(key in tc_runs)) return "-"
        if (key in tc_fail) return "fail " tc_fail[key] "/" tc_runs[key]
        if (key in tc_error) return "error " tc_error[key] "/" tc_runs[key]
        return "pass " tc_runs[key] "/" tc_runs[key]
    }
    function median3(list,    n, a, i, j, t) {
        n = split(list, a, " ")
        for (i = 1; i <= n; i++)
            for (j = i + 1; j <= n; j++)
                if (a[j] + 0 < a[i] + 0) { t = a[i]; a[i] = a[j]; a[j] = t }
        return n == 0 ? "-" : a[int((n + 1) / 2)]
    }
    FNR == 1 { file++ }
    {
        split($6, pc, "/")
        key = file SUBSEP pc[2]
    }
    $7 == "try" && $9 != "fails" { verdict[file] = $9; sums[file] = $8; next }
    $7 == "try" && $9 == "fails" { if (!(file in verdict)) verdict[file] = "fails"; next }
    $7 == "implementation" {
        impl[key] = $8; implementation[file] = $8; primitive[key] = $5 "/" pc[1]; classes[key] = 1
        next
    }
    $7 == "compiler" { compiler[key] = $8; next }
    $7 == "timecop_pass" { tc_runs[key]++; next }
    ($7 == "timecop_fail" || $7 == "timecop_error") && $10 == "error" && NF == 11 {
        tc_runs[key]++
        if ($7 == "timecop_fail") tc_fail[key]++; else tc_error[key]++
        next
    }
    $7 == "timecop_fail" || $7 == "timecop_error" {
        if (tc_lines[file]++ < 20) {
            line = $9 ":"
            for (i = 10; i <= NF; i++) line = line " " $i
            report[file] = report[file] "\n  " line
        }
        next
    }
    $7 == "cpucycles_implementation" { counter = $8; next }
    $7 == "cpucycles_persecond" { persecond = $8; next }
    $7 == "keypair_cycles" { keypair[key] = keypair[key] " " $9; next }
    $7 == "enc_cycles" { first[key] = first[key] " " $9; next }
    $7 == "dec_cycles" { second[key] = second[key] " " $9; next }
    $7 == "cycles" && $8 == message_len { first[key] = first[key] " " $9; next }
    $7 == "open_cycles" && $8 == message_len { second[key] = second[key] " " $9; next }
    END {
        printf "cycles from %s, %s per second\n", counter, persecond
        printf "%-21s %-15s %-17s %-8s %-10s %10s %10s %10s  %s\n", "primitive", "implementation",
            "class", "checksum", "timecop", "keypair", "enc/sign", "dec/open", "compiler"
        for (key in classes) {
            split(key, k, SUBSEP)
            if (k[2] == "timingleaks" && ((k[1] SUBSEP "constbranchindex") in classes)) continue
            name = substr(impl[key], length(primitive[key]) + 2)
            printf "%-21s %-15s %-17s %-8s %-10s %10s %10s %10s  %s\n", primitive[key], name, k[2],
                verdict[k[1]], timecop_word(key), median3(keypair[key]), median3(first[key]),
                median3(second[key]), compiler[key] | "sort"
        }
        close("sort")
        for (f in sums) printf "checksums of %s: %s\n", implementation[f], sums[f] | "sort"
        close("sort")
        for (f in report) printf "timecop output of %s, first lines:%s\n", implementation[f], report[f]
    }' "$@"
}

cd - >/dev/null
if neoverse_n2; then
    CPU_NAME="Arm Neoverse N2"
else
    CPU_NAME=$( (sysctl -n machdep.cpu.brand_string 2>/dev/null ||
        sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo 2>/dev/null) | head -1)
fi
{
    echo "SUPERCOP $SUPERCOP_VERSION on ${CPU_NAME:-$(uname -m)} ($ABI), $(uname -s) $(uname -r)"
    echo "ch_cfg.cpu $CPU: $(cpu_names "$CPU")"
    echo "mldsa-native $MLDSA_NATIVE_COMMIT; mlkem-native $MLKEM_NATIVE_COMMIT"
    echo "signatures of $SIGN_MESSAGE_LEN-byte messages"
    if [ -n "${TIMECOP:-}" ]; then
        echo "TIMECOP $TIMECOP; each compiler with $TIMECOP_TARGET for -march=native and -mcpu=native"
    fi
    echo "load average (1, 5, 15 min) before: $LOAD_BEFORE; after: $(load_average)"
    summarize "$RESULTS"/*.data
    # An implementation that compiled under no compiler, or failed its
    # checksums under each one, has no implementation line.
    for data in "$RESULTS"/*.data; do
        if ! grep -q " implementation " "$data"; then
            echo "no row for $(basename "$data" .data): SUPERCOP timed no compiled version; see ${data%.data}.log"
        fi
    done
} | tee "$RESULTS/summary.txt"

# Every implementation that SUPERCOP timed passed its checksums, or it
# would have no row, but chapulin must have a row in each primitive.
for primitive in crypto_kem/mlkem768 crypto_sign/mldsa87; do
    if [ -n "${SUPERCOP_ONLY:-}" ] && [[ " $SUPERCOP_ONLY " != *" $primitive/chapulin "* ]]; then
        continue
    fi
    if ! grep -q "^$primitive  *chapulin " "$RESULTS/summary.txt"; then
        echo "FAIL supercop bench: SUPERCOP timed no chapulin in $primitive; see $RESULTS" >&2
        exit 1
    fi
done

# Under TIMECOP each chapulin row must pass under every compiler that
# SUPERCOP tried. A row that fails, that errs or that has no verdict
# stops the run, so a green job means chapulin passed TIMECOP.
if [ -n "${TIMECOP:-}" ]; then
    if ! awk '$2 == "chapulin" && $1 ~ /^crypto_/ { rows++; if ($5 != "pass") bad = 1 }
        END { exit (rows == 0 || bad) }' "$RESULTS/summary.txt"; then
        echo "FAIL supercop bench: a chapulin row did not pass TIMECOP; see $RESULTS/summary.txt" >&2
        exit 1
    fi
fi
