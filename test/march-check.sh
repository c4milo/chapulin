#!/usr/bin/env bash
# Builds the tests that measure the stack a call leaves, once for each
# instruction set level beyond the baseline that a program may build the
# library for, and runs each build where this CPU has the level's
# instructions. `make check` runs it as check-march.
#
# A frame's depth follows the instructions the compiler may use. gcc 15
# builds sha256_final_body 448 bytes deep for x86-64, 520 bytes deep for
# x86-64-v3 and up to 640 bytes deep for x86-64-v4, and SHA256_BELOW_LEN
# was 512 (docs/decisions.md 271). Every CI job builds for its baseline, so
# no job saw it until an image's gcc changed its default.
#
#   - On x86-64: x86-64-v3 and x86-64-v4.
#   - On arm64: armv8.2-a with the SHA-3 instructions, and armv9-a, which
#     holds SVE2.
#
# Each binary is one that `make check` builds and runs, with the same
# flags and sources, which `make print-march-lists` prints, and with the
# level's -march added: bin/march/<level>/<binary>. A level whose
# instructions this CPU lacks is built and not run, and the script prints
# SKIP for its runs. On a machine other than Linux on x86-64 or arm64,
# and where the compiler does not build a program for a level, it prints
# SKIP and passes.
cd "$(dirname "$0")/.." || exit 1

if [ "$(uname -s)" != Linux ]; then
    echo "SKIP the builds for each instruction set level: /proc/cpuinfo names this CPU's" \
        "instructions on Linux alone"
    exit 0
fi
case "$(uname -m)" in
    x86_64)
        levels="x86-64-v3 x86-64-v4"
        cpu_line=$(grep -m1 '^flags' /proc/cpuinfo)
        ;;
    aarch64)
        levels="armv8.2-a+crypto+sha3 armv9-a"
        cpu_line=$(grep -m1 '^Features' /proc/cpuinfo)
        ;;
    *)
        echo "SKIP the builds for each instruction set level: $(uname -m) has no level this" \
            "script builds"
        exit 0
        ;;
esac

# The instructions a level holds beyond the baseline, as /proc/cpuinfo
# names them, so a CPU that lacks one does not run the level's build.
level_needs() {
    case "$1" in
        x86-64-v3) echo "avx avx2 bmi1 bmi2 f16c fma movbe xsave" ;;
        x86-64-v4) echo "avx avx2 bmi1 bmi2 f16c fma movbe xsave avx512f avx512bw avx512cd avx512dq avx512vl" ;;
        armv8.2-a+crypto+sha3) echo "aes pmull sha2 sha3 sha512" ;;
        armv9-a) echo "sve sve2" ;;
    esac
}

# Whether this CPU has each instruction the level holds.
cpu_has_level() {
    local flag
    for flag in $(level_needs "$1"); do
        grep -qw -- "$flag" <<< "$cpu_line" || return 1
    done
    return 0
}

cc=${CC:-cc}
work=$(mktemp -d -t chapulin_march_XXXXXX)
trap 'rm -rf "$work"' EXIT
printf 'int main(void) {\n    return 0;\n}\n' > "$work/probe.c"

lists=$(make -s --no-print-directory print-march-lists) || exit 1
if [ "$(wc -l <<< "$lists")" -lt 6 ]; then
    echo "march-check: make print-march-lists printed fewer than six binaries"
    exit 1
fi

# Every build of every level runs at once, each in the background. The
# runs follow, one at a time, so each run's output stays whole.
rc=0
pids=""
run_levels=""
for level in $levels; do
    if ! "$cc" "-march=$level" -o "$work/probe" "$work/probe.c" 2>/dev/null; then
        echo "SKIP the builds for $level: $cc does not build a program with -march=$level"
        continue
    fi
    if cpu_has_level "$level"; then
        run_levels="$run_levels $level"
    else
        echo "SKIP the runs for $level: this CPU lacks one of: $(level_needs "$level")"
    fi
    out="bin/march/$level"
    mkdir -p "$out"
    while IFS='|' read -r name flags srcs; do
        # flags and srcs each hold a list as one string, which the shell
        # must split.
        # shellcheck disable=SC2086
        "$cc" $flags "-march=$level" -Isrc -Iinclude/chapulin -Iinclude -I. \
            -o "$out/$name" $srcs > "$out/$name.build" 2>&1 &
        pids="$pids $!:$out/$name"
    done <<< "$lists"
done
for entry in $pids; do
    if ! wait "${entry%%:*}"; then
        cat "${entry#*:}.build"
        echo "march-check: ${entry#*:} did not build"
        rc=1
    fi
done
[ "$rc" = 0 ] || exit 1
for level in $run_levels; do
    while IFS='|' read -r name _; do
        if "bin/march/$level/$name" > "bin/march/$level/$name.log" 2>&1; then
            echo "march-check: bin/march/$level/$name passed"
        else
            cat "bin/march/$level/$name.log"
            echo "march-check: bin/march/$level/$name failed"
            rc=1
        fi
    done <<< "$lists"
done
exit $rc
