#!/usr/bin/env bash
# Lab only, never merged: times and profiles chapulin's ML-DSA-87 at BASE_REF
# and at this tree beside OpenSSL's, by function name. Writes lab-out/.
set -euo pipefail
OUT=lab-out
mkdir -p "$OUT"
uname -a >"$OUT/cpu.txt"
grep -m1 -E '^(model name|CPU part)' /proc/cpuinfo >>"$OUT/cpu.txt" || true
grep -m1 -E '^(flags|Features)' /proc/cpuinfo >>"$OUT/cpu.txt" || true
flags=$(grep -m1 -E '^(flags|Features)' /proc/cpuinfo)
case "$(uname -m)" in
x86_64)
    if grep -qw avx512ifma <<<"$flags"; then CPU=0xf3f; else CPU=0xc3f; fi
    ;;
*) CPU=0x3067 ;;
esac
echo "cpu value $CPU" >>"$OUT/cpu.txt"
gcc --version | head -1 >>"$OUT/cpu.txt"

OSSL_BIN=$(command -v openssl)
OSSL_PREFIX=$(cd "$(dirname "$OSSL_BIN")/.." && pwd)
OSSL_LIB=$OSSL_PREFIX/lib64
[ -d "$OSSL_LIB" ] || OSSL_LIB=$OSSL_PREFIX/lib
"$OSSL_BIN" version >>"$OUT/cpu.txt"
gcc -O2 -g -I"$OSSL_PREFIX/include" lab/pqc/ossl_loop.c -L"$OSSL_LIB" -lcrypto \
    -Wl,-rpath,"$OSSL_LIB" -o "$OUT/ossl_loop"

LOOP=$(realpath lab/pqc/chapulin_loop.c)
build() { # $1 = tree, $2 = compiler, $3 = output
    local tree=$1 cc=$2 out
    out=$(realpath -m "$3")
    (
        cd "$tree"
        local flags srcs host keep=()
        flags=$(make -s --no-print-directory print-lib-cflags CC="$cc")
        read -r -a srcs <<<"$(make -s --no-print-directory print-bench-primitive-srcs)"
        read -r -a host <<<"$(make -s --no-print-directory print-host-srcs HOST_SRCS_OF="${srcs[*]}")"
        mkdir -p "$out-unit"
        for s in "${host[@]}"; do
            case $s in
            bench/*) ;;
            src/sha512_avx2.c) keep+=("$(make -s --no-print-directory sha512-avx2-unit CC="$cc" SHA512_AVX2_UNIT_DIR="$out-unit")") ;;
            *) keep+=("$s") ;;
            esac
        done
        # shellcheck disable=SC2086
        "$cc" $flags -g -DCH_RAND_DRBG -Isrc -Iinclude/chapulin -Iinclude -I. -Ibench -Itest \
            -DCH_RSA_MODULUS_MAX=512 -DCH_CPU_RUNTIME "${keep[@]}" "$LOOP" -o "$out"
    )
}
git worktree add -q base "$BASE_REF"
for cc in gcc "$CLANG_RV"; do
    build base "$cc" "$OUT/base_$cc"
    build . "$cc" "$OUT/cand_$cc"
done

PERF=""
for p in perf /usr/lib/linux-tools/*/perf /usr/lib/linux-tools-*/perf; do
    if command -v "$p" >/dev/null 2>&1 && "$p" stat -e cpu-clock true >/dev/null 2>&1; then
        PERF=$p
        break
    fi
done
echo "perf: ${PERF:-none}" >>"$OUT/cpu.txt"

count_of() {
    case $1 in
    sign) echo 2000 ;;
    keygen) echo 6000 ;;
    *) echo 8000 ;;
    esac
}

time_one() { # $1 = label, $2 = op, the rest = command
    local label=$1 op=$2
    shift 2
    local start end n=${*: -1}
    start=$(date +%s%N)
    "$@" >/dev/null
    end=$(date +%s%N)
    echo "$label,$op,$(((end - start) / n))" >>"$OUT/times.csv"
}

profile() { # $1 = label, $2 = op, the rest = command
    local label=$1 op=$2
    shift 2
    [ -n "$PERF" ] || return 0
    "$PERF" record -q -F 4999 -e cpu-clock -o "$OUT/$label-$op.data" -- "$@" >/dev/null 2>&1
    "$PERF" report -i "$OUT/$label-$op.data" --stdio --no-children --sort symbol \
        --percent-limit 0.3 2>/dev/null | grep -v '^#' | grep -v '^$' | head -60 \
        >"$OUT/$label-$op.txt"
    rm -f "$OUT/$label-$op.data"
}

echo "label,op,ns_per_op" >"$OUT/times.csv"
for round in 1 2 3 4 5; do
    echo "round $round"
    for op in sign keygen verify; do
        n=$(count_of "$op")
        for cc in gcc "$CLANG_RV"; do
            time_one "base_$cc" "$op" "$OUT/base_$cc" "$op" "$CPU" "$n"
            time_one "cand_$cc" "$op" "$OUT/cand_$cc" "$op" "$CPU" "$n"
        done
        time_one openssl "$op" "$OUT/ossl_loop" "$op" "$n"
    done
done
for op in sign keygen verify; do
    n=$(count_of "$op")
    for cc in gcc "$CLANG_RV"; do
        profile "base_$cc" "$op" "$OUT/base_$cc" "$op" "$CPU" "$n"
        profile "cand_$cc" "$op" "$OUT/cand_$cc" "$op" "$CPU" "$n"
    done
    profile openssl "$op" "$OUT/ossl_loop" "$op" "$n"
done
python3 lab/pqc/medians.py "$OUT/times.csv" >"$OUT/medians.txt"
cat "$OUT/medians.txt"
rm -f "$OUT"/base_* "$OUT"/cand_* "$OUT/ossl_loop"
rm -rf "$OUT"/*-unit
