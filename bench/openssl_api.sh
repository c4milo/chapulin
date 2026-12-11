#!/usr/bin/env bash
# Times the OpenSSL API of chapulin (docs/decisions.md 256) beside
# chapulin's own calls and beside OpenSSL's libssl, and writes
# bench/results-openssl-api-<os>-<arch>-<compiler>.csv, which
# docs/openssl.md, "What the layer costs", reads. BENCH_MACHINE names a
# class of CPU in the file name, as bench/record.sh's does.
#
# Three programs give the same rows (bench/openssl_api.c):
#
#   - layer:   bench/openssl_api.c over the layer's libssl.a;
#   - native:  bench/openssl_api_native.c over the object the layer sits
#              on, through chapulin's own calls, under the CPU value the
#              layer states;
#   - openssl: bench/openssl_api.c again, over OpenSSL's own libssl: the
#              pinned release when OPENSSL_PREFIX holds a no-shared build
#              of it, and the system's libssl where its headers exist.
#
# Each row runs under TLS_AES_256_GCM_SHA384 and under
# TLS_CHACHA20_POLY1305_SHA256. The programs run in turns, TURNS times,
# and a cell is the median of a program's figures, so a change in the
# machine's load during the run moves every program alike.
#
# What the handshake row compares: each library's own default key
# exchange. The layer's client and server agree on X25519MLKEM768, and so
# do OpenSSL 3.5's and later. OpenSSL 3.0 runs X25519, so the
# openssl-system column of a 3.0 library compares two key exchanges.
#
# The script asks make for the library's path, with --no-print-directory:
# under another make, make prints the directory it leaves after the path.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=tools/toolchain.env
. tools/toolchain.env

TURNS=${TURNS:-5}
SAMPLES=${SAMPLES:-31}
AXES="RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on"
FIXTURES=test/openssl_api_fixtures
HOST=layer.example.test
SUITES="TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256"
CFLAGS=(-O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra)
W=$(mktemp -d)
cleanup() {
    case "$W" in
    /*/*) [ -d "$W" ] && find "$W" -depth -delete ;;
    esac
}
trap cleanup EXIT

fail() {
    echo "bench-openssl-api: $1" >&2
    exit 1
}

# shellcheck disable=SC2086
LIBRARY=$(make -s --no-print-directory openssl-api $AXES OPENSSL_API=3 | tail -1)
# shellcheck disable=SC2086
HEADER_DIR=$(make -s --no-print-directory openssl-api-header $AXES | tail -1)
OBJECT=${HEADER_DIR}chapulin.o
[ -f "$LIBRARY" ] && [ -f "$OBJECT" ] || fail "make built no library"

${CC:-cc} "${CFLAGS[@]}" -Iopenssl/include -o "$W/layer" bench/openssl_api.c "$LIBRARY"
${CC:-cc} "${CFLAGS[@]}" -I"$HEADER_DIR" -Iinclude -include "${HEADER_DIR}chapulin.h" \
    -o "$W/native" bench/openssl_api_native.c "$OBJECT"
${CC:-cc} "${CFLAGS[@]}" -I"$HEADER_DIR" -Iinclude -Iopenssl -o "$W/cpu" bench/openssl_api_cpu.c \
    openssl/cpu_statement.c
CPU=$("$W/cpu")
PROGRAMS="layer native"

# The pinned OpenSSL, where OPENSSL_PREFIX holds a no-shared build of it.
OPENSSL_PREFIX=${OPENSSL_PREFIX:-$HOME/openssl-inst}
PINNED_LABEL=""
pinned_lib=$OPENSSL_PREFIX/lib
[ -f "$pinned_lib/libssl.a" ] || pinned_lib=$OPENSSL_PREFIX/lib64
if [ -f "$pinned_lib/libssl.a" ] &&
    grep -q "OPENSSL_VERSION_STR \"$OPENSSL_VERSION\"" "$OPENSSL_PREFIX/include/openssl/opensslv.h"; then
    ${CC:-cc} "${CFLAGS[@]}" -I"$OPENSSL_PREFIX/include" -o "$W/openssl-pinned" bench/openssl_api.c \
        "$pinned_lib/libssl.a" "$pinned_lib/libcrypto.a" -lpthread -ldl
    PROGRAMS="$PROGRAMS openssl-pinned"
    PINNED_LABEL="OpenSSL $OPENSSL_VERSION"
fi
# The system's OpenSSL, where its development headers exist.
SYSTEM_LABEL=""
if [ -f /usr/include/openssl/ssl.h ] && command -v openssl > /dev/null 2>&1; then
    if ${CC:-cc} "${CFLAGS[@]}" -o "$W/openssl-system" bench/openssl_api.c -lssl -lcrypto 2> /dev/null; then
        PROGRAMS="$PROGRAMS openssl-system"
        SYSTEM_LABEL=$(openssl version | awk '{ print $1 " " $2 }')
    fi
fi

run_program() { # $1 = program, $2 = suite
    if [ "$1" = native ]; then
        # A session without the AES bit runs ChaCha20, which is how the
        # native program takes its second suite.
        local value=$CPU
        [ "$2" = TLS_CHACHA20_POLY1305_SHA256 ] && value=$(printf '0x%x' $((CPU & ~0x2)))
        "$W/native" "$FIXTURES/root.pem" "$FIXTURES/chain.pem" "$FIXTURES/key.pem" "$HOST" \
            "$value" "$SAMPLES"
    else
        "$W/$1" "$FIXTURES/root.pem" "$FIXTURES/chain.pem" "$FIXTURES/key.pem" "$HOST" "$2" \
            "$SAMPLES"
    fi
}

: > "$W/figures.csv"
for turn in $(seq "$TURNS"); do
    for suite in $SUITES; do
        for program in $PROGRAMS; do
            run_program "$program" "$suite" | grep -v '^suite,' |
                sed "s/^/$turn,$suite,$program,/" >> "$W/figures.csv"
        done
    done
done

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
COMPILER=$(grep -qi clang < <(${CC:-cc} --version | head -1) && echo clang || echo gcc)
OUT=bench/results-openssl-api-$OS-$ARCH-$COMPILER${BENCH_MACHINE:+-$BENCH_MACHINE}.csv
python3 bench/openssl_api_rows.py "$W/figures.csv" "$OUT" \
    --tree "$(git rev-parse --short HEAD)$(git diff --quiet HEAD -- openssl src include bench/openssl_api.c 2> /dev/null || echo +)" \
    --cpu "$(grep -m1 'model name' /proc/cpuinfo 2> /dev/null | cut -d: -f2 | sed 's/^ //' || sysctl -n machdep.cpu.brand_string)" \
    --cpu-value "$CPU" --pinned "$PINNED_LABEL" --system "$SYSTEM_LABEL" --turns "$TURNS"
echo "bench-openssl-api: wrote $OUT"
