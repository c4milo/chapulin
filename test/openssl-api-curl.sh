#!/usr/bin/env bash
# Builds curl against the OpenSSL API and runs curl's own test suite over
# it, at each line of the API (docs/openssl.md, "The programs it is built
# toward"; docs/decisions.md 256).
#
#   test/openssl-api-curl.sh        lines 3 and 4
#   test/openssl-api-curl.sh 4      line 4 alone
#
# For each line it:
#
#   1. Builds libcurl, the curl tool and the suite's programs with cmake,
#      over a prefix that holds the layer's headers and its two archives.
#      curl's own CURL_WERROR makes each warning an error. A compiler hides
#      the warnings of a system header, so under gcc, the nightly's
#      compiler, the build reads the layer's headers as plain headers, and
#      a warning in one fails it too. Under clang it reads them as system
#      headers, as a program reads OpenSSL's: curl turns on clang's
#      -Wcast-function-type-strict, which refuses the casts of the layer's
#      stack macros, as it refuses those of OpenSSL's safestack.h. Each
#      header of OpenSSL that curl names and the layer lacks is a stub that
#      stops a compile, and no file of the build may read a header of
#      another OpenSSL.
#   2. Requires `curl -V` to name the layer: OpenSSL/3.0.0 or
#      OpenSSL/4.0.0.
#   3. Runs curl's suite, tests/runtests.pl, with stunnel as its TLS
#      server. test/openssl_api_curl_tests.txt names the tests that must
#      pass and the tests that must fail, each with its cause, and the
#      script reads each cause back in the test's own file. Every other
#      test that runs must pass. A test outside the list that fails runs
#      once more alone, so a test that a busy machine slows down fails
#      only when it fails twice.
#
# The suite leaves out the tests of curl's own documents, which need the
# man pages that this build does not make. The build has no HTTP/2,
# HTTP/3, compression, IDN, PSL, LDAP, SSH or GSS-API, each of which
# names a library of its own.
#
# It edits one file of curl's test tree. tests/libtest/lib758.c names two
# calls that the layer does not declare, so its guard leaves the program
# out under the layer.
#
# It fetches curl once, at the commit that tools/toolchain.env pins, into
# bin/openssl-api-curl/. A commit's id is the hash of its content, so git
# checks the fetch. It needs cmake, ninja, perl, stunnel, git and, on the
# first run, the network. A missing tool is a skip on a development
# machine and a failure on CI. The nightly runs it.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=tools/toolchain.env
. tools/toolchain.env

skip() {
    if [ -n "${CI:-}" ]; then
        echo "FAIL openssl-api-curl: CI must not skip: $1" >&2
        exit 1
    fi
    echo "SKIP openssl-api-curl: $1"
    exit 0
}

fail() {
    echo "FAIL openssl-api-curl: $1" >&2
    exit 1
}

LINES=${*:-3 4}
for line in $LINES; do
    case $line in
    3 | 4) ;;
    *) fail "no line $line of the API: name 3 or 4" ;;
    esac
done
for tool in cmake ninja perl git; do
    command -v "$tool" > /dev/null 2>&1 || skip "no $tool"
done
command -v stunnel4 > /dev/null 2>&1 || command -v stunnel > /dev/null 2>&1 ||
    skip "no stunnel, the TLS server of curl's suite"
case "$(uname -m)" in
x86_64 | aarch64 | arm64) ;;
*) skip "the layer sits on a host object: arm64 or x86-64" ;;
esac

CACHE=bin/openssl-api-curl
SOURCE=$CACHE/curl
TESTS=test/openssl_api_curl_tests.txt
# The axes of the layer's object, as test/openssl-api.sh and the Makefile's
# OPENSSL_API_AXES name them.
AXES="RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on"
JOBS=$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 2)
# The work directory's real path, since the build records each header by
# the path of the prefix that the compiler read it through.
WORK=$(cd "$(mktemp -d)" && pwd -P)
cleanup() {
    case "$WORK" in
    /*/*) [ -d "$WORK" ] && rm -rf "$WORK" ;;
    esac
}
trap cleanup EXIT

# Fetches curl at the pinned commit, once.
fetch_curl() {
    if [ "$(git -C "$SOURCE" rev-parse HEAD 2> /dev/null)" = "$OPENSSL_API_CURL_COMMIT" ]; then
        return
    fi
    mkdir -p "$SOURCE"
    git -C "$SOURCE" init -q
    git -C "$SOURCE" fetch -q --depth 1 https://github.com/curl/curl "$OPENSSL_API_CURL_COMMIT" ||
        skip "cannot fetch curl at $OPENSSL_API_CURL_COMMIT"
    git -C "$SOURCE" checkout -q FETCH_HEAD
    [ "$(git -C "$SOURCE" rev-parse HEAD)" = "$OPENSSL_API_CURL_COMMIT" ] ||
        fail "curl is not at the commit tools/toolchain.env pins"
}

# Copies curl's tree to the work directory and changes lib758.c's guard.
prepare_source() {
    local guard='#if OPENSSL_VERSION_NUMBER >= 0x30000000L' file=$WORK/src/tests/libtest/lib758.c
    mkdir -p "$WORK/src"
    git -C "$SOURCE" archive HEAD | tar -x -C "$WORK/src"
    [ "$(grep -cxF "$guard" "$file")" = 1 ] ||
        fail "tests/libtest/lib758.c holds no one line '$guard': read it again for this curl"
    awk -v guard="$guard" '$0 == guard { $0 = guard " && !defined(CH_OPENSSL_API)" } { print }' \
        "$file" > "$file.new"
    mv "$file.new" "$file"
}

# Each header of OpenSSL that curl's sources and build files name.
curl_headers() {
    grep -rhoE 'openssl/[A-Za-z0-9_]+\.h' "$WORK/src" --include='*.c' --include='*.h' \
        --include='*.cmake' --include=CMakeLists.txt | sed 's|^openssl/||' | sort -u
}

# The prefix of one line: the layer's headers, a stub for each header that
# curl names and the layer lacks, and the layer's two archives.
make_prefix() { # $1 = line, $2 = the layer's libssl.a
    local prefix=$WORK/prefix$1 header name
    mkdir -p "$prefix/include/openssl" "$prefix/lib"
    for header in "$PWD"/openssl/include/openssl/*.h; do
        ln -s "$header" "$prefix/include/openssl/"
    done
    while read -r name; do
        [ -e "$prefix/include/openssl/$name" ] ||
            printf '#error "the layer has no <openssl/%s>"\n' "$name" > "$prefix/include/openssl/$name"
    done < "$WORK/headers.txt"
    ln -s "$PWD/$2" "$prefix/lib/libssl.a"
    ln -s "$PWD/${2%/*}/libcrypto.a" "$prefix/lib/libcrypto.a"
}

# Configures and builds curl over one line's prefix. The layer's headers
# are system headers under clang alone (the header comment says why).
build_curl() { # $1 = line
    local build=$WORK/build$1 prefix=$WORK/prefix$1 plain=ON
    if grep -q '__clang__' < <("${CC:-cc}" -dM -E -x c /dev/null); then
        plain=OFF
    fi
    cmake -S "$WORK/src" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
        -DCMAKE_C_FLAGS="-DCH_OPENSSL_API=$1" -DCURL_WERROR=ON \
        -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DCURL_USE_PKGCONFIG=OFF \
        -DCURL_USE_OPENSSL=ON -DOPENSSL_ROOT_DIR="$prefix" -DOPENSSL_USE_STATIC_LIBS=ON \
        -DCMAKE_NO_SYSTEM_FROM_IMPORTED="$plain" \
        -DCURL_USE_LIBPSL=OFF -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF \
        -DUSE_NGHTTP2=OFF -DCURL_USE_LIBSSH2=OFF -DCURL_USE_LIBSSH=OFF -DUSE_LIBIDN2=OFF \
        -DCURL_DISABLE_LDAP=ON -DCURL_USE_GSSAPI=OFF -DENABLE_ARES=OFF \
        > "$WORK/cmake$1.log" 2>&1 || {
        tail -30 "$WORK/cmake$1.log" >&2
        fail "cmake cannot configure curl over the layer at API $1"
    }
    ninja -C "$build" curl testdeps > "$WORK/build$1.log" 2>&1 || {
        grep -E 'error|warning' "$WORK/build$1.log" | head -30 >&2
        fail "curl does not build against the layer at API $1, with no warning"
    }
    echo "ok   API $1: libcurl, curl and the suite's programs build with no warning"
}

# Requires each OpenSSL header of the build to be one of the prefix's. A
# list that names no header of the prefix is a build that recorded no
# header at all, and fails too.
check_headers() { # $1 = line
    local build=$WORK/build$1 inside=$WORK/prefix$1/include/openssl/ outside read
    ninja -C "$build" -t deps > "$WORK/deps$1.txt"
    read=$(grep -cF "${inside}ssl.h" "$WORK/deps$1.txt" || true)
    [ "$read" -gt 0 ] || fail "no file of the build at API $1 read the layer's <openssl/ssl.h>"
    outside=$(awk -v inside="$inside" '$1 ~ /openssl\/[^\/]+\.h$/ && index($1, inside) != 1 { print $1 }' \
        "$WORK/deps$1.txt" | sort -u)
    [ -z "$outside" ] || fail "the build at API $1 read another OpenSSL's headers: $outside"
    echo "ok   API $1: $read files read the layer's <openssl/ssl.h>, and none another OpenSSL's"
}

check_version() { # $1 = line
    local first
    first=$("$WORK/build$1/src/curl" -V | head -1)
    case "$first" in
    *" OpenSSL/$1.0.0"*) ;;
    *) fail "curl -V at API $1 does not name OpenSSL/$1.0.0: $first" ;;
    esac
    echo "ok   API $1: curl -V names OpenSSL/$1.0.0"
}

# Sorts a set of tests in the order that comm reads.
sorted() { LC_ALL=C sort -u; }

# The tests of the list with one word, or with any word but pass.
listed() { # $1 = word, or "fail"
    awk -v word="$1" '/^[0-9]/ && (($2 == word) || (word == "fail" && $2 != "pass")) { print $1 }' \
        "$TESTS" | sorted
}

# The lines of a test's command, from its file in curl's tree.
command_of() { # $1 = test
    sed -n '/<command/,/<\/command>/p' "$WORK/src/tests/data/test$1"
}

# Reads the cause of each failing test of the list in the test's own file.
check_causes() {
    local test word program
    while read -r test word; do
        case $word in
        insecure) grep -qE -- '(^| )(-k|--insecure|--proxy-insecure)( |$)' < <(command_of "$test") ;;
        crlfile) grep -qE -- '(^| )--crlfile ' < <(command_of "$test") ;;
        tls-max) grep -qE -- '(^| )--tls-max 1\.2( |$)' < <(command_of "$test") ;;
        verifypeer)
            program=$WORK/src/tests/libtest/lib$test.c
            [ -f "$program" ] && grep -qE 'CURLOPT_SSL_VERIFYPEER, 0L?\)' "$program"
            ;;
        pass) ;;
        *) fail "$TESTS names test $test with an unknown word: $word" ;;
        esac || fail "test $test of curl's suite is not $word: $TESTS states a wrong cause"
    done < <(awk '/^[0-9]/ { print $1, $2 }' "$TESTS")
}

# Runs curl's suite over one line's build. Its exit status is 1 when a test
# fails, so the script reads the log instead.
run_suite() { # $1 = line, $2 = log, then the tests or keywords
    local build=$WORK/build$1 log=$2
    shift 2
    # The suite's servers listen on the loopback, and curl would send its
    # requests to a proxy that the environment names.
    (cd "$build/tests" && env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy \
        -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy \
        perl "$WORK/src/tests/runtests.pl" -a -n "$@" > "$log" 2>&1) || true
    grep -q '^TESTDONE: ' "$log" || {
        tail -30 "$log" >&2
        fail "curl's suite did not finish at API $1"
    }
}

# The tests that a log says failed, and the tests that it says passed.
failed_in() { sed -n 's/^TESTFAIL: These test cases failed: //p' "$1" | tr ' ' '\n' | sed '/^$/d' | sorted; }
passed_in() { awk '/^test [0-9]+ \[/ { test = $2 + 0; next } / OK \(/ && test != "" { print test; test = "" }' "$1" | sorted; }

# Requires each failing test of the list to run and fail.
check_stale() { # $1 = line
    local stale passed
    stale=$(listed fail | LC_ALL=C comm -23 - "$WORK/failed$1.txt")
    [ -n "$stale" ] || return 0
    passed=$(printf '%s\n' "$stale" | LC_ALL=C comm -12 - "$WORK/passed$1.txt" | tr '\n' ' ')
    fail "at API $1 these tests of $TESTS did not fail: $(printf '%s' "$stale" | tr '\n' ' ')(of them, these passed: ${passed:-none})"
}

# Runs each test that failed outside the list once more, alone, and fails
# on a test that fails again. A test that passes then counts as passed.
check_unlisted() { # $1 = line
    local again unlisted
    unlisted=$(listed fail | LC_ALL=C comm -13 - "$WORK/failed$1.txt" | tr '\n' ' ')
    [ -n "$unlisted" ] || return 0
    echo "     API $1: tests ${unlisted% } failed; each runs once more alone"
    # shellcheck disable=SC2086
    run_suite "$1" "$WORK/again$1.log" $unlisted
    again=$(failed_in "$WORK/again$1.log" | tr '\n' ' ')
    [ -z "$again" ] || {
        grep -vE '^(-+|test [0-9]+ \[)' "$WORK/again$1.log" | tail -60 >&2
        fail "at API $1 these tests failed twice, and $TESTS does not name them: $again"
    }
    passed_in "$WORK/again$1.log" | cat - "$WORK/passed$1.txt" | sorted > "$WORK/passed$1.new"
    mv "$WORK/passed$1.new" "$WORK/passed$1.txt"
}

# Requires each test of the list that passes to run and pass.
check_passed() { # $1 = line
    local missing
    missing=$(listed pass | LC_ALL=C comm -23 - "$WORK/passed$1.txt" | tr '\n' ' ')
    [ -z "$missing" ] || fail "at API $1 these tests of $TESTS did not run and pass: $missing"
}

suite_line() { # $1 = line
    local log=$WORK/suite$1.log
    run_suite "$1" "$log" -j"$((JOBS * 2))" '!documentation'
    failed_in "$log" > "$WORK/failed$1.txt"
    passed_in "$log" > "$WORK/passed$1.txt"
    check_stale "$1"
    check_unlisted "$1"
    check_passed "$1"
    echo "ok   API $1: $(sed -n 's/^TESTDONE: \(.* reported OK\).*/\1/p' "$log"), the" \
        "$(listed pass | wc -l | tr -d ' ') tests that $TESTS names pass, and its" \
        "$(listed fail | wc -l | tr -d ' ') other tests fail"
}

fetch_curl
prepare_source
curl_headers > "$WORK/headers.txt"
check_causes
echo "ok   curl $OPENSSL_API_CURL_RELEASE: $TESTS states each failing test's cause"
for line in $LINES; do
    # make check-slow runs scripts under make, and a make under another
    # prints the directory it leaves after the library's path.
    # --no-print-directory keeps the path the last line.
    # shellcheck disable=SC2086
    library=$(make -s --no-print-directory openssl-api $AXES OPENSSL_API="$line" | tail -1) ||
        fail "make openssl-api failed for API $line"
    [ -f "$library" ] || fail "make openssl-api built no library for API $line"
    make_prefix "$line" "$library"
    build_curl "$line"
    check_headers "$line"
    check_version "$line"
    suite_line "$line"
done
