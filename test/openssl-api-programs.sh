#!/usr/bin/env bash
# Measures the programs the OpenSSL API is built toward (docs/openssl.md,
# "The programs it is built toward"; docs/decisions.md 253): PostgreSQL,
# curl and Redpanda. For each part of each program it counts the OpenSSL
# functions the sources name, and how many of them the layer has.
#
#   test/openssl-api-programs.sh            prints the table
#   test/openssl-api-programs.sh --names    adds each function the layer lacks
#
# It is a measurement and no check: it exits 0 whatever it counts, and no
# make target runs it. A person runs it after a change to the layer's
# calls, and copies the table into docs/openssl.md.
#
# It fetches each program's source once, at the commit tools/toolchain.env
# pins, into bin/openssl-api-programs/. A commit's id is the hash of its
# content, so git checks each fetch. It reads the names OpenSSL exports
# from the release that test/openssl-api.sh fetches, so that script runs
# first on a tree that has not run it.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=tools/toolchain.env
. tools/toolchain.env

fail() {
    echo "openssl-api-programs: $1" >&2
    exit 1
}

NAMES=()
[ "${1:-}" = --names ] && NAMES=(--names)
OPENSSL_SOURCE=bin/openssl-api/openssl-$OPENSSL_VERSION
[ -f "$OPENSSL_SOURCE/util/libssl.num" ] ||
    fail "run test/openssl-api.sh first: it fetches OpenSSL $OPENSSL_VERSION, whose lists name the API"
CACHE=bin/openssl-api-programs

# Fetches one repository at one commit, once.
fetch_commit() { # $1 = directory, $2 = repository, $3 = commit
    local directory=$CACHE/$1
    if [ "$(git -C "$directory" rev-parse HEAD 2> /dev/null)" = "$3" ]; then
        return
    fi
    mkdir -p "$directory"
    git -C "$directory" init -q
    git -C "$directory" fetch -q --depth 1 "$2" "$3" || fail "cannot fetch $2 at $3"
    git -C "$directory" checkout -q FETCH_HEAD
    [ "$(git -C "$directory" rev-parse HEAD)" = "$3" ] || fail "$1 is not at the pinned commit"
}

fetch_commit postgres https://github.com/postgres/postgres "$OPENSSL_API_POSTGRES_COMMIT"
fetch_commit curl https://github.com/curl/curl "$OPENSSL_API_CURL_COMMIT"
fetch_commit redpanda https://github.com/redpanda-data/redpanda "$OPENSSL_API_REDPANDA_COMMIT"
fetch_commit seastar https://github.com/redpanda-data/seastar "$OPENSSL_API_SEASTAR_COMMIT"

row() { # $1 = label, then the files, each under $CACHE
    local label=$1
    shift
    python3 test/openssl_api_gap.py "${NAMES[@]}" "$OPENSSL_SOURCE" openssl "$label" \
        "${@/#/$CACHE/}"
}

echo "| Program part | Functions it names | The layer has | The layer lacks |"
echo "| --- | --- | --- | --- |"
row "PostgreSQL $OPENSSL_API_POSTGRES_RELEASE, the server's TLS" \
    postgres/src/backend/libpq/be-secure-openssl.c postgres/src/include/libpq/libpq-be.h \
    postgres/src/include/common/openssl.h
row "PostgreSQL $OPENSSL_API_POSTGRES_RELEASE, libpq's TLS" \
    postgres/src/interfaces/libpq/fe-secure-openssl.c postgres/src/interfaces/libpq/libpq-int.h
row "PostgreSQL $OPENSSL_API_POSTGRES_RELEASE, hashes, HMAC and random bytes" \
    postgres/src/common/cryptohash_openssl.c postgres/src/common/hmac_openssl.c \
    postgres/src/port/pg_strong_random.c postgres/src/port/timingsafe_bcmp.c
row "curl $OPENSSL_API_CURL_RELEASE, the TLS backend" \
    curl/lib/vtls/openssl.c curl/lib/vtls/openssl.h
row "curl $OPENSSL_API_CURL_RELEASE, hashes and NTLM" \
    curl/lib/md4.c curl/lib/md5.c curl/lib/sha256.c curl/lib/curl_sha512_256.c \
    curl/lib/curl_ntlm_core.c
row "Redpanda $OPENSSL_API_REDPANDA_RELEASE, Seastar's TLS" seastar/src/net/tls_openssl.cc
row "Redpanda $OPENSSL_API_REDPANDA_RELEASE, Seastar's hashes" seastar/src/core/crypto_openssl.cc
# Redpanda's own sources: every file under src/ that includes an OpenSSL header.
mapfile -t redpanda_files < <(cd "$CACHE" && grep -rl 'include <openssl/' redpanda/src | sort)
row "Redpanda $OPENSSL_API_REDPANDA_RELEASE, its own sources" "${redpanda_files[@]}"
