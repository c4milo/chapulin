#!/usr/bin/env bash
# Holds the OpenSSL API (docs/openssl.md, docs/decisions.md 256) to
# OpenSSL itself, at both lines of the API. `make check-slow` runs it.
#
# For each line, 3 and 4, with the release tools/toolchain.env pins for
# it:
#
#   1. Agreement. It generates that release's headers and compiles
#      test/openssl_api_agreement.c, which fails when a declaration, a
#      constant or a macro of the layer's headers is not OpenSSL's.
#   2. The demos, unchanged. It compiles the release's own TLS demo
#      programs against the layer's headers and library, with no edit:
#      demos/guide/tls-client-block.c, tls-client-non-block.c and
#      tls-server-block.c, and demos/sslecho/main.c.
#   3. Interop. The client demos fetch a page from OpenSSL's s_server and
#      read a line from Go's crypto/tls. OpenSSL's s_client verifies the
#      server demos and gets its lines back, before and after a KeyUpdate
#      that asks for an answer. The client demo of one line talks to the
#      server demo of the other.
#   4. A refusal. sslecho's client names its server by IP address, which
#      chapulin verifies none of, so it must fail before it sends a byte.
#   5. Client certificates. test/openssl_api_client_auth_server.c, a
#      server of the layer with SSL_VERIFY_PEER, takes s_client's
#      certificate and reports its subject. It takes a client with none
#      unless SSL_VERIFY_FAIL_IF_NO_PEER_CERT is set, and it refuses a
#      certificate that names no clientAuth purpose. It reads the type
#      of key that signed each client's CertificateVerify, ECDSA P-256,
#      ECDSA P-384 and RSA-PSS, as OpenSSL numbers it. It names the
#      group of each key exchange, of the 5 that s_client offers it, as
#      OpenSSL names it.
#   6. Names and serial numbers. That server prints a certificate's
#      serial number and its subject in RFC 2253's form, on one line and
#      as curl prints it, and each must be what the openssl binary
#      prints for the same certificate.
#   7. Revocation lists. That server, with a list loaded and
#      X509_V_FLAG_CRL_CHECK set, refuses s_client's certificate that the
#      list names with certificate_revoked, and takes one it does not
#      name. Under a list of another CA it refuses s_client with
#      certificate_unknown (docs/decisions.md 262).
#   8. A client's certificate.
#      test/openssl_api_client_certificate_client.c, a client of the
#      layer, presents its ECDSA P-256 and its RSA certificates to
#      OpenSSL's s_server, which requires one. It loads the key into its
#      context as curl does, or into the connection as libpq does. With
#      no key it presents none, and s_server refuses it
#      (docs/decisions.md 257).
#   9. A store's roots. The openssl binary verifies store_chain.pem under
#      each root of test/openssl_api_store_tests.h's table, with and
#      without -partial_chain, and must take it where the table says the
#      layer takes it (docs/decisions.md 263).
#  10. A certificate that OpenSSL's decoder refuses. Go presents
#      decode_chain.pem, which chapulin's walk verifies and whose name
#      holds a VisibleString, to a client and to a server of the layer.
#      Each must end the connection with the alert of OpenSSL's same
#      role: bad_certificate from a client, decode_error from a server.
#  11. A private CA's chain. The openssl binary verifies private_chain.pem
#      under private_root.pem for layer.example.test, by the leaf's
#      commonName, and refuses it for another name, as the layer's client
#      does under RFC 5280's rules (docs/decisions.md 296).
#
# It needs the network for the two tarballs on the first run, which it
# keeps under bin/openssl-api/, and perl, an OpenSSL 3 binary and go. A
# missing tool is a skip on a development machine and a failure on CI.
# So is an openssl binary older than 3.5, which offers no group with
# ML-KEM: only the 2 group names of part 5 that need one are skipped.
#
# The demo programs are OpenSSL's, under the Apache License 2.0. The
# script reads them from the release and copies none into this tree.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=tools/toolchain.env
. tools/toolchain.env

skip() {
    if [ -n "${CI:-}" ]; then
        echo "FAIL openssl-api: CI must not skip: $1" >&2
        exit 1
    fi
    echo "SKIP openssl-api: $1"
    exit 0
}

fail() {
    echo "FAIL openssl-api: $1" >&2
    exit 1
}

OPENSSL=${OPENSSL:-openssl}
command -v "$OPENSSL" > /dev/null 2>&1 || skip "no openssl binary"
grep -q "^OpenSSL 3" < <("$OPENSSL" version) || skip "the openssl binary is not OpenSSL 3"
command -v perl > /dev/null 2>&1 || skip "no perl, which OpenSSL's Configure runs"
command -v go > /dev/null 2>&1 || skip "no go, which builds test/goecho"
case "$(uname -m)" in
x86_64 | aarch64 | arm64) ;;
*) skip "the layer sits on a host object: arm64 or x86-64" ;;
esac

CACHE=bin/openssl-api
FIXTURES=$PWD/test/openssl_api_fixtures
AXES="RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on"
DEMOS="guide/tls-client-block guide/tls-client-non-block guide/tls-server-block sslecho/main"
DIR=$(mktemp -d)
PIDS=""
cleanup() {
    for pid in $PIDS; do
        kill "$pid" 2> /dev/null || true
    done
    unlock_sslecho
    case "$DIR" in
    /*/*) [ -d "$DIR" ] && find "$DIR" -depth -delete ;;
    esac
}
trap cleanup EXIT

# The release of one line: its version and its tarball's SHA-256.
version_of() { [ "$1" = 3 ] && echo "$OPENSSL_VERSION" || echo "$OPENSSL_4_VERSION"; }
sha256_of() { [ "$1" = 3 ] && echo "$OPENSSL_SHA256" || echo "$OPENSSL_4_SHA256"; }

sha256_file() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

# Fetches a line's release once, checks it against its pin before it
# unpacks it, and generates the headers a build of it would read.
fetch_release() {
    local version tarball source
    version=$(version_of "$1")
    tarball=$CACHE/openssl-$version.tar.gz
    source=$CACHE/openssl-$version
    mkdir -p "$CACHE"
    if [ ! -f "$tarball" ]; then
        curl -fsSL -o "$tarball.part" \
            "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz" ||
            skip "cannot download openssl-$version.tar.gz"
        mv "$tarball.part" "$tarball"
    fi
    [ "$(sha256_file "$tarball")" = "$(sha256_of "$1")" ] ||
        fail "openssl-$version.tar.gz is not the file tools/toolchain.env pins"
    if [ ! -f "$source/include/openssl/ssl.h" ]; then
        tar -xzf "$tarball" -C "$CACHE"
        (cd "$source" && perl Configure no-asm no-shared no-tests > configure.log 2>&1 &&
            make build_generated > generated.log 2>&1) ||
            fail "cannot generate the headers of openssl-$version: see $source/generated.log"
    fi
}

# A port nothing listens on, from the kernel.
free_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

# Waits until something listens on a port, for 10 seconds at most.
wait_for_port() {
    for _ in $(seq 100); do
        if python3 -c "import socket, sys; s = socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1', $1)))"; then
            return 0
        fi
        sleep 0.1
    done
    fail "nothing listens on port $1"
}

# sslecho's server listens on port 4433 alone. Two runs of this script at
# once, as the workers of test/violations.py start them, each start one
# there, and s_client can reach the server of the other run. So a run
# holds this lock while its sslecho server runs. mkdir makes the
# directory or fails, in one step. A run takes a lock whose holder ended.
SSLECHO_LOCK=${TMPDIR:-/tmp}/chapulin-openssl-api-sslecho.lock
SSLECHO_LOCKED=""
lock_sslecho() {
    local holder
    for _ in $(seq 600); do
        if mkdir "$SSLECHO_LOCK" 2> /dev/null; then
            echo $$ > "$SSLECHO_LOCK/pid"
            SSLECHO_LOCKED=1
            return
        fi
        holder=$(cat "$SSLECHO_LOCK/pid" 2> /dev/null || true)
        if [ -n "$holder" ] && ! kill -0 "$holder" 2> /dev/null; then
            rm -f "$SSLECHO_LOCK/pid"
            rmdir "$SSLECHO_LOCK" 2> /dev/null || true
            continue
        fi
        sleep 0.5
    done
    fail "another run held $SSLECHO_LOCK for 5 minutes"
}

unlock_sslecho() {
    [ -n "$SSLECHO_LOCKED" ] || return 0
    rm -f "$SSLECHO_LOCK/pid"
    rmdir "$SSLECHO_LOCK" 2> /dev/null || true
    SSLECHO_LOCKED=""
}

build_line() {
    local line=$1 version source library out
    version=$(version_of "$line")
    source=$CACHE/openssl-$version
    out=$DIR/api$line
    mkdir -p "$out"
    # make check-slow runs this script under make, and a make under
    # another prints the directory it leaves after the library's path.
    # --no-print-directory keeps the path the last line.
    # shellcheck disable=SC2086
    library=$(make -s --no-print-directory openssl-api $AXES OPENSSL_API="$line" | tail -1)
    [ -f "$library" ] || fail "make openssl-api built no library for API $line"
    # The layer's headers under a second name, for the agreement file's
    # second pass. OpenSSL's own headers come first on the path.
    mkdir -p "$out/second"
    ln -sfn "$PWD/openssl/include/openssl" "$out/second/layer_openssl"
    ${CC:-cc} -std=c11 -Wall -Wextra -Werror -D_DEFAULT_SOURCE -DCH_OPENSSL_API="$line" \
        -I"$source/include" -Iopenssl/include -I"$out/second" \
        -c test/openssl_api_agreement.c -o "$out/agreement.o" ||
        fail "the layer's headers differ from OpenSSL $version's"
    echo "ok   API $line: the layer's headers agree with OpenSSL $version's"
    for demo in $DEMOS; do
        ${CC:-cc} -O2 -DCH_OPENSSL_API="$line" -Iopenssl/include \
            -o "$out/$(basename "$(dirname "$demo")")-$(basename "$demo")" \
            "$source/demos/$demo.c" "$library" ||
            fail "OpenSSL $version's demos/$demo.c does not build against the layer"
    done
    echo "ok   API $line: OpenSSL $version's 4 demo programs build unchanged"
    ${CC:-cc} -O2 -Wall -Wextra -Werror -DCH_OPENSSL_API="$line" -Iopenssl/include \
        -o "$out/client-auth-server" test/openssl_api_client_auth_server.c "$library" ||
        fail "test/openssl_api_client_auth_server.c does not build against the layer at API $line"
    ${CC:-cc} -O2 -Wall -Wextra -Werror -DCH_OPENSSL_API="$line" -Iopenssl/include \
        -o "$out/client-certificate-client" test/openssl_api_client_certificate_client.c \
        "$library" ||
        fail "test/openssl_api_client_certificate_client.c does not build against the layer at API $line"
}

# A demo client fetches a page from OpenSSL's s_server, which closes with
# close_notify, so the demo's own check of a clean end passes.
client_against_openssl() {
    local line=$1 demo=$2 port out
    port=$(free_port)
    out=$DIR/client-openssl-$line-$demo
    "$OPENSSL" s_server -accept "$port" -cert "$FIXTURES/chain.pem" -key "$FIXTURES/key.pem" \
        -tls1_3 -www -naccept 2 > "$out.server" 2>&1 &
    PIDS="$PIDS $!"
    wait_for_port "$port" # the wait's own connection is the first of the two
    SSL_CERT_FILE=$FIXTURES/root.pem "$DIR/api$line/guide-$demo" localhost "$port" \
        > "$out.out" 2> "$out.err" || fail "API $line $demo failed against s_server: $(cat "$out.err")"
    grep -q "HTTP/1.0 200 ok" "$out.out" || fail "API $line $demo read no page from s_server"
    grep -q "Cipher is TLS_" "$out.out" || fail "API $line $demo read no whole page from s_server"
    echo "ok   API $line: $demo fetches a page from openssl s_server"
}

# The same demo reads one line from Go's crypto/tls, which answers the
# first line reversed and then sends its close_notify. The demos of 4.1
# ask for HTTP/1.1, where those of 3.6 and 4.0 ask for HTTP/1.0.
client_against_go() {
    local line=$1 demo=$2 port out
    port=$(free_port)
    out=$DIR/client-go-$line-$demo
    "$DIR/goecho" -cert "$FIXTURES/chain.pem" -key "$FIXTURES/key.pem" -closewrite \
        -addr "127.0.0.1:$port" > "$out.server" 2>&1 &
    PIDS="$PIDS $!"
    wait_for_port "$port"
    SSL_CERT_FILE=$FIXTURES/root.pem "$DIR/api$line/guide-$demo" localhost "$port" \
        > "$out.out" 2> "$out.err" || fail "API $line $demo failed against Go: $(cat "$out.err")"
    grep -q "[01]\.1/PTTH / TEG" "$out.out" || fail "API $line $demo read no line from Go"
    echo "ok   API $line: $demo reads Go's answer and its close_notify"
}

# OpenSSL's s_client verifies a server demo and gets its lines back. The
# K command sends a KeyUpdate that asks for an answer, which the layer
# needs before its next record: the line after it comes back only if the
# layer sent that KeyUpdate first.
openssl_against_server() {
    local line=$1 name=$2 port=$3 out=$DIR/server-$1-$2
    # sslecho's server stops at the first handshake that fails, so no
    # wait may connect to it first. s_client's own connection is the
    # wait: the run is made again while the server does not listen yet.
    for _ in $(seq 50); do
        (
            printf 'first line\n'
            sleep 1
            printf 'K\n'
            sleep 1
            printf 'second line\n'
            sleep 1
        ) | "$OPENSSL" s_client -connect "127.0.0.1:$port" -servername localhost \
            -CAfile "$FIXTURES/root.pem" -verify_return_error -tls1_3 > "$out.out" 2>&1 || true
        grep -q "connect:errno" "$out.out" || break
        sleep 0.2
    done
    grep -q "Verify return code: 0 (ok)" "$out.out" ||
        fail "s_client did not verify API $line $name: $(tail -5 "$out.out")"
    grep -q "first line" "$out.out" || fail "API $line $name did not answer s_client"
    grep -q "KEYUPDATE" "$out.out" || fail "s_client sent no KeyUpdate to API $line $name"
    grep -q "second line" "$out.out" || fail "API $line $name did not answer after a KeyUpdate"
    echo "ok   API $line: openssl s_client verifies $name, before and after a KeyUpdate"
}

server_demos_against_openssl() {
    local line=$1 port work=$DIR/work$1
    mkdir -p "$work"
    # The guide's server reads chain.pem and pkey.pem from its directory.
    cp "$FIXTURES/chain.pem" "$work/chain.pem"
    cp "$FIXTURES/key.pem" "$work/pkey.pem"
    # sslecho's server presents cert.pem, and its client trusts the same
    # file. A root that signed itself ends a path there (decision 263), as
    # the demo's own self-signed certificate does, so the file ends with
    # root.pem.
    cat "$FIXTURES/chain.pem" "$FIXTURES/root.pem" > "$work/cert.pem"
    cp "$FIXTURES/key.pem" "$work/key.pem"
    port=$(free_port)
    (cd "$work" && exec "$DIR/api$line/guide-tls-server-block" "$port") > "$work/guide.log" 2>&1 &
    PIDS="$PIDS $!"
    wait_for_port "$port"
    openssl_against_server "$line" tls-server-block "$port"
    # sslecho's server listens on port 4433 alone, and echoes each line.
    lock_sslecho
    (cd "$work" && exec "$DIR/api$line/sslecho-main" s) > "$work/sslecho.log" 2>&1 &
    PIDS="$PIDS $!"
    openssl_against_server "$line" sslecho 4433
    kill $! 2> /dev/null || true
    wait $! 2> /dev/null || true
    unlock_sslecho
}

# The client demo of one line against the server demo of the other.
client_against_server() {
    local client=$1 server=$2 port work=$DIR/cross$1$2 out
    mkdir -p "$work"
    cp "$FIXTURES/rsa_chain.pem" "$work/chain.pem"
    cp "$FIXTURES/rsa_key.pem" "$work/pkey.pem"
    port=$(free_port)
    (cd "$work" && exec "$DIR/api$server/guide-tls-server-block" "$port") > "$work/server.log" 2>&1 &
    PIDS="$PIDS $!"
    wait_for_port "$port"
    out=$work/client
    # The server echoes the request and waits for more, so the client
    # waits for an end that does not come, and timeout stops it. A client
    # that stopped by itself failed its handshake. The server then logs
    # the bytes it echoed.
    local status=0
    SSL_CERT_FILE=$FIXTURES/root.pem timeout 3 "$DIR/api$client/guide-tls-client-block" \
        localhost "$port" > "$out.out" 2> "$out.err" || status=$?
    [ "$status" = 124 ] ||
        fail "the API $client client failed against the API $server server: $(cat "$out.err")"
    sleep 0.5
    grep -q "Client connection closed, [1-9][0-9]* bytes sent" "$work/server.log" ||
        fail "the API $server server echoed nothing to the API $client client"
    echo "ok   API $client client and API $server server: an RSA handshake and an echo"
}

# One run of s_client against the port $1, which stays for a second to
# read what the server writes. The other arguments are s_client's own.
s_client_once() {
    local port=$1
    shift
    (sleep 1) | "$OPENSSL" s_client -connect "127.0.0.1:$port" -servername localhost \
        -CAfile "$FIXTURES/root.pem" -verify_return_error -tls1_3 "$@" 2>&1 || true
}

# Starts the server that asks its clients for a certificate, under the
# mode $2, for $3 connections after the one that wait_for_port makes.
# Its lines go to $4, and its port to CLIENT_AUTH_PORT. Its identity is
# the chain $5 and the key $6 of the fixtures, or chain.pem and key.pem.
# It verifies its clients against the roots $7, or client_root.pem, and
# with $8 and $9 against the revocation lists of the fixture $8, under
# the scope $9.
start_client_auth_server() {
    local lists=()
    if [ -n "${8:-}" ]; then
        lists=("$FIXTURES/$8" "$9")
    fi
    CLIENT_AUTH_PORT=$(free_port)
    "$DIR/api$1/client-auth-server" "$CLIENT_AUTH_PORT" "$FIXTURES/${5:-chain.pem}" \
        "$FIXTURES/${6:-key.pem}" "$FIXTURES/${7:-client_root.pem}" "$2" "$(($3 + 1))" \
        "${lists[@]}" > "$4" 2>&1 &
    CLIENT_AUTH_PID=$!
    PIDS="$PIDS $CLIENT_AUTH_PID"
    wait_for_port "$CLIENT_AUTH_PORT"
}

# The serial number of a fixture's first certificate as OpenSSL reads it:
# in decimal, then the hexadecimal digits `openssl x509 -serial` prints.
serial_of() {
    local hex
    hex=$("$OPENSSL" x509 -noout -serial -in "$FIXTURES/$1" | sed 's/^serial=//')
    python3 -c 'import sys; print(int(sys.argv[1], 16), sys.argv[1])' "$hex"
}

# The subject of a fixture's first certificate as OpenSSL prints it under
# a value of -nameopt: RFC 2253's form when none is given.
subject_of() {
    "$OPENSSL" x509 -noout -subject -nameopt "${2:-RFC2253}" -in "$FIXTURES/$1" |
        sed 's/^subject=//'
}

# The values of -nameopt that give XN_FLAG_ONELINE and the flags curl
# prints a name with.
NAMEOPT_ONELINE=oneline
NAMEOPT_CURL=oneline,-esc_msb,-space_eq,sep_semi_plus_space

# A server of the layer prints its own certificate's subject as OpenSSL
# prints it, for each fixture whose subject holds characters that RFC
# 2253 escapes or strings of another type than UTF-8: in RFC 2253's
# form, on one line, and as curl prints it. The last two fixtures hold a
# type that the layer has no name for, which it writes as arcs on one
# line and refuses in RFC 2253's form.
names_against_openssl() {
    local line=$1 out stem key
    for stem in text text_bmp text_t61 text_edge names text_unknown text_arcs; do
        out=$DIR/names-$line-$stem
        key=text_key.pem
        [ "$stem" = names ] && key=names_key.pem
        start_client_auth_server "$line" optional 1 "$out" "${stem}_chain.pem" "$key"
        # s_client verifies no chain here: six of the certificates sign
        # themselves, and the run reads what the server prints of its own.
        (sleep 1) | "$OPENSSL" s_client -connect "127.0.0.1:$CLIENT_AUTH_PORT" -tls1_3 \
            > "$out.client" 2>&1 || true
        wait "$CLIENT_AUTH_PID" || fail "API $line: the server under ${stem}_chain.pem failed"
        if [ "$stem" = text_unknown ] || [ "$stem" = text_arcs ]; then
            grep -qxF "own subject ?" "$out" ||
                fail "API $line: the layer printed ${stem}_chain.pem in RFC 2253's form: $(cat "$out")"
        else
            grep -qxF "own subject $(subject_of "${stem}_chain.pem")" "$out" ||
                fail "API $line: the layer printed another name than OpenSSL for ${stem}_chain.pem: $(cat "$out")"
        fi
        grep -qxF "own oneline $(subject_of "${stem}_chain.pem" "$NAMEOPT_ONELINE")" "$out" ||
            fail "API $line: the layer printed another line than OpenSSL for ${stem}_chain.pem: $(cat "$out")"
        grep -qxF "own curl $(subject_of "${stem}_chain.pem" "$NAMEOPT_CURL")" "$out" ||
            fail "API $line: the layer printed another line than curl's for ${stem}_chain.pem: $(cat "$out")"
    done
    echo "ok   API $line: X509_NAME_print_ex writes 7 subjects as OpenSSL writes them, in 3 forms"
}

# The first value that `openssl x509 -text` prints behind a label, such
# as "Signature Algorithm", for a fixture's first certificate.
text_field_of() {
    "$OPENSSL" x509 -noout -text -in "$FIXTURES/$1" | sed -n "s/^ *$2: //p" | head -n 1
}

# The SubjectPublicKeyInfo of a fixture's first certificate in
# hexadecimal: the bytes of the block `openssl x509 -pubkey` prints.
key_info_of() {
    "$OPENSSL" x509 -noout -pubkey -in "$FIXTURES/$1" | python3 -c '
import base64, sys
lines = [line for line in sys.stdin.read().splitlines() if not line.startswith("-----")]
print(base64.b64decode("".join(lines)).hex())'
}

# The length in bits of the key of a fixture's first certificate.
key_bits_of() {
    "$OPENSSL" x509 -noout -text -in "$FIXTURES/$1" |
        sed -n 's/^ *\(RSA \)\{0,1\}Public-Key: (\([0-9]*\) bit)$/\2/p' | head -n 1
}

# The modulus of the RSA key of a fixture's first certificate in
# hexadecimal, or nothing for another key.
key_modulus_of() {
    "$OPENSSL" x509 -noout -modulus -in "$FIXTURES/$1" | sed -n 's/^Modulus=\([0-9A-F]*\)$/\1/p'
}

# The exponent of that key in hexadecimal, as BN_print writes it.
key_exponent_of() {
    "$OPENSSL" x509 -noout -text -in "$FIXTURES/$1" |
        sed -n 's/^ *Exponent: [0-9]* (0x\([0-9a-f]*\))$/\1/p' | head -n 1 | tr a-f A-F
}

# The lines of a server's output $2 that give its key's length, its curve
# and its RSA numbers are what the openssl binary prints for fixture $1.
key_numbers_against_openssl() {
    local group modulus
    grep -qxF "own key bits $(key_bits_of "$1")" "$2" || return 1
    group=$(text_field_of "$1" "ASN1 OID")
    modulus=$(key_modulus_of "$1")
    if [ -n "$group" ]; then
        grep -qxF "own key group $group" "$2" || return 1
    elif grep -q "^own key group " "$2"; then
        return 1
    fi
    if [ -n "$modulus" ]; then
        grep -qxF "own key modulus $modulus" "$2" || return 1
        grep -qxF "own key exponent $(key_exponent_of "$1")" "$2" || return 1
    elif grep -q "^own key modulus " "$2"; then
        return 1
    fi
}

# A server of the layer prints the parts of its own certificate that
# curl prints of each certificate: its signature algorithm, its key's
# algorithm, the SubjectPublicKeyInfo curl pins a key by, the key's
# length, curve and RSA numbers, and its PEM block, each as OpenSSL gives
# it. One certificate holds a P-256 key and one an RSA key.
parts_against_openssl() {
    local line=$1 out stem
    for stem in "" rsa_ names_; do
        out=$DIR/parts-$line-${stem}chain
        start_client_auth_server "$line" optional 1 "$out" "${stem}chain.pem" "${stem}key.pem"
        (sleep 1) | "$OPENSSL" s_client -connect "127.0.0.1:$CLIENT_AUTH_PORT" -tls1_3 \
            > "$out.client" 2>&1 || true
        wait "$CLIENT_AUTH_PID" || fail "API $line: the server under ${stem}chain.pem failed"
        grep -qxF "own signature $(text_field_of "${stem}chain.pem" "Signature Algorithm")" "$out" ||
            fail "API $line: another signature algorithm than OpenSSL's for ${stem}chain.pem: $(cat "$out")"
        grep -qxF "own key $(text_field_of "${stem}chain.pem" "Public Key Algorithm") $(key_info_of "${stem}chain.pem")" "$out" ||
            fail "API $line: another key than OpenSSL's for ${stem}chain.pem: $(cat "$out")"
        key_numbers_against_openssl "${stem}chain.pem" "$out" ||
            fail "API $line: other key numbers than OpenSSL's for ${stem}chain.pem: $(cat "$out")"
        sed -n '/^-----BEGIN CERTIFICATE-----$/,/^-----END CERTIFICATE-----$/p' "$out" |
            cmp -s - <("$OPENSSL" x509 -in "$FIXTURES/${stem}chain.pem") ||
            fail "API $line: another PEM block than OpenSSL's for ${stem}chain.pem: $(cat "$out")"
    done
    echo "ok   API $line: a certificate's algorithms, its key, its key's numbers and its PEM block read as OpenSSL's, for 3"
}

# A server of the layer with SSL_VERIFY_PEER against s_client. The
# server's lines say what it verified, what its callback received and which
# serial numbers it read, and s_client's say what the client read.
client_certificates_against_server() {
    local line=$1 out=$DIR/client-auth-$1
    start_client_auth_server "$line" optional 3 "$out.optional"
    s_client_once "$CLIENT_AUTH_PORT" -cert "$FIXTURES/client_chain.pem" \
        -key "$FIXTURES/client_key.pem" > "$out.with"
    s_client_once "$CLIENT_AUTH_PORT" > "$out.without"
    s_client_once "$CLIENT_AUTH_PORT" -cert "$FIXTURES/client_plain_chain.pem" \
        -key "$FIXTURES/client_plain_key.pem" > "$out.plain"
    wait "$CLIENT_AUTH_PID" || fail "API $line: the server that asks for a certificate failed"
    grep -q "^callback: ok 1 error 0 depth 0 certificate yes$" "$out.optional" ||
        fail "API $line: the server's callback did not get a verified client: $(cat "$out.optional")"
    grep -q "^client test client: verify 0$" "$out.optional" ||
        fail "API $line: the server did not report s_client's certificate: $(cat "$out.optional")"
    grep -q "^client serial $(serial_of client_chain.pem)$" "$out.optional" ||
        fail "API $line: the server read another serial number than OpenSSL: $(cat "$out.optional")"
    grep -q "^own serial $(serial_of chain.pem)$" "$out.optional" ||
        fail "API $line: the server read another serial number of its own certificate"
    grep -qxF "client subject $(subject_of client_chain.pem)" "$out.optional" ||
        fail "API $line: the server printed another name than OpenSSL: $(cat "$out.optional")"
    grep -q "^client signature type id-ecPublicKey$" "$out.optional" ||
        fail "API $line: the server read no ECDSA signature type: $(cat "$out.optional")"
    grep -q "^client signature type none$" "$out.optional" ||
        fail "API $line: the server read a signature type of no client: $(cat "$out.optional")"
    grep -q "^hello test client$" "$out.with" ||
        fail "API $line: s_client with a certificate read no greeting"
    grep -q "^client none: verify 0$" "$out.optional" ||
        fail "API $line: the server did not take a client with no certificate"
    grep -q "^hello nobody$" "$out.without" ||
        fail "API $line: s_client with no certificate read no greeting"
    grep -q "^callback: ok 0 error 28 depth 0 certificate no$" "$out.optional" ||
        fail "API $line: the server's callback did not get a refused client"
    grep -q "^refused: certificate verify failed; verify 28$" "$out.optional" ||
        fail "API $line: the server took a certificate with no clientAuth purpose"
    grep -q "SSL alert number 43" "$out.plain" ||
        fail "API $line: s_client did not read unsupported_certificate: $(tail -3 "$out.plain")"
    echo "ok   API $line: a server with SSL_VERIFY_PEER takes s_client's certificate, and one with none"

    start_client_auth_server "$line" required 2 "$out.required"
    s_client_once "$CLIENT_AUTH_PORT" > "$out.required-without"
    s_client_once "$CLIENT_AUTH_PORT" -cert "$FIXTURES/client_chain.pem" \
        -key "$FIXTURES/client_key.pem" > "$out.required-with"
    wait "$CLIENT_AUTH_PID" || fail "API $line: the server that requires a certificate failed"
    grep -q "^refused: peer did not return a certificate; verify 0$" "$out.required" ||
        fail "API $line: the server took a client with no certificate: $(cat "$out.required")"
    grep -q "SSL alert number 116" "$out.required-without" ||
        fail "API $line: s_client did not read certificate_required"
    grep -q "^client test client: verify 0$" "$out.required" ||
        fail "API $line: the server that requires a certificate did not take s_client's"
    grep -q "^hello test client$" "$out.required-with" ||
        fail "API $line: s_client read no greeting from the server that requires a certificate"
    echo "ok   API $line: with SSL_VERIFY_FAIL_IF_NO_PEER_CERT it refuses a client with none"
    signature_types_against_server "$line"
    group_names_against_server "$line"
}

# One client of s_client with the chain $3 and the key $4, under the
# roots $5, against a server of the layer that requires a certificate.
# The server must take the client of the common name "$2 client" and
# read the type $6 for its CertificateVerify.
signature_type_against_server() {
    local line=$1 out=$DIR/signature-type-$1-$2
    start_client_auth_server "$line" required 1 "$out" "" "" "$5"
    s_client_once "$CLIENT_AUTH_PORT" -cert "$FIXTURES/$3" -key "$FIXTURES/$4" > "$out.client"
    wait "$CLIENT_AUTH_PID" || fail "API $line: the server failed with the $2 client"
    grep -q "^client $2 client: verify 0$" "$out" ||
        fail "API $line: the server did not take s_client's $2 certificate: $(cat "$out")"
    grep -q "^client signature type $6$" "$out" ||
        fail "API $line: the server read another signature type than $6 for $2: $(cat "$out")"
}

# The type of key that signed a client's CertificateVerify, as a server of
# the layer reads it with SSL_get_peer_signature_type_nid. OpenSSL 3.6.5
# and 4.0.3 give id-ecPublicKey for an ECDSA signature of either curve,
# and RSASSA-PSS for an RSA-PSS one. s_client signs under
# ecdsa_secp384r1_sha384 with the P-384 key, and under rsa_pss_rsae_sha256
# with the RSA key.
signature_types_against_server() {
    signature_type_against_server "$1" p384 signature_p384_chain.pem signature_p384_key.pem \
        signature_root.pem id-ecPublicKey
    signature_type_against_server "$1" rsa client_rsa_chain.pem client_rsa_key.pem \
        client_rsa_root.pem RSASSA-PSS
    echo "ok   API $1: the server reads the type of an ECDSA P-384 and an RSA-PSS client signature"
}

# One client of s_client that offers the group $2 alone, against a server
# of the layer, which must give the name $3 with SSL_get0_group_name.
# OpenSSL 3.6.5's s_client prints the name of a group with ML-KEM, and
# the type and the size of a curve's key. With $4 it must print the name.
# A name that it prints must equal the server's.
group_name_against_server() {
    local line=$1 out=$DIR/group-name-$1-$2 printed
    start_client_auth_server "$line" optional 1 "$out"
    s_client_once "$CLIENT_AUTH_PORT" -groups "$2" > "$out.client"
    wait "$CLIENT_AUTH_PID" || fail "API $line: the server failed with a client of the group $2"
    grep -q "^hello nobody$" "$out.client" ||
        fail "API $line: s_client read no greeting under the group $2: $(tail -3 "$out.client")"
    grep -q "^group $3$" "$out" ||
        fail "API $line: the server gave another name than $3 for the group $2: $(cat "$out")"
    printed=$(sed -n 's/^Negotiated TLS1.3 group: //p' "$out.client" | head -1)
    [ -n "$printed" ] || [ -z "${4:-}" ] ||
        fail "API $line: s_client printed no name for the group $2"
    [ -z "$printed" ] || [ "$printed" = "$3" ] ||
        fail "API $line: s_client names the group $printed, and the server names it $3"
}

# The name of each group that a server of the layer runs, as
# SSL_get0_group_name gives it. The layer's client lists neither
# ML-KEM-1024 nor secp521r1, so s_client is the client that offers each.
# An openssl older than 3.5 offers no group with ML-KEM: CI runs the
# release that tools/toolchain.env pins, and must compare all five.
group_names_against_server() {
    group_name_against_server "$1" X25519 x25519
    group_name_against_server "$1" P-256 secp256r1
    group_name_against_server "$1" secp521r1 secp521r1
    if ! grep -q "MLKEM1024" < <("$OPENSSL" list -kem-algorithms 2> /dev/null); then
        [ -z "${CI:-}" ] || fail "CI must not skip: this openssl offers no group with ML-KEM"
        echo "skip API $1: this openssl offers no group with ML-KEM, so 2 of 5 names are not compared"
        return 0
    fi
    group_name_against_server "$1" X25519MLKEM768 X25519MLKEM768 printed
    group_name_against_server "$1" MLKEM1024 MLKEM1024 printed
    echo "ok   API $1: the server names each of its 5 groups, and the 2 with ML-KEM as s_client does"
}

# A server of the layer that checks a revocation list against s_client.
# It refuses the client that crl_list.pem names, takes the one it does
# not name, and under revocation_list.pem, whose CA issued neither
# client, refuses the client that no list covers.
revocation_against_server() {
    local line=$1 out=$DIR/revocation-$1
    start_client_auth_server "$line" optional 2 "$out" chain.pem key.pem crl_root.pem \
        crl_list.pem leaf
    s_client_once "$CLIENT_AUTH_PORT" -cert "$FIXTURES/crl_chain.pem" \
        -key "$FIXTURES/crl_key.pem" > "$out.revoked"
    s_client_once "$CLIENT_AUTH_PORT" -cert "$FIXTURES/crl_current_chain.pem" \
        -key "$FIXTURES/crl_key.pem" > "$out.current"
    wait "$CLIENT_AUTH_PID" || fail "API $line: the server that checks a revocation list failed"
    grep -q "^refused: certificate verify failed; verify 23$" "$out" ||
        fail "API $line: the server took a client that its list names: $(cat "$out")"
    grep -q "SSL alert number 44" "$out.revoked" ||
        fail "API $line: s_client did not read certificate_revoked: $(tail -3 "$out.revoked")"
    grep -q "^client current client: verify 0$" "$out" ||
        fail "API $line: the server refused a client that its list does not name: $(cat "$out")"
    grep -q "^hello current client$" "$out.current" ||
        fail "API $line: the client that no list names read no greeting"

    start_client_auth_server "$line" optional 1 "$out.uncovered" chain.pem key.pem crl_root.pem \
        revocation_list.pem chain
    s_client_once "$CLIENT_AUTH_PORT" -cert "$FIXTURES/crl_current_chain.pem" \
        -key "$FIXTURES/crl_key.pem" > "$out.uncovered-client"
    wait "$CLIENT_AUTH_PID" || fail "API $line: the server under a list of another CA failed"
    grep -q "^refused: certificate verify failed; verify 3$" "$out.uncovered" ||
        fail "API $line: the server took a client that no list covers: $(cat "$out.uncovered")"
    grep -q "SSL alert number 46" "$out.uncovered-client" ||
        fail "API $line: s_client did not read certificate_unknown"
    echo "ok   API $line: a server with X509_V_FLAG_CRL_CHECK refuses the client its list names"
}

# sslecho's client verifies its server by IP address. chapulin verifies a
# DNS name alone, so the layer refuses before the client sends a byte.
# Starts OpenSSL's s_server for one client after the one that
# wait_for_port makes. It requires a certificate under the fixture $1,
# and serves its page with the client's certificate in it. Its port goes
# to S_SERVER_PORT, and its lines to $2.
start_requiring_s_server() {
    S_SERVER_PORT=$(free_port)
    "$OPENSSL" s_server -accept "$S_SERVER_PORT" -cert "$FIXTURES/chain.pem" \
        -key "$FIXTURES/key.pem" -tls1_3 -www -naccept 2 -Verify 2 -verify_return_error \
        -CAfile "$FIXTURES/$1" > "$2" 2>&1 &
    PIDS="$PIDS $!"
    wait_for_port "$S_SERVER_PORT"
}

# The client of API $1 presents the chain $3 and the key $4 under the
# roots $2, its key loaded in the place $5. s_server must verify the
# certificate of the common name $6.
present_to_openssl() {
    local line=$1 out=$DIR/present$1-$5-$3
    start_requiring_s_server "$2" "$out.server"
    "$DIR/api$line/client-certificate-client" "$S_SERVER_PORT" "$FIXTURES/root.pem" \
        "$FIXTURES/$3" "$FIXTURES/$4" "$5" > "$out.out" 2> "$out.err" ||
        fail "API $line: the client with $3 in the place $5 failed: $(cat "$out.err")"
    grep -q "Verify return code: 0 (ok)" "$out.out" ||
        fail "API $line: s_server did not verify the client with $3 in the place $5"
    grep -q "Subject: .*CN *= *$6\$" < <(sed -n '/^Client certificate$/,$p' "$out.out") ||
        fail "API $line: s_server read no certificate of $6 from the client in the place $5"
}

# A client of the layer presents its certificate to s_server, and with
# no key it presents none, which s_server refuses.
client_certificate_against_openssl() {
    local line=$1 out=$DIR/present$1-none
    present_to_openssl "$line" client_root.pem client_chain.pem client_key.pem context "test client"
    present_to_openssl "$line" client_root.pem client_chain.pem client_key.pem connection \
        "test client"
    present_to_openssl "$line" client_rsa_root.pem client_rsa_chain.pem client_rsa_key.pem \
        context "rsa client"
    start_requiring_s_server client_root.pem "$out.server"
    if "$DIR/api$line/client-certificate-client" "$S_SERVER_PORT" "$FIXTURES/root.pem" \
        "$FIXTURES/client_chain.pem" "$FIXTURES/client_key.pem" chain > "$out.out" 2> "$out.err"; then
        fail "API $line: s_server took the client that presented no certificate"
    fi
    sleep 0.5
    grep -q "peer did not return a certificate" "$out.server" ||
        fail "API $line: s_server did not refuse the client with no certificate: $(tail -3 "$out.server")"
    echo "ok   API $line: openssl s_server verifies the ECDSA and RSA certificates of the layer's client"
}

ip_address_refused() {
    local line=$1 work=$DIR/work$1 out=$DIR/refused$1
    lock_sslecho
    (cd "$work" && exec "$DIR/api$line/sslecho-main" s) > "$work/sslecho2.log" 2>&1 &
    PIDS="$PIDS $!"
    for _ in $(seq 50); do
        (cd "$work" && echo | timeout 5 "$DIR/api$line/sslecho-main" c 127.0.0.1) \
            > "$out.out" 2>&1 || true
        grep -q "Unable to TCP connect" "$out.out" || break
        sleep 0.2
    done
    grep -q "SSL connection to server failed" "$out.out" ||
        fail "API $line sslecho connected to an IP address, which chapulin does not verify"
    grep -q "invalid config" "$out.out" || fail "API $line sslecho's refusal names no setting"
    kill $! 2> /dev/null || true
    wait $! 2> /dev/null || true
    unlock_sslecho
    echo "ok   API $line: sslecho's client, which names an IP address, is refused"
}

# Waits until the file $1 holds a line that matches $2, for 5 seconds at
# most. A peer writes its line after the other side ends.
wait_for_line() {
    for _ in $(seq 50); do
        grep -q "$2" "$1" && return 0
        sleep 0.1
    done
    return 1
}

# Step 10: Go presents decode_chain.pem as its bytes. The layer's client,
# a demo that trusts decode_root.pem, must send bad_certificate, and the
# layer's server, which takes clients under decode_root.pem, must send
# decode_error (openssl/ssl_peer.c).
decode_refused() {
    local line=$1 port out=$DIR/decode-$1
    port=$(free_port)
    "$DIR/goecho" -unparsed -cert "$FIXTURES/decode_chain.pem" -key "$FIXTURES/decode_key.pem" \
        -addr "127.0.0.1:$port" > "$out.go-server" 2>&1 &
    PIDS="$PIDS $!"
    wait_for_port "$port"
    if SSL_CERT_FILE=$FIXTURES/decode_root.pem "$DIR/api$line/guide-tls-client-block" \
        localhost "$port" > "$out.client" 2>&1; then
        fail "API $line: a client took a certificate that OpenSSL's decoder refuses"
    fi
    wait_for_line "$out.go-server" "handshake: remote error: tls: bad certificate" ||
        fail "API $line: Go read no bad_certificate from the client: $(cat "$out.go-server")"
    start_client_auth_server "$line" required 1 "$out.server" chain.pem key.pem decode_root.pem
    "$DIR/goecho" -dial "127.0.0.1:$CLIENT_AUTH_PORT" -cert "$FIXTURES/decode_chain.pem" \
        -key "$FIXTURES/decode_key.pem" -ca "$FIXTURES/root.pem" > "$out.go-client" 2>&1
    wait "$CLIENT_AUTH_PID" || fail "API $line: the server that met decode_chain.pem failed"
    grep -q "^refused: unsupported; verify 0$" "$out.server" ||
        fail "API $line: the server took decode_chain.pem: $(cat "$out.server")"
    grep -q "handshake: remote error: tls: error decoding message" "$out.go-client" ||
        fail "API $line: Go read no decode_error from the server: $(cat "$out.go-client")"
    echo "ok   API $line: a client sends bad_certificate and a server decode_error for decode_chain.pem"
}

# Step 10 for OpenSSL itself: s_client sends bad_certificate for
# decode_chain.pem, which Go cannot read, because s_client sends it before
# it changes its keys, so s_client's own trace shows it. s_server sends
# decode_error, which Go reads.
decode_refused_by_openssl() {
    local port out=$DIR/decode-openssl
    port=$(free_port)
    "$DIR/goecho" -unparsed -cert "$FIXTURES/decode_chain.pem" -key "$FIXTURES/decode_key.pem" \
        -addr "127.0.0.1:$port" > "$out.go-server" 2>&1 &
    PIDS="$PIDS $!"
    wait_for_port "$port"
    "$OPENSSL" s_client -msg -connect "127.0.0.1:$port" -servername localhost \
        -CAfile "$FIXTURES/decode_root.pem" -tls1_3 < /dev/null > "$out.client" 2>&1 || true
    grep -q "^>>> .*Alert .*fatal bad_certificate$" "$out.client" ||
        fail "s_client sent no bad_certificate for decode_chain.pem: $(tail -3 "$out.client")"
    start_requiring_s_server decode_root.pem "$out.server"
    "$DIR/goecho" -dial "127.0.0.1:$S_SERVER_PORT" -cert "$FIXTURES/decode_chain.pem" \
        -key "$FIXTURES/decode_key.pem" -ca "$FIXTURES/root.pem" > "$out.go-client" 2>&1
    grep -q "handshake: remote error: tls: error decoding message" "$out.go-client" ||
        fail "Go read no decode_error from s_server: $(cat "$out.go-client")"
    echo "ok   s_client sends bad_certificate and s_server decode_error for decode_chain.pem"
}

# Step 9: OpenSSL's verdict on each root of the layer's store tests, with
# and without -partial_chain. $1: the root file, $2: its kind in the
# table: 2 for a self-signed root, 1 for one that ends a path under
# -partial_chain alone, and 0 for one that ends none.
store_root_against_openssl() {
    local leaf=$DIR/store_leaf.pem plain=0 partial=0
    "$OPENSSL" verify -CAfile "$FIXTURES/$1" -untrusted "$FIXTURES/store_intermediate.pem" \
        "$leaf" > "$DIR/store.out" 2>&1 && plain=1
    "$OPENSSL" verify -partial_chain -CAfile "$FIXTURES/$1" \
        -untrusted "$FIXTURES/store_intermediate.pem" "$leaf" > "$DIR/store.out" 2>&1 && partial=1
    [ "$plain" = "$(($2 == 2))" ] ||
        fail "openssl verify gives $1 $plain, and the layer's table gives it kind $2"
    [ "$partial" = "$(($2 != 0))" ] ||
        fail "openssl verify -partial_chain gives $1 $partial, and the layer's table kind $2"
}

store_roots_against_openssl() {
    local count=0 root kind
    "$OPENSSL" x509 -in "$FIXTURES/store_chain.pem" -out "$DIR/store_leaf.pem"
    while read -r root kind; do
        store_root_against_openssl "$root" "$kind"
        count=$((count + 1))
    done < <(sed -n 's/^    {"\(store_[a-z_]*\.pem\)", *\([012]\)},$/\1 \2/p' \
        test/openssl_api_store_tests.h)
    [ "$count" -ge 11 ] || fail "read $count roots from test/openssl_api_store_tests.h"
    echo "ok   openssl verify agrees with the layer's table of $count roots"
}

# Step 11: OpenSSL's verdict on the chain of a private CA, which
# test_private_ca_chain requires of the layer's client.
private_chain_against_openssl() {
    "$OPENSSL" verify -CAfile "$FIXTURES/private_root.pem" -purpose sslserver \
        -verify_hostname layer.example.test "$FIXTURES/private_chain.pem" > "$DIR/private.out" 2>&1 ||
        fail "openssl verify refuses private_chain.pem: $(cat "$DIR/private.out")"
    if "$OPENSSL" verify -CAfile "$FIXTURES/private_root.pem" -purpose sslserver \
        -verify_hostname other.example.test "$FIXTURES/private_chain.pem" > "$DIR/private.out" 2>&1; then
        fail "openssl verify takes private_chain.pem for other.example.test"
    fi
    echo "ok   openssl verify takes private_chain.pem for its commonName, as the layer's client does"
}

(cd test/goecho && go build -o "$DIR/goecho" .)
for line in 3 4; do
    fetch_release "$line"
    build_line "$line"
done
for line in 3 4; do
    for demo in tls-client-block tls-client-non-block; do
        client_against_openssl "$line" "$demo"
        client_against_go "$line" "$demo"
    done
    server_demos_against_openssl "$line"
    ip_address_refused "$line"
    client_certificates_against_server "$line"
    client_certificate_against_openssl "$line"
    revocation_against_server "$line"
    names_against_openssl "$line"
    parts_against_openssl "$line"
    decode_refused "$line"
done
decode_refused_by_openssl
client_against_server 3 4
client_against_server 4 3
store_roots_against_openssl
private_chain_against_openssl
echo "openssl-api: both lines of the API agree with OpenSSL, build its demos and pass interop"
