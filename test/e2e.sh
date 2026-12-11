#!/usr/bin/env bash
# End-to-end: real handshakes and app data against openssl s_server and a Go
# crypto/tls server, all TLS 1.3 with our single suite. -rev echoes each
# line reversed, proving app data moves both ways.
set -eEuo pipefail

# Several openssl calls send stderr to /dev/null so the transcript stays
# readable, which means set -e can kill the run with nothing printed.
# Twice that hid a real break, so say where it happened. set -E is what
# runs the trap for a command that fails inside a function: without it
# the nightly of 2026-10-05 ended in read_port with exit 2 and no line.
trap 'rc=$?; [ $rc -eq 0 ] || echo "FAIL e2e: aborted at line $LINENO (exit $rc)" >&2' ERR
cd "$(dirname "$0")/.."

# A test whose tool or binary is missing is left out on a development
# machine, and this prints which. On CI, where GitHub sets CI, the script
# fails instead: a job that lost an install step would otherwise pass
# with the test left out.
skip() { # $1 = the tests left out, and why
    if [ -n "${CI:-}" ]; then
        echo "FAIL e2e: CI must not skip $1" >&2
        exit 1
    fi
    echo "SKIP $1"
}

# OPENSSL from the environment wins, so a caller can point the suite at
# a specific build; otherwise take the first OpenSSL 3 on the usual
# paths. Either way the choice must be OpenSSL 3.
OPENSSL_WANTED="${OPENSSL:-}"
OPENSSL=""
for c in "$OPENSSL_WANTED" /opt/homebrew/opt/openssl@3/bin/openssl \
         /opt/homebrew/opt/openssl/bin/openssl \
         /usr/local/opt/openssl/bin/openssl openssl; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 && grep -q "^OpenSSL 3" < <("$c" version 2>/dev/null); then
        OPENSSL="$c"
        break
    fi
done
if [ -z "$OPENSSL" ]; then
    skip "e2e: OpenSSL 3 not found (brew install openssl@3)"
    exit 0
fi

# One temp dir holds every server key, ticket, and stderr file, so two runs
# on the same host never share a path.
DIR=$(mktemp -d)
# Every start_server/start_goecho appends its pid to SRV_PIDS, so this
# kills all of them without a hand-maintained list to fall behind.
SRV_PIDS=""
trap 'kill $SRV_PIDS 2>/dev/null || true; rm -rf "$DIR"' EXIT

# Nothing here picks a port. Each server binds port 0, the kernel
# assigns a free one, and the helpers below read it back — so two runs
# on one machine cannot collide however many servers either starts.
SRV_N=0

PSK=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
ID=sapo-01

# Waits until pid listens on port; fails if the process exits first (for
# example when the port was taken and the server could not bind). Uses a
# bash TCP probe so no netcat is required.
# Starts an s_server on a kernel-assigned port. Sets SRV_PID and
# SRV_PORT. Every argument is passed through, so a caller adds only what
# its test needs. -quiet is deliberately absent: it suppresses the ACCEPT
# line this reads the port from, and the server's chatter goes to a log
# rather than the console anyway.
start_server() {
    SRV_N=$((SRV_N + 1))
    local log="$DIR/server$SRV_N.log"
    "$OPENSSL" s_server "$@" -accept 0 > "$log" 2>&1 &
    SRV_PID=$!
    SRV_PIDS="$SRV_PIDS $SRV_PID"
    disown "$SRV_PID" 2>/dev/null || true
    read_port "$SRV_PID" "$log" 's/^ACCEPT .*:\([0-9][0-9]*\)$/\1/p'
}

# The same for this tree's own server, bin/tlsserver, which prints the
# port in s_server's ACCEPT shape. Sets SRV_LOG as well, because the tests
# read what the server logs about each connection.
start_chserver() {
    SRV_N=$((SRV_N + 1))
    local log="$DIR/server$SRV_N.log"
    "${CHSRV_BIN:-./bin/tlsserver}" "$@" > "$log" 2>&1 &
    SRV_PID=$!
    SRV_PIDS="$SRV_PIDS $SRV_PID"
    disown "$SRV_PID" 2>/dev/null || true
    read_port "$SRV_PID" "$log" 's/^ACCEPT .*:\([0-9][0-9]*\)$/\1/p'
    SRV_LOG=$log
}

# The same for the Go echo server, which prints Go's own Addr(). Sets
# SRV_LOG too, for the test that reads what the server logs.
start_goecho() {
    SRV_N=$((SRV_N + 1))
    local log="$DIR/server$SRV_N.log"
    "$DIR/goecho" "$@" -addr 127.0.0.1:0 > "$log" 2>&1 &
    SRV_PID=$!
    SRV_PIDS="$SRV_PIDS $SRV_PID"
    disown "$SRV_PID" 2>/dev/null || true
    read_port "$SRV_PID" "$log" 's/.*listening on .*:\([0-9][0-9]*\)$/\1/p'
    SRV_LOG=$log
}

# Waits for a just-started server to report the port it bound, and
# leaves it in SRV_PORT. A server that exits first is a configuration
# error worth showing, so its log goes to the console.
read_port() {
    local pid=$1 log=$2 script=$3
    for _ in $(seq 1 40); do
        # The server's own shell creates the log, so the first read can
        # come before the file exists. sed then exits nonzero, and under
        # set -e a failed assignment ends the script. "|| true" leaves
        # SRV_PORT empty for that pass, and the next pass reads again.
        SRV_PORT=$(sed -n "$script" "$log" 2>/dev/null | head -1) || true
        [ -n "$SRV_PORT" ] && return 0
        kill -0 "$pid" 2>/dev/null || {
            echo "FAIL e2e: server exited before it reported a port"
            cat "$log"
            exit 1
        }
        sleep 0.25
    done
    echo "FAIL e2e: server never reported a port"
    cat "$log"
    exit 1
}

# Runs the client and checks its reply. Args: label, expected reply, stderr
# file, then the client argv. A nonzero exit or a wrong reply prints the
# saved stderr and stops the script — the failure diagnostics stay reachable
# under set -e, which a bare OUT=$(...) assignment would swallow.
expect() {
    local label=$1 want=$2 err=$3
    shift 3
    local out
    if ! out=$(printf '%s\n' "$MSG" | "$@" 2>"$err"); then
        echo "FAIL $label: client exited nonzero"
        cat "$err"
        exit 1
    fi
    if [ "$out" != "$want" ]; then
        echo "FAIL $label: got '$out'"
        cat "$err"
        exit 1
    fi
}

# Runs the client expecting the handshake to fail with the given ch_err
# code. Args: label, expected code, stderr file, then the client argv.
expect_fail() {
    local label=$1 rc=$2 err=$3
    shift 3
    if printf '%s\n' "$MSG" | "$@" >/dev/null 2>"$err"; then
        echo "FAIL $label: handshake unexpectedly succeeded"
        cat "$err"
        exit 1
    fi
    grep -q "^handshake failed: $rc\$" "$err" || {
        echo "FAIL $label: expected handshake failure $rc"
        cat "$err"
        exit 1
    }
}

# Fails unless an s_server started with -msg has read exactly one
# ClientHello. A test calls it after one handshake to show the server sent
# no HelloRetryRequest, which would have brought a second ClientHello.
# Args: label, the server's log.
one_client_hello() {
    local label=$1 log=$2 n
    n=$(grep -c '^<<< .*ClientHello' "$log" || true)
    [ "$n" = 1 ] || {
        echo "FAIL e2e $label: the server read $n ClientHello messages, so the handshake took a HelloRetryRequest"
        cat "$log"
        exit 1
    }
}

# Pin-string extractors for the CA tests. RSA builds pin the modulus as
# lowercase hex; ECDSA builds pin the raw X||Y point from the key.
rsa_modulus() {
    "$OPENSSL" rsa -in "$1" -noout -modulus 2>/dev/null \
        | sed 's/^Modulus=//' | tr 'A-F' 'a-f'
}
# The examples read a pin from a file holding the raw bytes, the way a
# device reads it from provisioned flash; the test client takes hex on
# its command line instead. python3 is already a dependency here.
hex_to_file() {
    python3 -c 'import sys,binascii;open(sys.argv[2],"wb").write(binascii.unhexlify(sys.argv[1]))' "$1" "$2"
}
p256_pub() {
    "$OPENSSL" ec -in "$1" -text -noout 2>/dev/null \
        | awk '/^pub:/{f=1;next} f&&/^[^ ]/{f=0} f{gsub(/[ :]/,"");printf "%s",$0}' | cut -c3-130
}

# --- TRANSPORT=tcp-nonblocking: the same PSK handshake, driven by a caller that
# owns the socket. The point of the test is the comparison:
# bin/tlsclient_tcp_nonblocking and bin/tlsclient reach the same connected
# session against the same server, one with chapulin touching the descriptor and
# one without.
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -psk "$PSK" -psk_identity "$ID" -nocert -rev
MSG='hola sapo'
expect tcp-nonblocking "opas aloh" "$DIR/err_tcp_nonblocking" ./bin/tlsclient_tcp_nonblocking 127.0.0.1 "$SRV_PORT" "$PSK" "$ID"

# --- PSK: external key, then resume with the issued ticket ---
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -psk "$PSK" -psk_identity "$ID" -nocert -rev
PORT=$SRV_PORT

MSG='hola sapo'
expect psk "opas aloh" "$DIR/err" ./bin/tlsclient 127.0.0.1 "$PORT" "$PSK" "$ID" "$DIR/ticket"
grep -q "^ticket:" "$DIR/err" || {
    echo "FAIL e2e: no NewSessionTicket surfaced"
    cat "$DIR/err"
    exit 1
}
[ -s "$DIR/ticket" ] || {
    echo "FAIL e2e: ticket not saved"
    exit 1
}

# The server accepts the ticket-derived PSK only if our resumption secret,
# binder label, and age math all match its own.
MSG='otra vez'
expect resumption "zev arto" "$DIR/err2" ./bin/tlsclient 127.0.0.1 "$PORT" "$PSK" "$ID@$DIR/ticket"
grep -q "^resuming" "$DIR/err2" || {
    echo "FAIL e2e resumption: did not use the ticket"
    exit 1
}

# --- The examples, run rather than merely compiled. Building them
# catches a changed signature; only running them catches a changed
# meaning, which is the failure a compiled-only example hides. Each
# reuses a server an earlier test already started.
#
# psk_client runs two sessions of its own: the first on the provisioned
# key, the second on the ticket the first stored, so one run covers both.
# The server is started with the identity psk_client.c's own header
# tells a reader to use, so this test checks the documented recipe and
# not a variant of it.
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -psk "$PSK" -psk_identity device-42 -nocert -rev
PORT16=$SRV_PORT
expect example-psk "opas aloh
opas aloh" "$DIR/err_ex_psk" ./bin/example_psk 127.0.0.1 "$PORT16"
grep -q "connected with a stored ticket" "$DIR/err_ex_psk" || {
    echo "FAIL example-psk: the second session did not resume"
    cat "$DIR/err_ex_psk"
    exit 1
}

# --- Pinned key, ECDSA build: a self-signed P-256 server, authenticated
# only by its provisioned raw public key, no PSK anywhere ---
"$OPENSSL" ecparam -name prime256v1 -genkey -noout -out "$DIR/key.pem" 2>/dev/null
"$OPENSSL" req -x509 -key "$DIR/key.pem" -subj /CN=sapo -days 1 -out "$DIR/cert.pem" 2>/dev/null
# Raw X||Y: the uncompressed point from the key, minus the 0x04 prefix.
PUB=$("$OPENSSL" ec -in "$DIR/key.pem" -text -noout 2>/dev/null \
    | awk '/^pub:/{f=1;next} f&&/^[^ ]/{f=0} f{gsub(/[ :]/,"");printf "%s",$0}' | cut -c3-130)
[ ${#PUB} -eq 128 ] || {
    echo "FAIL e2e pin: could not extract server public key"
    exit 1
}

start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/cert.pem" -key "$DIR/key.pem" -rev
PORT2=$SRV_PORT

MSG='sin secretos'
expect pin-ecdsa "soterces nis" "$DIR/err3" \
    ./bin/tlsclient_ecdsa 127.0.0.1 "$PORT2" "pin:$PUB" - "$DIR/ticket2"
# The pinned handshake must also yield tickets, so reconnects resume.
[ -s "$DIR/ticket2" ] || {
    echo "FAIL e2e pin: no ticket after a pinned handshake"
    exit 1
}
MSG='de nuevo'
expect pin-ecdsa-resume "oveun ed" "$DIR/err3" ./bin/tlsclient_ecdsa 127.0.0.1 "$PORT2" "pin:$PUB" "@$DIR/ticket2"

# --- A server that asks for a client certificate (RFC 9846 §4.4.2). The
# pinned client holds none and answers with an empty Certificate before its
# Finished (§4.5.1). With -verify the server asks and goes on without one,
# so the echo runs. With -Verify it requires one and ends the handshake with
# certificate_required (116), which the client reads at its first read. ---
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/cert.pem" -key "$DIR/key.pem" -verify 1 -rev
MSG='sin certificado'
expect pin-ecdsa-asked "odacifitrec nis" "$DIR/err_asked" \
    ./bin/tlsclient_ecdsa 127.0.0.1 "$SRV_PORT" "pin:$PUB" -
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/cert.pem" -key "$DIR/key.pem" -Verify 1 -rev
if printf '%s\n' "$MSG" | ./bin/tlsclient_ecdsa 127.0.0.1 "$SRV_PORT" "pin:$PUB" - \
    > /dev/null 2> "$DIR/err_required"; then
    echo "FAIL e2e pin-ecdsa-required: a server that requires a certificate took none"
    exit 1
fi
grep -q "^alert received 116$" "$DIR/err_required" || {
    echo "FAIL e2e pin-ecdsa-required: the client did not read certificate_required"
    cat "$DIR/err_required"
    exit 1
}

# --- This tree's server, with the same P-256 key and certificate: OpenSSL's
# s_client, then this tree's own pinned client, each make a full handshake
# and then resume the ticket the server issued. s_client prints "Reused"
# only when the server selected its PSK, and the server logs "handshake:
# resumed" only when a ticket authenticated the handshake, which is one
# that sent no Certificate. ---
"$OPENSSL" x509 -in "$DIR/cert.pem" -outform DER -out "$DIR/cert.der"
# The private scalar as 64 hex digits: OpenSSL prints it with a leading 00
# when its top bit is set, and without leading zeros when it is short.
PRIV=$("$OPENSSL" ec -in "$DIR/key.pem" -text -noout 2>/dev/null \
    | awk '/^priv:/{f=1;next} f&&/^[^ ]/{f=0} f{gsub(/[ :]/,"");printf "%s",$0}')
PRIV=$(printf '%064s' "$PRIV" | tr ' ' 0 | tail -c 64)
start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
PORT15=$SRV_PORT
CHSRV_LOG=$SRV_LOG

# Runs s_client against this tree's server with one line on stdin and the
# session file arguments given, and checks the summary line and the reply.
# Args: label, expected summary ("New" or "Reused"), line, reply, then the
# session arguments. -ign_eof keeps s_client reading until the server
# closes, so the ticket that follows the handshake is in the session it
# saves.
s_client_line() {
    local label=$1 summary=$2 line=$3 reply=$4
    shift 4
    printf '%s\n' "$line" | "$OPENSSL" s_client -connect "127.0.0.1:$PORT15" -tls1_3 \
        -ign_eof "$@" > "$DIR/$label.log" 2>&1 || {
        echo "FAIL $label: s_client exited nonzero"
        cat "$DIR/$label.log" "$CHSRV_LOG"
        exit 1
    }
    if ! grep -q "^$summary, TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256" "$DIR/$label.log" ||
        ! grep -q "^$reply\$" "$DIR/$label.log"; then
        echo "FAIL $label: want a $summary session answering '$reply'"
        cat "$DIR/$label.log" "$CHSRV_LOG"
        exit 1
    fi
}
s_client_line chsrv-openssl New 'hola mundo' 'odnum aloh' -sess_out "$DIR/sess.pem"
s_client_line chsrv-openssl-resume Reused 'otra vez' 'zev arto' -sess_in "$DIR/sess.pem"

MSG='sin secretos'
expect chsrv-chapulin "soterces nis" "$DIR/err15" \
    ./bin/tlsclient_ecdsa 127.0.0.1 "$PORT15" "pin:$PUB" - "$DIR/ticket15"
[ -s "$DIR/ticket15" ] || {
    echo "FAIL chsrv-chapulin: no ticket from this tree's server"
    exit 1
}
MSG='de nuevo'
expect chsrv-chapulin-resume "oveun ed" "$DIR/err15" \
    ./bin/tlsclient_ecdsa 127.0.0.1 "$PORT15" "pin:$PUB" "@$DIR/ticket15"
# Four connections in order: full, resumed, full, resumed.
[ "$(grep '^handshake: ' "$CHSRV_LOG" | tr '\n' ' ')" = \
  "handshake: full handshake: resumed handshake: full handshake: resumed " ] || {
    echo "FAIL chsrv: the server did not resume both tickets"
    cat "$CHSRV_LOG"
    exit 1
}

# --- A server that asks its client for a certificate (docs/decisions.md
# 257), bin/tlsserver_client_auth, a ROLE=both TRUST=webpki object, against
# s_client with a certificate of each key family, with a certificate for
# the server purpose alone, and with none. The server logs the SHA-256 of
# the client's SubjectPublicKeyInfo, which must be the hash of the key
# OpenSSL holds. A session that authenticated a client gets no ticket, so
# s_client saves no session it could resume. ---
# Mints a root for client certificates. Args: its file stem.
mint_client_ca() {
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$DIR/$1.key" 2>/dev/null
    "$OPENSSL" req -x509 -new -key "$DIR/$1.key" -sha256 -days 30 \
        -subj "/O=chapulin e2e/CN=$1" -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign" -out "$DIR/$1.pem" 2>/dev/null
}
# Mints a client certificate. Args: name, the root's file stem, extended
# key usage, then the genpkey arguments of its key.
mint_client() {
    local name=$1 ca=$2 purpose=$3
    shift 3
    "$OPENSSL" genpkey "$@" -out "$DIR/$name.key" 2>/dev/null
    "$OPENSSL" req -new -key "$DIR/$name.key" -subj "/CN=$name" -out "$DIR/$name.csr" 2>/dev/null
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=$purpose" > "$DIR/$name.cnf"
    "$OPENSSL" x509 -req -in "$DIR/$name.csr" -CA "$DIR/$ca.pem" -CAkey "$DIR/$ca.key" \
        -CAcreateserial -days 30 -sha256 -extfile "$DIR/$name.cnf" -out "$DIR/$name.pem" 2>/dev/null
}
mint_client_ca client-ca
mint_client_ca client-other-ca
mint_client client-p256 client-ca clientAuth -algorithm EC -pkeyopt ec_paramgen_curve:P-256
mint_client client-rsa client-ca clientAuth -algorithm RSA -pkeyopt rsa_keygen_bits:2048
mint_client client-web client-ca serverAuth -algorithm EC -pkeyopt ec_paramgen_curve:P-256
mint_client client-other client-other-ca clientAuth -algorithm EC -pkeyopt ec_paramgen_curve:P-256

# Runs s_client with a client certificate against the server at SRV_PORT
# and requires the reply and the server's line for that client's key. Args:
# label, the client's file stem, then what the server must report that the
# key matched: "anchor 0" when it is not given.
client_cert_line() {
    local label=$1 name=$2 matched=${3:-anchor 0}
    printf 'hola\n' | "$OPENSSL" s_client -connect "127.0.0.1:$SRV_PORT" -tls1_3 -ign_eof \
        -cert "$DIR/$name.pem" -key "$DIR/$name.key" > "$DIR/$label.log" 2>&1 || {
        echo "FAIL $label: s_client exited nonzero"
        cat "$DIR/$label.log" "$SRV_LOG"
        exit 1
    }
    local want
    want=$("$OPENSSL" pkey -in "$DIR/$name.key" -pubout -outform DER 2>/dev/null |
        "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1)
    if ! grep -q '^aloh$' "$DIR/$label.log" ||
        [ "$(grep '^client: ' "$SRV_LOG" | tail -1)" != "client: $matched key $want" ]; then
        echo "FAIL $label: want the reply and the server's report of $matched and key $want"
        cat "$DIR/$label.log" "$SRV_LOG"
        exit 1
    fi
}
# Runs s_client where the server must refuse it, and requires the alert
# s_client read. Args: label, the alert's name as s_client prints it, then
# the s_client arguments.
client_cert_refused() {
    local label=$1 alert=$2
    shift 2
    if printf 'hola\n' | "$OPENSSL" s_client -connect "127.0.0.1:$SRV_PORT" -tls1_3 -ign_eof \
        "$@" > "$DIR/$label.log" 2>&1 || ! grep -q "alert $alert" "$DIR/$label.log"; then
        echo "FAIL $label: want the server's $alert alert"
        cat "$DIR/$label.log" "$SRV_LOG"
        exit 1
    fi
}
CHSRV_BIN=./bin/tlsserver_client_auth CHSRV_CLIENT_CA="$DIR/client-ca.pem" \
    CHSRV_CLIENT_AUTH=required start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
client_cert_line client-auth-p256 client-p256
client_cert_line client-auth-rsa client-rsa
client_cert_refused client-auth-server-purpose "unsupported certificate" \
    -cert "$DIR/client-web.pem" -key "$DIR/client-web.key"
client_cert_refused client-auth-required "certificate required"
# A certificate under a root the server does not hold.
client_cert_refused client-auth-unknown-ca "unknown ca" \
    -cert "$DIR/client-other.pem" -key "$DIR/client-other.key"
echo "ok   client-auth-required"

# The same server asks and does not require: a client with no certificate
# connects, the server reports none, and it issues that client a ticket.
CHSRV_BIN=./bin/tlsserver_client_auth CHSRV_CLIENT_CA="$DIR/client-ca.pem" \
    CHSRV_CLIENT_AUTH=optional start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
client_cert_line client-auth-optional-p256 client-p256
printf 'hola\n' | "$OPENSSL" s_client -connect "127.0.0.1:$SRV_PORT" -tls1_3 -ign_eof \
    -sess_out "$DIR/client-auth-sess.pem" > "$DIR/client-auth-optional-none.log" 2>&1
if ! grep -q '^aloh$' "$DIR/client-auth-optional-none.log" ||
    [ "$(grep '^client: ' "$SRV_LOG" | tail -1)" != "client: none" ] ||
    [ ! -s "$DIR/client-auth-sess.pem" ]; then
    echo "FAIL client-auth-optional-none: want a session with no client and a ticket"
    cat "$DIR/client-auth-optional-none.log" "$SRV_LOG"
    exit 1
fi
echo "ok   client-auth-optional"

# --- The same request on the device arm (docs/decisions.md 257):
# bin/tlsserver, a ROLE=server object with no TRUST=webpki, trusts a client
# by a pin of its key or by the key of the clients' CA, and reads no clock.
# A pin is the SHA-256 of the key's DER SubjectPublicKeyInfo, so it takes a
# key of either family, under any issuer. The CA key takes the chain of
# docs/ca.md's profile with the client purpose, in the CA's own algorithm.
# The server reports what matched, and a pin is compared before the CA
# key. ---
# The pin of a client's key. Args: the client's file stem.
client_pin() {
    "$OPENSSL" pkey -in "$DIR/$1.key" -pubout -outform DER 2>/dev/null |
        "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1
}
PIN_P256=$(client_pin client-p256)
PIN_RSA=$(client_pin client-rsa)
PIN_OTHER=$(client_pin client-other)
CLIENT_CA_PUB=$(p256_pub "$DIR/client-ca.key")
[ ${#PIN_P256} -eq 64 ] && [ ${#PIN_RSA} -eq 64 ] && [ ${#PIN_OTHER} -eq 64 ] &&
    [ ${#CLIENT_CA_PUB} -eq 128 ] || {
    echo "FAIL e2e client-device: could not extract a pin or the CA's public key"
    exit 1
}

# Pins alone: a P-256 key and an RSA key, which signs with RSA-PSS. A key
# that no pin names is refused, whatever its issuer.
CHSRV_CLIENT_PINS="$PIN_P256$PIN_RSA" CHSRV_CLIENT_AUTH=required \
    start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
client_cert_line client-device-pin-p256 client-p256 "pin 0"
client_cert_line client-device-pin-rsa client-rsa "pin 1"
client_cert_refused client-device-pin-unnamed "bad certificate" \
    -cert "$DIR/client-web.pem" -key "$DIR/client-web.key"
client_cert_refused client-device-pin-required "certificate required"
echo "ok   client-device-pins"

# The CA key alone: the root signs the P-256 client. The server refuses a
# certificate for the server purpose and one under another root. Its
# request names the CA's signature scheme alone, so s_client sends no
# certificate for an RSA key, and the server requires one.
CHSRV_CLIENT_CA_KEY="$CLIENT_CA_PUB" CHSRV_CLIENT_AUTH=required \
    start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
client_cert_line client-device-ca-p256 client-p256 "CA"
client_cert_refused client-device-ca-server-purpose "unsupported certificate" \
    -cert "$DIR/client-web.pem" -key "$DIR/client-web.key"
client_cert_refused client-device-ca-unknown "unknown ca" \
    -cert "$DIR/client-other.pem" -key "$DIR/client-other.key"
client_cert_refused client-device-ca-rsa-leaf "certificate required" \
    -cert "$DIR/client-rsa.pem" -key "$DIR/client-rsa.key"
client_cert_refused client-device-ca-required "certificate required"
echo "ok   client-device-ca-ecdsa"

# Both, and the server does not require a certificate. The pin names a
# client under another root, the CA key takes its own client, and a client
# with no certificate connects and gets a ticket. A client that the server
# certified gets none.
CHSRV_CLIENT_PINS="$PIN_OTHER" CHSRV_CLIENT_CA_KEY="$CLIENT_CA_PUB" CHSRV_CLIENT_AUTH=optional \
    start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
client_cert_line client-device-both-pin client-other "pin 0"
client_cert_line client-device-both-ca client-p256 "CA"
printf 'hola\n' | "$OPENSSL" s_client -connect "127.0.0.1:$SRV_PORT" -tls1_3 -ign_eof \
    -cert "$DIR/client-p256.pem" -key "$DIR/client-p256.key" \
    -sess_out "$DIR/client-device-certified-sess.pem" > "$DIR/client-device-certified.log" 2>&1
if ! grep -q '^aloh$' "$DIR/client-device-certified.log" ||
    [ -s "$DIR/client-device-certified-sess.pem" ]; then
    echo "FAIL client-device-certified: want a reply and no ticket for a certified client"
    cat "$DIR/client-device-certified.log" "$SRV_LOG"
    exit 1
fi
printf 'hola\n' | "$OPENSSL" s_client -connect "127.0.0.1:$SRV_PORT" -tls1_3 -ign_eof \
    -sess_out "$DIR/client-device-sess.pem" > "$DIR/client-device-none.log" 2>&1
if ! grep -q '^aloh$' "$DIR/client-device-none.log" ||
    [ "$(grep '^client: ' "$SRV_LOG" | tail -1)" != "client: none" ] ||
    [ ! -s "$DIR/client-device-sess.pem" ]; then
    echo "FAIL client-device-none: want a session with no client and a ticket"
    cat "$DIR/client-device-none.log" "$SRV_LOG"
    exit 1
fi
echo "ok   client-device-both"

# An RSA-PSS hierarchy: the root's modulus is the CA key, and it signs an
# RSA client with RSA-PSS, as docs/ca.md's profile asks.
CLIENT_PSS=(-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32)
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$DIR/client-rsa-ca.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$DIR/client-rsa-ca.key" -subj /CN=client-rsa-ca -days 30 \
    "${CLIENT_PSS[@]}" -out "$DIR/client-rsa-ca.pem" 2>/dev/null
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$DIR/client-pss.key" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/client-pss.key" -subj /CN=client-pss 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/client-rsa-ca.pem" -CAkey "$DIR/client-rsa-ca.key" -days 30 \
        "${CLIENT_PSS[@]}" -extfile "$DIR/client-p256.cnf" -out "$DIR/client-pss.pem" 2>/dev/null
CLIENT_CA_MOD=$(rsa_modulus "$DIR/client-rsa-ca.key")
[ ${#CLIENT_CA_MOD} -eq 512 ] || {
    echo "FAIL e2e client-device: could not extract the RSA root's modulus"
    exit 1
}
CHSRV_CLIENT_CA_KEY="$CLIENT_CA_MOD" CHSRV_CLIENT_AUTH=required \
    start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
client_cert_line client-device-ca-rsa client-pss "CA"
client_cert_refused client-device-ca-rsa-p256-leaf "certificate required" \
    -cert "$DIR/client-p256.pem" -key "$DIR/client-p256.key"
echo "ok   client-device-ca-rsa"

# --- The device client's own certificate (docs/decisions.md 257). A raw
# client presents a leaf of its TRUST value's algorithm, its DER and its
# key as bytes, as a firmware image holds them (test/tls_client_device.h).
# bin/tlsclient_ecdsa presents client-p256 here, and bin/tlsclient
# presents client-rsa below, which signs with RSA-PSS. ---
# A key's field as lowercase hex, with no leading zero byte. Args: the
# openssl key command, the key file, the field's label and the next label.
key_field() {
    "$OPENSSL" "$1" -in "$2" -text -noout 2>/dev/null |
        awk -v from="$3:" -v to="$4:" '$1 == from {f = 1; next} $1 == to {f = 0}
            f {gsub(/[ :]/, ""); printf "%s", $0}' | sed 's/^\(00\)*//'
}
"$OPENSSL" x509 -in "$DIR/client-p256.pem" -outform DER -out "$DIR/client-p256.der" 2>/dev/null
"$OPENSSL" x509 -in "$DIR/client-rsa.pem" -outform DER -out "$DIR/client-rsa.der" 2>/dev/null
DEVICE_P256_PRIV=$(printf '%064s' "$(key_field ec "$DIR/client-p256.key" priv pub)" | tr ' ' 0)
DEVICE_P256_KEY="$DEVICE_P256_PRIV:$(p256_pub "$DIR/client-p256.key")"
DEVICE_RSA_KEY="$(rsa_modulus "$DIR/client-rsa.key"):$(key_field rsa "$DIR/client-rsa.key" \
    privateExponent prime1)"
[ ${#DEVICE_P256_KEY} -eq 193 ] && [ ${#DEVICE_RSA_KEY} -gt 513 ] || {
    echo "FAIL e2e device-client: could not extract a client's key"
    exit 1
}
# OpenSSL's server requires a certificate under client-ca and verifies it.
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/cert.pem" \
    -key "$DIR/key.pem" -Verify 1 -verify_return_error -CAfile "$DIR/client-ca.pem" -rev
MSG='con certificado'
expect device-client-p256 "odacifitrec noc" "$DIR/err_device_p256" \
    env DEVICE_CLIENT_CERT="$DIR/client-p256.der" DEVICE_CLIENT_KEY="$DEVICE_P256_KEY" \
    ./bin/tlsclient_ecdsa 127.0.0.1 "$SRV_PORT" "pin:$PUB" -
grep -q "CN *= *client-p256" "$DIR/server$SRV_N.log" || {
    echo "FAIL e2e device-client-p256: s_server did not read the client's leaf"
    cat "$DIR/server$SRV_N.log"
    exit 1
}
# This tree's server on the device arm, which reports the pin it matched.
CHSRV_CLIENT_PINS="$PIN_P256" CHSRV_CLIENT_AUTH=required start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
expect device-client-p256-chsrv "odacifitrec noc" "$DIR/err_device_p256_chsrv" \
    env DEVICE_CLIENT_CERT="$DIR/client-p256.der" DEVICE_CLIENT_KEY="$DEVICE_P256_KEY" \
    ./bin/tlsclient_ecdsa 127.0.0.1 "$SRV_PORT" "pin:$PUB" -
[ "$(grep '^client: ' "$SRV_LOG" | tail -1)" = "client: pin 0 key $PIN_P256" ] || {
    echo "FAIL e2e device-client-p256-chsrv: want the server's report of pin 0"
    cat "$SRV_LOG"
    exit 1
}
echo "ok   device-client-p256"

# A ROLE=both TRUST=webpki object holds the arm too: with pins and no
# roots, bin/tlsserver_client_auth checks its client with no clock.
CHSRV_BIN=./bin/tlsserver_client_auth CHSRV_CLIENT_PINS="$PIN_RSA$PIN_P256" \
    CHSRV_CLIENT_AUTH=required start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
client_cert_line client-device-host-pin-p256 client-p256 "pin 1"
client_cert_line client-device-host-pin-rsa client-rsa "pin 0"
client_cert_refused client-device-host-pin-unnamed "bad certificate" \
    -cert "$DIR/client-other.pem" -key "$DIR/client-other.key"
echo "ok   client-device-host-object"

# --- The same server against rustls, test/rustlsclient: a full handshake,
# then one that resumes its ticket. rustls refuses an extension response
# the hello did not ask for (RFC 9846 §4.3), and it sends no
# record_size_limit, so this run fails the server of
# https://github.com/c4milo/chapulin/issues/206 (INV-63). cargo builds it
# at the Rust release tools/toolchain.env pins, with every crate at the
# version and checksum Cargo.lock records. ---
RUST_VERSION=$(sed -n 's/^RUST_VERSION=//p' tools/toolchain.env)
if command -v cargo >/dev/null 2>&1; then
    RUSTUP_TOOLCHAIN="$RUST_VERSION" cargo build -q --release --locked \
        --manifest-path test/rustlsclient/Cargo.toml --target-dir "$DIR/rustls"
    start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
    "$DIR/rustls/release/rustlsclient" "127.0.0.1:$SRV_PORT" "$DIR/cert.der" 'hola rustls' \
        > "$DIR/rustls.log" 2>&1 || {
        echo "FAIL chsrv-rustls: rustlsclient exited nonzero"
        cat "$DIR/rustls.log" "$SRV_LOG"
        exit 1
    }
    [ "$(tr '\n' ' ' < "$DIR/rustls.log")" = "full sltsur aloh resumed sltsur aloh " ] || {
        echo "FAIL chsrv-rustls: want a full and a resumed handshake answering 'sltsur aloh'"
        cat "$DIR/rustls.log" "$SRV_LOG"
        exit 1
    }
    echo "ok   chsrv-rustls"
else
    skip "rustls client tests: cargo is not installed"
fi

# --- The same server's key exchange. It holds ML-KEM-1024,
# X25519MLKEM768, x25519 and secp256r1 and prefers them in that order
# (docs/decisions.md 54, 63 and 179), so each s_client group
# list below names the group the server must select, and the server's
# own "group:" line, the last one in its log, says which one ran.
# Args: label, the group code the server must report, the summary, then
# the s_client arguments.
chsrv_group() {
    local label=$1 group=$2 summary=$3
    shift 3
    s_client_line "$label" "$summary" 'grupo' 'opurg' "$@"
    [ "$(grep '^group: ' "$CHSRV_LOG" | tail -1)" = "group: $group" ] || {
        echo "FAIL $label: want the server to select group $group"
        cat "$DIR/$label.log" "$CHSRV_LOG"
        exit 1
    }
}
# A client that lists x25519 alone still gets x25519.
chsrv_group chsrv-openssl-x25519 0x001d New -groups X25519
# A client that lists secp256r1 alone gets it, the group RFC 9846 section
# 9.1 makes a MUST, which the server takes last (docs/decisions.md 63).
chsrv_group chsrv-openssl-secp256r1 0x0017 New -groups P-256
# secp256r1 first and x25519 after it: s_client shares secp256r1 alone,
# and the server, which prefers x25519, asks for it with a
# HelloRetryRequest, a second ServerHello in the -msg trace.
chsrv_group chsrv-openssl-secp256r1-x25519 0x001d New -groups P-256:X25519 -msg
[ "$(grep -c '<<< TLS 1.3, Handshake \[length [0-9a-f]*\], ServerHello' \
    "$DIR/chsrv-openssl-secp256r1-x25519.log")" = 2 ] || {
    echo "FAIL chsrv-openssl-secp256r1-x25519: want a HelloRetryRequest before the ServerHello"
    cat "$DIR/chsrv-openssl-secp256r1-x25519.log"
    exit 1
}
if grep -qi x25519mlkem768 < <("$OPENSSL" list -tls-groups 2>/dev/null); then
    CHSRV_PQ_TESTS=" + chapulin server pq x4"
    # The hybrid first with its share: selected in one round trip, and a
    # ticket from that connection resumes over the hybrid again.
    chsrv_group chsrv-openssl-pq 0x11ec New -groups X25519MLKEM768:X25519 \
        -sess_out "$DIR/sess_pq.pem"
    chsrv_group chsrv-openssl-pq-resume 0x11ec Reused -groups X25519MLKEM768:X25519 \
        -sess_in "$DIR/sess_pq.pem"
    # A share for each group: the hybrid, though x25519 comes with it.
    chsrv_group chsrv-openssl-pq-both 0x11ec New -groups '*X25519MLKEM768:*X25519'
    # x25519 first, so s_client shares x25519 alone and lists the hybrid
    # after it: the server asks for the hybrid with a HelloRetryRequest,
    # which s_client's -msg trace shows as a second ServerHello.
    chsrv_group chsrv-openssl-pq-retry 0x11ec New -groups X25519:X25519MLKEM768 -msg
    [ "$(grep -c '<<< TLS 1.3, Handshake \[length [0-9a-f]*\], ServerHello' \
        "$DIR/chsrv-openssl-pq-retry.log")" = 2 ] || {
        echo "FAIL chsrv-openssl-pq-retry: want a HelloRetryRequest before the ServerHello"
        cat "$DIR/chsrv-openssl-pq-retry.log"
        exit 1
    }
else
    CHSRV_PQ_TESTS=" (chapulin server pq tests skipped)"
    skip "chapulin server pq tests: $("$OPENSSL" version) does not list X25519MLKEM768 (needs 3.5)"
fi
if grep -qix mlkem1024 < <("$OPENSSL" list -tls-groups 2>/dev/null | tr ':' '\n'); then
    CHSRV_PQ_TESTS="$CHSRV_PQ_TESTS + chapulin server mlkem1024 x4"
    # ML-KEM-1024 alone: selected in one round trip, and a ticket from
    # that connection resumes over ML-KEM-1024 again.
    chsrv_group chsrv-openssl-mlkem1024 0x0202 New -groups MLKEM1024 \
        -sess_out "$DIR/sess_mlkem1024.pem"
    chsrv_group chsrv-openssl-mlkem1024-resume 0x0202 Reused -groups MLKEM1024 \
        -sess_in "$DIR/sess_mlkem1024.pem"
    # A share for ML-KEM-1024 and one for the hybrid: ML-KEM-1024.
    chsrv_group chsrv-openssl-mlkem1024-both 0x0202 New -groups '*X25519MLKEM768:*MLKEM1024'
    # The hybrid first, so s_client shares the hybrid alone and lists
    # ML-KEM-1024 after it: the server asks for ML-KEM-1024 with a
    # HelloRetryRequest, a second ServerHello in the -msg trace.
    chsrv_group chsrv-openssl-mlkem1024-retry 0x0202 New -groups X25519MLKEM768:MLKEM1024 -msg
    [ "$(grep -c '<<< TLS 1.3, Handshake \[length [0-9a-f]*\], ServerHello' \
        "$DIR/chsrv-openssl-mlkem1024-retry.log")" = 2 ] || {
        echo "FAIL chsrv-openssl-mlkem1024-retry: want a HelloRetryRequest before the ServerHello"
        cat "$DIR/chsrv-openssl-mlkem1024-retry.log"
        exit 1
    }
else
    CHSRV_PQ_TESTS="$CHSRV_PQ_TESTS (chapulin server mlkem1024 tests skipped)"
    skip "chapulin server mlkem1024 tests: $("$OPENSSL" version) does not list MLKEM1024 (needs 3.5)"
fi

# --- The same server under a set of groups, CHSRV_GROUPS (docs/decisions.md
# 260). The set leaves groups out and orders nothing: among the groups it
# names, the server selects its own first. Each row runs against a server
# of its own, and the last restores the first server for the rows below. ---
PORT15_EVERY=$PORT15
CHSRV_LOG_EVERY=$CHSRV_LOG
export CHSRV_GROUPS=0017,001d
start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
PORT15=$SRV_PORT
CHSRV_LOG=$SRV_LOG
# secp256r1 first in the set and in the client's list: x25519 all the same.
chsrv_group chsrv-openssl-set-order 0x001d New -groups P-256:X25519
if grep -qi x25519mlkem768 < <("$OPENSSL" list -tls-groups 2>/dev/null); then
    # The hybrid listed and shared, and left out of the set: x25519.
    chsrv_group chsrv-openssl-set-no-hybrid 0x001d New -groups '*X25519MLKEM768:*X25519'
fi
export CHSRV_GROUPS=0017
start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
PORT15=$SRV_PORT
CHSRV_LOG=$SRV_LOG
unset CHSRV_GROUPS
# x25519 shared and left out of the set, secp256r1 listed with no share: a
# HelloRetryRequest asks for secp256r1, a second ServerHello in the trace.
chsrv_group chsrv-openssl-set-retry 0x0017 New -groups X25519:P-256 -msg
[ "$(grep -c '<<< TLS 1.3, Handshake \[length [0-9a-f]*\], ServerHello' \
    "$DIR/chsrv-openssl-set-retry.log")" = 2 ] || {
    echo "FAIL chsrv-openssl-set-retry: want a HelloRetryRequest before the ServerHello"
    cat "$DIR/chsrv-openssl-set-retry.log"
    exit 1
}
# A client that lists x25519 alone shares no group with the set: the
# server fails the handshake with handshake_failure (alert 40).
if printf 'x\n' | "$OPENSSL" s_client -connect "127.0.0.1:$PORT15" -tls1_3 -groups X25519 \
    > "$DIR/chsrv-openssl-set-none.log" 2>&1; then
    echo "FAIL chsrv-openssl-set-none: want the handshake to fail"
    cat "$DIR/chsrv-openssl-set-none.log" "$CHSRV_LOG"
    exit 1
fi
if ! grep -q "alert number 40\|alert handshake failure" "$DIR/chsrv-openssl-set-none.log" ||
    ! grep -q "^handshake failed" "$CHSRV_LOG"; then
    echo "FAIL chsrv-openssl-set-none: want handshake_failure from the server"
    cat "$DIR/chsrv-openssl-set-none.log" "$CHSRV_LOG"
    exit 1
fi
echo "ok   chsrv-openssl-set-none"
PORT15=$PORT15_EVERY
CHSRV_LOG=$CHSRV_LOG_EVERY

# --- Pinned key, default build: a self-signed RSA-3072 server, the pin is
# the raw modulus and the signature is RSA-PSS. The cert's own signature
# is the stock PKCS#1 v1.5 self-signature: the client never parses it, so
# only CertificateVerify must be PSS ---
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$DIR/rsakey.pem" 2>/dev/null
"$OPENSSL" req -x509 -key "$DIR/rsakey.pem" -subj /CN=chapulin -days 1 \
    -out "$DIR/rsacert.pem" 2>/dev/null
MOD=$("$OPENSSL" rsa -in "$DIR/rsakey.pem" -noout -modulus 2>/dev/null \
    | sed 's/^Modulus=//' | tr 'A-F' 'a-f')
[ ${#MOD} -eq 768 ] || {
    echo "FAIL e2e rsa: could not extract the server modulus"
    exit 1
}

start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/rsacert.pem" -key "$DIR/rsakey.pem" -rev
SERVER4=$SRV_PID
PORT4=$SRV_PORT

MSG='clave grande'
expect pin-rsa "ednarg evalc" "$DIR/err5" \
    ./bin/tlsclient 127.0.0.1 "$PORT4" "pin:$MOD" - "$DIR/ticket4"
[ -s "$DIR/ticket4" ] || {
    echo "FAIL e2e rsa: no ticket after a pinned handshake"
    exit 1
}
# The classic build reports x25519 (0x001d) as the group that ran.
grep -q "^group 0x001d$" "$DIR/err5" || {
    echo "FAIL e2e rsa: client did not report the x25519 group"
    cat "$DIR/err5"
    exit 1
}
# require_pq in a classic build: ch_connect refuses the config with
# CH_EINVAL (-6) before it sends the ClientHello. The server only takes
# the TCP dial, which the client makes before ch_connect.
expect_fail pin-rsa-require-pq -6 "$DIR/err5b" \
    env REQUIRE_PQ=1 ./bin/tlsclient 127.0.0.1 "$PORT4" "pin:$MOD" -
MSG='otra ronda'
expect pin-rsa-resume "adnor arto" "$DIR/err5" ./bin/tlsclient 127.0.0.1 "$PORT4" "pin:$MOD" "@$DIR/ticket4"

# The raw-rsa client presents client-rsa, its RSA-PSS leaf, to an RSA
# server that requires a certificate under client-ca.
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/rsacert.pem" \
    -key "$DIR/rsakey.pem" -Verify 1 -verify_return_error -CAfile "$DIR/client-ca.pem" -rev
MSG='con certificado'
expect device-client-rsa "odacifitrec noc" "$DIR/err_device_rsa" \
    env DEVICE_CLIENT_CERT="$DIR/client-rsa.der" DEVICE_CLIENT_KEY="$DEVICE_RSA_KEY" \
    ./bin/tlsclient 127.0.0.1 "$SRV_PORT" "pin:$MOD" -
grep -q "CN *= *client-rsa" "$DIR/server$SRV_N.log" || {
    echo "FAIL e2e device-client-rsa: s_server did not read the client's leaf"
    cat "$DIR/server$SRV_N.log"
    exit 1
}
echo "ok   device-client-rsa"

# --- Rotation (docs/rotation.md): stage a second RSA key as slot B, then
# restart the server on it. Against the old server both pins match slot A;
# against the new one the same client must report slot B — a key switch
# with no client re-provisioning ---
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$DIR/rsakey2.pem" 2>/dev/null
"$OPENSSL" req -x509 -key "$DIR/rsakey2.pem" -subj /CN=chapulin -days 1 \
    -out "$DIR/rsacert2.pem" 2>/dev/null
MOD2=$("$OPENSSL" rsa -in "$DIR/rsakey2.pem" -noout -modulus 2>/dev/null \
    | sed 's/^Modulus=//' | tr 'A-F' 'a-f')
[ ${#MOD2} -eq 768 ] || {
    echo "FAIL e2e rotation: could not extract the next modulus"
    exit 1
}

MSG='todavia la vieja'
expect rotate-old "ajeiv al aivadot" "$DIR/err7" \
    ./bin/tlsclient 127.0.0.1 "$PORT4" "pin:$MOD,$MOD2" -
grep -q "^pin slot 1$" "$DIR/err7" || {
    echo "FAIL e2e rotation: old server did not report slot 1"
    cat "$DIR/err7"
    exit 1
}

# The pinned example against the same RSA server, reading its pin from
# a file the way a device reads provisioned flash.
hex_to_file "$MOD" "$DIR/pin_a.bin"
expect example-pinned "gnip" "$DIR/err_ex_pin" \
    ./bin/example_pinned 127.0.0.1 "$PORT4" "$DIR/pin_a.bin"

kill $SERVER4 2>/dev/null || true
wait $SERVER4 2>/dev/null || true
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/rsacert2.pem" -key "$DIR/rsakey2.pem" -rev
PORT6=$SRV_PORT

MSG='clave nueva'
expect rotate-new "aveun evalc" "$DIR/err7" \
    ./bin/tlsclient 127.0.0.1 "$PORT6" "pin:$MOD,$MOD2" -
grep -q "^pin slot 2$" "$DIR/err7" || {
    echo "FAIL e2e rotation: rotated server did not report slot 2"
    cat "$DIR/err7"
    exit 1
}

# --- CA mode, RSA build: a root -> intermediate -> leaf hierarchy per
# docs/ca.md, all RSA-PSS. The client pins the root modulus and verifies
# the presented chain. s_server must get the intermediate via -cert_chain:
# extra certificates appended to the -cert file are silently dropped.
cat > "$DIR/leaf.cnf" <<'EOF'
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
basicConstraints = CA:FALSE
EOF
cat > "$DIR/int.cnf" <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF
PSS=(-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32)

"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$DIR/caroot.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$DIR/caroot.key" -subj /CN=fleet-root -days 3650 \
    "${PSS[@]}" -out "$DIR/caroot.pem" 2>/dev/null
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$DIR/caint.key" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/caint.key" -subj /CN=fleet-intermediate 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/caroot.pem" -CAkey "$DIR/caroot.key" -days 365 \
    "${PSS[@]}" -extfile "$DIR/int.cnf" -out "$DIR/caint.pem" 2>/dev/null
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$DIR/caleaf.key" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/caleaf.key" -subj /CN=controller-01 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/caint.pem" -CAkey "$DIR/caint.key" -days 14 \
    "${PSS[@]}" -extfile "$DIR/leaf.cnf" -out "$DIR/caleaf.pem" 2>/dev/null
# Flat variant: the root signs the same leaf key directly.
"$OPENSSL" req -new -key "$DIR/caleaf.key" -subj /CN=controller-01 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/caroot.pem" -CAkey "$DIR/caroot.key" -days 14 \
    "${PSS[@]}" -extfile "$DIR/leaf.cnf" -out "$DIR/caflat.pem" 2>/dev/null
CAMOD=$(rsa_modulus "$DIR/caroot.key")
[ ${#CAMOD} -eq 768 ] || {
    echo "FAIL e2e ca-rsa: could not extract the root modulus"
    exit 1
}

# Provisioning: the decoder must extract the same key from the armour
# openssl just wrote that openssl reports for the key itself. This is
# the only place real openssl-produced PEM reaches ch_pubkey_from_pem;
# every other test armours a vector itself.
PEMMOD=$(./bin/pemkey "$DIR/caroot.pem") || PEMMOD="REJECTED"
if [ "$PEMMOD" = "$CAMOD" ]; then
    echo "ok   ca-rsa-provision"
else
    echo "FAIL ca-rsa-provision: pemkey gave $PEMMOD, openssl gave $CAMOD"
    exit 1
fi
# The leaf is the file an operator pushes by mistake: CA:FALSE, so the
# walk must refuse it rather than pin a controller key as an anchor.
if ./bin/pemkey "$DIR/caleaf.pem" >/dev/null 2>&1; then
    echo "FAIL ca-rsa-provision-leaf: a leaf was accepted as a trust anchor"
    exit 1
fi
echo "ok   ca-rsa-provision-leaf"
# The intermediate is a legitimate anchor (docs/ca.md: pin the
# intermediate when a managed CA signs beyond the fleet).
if ./bin/pemkey "$DIR/caint.pem" >/dev/null 2>&1; then
    echo "ok   ca-rsa-provision-intermediate"
else
    echo "FAIL ca-rsa-provision-intermediate: a real intermediate was refused"
    exit 1
fi

start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/caleaf.pem" -key "$DIR/caleaf.key" -cert_chain "$DIR/caint.pem" -rev
PORT7=$SRV_PORT
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/caflat.pem" -key "$DIR/caleaf.key" -rev
PORT8=$SRV_PORT

MSG='cadena firmada'
expect ca-rsa "adamrif anedac" "$DIR/err8" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT7" "ca:$CAMOD" -
MSG='hoja directa'
expect ca-rsa-flat "atcerid ajoh" "$DIR/err8" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT8" "ca:$CAMOD" -

# The CA example against the same chain server, reading the root's
# modulus from a file. Its epoch callbacks stay off here: the epoch tests
# below cover that path, and this test is about the chain check.
hex_to_file "$CAMOD" "$DIR/ca_key.bin"
expect example-ca "odatse" "$DIR/err_ex_ca" \
    ./bin/example_ca 127.0.0.1 "$PORT7" "$DIR/ca_key.bin"
grep -q "CA pin slot 1" "$DIR/err_ex_ca" || {
    echo "FAIL example-ca: did not report the slot that verified"
    cat "$DIR/err_ex_ca"
    exit 1
}

# --- CA slot rotation: slot A holds a stranger's key, slot B the real
# root; the handshake must land on slot 2, mirroring pinned-key rotation.
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$DIR/wrongroot.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$DIR/wrongroot.key" -subj /CN=other-root -days 3650 \
    "${PSS[@]}" -out "$DIR/wrongroot.pem" 2>/dev/null
WRONGMOD=$(rsa_modulus "$DIR/wrongroot.key")

MSG='segunda ranura'
expect ca-rotation "arunar adnuges" "$DIR/err9" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT7" "ca:$WRONGMOD,$CAMOD" -
grep -q "^pin slot 2$" "$DIR/err9" || {
    echo "FAIL e2e ca-rotation: client did not report CA slot 2"
    cat "$DIR/err9"
    exit 1
}

# --- CA mode, ECDSA build: the same hierarchy in P-256; OpenSSL signs
# ecdsa-with-SHA256 by default, so the PSS sigopts drop out.
"$OPENSSL" ecparam -name prime256v1 -genkey -noout -out "$DIR/ecroot.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$DIR/ecroot.key" -subj /CN=fleet-root -days 3650 \
    -out "$DIR/ecroot.pem" 2>/dev/null
"$OPENSSL" ecparam -name prime256v1 -genkey -noout -out "$DIR/ecint.key" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/ecint.key" -subj /CN=fleet-intermediate 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/ecroot.pem" -CAkey "$DIR/ecroot.key" -days 365 \
    -extfile "$DIR/int.cnf" -out "$DIR/ecint.pem" 2>/dev/null
"$OPENSSL" ecparam -name prime256v1 -genkey -noout -out "$DIR/ecleaf.key" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/ecleaf.key" -subj /CN=controller-01 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/ecint.pem" -CAkey "$DIR/ecint.key" -days 14 \
    -extfile "$DIR/leaf.cnf" -out "$DIR/ecleaf.pem" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/ecleaf.key" -subj /CN=controller-01 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/ecroot.pem" -CAkey "$DIR/ecroot.key" -days 14 \
    -extfile "$DIR/leaf.cnf" -out "$DIR/ecflat.pem" 2>/dev/null
ECROOTPUB=$(p256_pub "$DIR/ecroot.key")
[ ${#ECROOTPUB} -eq 128 ] || {
    echo "FAIL e2e ca-ecdsa: could not extract the root public key"
    exit 1
}

PEMPUB=$(./bin/pemkey_ecdsa "$DIR/ecroot.pem") || PEMPUB="REJECTED"
if [ "$PEMPUB" = "$ECROOTPUB" ]; then
    echo "ok   ca-ecdsa-provision"
else
    echo "FAIL ca-ecdsa-provision: pemkey gave $PEMPUB, openssl gave $ECROOTPUB"
    exit 1
fi

start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/ecleaf.pem" -key "$DIR/ecleaf.key" -cert_chain "$DIR/ecint.pem" -rev
PORT9=$SRV_PORT
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/ecflat.pem" -key "$DIR/ecleaf.key" -rev
PORT10=$SRV_PORT

MSG='curva chica'
expect ca-ecdsa "acihc avruc" "$DIR/err10" \
    ./bin/tlsclient_ca_ecdsa 127.0.0.1 "$PORT9" "ca:$ECROOTPUB" -
MSG='sin intermedia'
expect ca-ecdsa-flat "aidemretni nis" "$DIR/err10" \
    ./bin/tlsclient_ca_ecdsa 127.0.0.1 "$PORT10" "ca:$ECROOTPUB" -

# --- CA negatives, each a distinct rejection class. First: a leaf from
# a CA the client does not pin fails authentication (CH_EAUTH is -3).
"$OPENSSL" req -new -key "$DIR/caleaf.key" -subj /CN=controller-01 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/wrongroot.pem" -CAkey "$DIR/wrongroot.key" -days 14 \
    "${PSS[@]}" -extfile "$DIR/leaf.cnf" -out "$DIR/wrongleaf.pem" 2>/dev/null
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wrongleaf.pem" -key "$DIR/caleaf.key" -rev
PORT11=$SRV_PORT
MSG='no debe pasar'
expect_fail ca-wrong-ca -3 "$DIR/err11" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT11" "ca:$CAMOD" -

# Second: three certificate entries. The profile admits one or two —
# the root never travels — so leaf + intermediate + root must fail the
# handshake even though every signature would check out (CH_EPROTO, -2).
cat "$DIR/caint.pem" "$DIR/caroot.pem" > "$DIR/chain3.pem"
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/caleaf.pem" -key "$DIR/caleaf.key" -cert_chain "$DIR/chain3.pem" -rev
PORT12=$SRV_PORT
expect_fail ca-three-entries -2 "$DIR/err12" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT12" "ca:$CAMOD" -

# Third: a non-canonical re-encoding. Rewrite the flat leaf's TBS length
# as three-byte long form with a leading zero — same value, one more
# byte — and grow the outer length to match. OpenSSL serves the TBS
# bytes it parsed, so the mangled length reaches the wire; a mangled
# OUTER length would be re-encoded minimal and never leave the server.
# The strict decoder must refuse the non-minimal length (CH_EPROTO, -2).
"$OPENSSL" x509 -in "$DIR/caflat.pem" -outform DER -out "$DIR/caflat.der"
python3 - "$DIR/caflat.der" "$DIR/mangled.pem" <<'EOF'
import base64, sys
der = open(sys.argv[1], 'rb').read()
assert der[0] == 0x30 and der[1] == 0x82 and der[4] == 0x30 and der[5] == 0x82
outer = int.from_bytes(der[2:4], 'big') + 1
out = der[:2] + outer.to_bytes(2, 'big') + bytes([0x30, 0x83, 0x00, der[6], der[7]]) + der[8:]
pem = base64.encodebytes(out).decode()
open(sys.argv[2], 'w').write('-----BEGIN CERTIFICATE-----\n' + pem + '-----END CERTIFICATE-----\n')
EOF
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/mangled.pem" -key "$DIR/caleaf.key" -rev
PORT13=$SRV_PORT
expect_fail ca-noncanonical -2 "$DIR/err13" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT13" "ca:$CAMOD" -

# --- The monotonic revocation epoch: a leaf whose notBefore is an epoch
# date rather than an issuance time, a bump that revokes it, and the
# replays the bump must kill (docs/ca.md). Epoch 2 is 000103000000Z and
# epoch 3 is 000104000000Z; notAfter stays 491231235959Z so wall-clock
# tooling keeps working.
# Epoch dates need an absolute notBefore, which `x509 -req` gained in
# OpenSSL 3.4. `ca -startdate` would reach further back but needs
# -sigopt for PSS, and issuing v1.5 instead would be a silently wrong
# certificate rather than a failure. So the tests skip on an older
# OpenSSL rather than test a recipe docs/ca.md does not give. CI pins
# the development version, so they always run there.
# grep reads all of the help text. With -q it exits at the match while
# openssl still writes the options after it, and the test then reads true
# only because openssl ignores SIGPIPE and exits 0. A test that read false
# would skip the epoch tests, and the suite would still pass.
if "$OPENSSL" x509 -help 2>&1 | grep -- '-not_before' >/dev/null; then
    RUN_EPOCH_TESTS=yes
else
    RUN_EPOCH_TESTS=no
    skip "ca epoch tests: $("$OPENSSL" version) predates x509 -not_before (needs 3.4)"
fi

epoch_leaf() {
    local date=$1 out=$2
    "$OPENSSL" req -new -key "$DIR/caleaf.key" -subj /CN=controller-01 \
        -out "$DIR/epoch.csr" 2>/dev/null
    "$OPENSSL" x509 -req -in "$DIR/epoch.csr" -CA "$DIR/caint.pem" \
        -CAkey "$DIR/caint.key" -not_before "$date" -not_after 491231235959Z \
        "${PSS[@]}" -extfile "$DIR/leaf.cnf" -out "$out" 2>/dev/null
    [ -s "$out" ] || { echo "FAIL e2e ca-epoch: could not issue at $date"; exit 1; }
}

EPOCH_TESTS=""
if [ "$RUN_EPOCH_TESTS" = yes ]; then
    EPOCH_TESTS=" + ca epoch x6"
epoch_leaf 000103000000Z "$DIR/epoch2.pem"
epoch_leaf 000104000000Z "$DIR/epoch3.pem"

start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/epoch2.pem" -key "$DIR/caleaf.key" -cert_chain "$DIR/caint.pem" -rev
SERVER14=$SRV_PID
PORT14=$SRV_PORT
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/epoch3.pem" -key "$DIR/caleaf.key" -cert_chain "$DIR/caint.pem" -rev
SERVER15=$SRV_PID
PORT15=$SRV_PORT

# A device provisioned at the current epoch connects and stays put.
echo 2 > "$DIR/epoch.state"
MSG='epoca dos'
expect ca-epoch-equal "sod acope" "$DIR/err14" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT14" "ca:$CAMOD" - - "$DIR/epoch.state"
grep -q "^epoch 2 store_failed 0$" "$DIR/err14" || {
    echo "FAIL e2e ca-epoch-equal: the epoch moved when it should not have"
    exit 1
}

# A device that lags moves forward, and the new epoch is written.
echo 1 > "$DIR/epoch.state"
expect ca-epoch-advance "sod acope" "$DIR/err14" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT14" "ca:$CAMOD" - "$DIR/epoch.ticket" "$DIR/epoch.state"
grep -q "^epoch 2 store_failed 0$" "$DIR/err14" || {
    echo "FAIL e2e ca-epoch-advance: the epoch did not move up"
    exit 1
}
[ "$(cat "$DIR/epoch.state")" = 2 ] || {
    echo "FAIL e2e ca-epoch-advance: the epoch was not written"
    exit 1
}

# The bump: the reissued server moves the same device to epoch 3.
MSG='epoca tres'
expect ca-epoch-bump "sert acope" "$DIR/err15" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT15" "ca:$CAMOD" - - "$DIR/epoch.state"
[ "$(cat "$DIR/epoch.state")" = 3 ] || {
    echo "FAIL e2e ca-epoch-bump: the bump did not persist"
    exit 1
}

# Replaying the pre-bump leaf against the advanced device: revoked
# (CH_EAUTH is -3), even though the certificate is genuine and its
# chain still verifies to the pinned CA.
MSG='epoca dos'
expect_fail ca-epoch-revoked -3 "$DIR/err14" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT14" "ca:$CAMOD" - - "$DIR/epoch.state"
[ "$(cat "$DIR/epoch.state")" = 3 ] || {
    echo "FAIL e2e ca-epoch-revoked: a rejected leaf moved the epoch"
    exit 1
}

# The ticket saved at epoch 2 dies with the bump: resumption is the one
# path that presents no certificate, so the ticket's own epoch carries
# the check. ch_connect refuses it before a byte is sent, so the code is
# CH_EINVAL, -6, which every refused configuration shares. The epoch
# status, CH_EPOCH_REVOKED (3), is what names the retired ticket.
expect_fail ca-epoch-ticket -6 "$DIR/err14" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT15" "ca:$CAMOD" "@$DIR/epoch.ticket" - "$DIR/epoch.state"
grep -q "^epoch status 3$" "$DIR/err14" || {
    echo "FAIL e2e ca-epoch-ticket: the refusal was not the retired ticket"
    cat "$DIR/err14"
    exit 1
}

# An ordinary wall-clock leaf sits thousands of steps past the stored epoch, so
# the jump bound rejects it: a mis-configured issuance tool fails loudly
# instead of poisoning the fleet.
expect_fail ca-epoch-unbounded -3 "$DIR/err7" \
    ./bin/tlsclient_ca 127.0.0.1 "$PORT7" "ca:$CAMOD" - - "$DIR/epoch.state"

kill $SERVER14 $SERVER15 2>/dev/null
fi

# --- Web PKI mode (docs/webpki.md): a root -> intermediate -> leaf
# hierarchy the way a public CA issues one, all sha256WithRSAEncryption,
# with the leaf naming its host in subjectAltName. The client carries the
# root as its one anchor, the hostname the leaf names, and a clock inside
# every validity. The negatives after it move one of those three.
WEBPKI_HOSTNAME=webpki.example.test
cat > "$DIR/wpleaf.cnf" <<EOF
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
basicConstraints = CA:FALSE
subjectAltName = DNS:$WEBPKI_HOSTNAME
EOF
cat > "$DIR/wpint.cnf" <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF

# Splits a self-signed root into the two DER fields a TRUST=webpki anchor
# carries, its subject Name TLV and its SubjectPublicKeyInfo, through
# the script an integrator runs for the same job, so this suite tests
# the recipe examples/webpki_client.c documents and not a copy of it.
webpki_anchor() {
    OPENSSL="$OPENSSL" ./examples/webpki-anchor.sh "$1" "$2" 2>/dev/null
}

"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$DIR/wproot.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$DIR/wproot.key" -subj /CN=webpki-root -days 3650 \
    -sha256 -out "$DIR/wproot.pem" 2>/dev/null
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$DIR/wpint.key" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/wpint.key" -subj /CN=webpki-intermediate 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/wproot.pem" -CAkey "$DIR/wproot.key" -days 365 \
    -sha256 -extfile "$DIR/wpint.cnf" -out "$DIR/wpint.pem" 2>/dev/null
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$DIR/wpleaf.key" 2>/dev/null
"$OPENSSL" req -new -key "$DIR/wpleaf.key" -subj "/CN=$WEBPKI_HOSTNAME" 2>/dev/null |
"$OPENSSL" x509 -req -CA "$DIR/wpint.pem" -CAkey "$DIR/wpint.key" -days 14 \
    -sha256 -extfile "$DIR/wpleaf.cnf" -out "$DIR/wpleaf.pem" 2>/dev/null
# A second root, so the unknown-anchor test configures a real anchor that
# signed nothing in this chain.
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$DIR/wpother.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$DIR/wpother.key" -subj /CN=other-webpki-root -days 3650 \
    -sha256 -out "$DIR/wpother.pem" 2>/dev/null
webpki_anchor "$DIR/wproot.pem" "$DIR/wproot"
webpki_anchor "$DIR/wpother.pem" "$DIR/wpother"

start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
PORT_WEBPKI=$SRV_PORT
WEBPKI_ANCHOR="webpki:$DIR/wproot.name,$DIR/wproot.spki"
WEBPKI_OTHER="webpki:$DIR/wpother.name,$DIR/wpother.spki"
NOW=$(date +%s)

MSG='cadena publica'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
    expect webpki "acilbup anedac" "$DIR/err_wp" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" - "$DIR/wpticket"
[ -s "$DIR/wpticket" ] || {
    echo "FAIL e2e webpki: no ticket after a chain handshake"
    exit 1
}

# The ticket that session saved resumes the same hostname under the same
# anchor (webpki_ticket.h). The client reports that the server selected
# the ticket, so no certificate was sent.
MSG='otra vez publica'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
    expect webpki-resume "acilbup zev arto" "$DIR/err_wp_resume" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" "@$DIR/wpticket"
if ! grep -q "^resuming" "$DIR/err_wp_resume" ||
    ! grep -q "^psk selected 1$" "$DIR/err_wp_resume"; then
    echo "FAIL e2e webpki-resume: did not resume with the ticket"
    cat "$DIR/err_wp_resume"
    exit 1
fi

# The same ticket against a second s_server over the same chain, which
# stands for the first one restarted: each OpenSSL process draws its own
# ticket key, so this one cannot open the ticket and declines it. The
# resuming hello offers the certificate path beside the ticket, so the
# same connection completes as a full handshake that walks the chain and
# checks the hostname (docs/decisions.md 55).
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
PORT_WEBPKI_RESTARTED=$SRV_PORT
MSG='ticket rechazado'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
    expect webpki-resume-declined "odazahcer tekcit" "$DIR/err_wp_declined" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI_RESTARTED" "$WEBPKI_ANCHOR" "@$DIR/wpticket"
if ! grep -q "^resuming" "$DIR/err_wp_declined" ||
    ! grep -q "^psk selected 0$" "$DIR/err_wp_declined" ||
    ! grep -q "^cert type 0$" "$DIR/err_wp_declined"; then
    echo "FAIL e2e webpki-resume-declined: expected a full handshake after the server declined the ticket"
    cat "$DIR/err_wp_declined"
    exit 1
fi

# The same ticket under another hostname: its binding names the first,
# so ch_connect refuses the config before a byte leaves (CH_EINVAL).
MSG='otro nombre'
WEBPKI_HOST=other.example.test WEBPKI_NOW=$NOW \
    expect_fail webpki-resume-hostname -6 "$DIR/err_wp_resume_host" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" "@$DIR/wpticket"

# --- RFC 7250 raw public keys and SPKI pins (docs/webpki.md, "Raw public
# keys and SPKI pins"). A pin is the SHA-256 of a DER SubjectPublicKeyInfo.
spki_pin() {
    "$OPENSSL" pkey -in "$1" -pubout -outform DER | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1
}
LEAF_PIN=$(spki_pin "$DIR/wpleaf.key")
INT_PIN=$(spki_pin "$DIR/wpint.key")
OTHER_PIN=$(spki_pin "$DIR/wpother.key")
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -enable_server_rpk -rev
PORT_RPK=$SRV_PORT

# Pins alone, with no anchor, hostname or clock: the server sends its key
# raw, and the pin names it.
MSG='llave cruda'
WEBPKI_PINS=$LEAF_PIN \
    expect webpki-rpk "adurc evall" "$DIR/err_rpk" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_RPK" webpki:- -
grep -q "^cert type 2$" "$DIR/err_rpk" || {
    echo "FAIL e2e webpki-rpk: the server did not send a raw public key"
    cat "$DIR/err_rpk"
    exit 1
}

# Rotation: the pin that names the key sits second of two.
MSG='segundo pin'
WEBPKI_PINS=$OTHER_PIN,$LEAF_PIN \
    expect webpki-rpk-rotation "nip odnuges" "$DIR/err_rpk_rot" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_RPK" webpki:- -

# A key no pin names.
MSG='pin ajeno'
WEBPKI_PINS=$OTHER_PIN \
    expect_fail webpki-rpk-unpinned -3 "$DIR/err_rpk_unpinned" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_RPK" webpki:- -

# A server with no raw key answers the offer with its certificate chain.
# Pins alone accept it when a pin names the leaf's key, with no anchor,
# hostname or clock, and check CertificateVerify under that key
# (docs/decisions.md 65).
MSG='hoja fijada'
WEBPKI_PINS=$LEAF_PIN \
    expect webpki-pins-leaf "adajif ajoh" "$DIR/err_pins_leaf" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" webpki:- -
grep -q "^cert type 0$" "$DIR/err_pins_leaf" || {
    echo "FAIL e2e webpki-pins-leaf: expected an X.509 chain"
    cat "$DIR/err_pins_leaf"
    exit 1
}

# The same chain under a pin on the intermediate's key alone: pins alone
# count the leaf's key and no other, because a pin on a CA key with no
# name to check would take any certificate that CA issued.
MSG='cadena no pedida'
WEBPKI_PINS=$INT_PIN \
    expect_fail webpki-pins-intermediate -3 "$DIR/err_pins_int" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" webpki:- -

# Anchors and pins against a server with no raw key: the chain, the name
# and a pin must all pass, and a pin may name the intermediate.
MSG='cadena y pin'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW WEBPKI_PINS=$INT_PIN \
    expect webpki-pins-chain "nip y anedac" "$DIR/err_pins_chain" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" -
grep -q "^cert type 0$" "$DIR/err_pins_chain" || {
    echo "FAIL e2e webpki-pins-chain: expected an X.509 chain"
    cat "$DIR/err_pins_chain"
    exit 1
}
MSG='cadena sin pin'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW WEBPKI_PINS=$OTHER_PIN \
    expect_fail webpki-pins-chain-unpinned -3 "$DIR/err_pins_chain_unpinned" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" -

# Anchors and pins against the raw key server: the client offers no raw
# key beside its anchors, so the server sends its chain, and the chain,
# the name and the pin all pass (docs/decisions.md 305).
MSG='ambos'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW WEBPKI_PINS=$LEAF_PIN \
    expect webpki-pins-rpk "sobma" "$DIR/err_pins_rpk" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_RPK" "$WEBPKI_ANCHOR" -
grep -q "^cert type 0$" "$DIR/err_pins_rpk" || {
    echo "FAIL e2e webpki-pins-rpk: expected an X.509 chain"
    cat "$DIR/err_pins_rpk"
    exit 1
}

# The hostname the caller asked for is not one the leaf names, so the
# name check refuses the chain the signatures would otherwise carry.
MSG='nombre ajeno'
WEBPKI_HOST=other.example.test WEBPKI_NOW=$NOW \
    expect_fail webpki-hostname -3 "$DIR/err_wp_host" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" -

# A clock 30 days on: past the leaf's 14-day notAfter and inside every
# other validity, so the leaf's own dates are what refuse it.
MSG='reloj adelantado'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$((NOW + 30 * 86400)) \
    expect_fail webpki-expired -3 "$DIR/err_wp_expired" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" -

# A clock a day back: before the leaf's notBefore, the other end of the
# same rule.
MSG='reloj atrasado'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$((NOW - 86400)) \
    expect_fail webpki-not-yet-valid -3 "$DIR/err_wp_early" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" -

# A real anchor that signed nothing in this chain: the walk runs out of
# entries with no anchor naming an issuer.
MSG='ancla ajena'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
    expect_fail webpki-unknown-anchor -3 "$DIR/err_wp_anchor" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_OTHER" -

# The webpki example against the same chain server, reading the root's
# two anchor files the way an integrator's program does and taking its
# clock from the host. It sends its own line, "listo", whatever MSG is.
MSG='listo'
expect example-webpki "otsil" "$DIR/err_ex_wp" \
    ./bin/example_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_HOSTNAME" \
    "$DIR/wproot.name" "$DIR/wproot.spki"
grep -q "verified up to one of 1 anchors" "$DIR/err_ex_wp" || {
    echo "FAIL example-webpki: did not report the verified chain"
    cat "$DIR/err_ex_wp"
    exit 1
}

# ALPN (RFC 7301): one handshake offers h2 and http/1.1, and the client
# reads back which the server chose. s_server selects by its own -alpn
# order, so each answer needs its own server. This one was started
# without -alpn, so it sends no ALPN extension at all — §3.2 lets a
# server that does not support ALPN leave it out, and the client
# reports no selection instead of failing the handshake.
MSG='sin alpn'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW WEBPKI_ALPN='h2,http/1.1' \
    expect webpki-alpn-absent "npla nis" "$DIR/err_wp_alpn_absent" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI" "$WEBPKI_ANCHOR" -
grep -q "^alpn none$" "$DIR/err_wp_alpn_absent" || {
    echo "FAIL e2e webpki-alpn-absent: expected no selection"
    cat "$DIR/err_wp_alpn_absent"
    exit 1
}

kill $SRV_PID 2>/dev/null

# --- A client that presents a chain (docs/decisions.md 257): s_server
# requires a certificate under client-ca, minted above. The client presents
# the P-256 and then the RSA client certificate, from the PEM files through
# ch_chain_from_pem and the key calls, and signs with ECDSA and with
# RSA-PSS. With -verify_return_error, a certificate under another root
# ends at s_server's unknown_ca (48), which the client reads. ---
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -Verify 1 -verify_return_error -CAfile "$DIR/client-ca.pem" -rev
MSG='cliente p256'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$(date +%s) WEBPKI_CLIENT_CHAIN="$DIR/client-p256.pem" \
    WEBPKI_CLIENT_KEY="$DIR/client-p256.key" expect webpki-client-p256 "652p etneilc" \
    "$DIR/err_wp_client_p256" ./bin/tlsclient_webpki 127.0.0.1 "$SRV_PORT" "$WEBPKI_ANCHOR" -
MSG='cliente rsa'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$(date +%s) WEBPKI_CLIENT_CHAIN="$DIR/client-rsa.pem" \
    WEBPKI_CLIENT_KEY="$DIR/client-rsa.key" expect webpki-client-rsa "asr etneilc" \
    "$DIR/err_wp_client_rsa" ./bin/tlsclient_webpki 127.0.0.1 "$SRV_PORT" "$WEBPKI_ANCHOR" -
if printf '%s\n' "$MSG" | WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$(date +%s) \
    WEBPKI_CLIENT_CHAIN="$DIR/client-other.pem" WEBPKI_CLIENT_KEY="$DIR/client-other.key" \
    ./bin/tlsclient_webpki 127.0.0.1 "$SRV_PORT" "$WEBPKI_ANCHOR" - \
    > /dev/null 2> "$DIR/err_wp_client_other"; then
    echo "FAIL e2e webpki-client-other: a server took a certificate under a root it lacks"
    exit 1
fi
grep -q "^alert received 48$" "$DIR/err_wp_client_other" || {
    echo "FAIL e2e webpki-client-other: the client did not read unknown_ca"
    cat "$DIR/err_wp_client_other"
    exit 1
}
kill $SRV_PID 2>/dev/null

# The server supports h2 alone, so it selects the first name the client
# offered.
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -alpn h2 -rev
MSG='alpn h2'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$(date +%s) WEBPKI_ALPN='h2,http/1.1' \
    expect webpki-alpn-h2 "2h npla" "$DIR/err_wp_alpn_h2" \
    ./bin/tlsclient_webpki 127.0.0.1 "$SRV_PORT" "$WEBPKI_ANCHOR" -
grep -q "^alpn h2$" "$DIR/err_wp_alpn_h2" || {
    echo "FAIL e2e webpki-alpn-h2: expected h2"
    cat "$DIR/err_wp_alpn_h2"
    exit 1
}
kill $SRV_PID 2>/dev/null

# The same offer against a server that supports http/1.1 alone: the
# second name wins, so the reported index is the server's choice and not
# the client's first preference.
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -alpn http/1.1 -rev
MSG='alpn viejo'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$(date +%s) WEBPKI_ALPN='h2,http/1.1' \
    expect webpki-alpn-http11 "ojeiv npla" "$DIR/err_wp_alpn_http11" \
    ./bin/tlsclient_webpki 127.0.0.1 "$SRV_PORT" "$WEBPKI_ANCHOR" -
grep -q "^alpn http/1.1$" "$DIR/err_wp_alpn_http11" || {
    echo "FAIL e2e webpki-alpn-http11: expected http/1.1"
    cat "$DIR/err_wp_alpn_http11"
    exit 1
}
kill $SRV_PID 2>/dev/null

# The same hierarchy with an ECDSA leaf, one server per curve. RFC 9846
# section 4.5.2 binds the CertificateVerify scheme to the leaf key, so
# only a P-256 leaf makes the client run ecdsa_secp256r1_sha256, and only
# a P-384 leaf makes it hash the signed content with SHA-384. The RSA
# leaf above runs neither arm. test/webpki_auth_vectors.h signs both
# offline; these two tests are the same arms against a real server.
webpki_ec_leaf() {
    "$OPENSSL" genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$1" \
        -out "$2.key" 2>/dev/null
    "$OPENSSL" req -new -key "$2.key" -subj "/CN=$WEBPKI_HOSTNAME" 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/wpint.pem" -CAkey "$DIR/wpint.key" -days 14 \
        -sha256 -extfile "$DIR/wpleaf.cnf" -out "$2.pem" 2>/dev/null
    start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$2.pem" -key "$2.key" -cert_chain "$DIR/wpint.pem" -rev
}

# Each test reads the clock after minting its leaf: openssl writes
# notBefore as the minting instant, and NOW above was read before it.
webpki_ec_leaf P-256 "$DIR/wpleaf256"
MSG='clave p256'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$(date +%s) \
    expect webpki-p256 "652p evalc" "$DIR/err_wp_p256" \
    ./bin/tlsclient_webpki 127.0.0.1 "$SRV_PORT" "$WEBPKI_ANCHOR" -
kill $SRV_PID 2>/dev/null

webpki_ec_leaf P-384 "$DIR/wpleaf384"
MSG='clave p384'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$(date +%s) \
    expect webpki-p384 "483p evalc" "$DIR/err_wp_p384" \
    ./bin/tlsclient_webpki 127.0.0.1 "$SRV_PORT" "$WEBPKI_ANCHOR" -
kill $SRV_PID 2>/dev/null

# --- Go's crypto/tls, the stack Prometheus terminates with: once with the
# P-256 cert against the ECDSA build, once with the RSA cert against the
# default build ---
if command -v go >/dev/null 2>&1; then
    # Build first so the server starts instantly, and run the binary
    # directly: go run's child would outlive a kill of the subshell and
    # hold pipes open past the script's exit.
    (cd test/goecho && go build -o "$DIR/goecho" .)
    start_goecho -cert "$DIR/cert.pem" -key "$DIR/key.pem"
    PORT3=$SRV_PORT
    start_goecho -cert "$DIR/rsacert.pem" -key "$DIR/rsakey.pem"
    PORT5=$SRV_PORT

    MSG='hola go'
    expect go-ecdsa "og aloh" "$DIR/err4" \
        ./bin/tlsclient_ecdsa 127.0.0.1 "$PORT3" "pin:$PUB" - "$DIR/ticket3"
    # Go issues tickets only when the hello offers psk_dhe_ke; resuming here
    # proves both the offer and the resumption path against Go.
    [ -s "$DIR/ticket3" ] || {
        echo "FAIL e2e go: no ticket from the Go server"
        exit 1
    }
    MSG='una mas'
    expect go-ecdsa-resume "sam anu" "$DIR/err4" ./bin/tlsclient_ecdsa 127.0.0.1 "$PORT3" "pin:$PUB" "@$DIR/ticket3"

    MSG='go grande'
    expect go-rsa "ednarg og" "$DIR/err6" \
        ./bin/tlsclient 127.0.0.1 "$PORT5" "pin:$MOD" - "$DIR/ticket5"
    [ -s "$DIR/ticket5" ] || {
        echo "FAIL e2e go-rsa: no ticket from the Go server"
        exit 1
    }
    MSG='ultima'
    expect go-rsa-resume "amitlu" "$DIR/err6" ./bin/tlsclient 127.0.0.1 "$PORT5" "pin:$MOD" "@$DIR/ticket5"

    # --- One direction closed at a time (RFC 9846 §6.1). The server
    # answers the first line, then sends close_notify with Go's CloseWrite
    # and keeps reading. The client reads the reply, then 0 at that
    # close_notify, still sends its last line after it, and its ch_close
    # sends its own close_notify. The server must log both lines it read
    # after its close_notify, then the client's close_notify. A client
    # whose ch_read answers the server's close_notify with its own and
    # wipes the write key, as TLS 1.2 required, fails here: the third line
    # never leaves.
    start_goecho -closewrite -cert "$DIR/rsacert.pem" -key "$DIR/rsakey.pem"
    MSG=$'uno\ndos\ntres'
    expect go-half-close "onu" "$DIR/err_half" ./bin/tlsclient 127.0.0.1 "$SRV_PORT" "pin:$MOD" -
    grep -q "^read: 0, the server closed its direction$" "$DIR/err_half" || {
        echo "FAIL go-half-close: the client did not read the server's close_notify as 0"
        cat "$DIR/err_half"
        exit 1
    }
    # The server logs from its own goroutine, so give it a moment.
    for _ in $(seq 1 40); do
        grep -q "peer close_notify$" "$SRV_LOG" && break
        sleep 0.25
    done
    [ "$(grep -oE '(read after close_notify: .*|peer close_notify)$' "$SRV_LOG" | tr '\n' '|')" = \
      "read after close_notify: dos|read after close_notify: tres|peer close_notify|" ] || {
        echo "FAIL go-half-close: the server did not read both lines and then the client's close_notify"
        cat "$SRV_LOG" "$DIR/err_half"
        exit 1
    }

    # --- Hybrid key exchange: the same RSA cert on a Go server that
    # accepts only X25519MLKEM768, against the KEX=pq client build,
    # ticket resumption included. The classic client offers only
    # x25519, so the pq-only server refuses the handshake and the
    # client fails closed (CH_EPROTO, -2). The pq client runs under
    # require_pq, which its build satisfies, and must report the
    # hybrid group (0x11ec).
    start_goecho -groups x25519mlkem768 -cert "$DIR/rsacert.pem" -key "$DIR/rsakey.pem"
    PORT17=$SRV_PORT

    MSG='hibrido'
    expect go-pq "odirbih" "$DIR/err_pq" \
        env REQUIRE_PQ=1 ./bin/tlsclient_pq 127.0.0.1 "$PORT17" "pin:$MOD" - "$DIR/ticket_pq"
    [ -s "$DIR/ticket_pq" ] || {
        echo "FAIL e2e go-pq: no ticket from the Go server"
        exit 1
    }
    grep -q "^group 0x11ec$" "$DIR/err_pq" || {
        echo "FAIL e2e go-pq: client did not report the X25519MLKEM768 group"
        cat "$DIR/err_pq"
        exit 1
    }
    MSG='otra vuelta'
    expect go-pq-resume "atleuv arto" "$DIR/err_pq" \
        ./bin/tlsclient_pq 127.0.0.1 "$PORT17" "pin:$MOD" "@$DIR/ticket_pq"
    MSG='no debe pasar'
    expect_fail go-pq-refuses-classic -2 "$DIR/err_pq" \
        ./bin/tlsclient 127.0.0.1 "$PORT17" "pin:$MOD" -
    GO_TESTS=" + go x2 + go-resume x2 + go-half-close + go-pq x2 + go-pq-refuses-classic"
else
    GO_TESTS=" (go tests skipped)"
    skip "go tests: go is not on PATH"
fi

# --- The same hybrid exchange against OpenSSL's s_server. `openssl
# list -tls-groups` arrived in 3.5 alongside the group itself, so
# grepping its output for X25519MLKEM768 is the support probe; an older
# OpenSSL skips the test, and CI's pinned version runs it.
if grep -qi x25519mlkem768 < <("$OPENSSL" list -tls-groups 2>/dev/null); then
    OPENSSL_PQ_TESTS=" + openssl-pq"
    start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups X25519MLKEM768 -cert "$DIR/rsacert.pem" -key "$DIR/rsakey.pem" -rev
    PORT18=$SRV_PORT
    MSG='hibrido openssl'
    expect openssl-pq "lssnepo odirbih" "$DIR/err_pq2" \
        env REQUIRE_PQ=1 ./bin/tlsclient_pq 127.0.0.1 "$PORT18" "pin:$MOD" -
    grep -q "^group 0x11ec$" "$DIR/err_pq2" || {
        echo "FAIL e2e openssl-pq: client did not report the X25519MLKEM768 group"
        cat "$DIR/err_pq2"
        exit 1
    }

    # The web PKI client, which lists both groups and sends a key share
    # for each (docs/decisions.md entries 39 and 51). A chain server with
    # X25519MLKEM768 alone selects the hybrid share, and one with x25519
    # alone selects the x25519 share, each in one round trip: -msg logs
    # the handshake messages, and each server's log shows one ClientHello,
    # so neither sent a HelloRetryRequest. REQUIRE_PQ keeps x25519 off the
    # hello, so the x25519 server finds no common group and the handshake
    # fails.
    start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups X25519MLKEM768 -msg -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
    PORT_WEBPKI_PQ=$SRV_PORT
    LOG_WEBPKI_PQ="$DIR/server$SRV_N.log"
    MSG='dos grupos'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect webpki-pq "sopurg sod" "$DIR/err_wp_pq" \
        ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI_PQ" "$WEBPKI_ANCHOR" -
    grep -q "^group 0x11ec$" "$DIR/err_wp_pq" || {
        echo "FAIL e2e webpki-pq: client did not report the X25519MLKEM768 group"
        cat "$DIR/err_wp_pq"
        exit 1
    }
    one_client_hello webpki-pq "$LOG_WEBPKI_PQ"
    start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups X25519 -msg -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
    PORT_WEBPKI_X25519=$SRV_PORT
    LOG_WEBPKI_X25519="$DIR/server$SRV_N.log"
    MSG='un solo viaje'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect webpki-x25519 "ejaiv olos nu" "$DIR/err_wp_x25519" \
        ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI_X25519" "$WEBPKI_ANCHOR" -
    grep -q "^group 0x001d$" "$DIR/err_wp_x25519" || {
        echo "FAIL e2e webpki-x25519: client did not report the x25519 group"
        cat "$DIR/err_wp_x25519"
        exit 1
    }
    one_client_hello webpki-x25519 "$LOG_WEBPKI_X25519"
    MSG='no debe pasar'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect_fail webpki-pq-require-pq -2 "$DIR/err_wp_require" \
        env REQUIRE_PQ=1 ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI_X25519" "$WEBPKI_ANCHOR" -
    OPENSSL_PQ_TESTS="$OPENSSL_PQ_TESTS + webpki-pq + webpki-x25519 + webpki-require-pq"
else
    OPENSSL_PQ_TESTS=""
    skip "openssl pq test: $("$OPENSSL" version) does not list X25519MLKEM768 (needs 3.5)"
fi

# --- The PROFILE=cnsa2 client (docs/decisions.md 151): ML-KEM-1024
# alone, TLS_AES_256_GCM_SHA384 alone and an external PSK. s_server's
# -psk ties a PSK to SHA-256, so the server takes the PSK as an
# SSL_SESSION bound to the suite. asn1parse writes it from the fields
# OpenSSL reads: the version, TLS 1.3, the suite, an empty session id,
# the PSK as the master key, the start time and a timeout. Each TCP
# client runs a full handshake, and the record client resumes the
# ticket. A wrong PSK and a server without ML-KEM-1024 each fail the
# handshake closed. OpenSSL 3.5 lists MLKEM1024 beside X25519MLKEM768.
if grep -qix mlkem1024 < <("$OPENSSL" list -tls-groups 2>/dev/null | tr ':' '\n'); then
    CNSA2_PSK=$(printf '5a%.0s' $(seq 48))
    cat > "$DIR/cnsa2.cnf" <<CNF
asn1 = SEQUENCE:session
[session]
version = INTEGER:1
ssl_version = INTEGER:0x0304
cipher = FORMAT:HEX,OCTETSTRING:1302
session_id = OCTETSTRING:
master_key = FORMAT:HEX,OCTETSTRING:$CNSA2_PSK
time = EXPLICIT:1,INTEGER:$(date +%s)
timeout = EXPLICIT:2,INTEGER:7200
CNF
    "$OPENSSL" asn1parse -genconf "$DIR/cnsa2.cnf" -out "$DIR/cnsa2.der" -noout
    {
        echo "-----BEGIN SSL SESSION PARAMETERS-----"
        "$OPENSSL" base64 -in "$DIR/cnsa2.der"
        echo "-----END SSL SESSION PARAMETERS-----"
    } > "$DIR/cnsa2.pem"
    start_server -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups MLKEM1024 \
        -psk_session "$DIR/cnsa2.pem" -psk_identity cnsa2-01 -nocert -rev
    PORT_CNSA2=$SRV_PORT
    MSG='perfil cnsa'
    expect cnsa2 "asnc lifrep" "$DIR/err_cnsa2" \
        ./bin/tlsclient_cnsa2 127.0.0.1 "$PORT_CNSA2" "$CNSA2_PSK" cnsa2-01 "$DIR/ticket_cnsa2"
    if ! grep -q "^group 0x0202$" "$DIR/err_cnsa2" || ! grep -q "^suite 0x1302$" "$DIR/err_cnsa2"; then
        echo "FAIL e2e cnsa2: client did not report ML-KEM-1024 and TLS_AES_256_GCM_SHA384"
        cat "$DIR/err_cnsa2"
        exit 1
    fi
    MSG='de nuevo'
    expect cnsa2-resume "oveun ed" "$DIR/err_cnsa2_resume" \
        ./bin/tlsclient_cnsa2 127.0.0.1 "$PORT_CNSA2" "$CNSA2_PSK" "cnsa2-01@$DIR/ticket_cnsa2"
    if ! grep -q "^resuming" "$DIR/err_cnsa2_resume" ||
        ! grep -q "^group 0x0202$" "$DIR/err_cnsa2_resume"; then
        echo "FAIL e2e cnsa2-resume: the client did not resume the ticket over ML-KEM-1024"
        cat "$DIR/err_cnsa2_resume"
        exit 1
    fi
    MSG='sin bloqueo'
    expect cnsa2-tcp-nonblocking "oeuqolb nis" "$DIR/err_cnsa2_nb" \
        ./bin/tlsclient_cnsa2_tcp_nonblocking 127.0.0.1 "$PORT_CNSA2" "$CNSA2_PSK" cnsa2-01
    MSG='no debe pasar'
    expect_fail cnsa2-wrong-psk -2 "$DIR/err_cnsa2_wrong" \
        ./bin/tlsclient_cnsa2 127.0.0.1 "$PORT_CNSA2" "$(printf '5b%.0s' $(seq 48))" cnsa2-01
    start_server -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups X25519MLKEM768:X25519 \
        -psk_session "$DIR/cnsa2.pem" -psk_identity cnsa2-01 -nocert -rev
    expect_fail cnsa2-no-mlkem1024 -2 "$DIR/err_cnsa2_group" \
        ./bin/tlsclient_cnsa2 127.0.0.1 "$SRV_PORT" "$CNSA2_PSK" cnsa2-01
    CNSA2_TESTS=" + cnsa2 x5"
else
    CNSA2_TESTS=""
    skip "cnsa2 test: $("$OPENSSL" version) does not list MLKEM1024 (needs 3.5)"
fi

# --- The two ML-DSA-87 trust modes of PROFILE=cnsa2 (docs/decisions.md
# 157). OpenSSL 3.5 signs the CertificateVerify with mldsa87 over
# MLKEM1024. The raw client pins the server's own 2592-byte key, the last
# 2592 bytes of its SubjectPublicKeyInfo, and hashes the self-signed
# certificate into the transcript unread. The CA client pins a root's key
# and verifies the chain docs/ca.md issues, with the leaf alone and with
# its intermediate. The raw client resumes its ticket, and a pin of
# another key and a server that signs with ECDSA each fail closed.
mldsa_pub() {
    "$OPENSSL" pkey -in "$1" -pubout -outform DER 2>/dev/null | tail -c 2592 | od -An -tx1 -v | tr -d ' \n'
}
if grep -qix mldsa87 < <("$OPENSSL" list -tls-signature-algorithms 2>/dev/null | tr ':' '\n') &&
    [ -n "$CNSA2_TESTS" ]; then
    MLDSA_SRV=(-tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups MLKEM1024 -sigalgs mldsa87 -rev)
    for k in mdraw mdroot mdint mdleaf mdother; do
        "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$DIR/$k.key" 2>/dev/null
    done
    "$OPENSSL" req -new -x509 -key "$DIR/mdraw.key" -subj /CN=sapo -days 1 -out "$DIR/mdraw.pem" 2>/dev/null
    "$OPENSSL" req -new -x509 -key "$DIR/mdroot.key" -subj /CN=fleet-root -days 3650 \
        -out "$DIR/mdroot.pem" 2>/dev/null
    "$OPENSSL" req -new -key "$DIR/mdint.key" -subj /CN=fleet-intermediate 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/mdroot.pem" -CAkey "$DIR/mdroot.key" -days 365 \
        -extfile "$DIR/int.cnf" -out "$DIR/mdint.pem" 2>/dev/null
    "$OPENSSL" req -new -key "$DIR/mdleaf.key" -subj /CN=controller-01 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/mdint.pem" -CAkey "$DIR/mdint.key" -days 14 \
        -extfile "$DIR/leaf.cnf" -out "$DIR/mdleaf.pem" 2>/dev/null
    "$OPENSSL" req -new -key "$DIR/mdleaf.key" -subj /CN=controller-01 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/mdroot.pem" -CAkey "$DIR/mdroot.key" -days 14 \
        -extfile "$DIR/leaf.cnf" -out "$DIR/mdflat.pem" 2>/dev/null
    MDRAWPUB=$(mldsa_pub "$DIR/mdraw.key")
    MDROOTPUB=$(mldsa_pub "$DIR/mdroot.key")
    MDOTHERPUB=$(mldsa_pub "$DIR/mdother.key")
    if [ ${#MDRAWPUB} -ne 5184 ] || [ ${#MDROOTPUB} -ne 5184 ]; then
        echo "FAIL e2e cnsa2-mldsa: could not extract the ML-DSA-87 public keys"
        exit 1
    fi
    start_server "${MLDSA_SRV[@]}" -cert "$DIR/mdraw.pem" -key "$DIR/mdraw.key"
    PORT_MDRAW=$SRV_PORT
    MSG='firma reticular'
    expect cnsa2-mldsa "raluciter amrif" "$DIR/err_mdraw" \
        ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$PORT_MDRAW" "pin:$MDRAWPUB" - "$DIR/ticket_mdraw"
    if ! grep -q "^pin slot 1$" "$DIR/err_mdraw" || ! grep -q "^group 0x0202$" "$DIR/err_mdraw"; then
        echo "FAIL e2e cnsa2-mldsa: the client did not report pin slot 1 over ML-KEM-1024"
        cat "$DIR/err_mdraw"
        exit 1
    fi
    MSG='otra firma'
    expect cnsa2-mldsa-resume "amrif arto" "$DIR/err_mdraw_resume" \
        ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$PORT_MDRAW" "pin:$MDRAWPUB" "@$DIR/ticket_mdraw"
    grep -q "^resuming" "$DIR/err_mdraw_resume" || {
        echo "FAIL e2e cnsa2-mldsa-resume: the client did not resume its ticket"
        cat "$DIR/err_mdraw_resume"
        exit 1
    }
    MSG='no debe pasar'
    expect_fail cnsa2-mldsa-wrong-pin -3 "$DIR/err_mdraw_wrong" \
        ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$PORT_MDRAW" "pin:$MDOTHERPUB" -
    start_server "${MLDSA_SRV[@]}" -cert "$DIR/mdleaf.pem" -key "$DIR/mdleaf.key" -cert_chain "$DIR/mdint.pem"
    PORT_MDCA=$SRV_PORT
    start_server "${MLDSA_SRV[@]}" -cert "$DIR/mdflat.pem" -key "$DIR/mdleaf.key"
    PORT_MDFLAT=$SRV_PORT
    MSG='cadena reticular'
    expect cnsa2-ca-mldsa "raluciter anedac" "$DIR/err_mdca" \
        ./bin/tlsclient_cnsa2_ca_mldsa 127.0.0.1 "$PORT_MDCA" "ca:$MDROOTPUB" -
    MSG='sin intermedia'
    expect cnsa2-ca-mldsa-flat "aidemretni nis" "$DIR/err_mdflat" \
        ./bin/tlsclient_cnsa2_ca_mldsa 127.0.0.1 "$PORT_MDFLAT" "ca:$MDROOTPUB" -
    MSG='no debe pasar'
    expect_fail cnsa2-ca-mldsa-wrong-ca -3 "$DIR/err_mdca_wrong" \
        ./bin/tlsclient_cnsa2_ca_mldsa 127.0.0.1 "$PORT_MDCA" "ca:$MDOTHERPUB" -
    # A server whose key is P-256 cannot sign mldsa87, so it shares no
    # scheme with the client's one and the handshake fails.
    start_server -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups MLKEM1024 \
        -cert "$DIR/cert.pem" -key "$DIR/key.pem" -rev
    expect_fail cnsa2-mldsa-ecdsa-server -2 "$DIR/err_md_ecdsa" \
        ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$SRV_PORT" "pin:$MDRAWPUB" -
    CNSA2_MLDSA_TESTS=" + cnsa2 mldsa x7"
    # --- This tree's PROFILE=cnsa2 server (docs/decisions.md 162), with
    # the raw mode's self-signed ML-DSA-87 certificate and its key file.
    # s_client makes a full handshake and resumes the ticket, under
    # MLKEM1024, mldsa87 and TLS_AES_256_GCM_SHA384 alone. A hello that
    # shares X25519 first and lists MLKEM1024 after it gets a
    # HelloRetryRequest with the 133-byte cookie, and one that lists no
    # MLKEM1024 fails closed. Then this tree's raw-mldsa client makes a
    # full handshake and resumes its ticket.
    if [ -x ./bin/tlsserver_cnsa2 ]; then
        "$OPENSSL" x509 -in "$DIR/mdraw.pem" -outform DER -out "$DIR/mdraw.der"
        CHSRV_BIN=./bin/tlsserver_cnsa2 start_chserver "$DIR/mdraw.der" "$DIR/mdraw.key"
        PORT_MDSRV=$SRV_PORT
        MDSRV_LOG=$SRV_LOG
        md_s_client() {
            local label=$1 summary=$2 line=$3 reply=$4
            shift 4
            printf '%s\n' "$line" | "$OPENSSL" s_client -connect "127.0.0.1:$PORT_MDSRV" -tls1_3 \
                -sigalgs mldsa87 -ciphersuites TLS_AES_256_GCM_SHA384 -ign_eof "$@" \
                > "$DIR/$label.log" 2>&1 || {
                echo "FAIL $label: s_client exited nonzero"
                cat "$DIR/$label.log" "$MDSRV_LOG"
                exit 1
            }
            if ! grep -q "^$summary, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384" "$DIR/$label.log" ||
                ! grep -q "^$reply\$" "$DIR/$label.log"; then
                echo "FAIL $label: want a $summary session answering '$reply'"
                cat "$DIR/$label.log" "$MDSRV_LOG"
                exit 1
            fi
            echo "ok   $label"
        }
        md_s_client cnsa2-chsrv-openssl New 'hola mundo' 'odnum aloh' -groups MLKEM1024 \
            -sess_out "$DIR/sess_md.pem"
        md_s_client cnsa2-chsrv-openssl-resume Reused 'otra vez' 'zev arto' -groups MLKEM1024 \
            -sess_in "$DIR/sess_md.pem"
        md_s_client cnsa2-chsrv-openssl-retry New 'reintento' 'otnetnier' -groups X25519:MLKEM1024 -msg
        [ "$(grep -c '<<< TLS 1.3, Handshake \[length [0-9a-f]*\], ServerHello' \
            "$DIR/cnsa2-chsrv-openssl-retry.log")" = 2 ] || {
            echo "FAIL cnsa2-chsrv-openssl-retry: want a HelloRetryRequest before the ServerHello"
            cat "$DIR/cnsa2-chsrv-openssl-retry.log"
            exit 1
        }
        if printf 'x\n' | "$OPENSSL" s_client -connect "127.0.0.1:$PORT_MDSRV" -tls1_3 \
            -groups X25519:X25519MLKEM768 -sigalgs mldsa87 -ciphersuites TLS_AES_256_GCM_SHA384 \
            > "$DIR/cnsa2-chsrv-no-mlkem1024.log" 2>&1 &&
            grep -q '^New, TLSv1.3' "$DIR/cnsa2-chsrv-no-mlkem1024.log"; then
            echo "FAIL cnsa2-chsrv-no-mlkem1024: a hello without MLKEM1024 completed"
            exit 1
        fi
        echo "ok   cnsa2-chsrv-no-mlkem1024"
        MSG='firma propia'
        expect cnsa2-chsrv-chapulin "aiporp amrif" "$DIR/err_mdsrv" \
            ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$PORT_MDSRV" "pin:$MDRAWPUB" - "$DIR/ticket_mdsrv"
        MSG='otra firma'
        expect cnsa2-chsrv-chapulin-resume "amrif arto" "$DIR/err_mdsrv_resume" \
            ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$PORT_MDSRV" "pin:$MDRAWPUB" "@$DIR/ticket_mdsrv"
        # Six connections: five completed, full, resumed, full, full and
        # resumed, and one refused.
        [ "$(grep '^handshake: ' "$MDSRV_LOG" | tr '\n' ' ')" = \
          "handshake: full handshake: resumed handshake: full handshake: full handshake: resumed " ] &&
            [ "$(grep -c '^handshake failed: ' "$MDSRV_LOG")" = 1 ] || {
            echo "FAIL cnsa2-chsrv: the server's log does not show the six connections"
            cat "$MDSRV_LOG"
            exit 1
        }
        [ "$(grep -c '^group: 0x0202$' "$MDSRV_LOG")" = 5 ] || {
            echo "FAIL cnsa2-chsrv: want ML-KEM-1024 on every connection"
            cat "$MDSRV_LOG"
            exit 1
        }
        CNSA2_MLDSA_TESTS="$CNSA2_MLDSA_TESTS + cnsa2 server x6"
        # --- The profile's server asks its client for an ML-DSA-87
        # certificate (docs/decisions.md 257): a pin is the client's whole
        # key, and the CA key is the root's. s_client presents the leaf
        # that a pin names, a leaf of another key under the intermediate,
        # a leaf for the server purpose, and none. The server's line names
        # what matched, with no hash. A client that the server certified
        # gets no ticket.
        printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
            "extendedKeyUsage=clientAuth" > "$DIR/mdclient.cnf"
        for k in mdclient mdclient2 mdclientweb; do
            "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$DIR/$k.key" 2>/dev/null
        done
        "$OPENSSL" req -new -key "$DIR/mdclient.key" -subj /CN=device-07 2>/dev/null |
        "$OPENSSL" x509 -req -CA "$DIR/mdroot.pem" -CAkey "$DIR/mdroot.key" -days 14 \
            -extfile "$DIR/mdclient.cnf" -out "$DIR/mdclient.pem" 2>/dev/null
        "$OPENSSL" req -new -key "$DIR/mdclient2.key" -subj /CN=device-08 2>/dev/null |
        "$OPENSSL" x509 -req -CA "$DIR/mdint.pem" -CAkey "$DIR/mdint.key" -days 14 \
            -extfile "$DIR/mdclient.cnf" -out "$DIR/mdclient2.pem" 2>/dev/null
        "$OPENSSL" req -new -key "$DIR/mdclientweb.key" -subj /CN=device-09 2>/dev/null |
        "$OPENSSL" x509 -req -CA "$DIR/mdroot.pem" -CAkey "$DIR/mdroot.key" -days 14 \
            -extfile "$DIR/leaf.cnf" -out "$DIR/mdclientweb.pem" 2>/dev/null
        MDCLIENTPUB=$(mldsa_pub "$DIR/mdclient.key")
        MD_CLIENT=(-groups MLKEM1024 -sigalgs mldsa87 -ciphersuites TLS_AES_256_GCM_SHA384)
        # Runs s_client with an ML-DSA-87 certificate and requires the
        # reply and the server's line. Args: label, the server's line, then
        # the s_client arguments.
        md_client_line() {
            local label=$1 line=$2
            shift 2
            printf 'hola\n' | "$OPENSSL" s_client -connect "127.0.0.1:$SRV_PORT" -tls1_3 -ign_eof \
                "${MD_CLIENT[@]}" "$@" > "$DIR/$label.log" 2>&1 || {
                echo "FAIL $label: s_client exited nonzero"
                cat "$DIR/$label.log" "$SRV_LOG"
                exit 1
            }
            if ! grep -q '^aloh$' "$DIR/$label.log" ||
                [ "$(grep '^client: ' "$SRV_LOG" | tail -1)" != "client: $line" ]; then
                echo "FAIL $label: want the reply and the server's line 'client: $line'"
                cat "$DIR/$label.log" "$SRV_LOG"
                exit 1
            fi
            echo "ok   $label"
        }
        CHSRV_BIN=./bin/tlsserver_cnsa2 CHSRV_CLIENT_PINS="$MDOTHERPUB$MDCLIENTPUB" \
            CHSRV_CLIENT_CA_KEY="$MDROOTPUB" CHSRV_CLIENT_AUTH=required \
            start_chserver "$DIR/mdraw.der" "$DIR/mdraw.key"
        md_client_line cnsa2-chsrv-client-pin "pin 1" \
            -cert "$DIR/mdclient.pem" -key "$DIR/mdclient.key" -sess_out "$DIR/sess_mdclient.pem"
        if [ -s "$DIR/sess_mdclient.pem" ]; then
            echo "FAIL cnsa2-chsrv-client-pin: a certified client got a ticket"
            exit 1
        fi
        md_client_line cnsa2-chsrv-client-ca "CA" \
            -cert "$DIR/mdclient2.pem" -key "$DIR/mdclient2.key" -cert_chain "$DIR/mdint.pem"
        client_cert_refused cnsa2-chsrv-client-server-purpose "unsupported certificate" \
            "${MD_CLIENT[@]}" -cert "$DIR/mdclientweb.pem" -key "$DIR/mdclientweb.key"
        client_cert_refused cnsa2-chsrv-client-required "certificate required" "${MD_CLIENT[@]}"
        echo "ok   cnsa2-chsrv-client-refused"
        # Pins alone, and the server does not require a certificate: a key
        # that no pin names is refused, whatever its issuer, and a client
        # with no certificate connects and gets a ticket.
        CHSRV_BIN=./bin/tlsserver_cnsa2 CHSRV_CLIENT_PINS="$MDOTHERPUB" CHSRV_CLIENT_AUTH=optional \
            start_chserver "$DIR/mdraw.der" "$DIR/mdraw.key"
        client_cert_refused cnsa2-chsrv-client-unpinned "bad certificate" \
            "${MD_CLIENT[@]}" -cert "$DIR/mdclient.pem" -key "$DIR/mdclient.key"
        md_client_line cnsa2-chsrv-client-none "none" -sess_out "$DIR/sess_mdnone.pem"
        if [ ! -s "$DIR/sess_mdnone.pem" ]; then
            echo "FAIL cnsa2-chsrv-client-none: a client with no certificate got no ticket"
            exit 1
        fi
        echo "ok   cnsa2-chsrv-client-unpinned"
        # This tree's raw-mldsa and ca-mldsa clients present mdclient, whose
        # key file ch_mldsa_key_from_pem reads (docs/decisions.md 257). This
        # tree's server matches it by its pin and by its CA, and OpenSSL's
        # server verifies it under mdroot. A key file that is not the
        # leaf's key stops the client before it connects.
        "$OPENSSL" x509 -in "$DIR/mdclient.pem" -outform DER -out "$DIR/mdclient.der" 2>/dev/null
        MD_DEVICE=(env DEVICE_CLIENT_CERT="$DIR/mdclient.der" DEVICE_CLIENT_KEY="$DIR/mdclient.key")
        # Runs the raw-mldsa client with mdclient against this tree's
        # server and requires the server's line. Args: label, the line.
        md_device_line() {
            MSG='firma del cliente'
            expect "$1" "etneilc led amrif" "$DIR/err_$1" \
                "${MD_DEVICE[@]}" ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$SRV_PORT" "pin:$MDRAWPUB" -
            [ "$(grep '^client: ' "$SRV_LOG" | tail -1)" = "client: $2" ] || {
                echo "FAIL e2e $1: want the server's line 'client: $2'"
                cat "$SRV_LOG"
                exit 1
            }
            echo "ok   $1"
        }
        CHSRV_BIN=./bin/tlsserver_cnsa2 CHSRV_CLIENT_PINS="$MDOTHERPUB$MDCLIENTPUB" \
            CHSRV_CLIENT_AUTH=required start_chserver "$DIR/mdraw.der" "$DIR/mdraw.key"
        md_device_line cnsa2-mldsa-client-pin "pin 1"
        CHSRV_BIN=./bin/tlsserver_cnsa2 CHSRV_CLIENT_CA_KEY="$MDROOTPUB" CHSRV_CLIENT_AUTH=required \
            start_chserver "$DIR/mdraw.der" "$DIR/mdraw.key"
        md_device_line cnsa2-mldsa-client-ca "CA"
        start_server "${MLDSA_SRV[@]}" -cert "$DIR/mdleaf.pem" -key "$DIR/mdleaf.key" \
            -cert_chain "$DIR/mdint.pem" -Verify 1 -verify_return_error -CAfile "$DIR/mdroot.pem"
        MSG='firma del cliente'
        expect cnsa2-ca-mldsa-client "etneilc led amrif" "$DIR/err_mdclient_ossl" \
            "${MD_DEVICE[@]}" ./bin/tlsclient_cnsa2_ca_mldsa 127.0.0.1 "$SRV_PORT" "ca:$MDROOTPUB" -
        grep -q "CN *= *device-07" "$DIR/server$SRV_N.log" || {
            echo "FAIL e2e cnsa2-ca-mldsa-client: s_server did not read the client's leaf"
            cat "$DIR/server$SRV_N.log"
            exit 1
        }
        echo "ok   cnsa2-ca-mldsa-client"
        if env DEVICE_CLIENT_CERT="$DIR/mdclient.der" DEVICE_CLIENT_KEY="$DIR/mdclient2.key" \
            ./bin/tlsclient_cnsa2_mldsa 127.0.0.1 "$SRV_PORT" "pin:$MDRAWPUB" - \
            < /dev/null > /dev/null 2> "$DIR/err_mdclient_wrong" ||
            ! grep -q "^device: could not read the client's leaf or key$" "$DIR/err_mdclient_wrong"; then
            echo "FAIL e2e cnsa2-mldsa-client-wrong-key: want a client that refuses another key"
            cat "$DIR/err_mdclient_wrong"
            exit 1
        fi
        echo "ok   cnsa2-mldsa-client-wrong-key"
        CNSA2_MLDSA_TESTS="$CNSA2_MLDSA_TESTS + cnsa2 client certificates x7 + cnsa2 device clients x4"
    else
        skip "cnsa2 server tests: bin/tlsserver_cnsa2 is not built ($CC fails the host test)"
    fi
else
    CNSA2_MLDSA_TESTS=""
    skip "cnsa2 mldsa test: $("$OPENSSL" version) lists no mldsa87 scheme or no MLKEM1024 (needs 3.5)"
fi

# --- The two ML-DSA-87 trust modes outside PROFILE=cnsa2
# (docs/decisions.md 295), with the keys and the chains of the section
# above. OpenSSL 3.5 signs the CertificateVerify with mldsa87 over the
# X25519MLKEM768 hybrid and TLS_CHACHA20_POLY1305_SHA256. The raw client
# resumes its ticket, and a pin of another key fails closed. The CA client
# verifies both chains, and a root of another key fails closed. Each
# client offers the hybrid alone, so a server of x25519 alone fails
# closed. The CA client presents an ML-DSA-87 certificate to a server
# that requires one.
if [ -n "$CNSA2_MLDSA_TESTS" ]; then
    MLDSA_HYBRID_SRV=(-tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups X25519MLKEM768
        -sigalgs mldsa87 -rev)
    start_server "${MLDSA_HYBRID_SRV[@]}" -cert "$DIR/mdraw.pem" -key "$DIR/mdraw.key"
    PORT_MDHYB=$SRV_PORT
    MSG='firma hibrida'
    expect mldsa "adirbih amrif" "$DIR/err_mdhyb" \
        ./bin/tlsclient_mldsa 127.0.0.1 "$PORT_MDHYB" "pin:$MDRAWPUB" - "$DIR/ticket_mdhyb"
    if ! grep -q "^pin slot 1$" "$DIR/err_mdhyb" || ! grep -q "^group 0x11ec$" "$DIR/err_mdhyb"; then
        echo "FAIL e2e mldsa: the client did not report pin slot 1 over X25519MLKEM768"
        cat "$DIR/err_mdhyb"
        exit 1
    fi
    MSG='otra firma'
    expect mldsa-resume "amrif arto" "$DIR/err_mdhyb_resume" \
        ./bin/tlsclient_mldsa 127.0.0.1 "$PORT_MDHYB" "pin:$MDRAWPUB" "@$DIR/ticket_mdhyb"
    grep -q "^resuming" "$DIR/err_mdhyb_resume" || {
        echo "FAIL e2e mldsa-resume: the client did not resume its ticket"
        cat "$DIR/err_mdhyb_resume"
        exit 1
    }
    MSG='no debe pasar'
    expect_fail mldsa-wrong-pin -3 "$DIR/err_mdhyb_wrong" \
        ./bin/tlsclient_mldsa 127.0.0.1 "$PORT_MDHYB" "pin:$MDOTHERPUB" -
    start_server "${MLDSA_HYBRID_SRV[@]}" -cert "$DIR/mdleaf.pem" -key "$DIR/mdleaf.key" \
        -cert_chain "$DIR/mdint.pem"
    PORT_MDHYB_CA=$SRV_PORT
    start_server "${MLDSA_HYBRID_SRV[@]}" -cert "$DIR/mdflat.pem" -key "$DIR/mdleaf.key"
    MSG='cadena hibrida'
    expect ca-mldsa "adirbih anedac" "$DIR/err_mdhyb_ca" \
        ./bin/tlsclient_ca_mldsa 127.0.0.1 "$PORT_MDHYB_CA" "ca:$MDROOTPUB" -
    MSG='sin intermedia'
    expect ca-mldsa-flat "aidemretni nis" "$DIR/err_mdhyb_flat" \
        ./bin/tlsclient_ca_mldsa 127.0.0.1 "$SRV_PORT" "ca:$MDROOTPUB" -
    MSG='no debe pasar'
    expect_fail ca-mldsa-wrong-ca -3 "$DIR/err_mdhyb_ca_wrong" \
        ./bin/tlsclient_ca_mldsa 127.0.0.1 "$PORT_MDHYB_CA" "ca:$MDOTHERPUB" -
    start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups X25519 -sigalgs mldsa87 \
        -cert "$DIR/mdraw.pem" -key "$DIR/mdraw.key" -rev
    expect_fail mldsa-x25519-server -2 "$DIR/err_mdhyb_x25519" \
        ./bin/tlsclient_mldsa 127.0.0.1 "$SRV_PORT" "pin:$MDRAWPUB" -
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=clientAuth" > "$DIR/mdhybclient.cnf"
    "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$DIR/mdhybclient.key" 2>/dev/null
    "$OPENSSL" req -new -key "$DIR/mdhybclient.key" -subj /CN=device-10 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/mdroot.pem" -CAkey "$DIR/mdroot.key" -days 14 \
        -extfile "$DIR/mdhybclient.cnf" -outform DER -out "$DIR/mdhybclient.der" 2>/dev/null
    start_server "${MLDSA_HYBRID_SRV[@]}" -cert "$DIR/mdleaf.pem" -key "$DIR/mdleaf.key" \
        -cert_chain "$DIR/mdint.pem" -Verify 1 -verify_return_error -CAfile "$DIR/mdroot.pem"
    MSG='firma del cliente'
    expect ca-mldsa-client "etneilc led amrif" "$DIR/err_mdhyb_client" \
        env DEVICE_CLIENT_CERT="$DIR/mdhybclient.der" DEVICE_CLIENT_KEY="$DIR/mdhybclient.key" \
        ./bin/tlsclient_ca_mldsa 127.0.0.1 "$SRV_PORT" "ca:$MDROOTPUB" -
    grep -q "CN *= *device-10" "$DIR/server$SRV_N.log" || {
        echo "FAIL e2e ca-mldsa-client: s_server did not read the client's leaf"
        cat "$DIR/server$SRV_N.log"
        exit 1
    }
    echo "ok   ca-mldsa-client"
    MLDSA_TESTS=" + mldsa x8"
else
    MLDSA_TESTS=""
    skip "mldsa test: the cnsa2 mldsa test did not run, and its keys and chains are absent"
fi

# --- The web PKI client against a server that holds secp256r1 alone, as
# nghttpd 1.52.0 on OpenSSL 3.0 does. The first hello lists secp256r1
# after the two groups it shares and carries no secp256r1 share, so the
# server asks for one with a HelloRetryRequest: its -msg log shows two
# ClientHellos, and the client reports group 0x0017 (docs/decisions.md
# 63). REQUIRE_PQ keeps secp256r1 off the hello, so that server finds no
# common group and the handshake fails.
start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups P-256 -msg -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
PORT_WEBPKI_SECP256R1=$SRV_PORT
LOG_WEBPKI_SECP256R1="$DIR/server$SRV_N.log"
MSG='curva nist'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
    expect webpki-secp256r1 "tsin avruc" "$DIR/err_wp_secp256r1" \
    ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI_SECP256R1" "$WEBPKI_ANCHOR" -
grep -q "^group 0x0017$" "$DIR/err_wp_secp256r1" || {
    echo "FAIL e2e webpki-secp256r1: client did not report the secp256r1 group"
    cat "$DIR/err_wp_secp256r1"
    exit 1
}
[ "$(grep -c '^<<< .*ClientHello' "$LOG_WEBPKI_SECP256R1" || true)" = 2 ] || {
    echo "FAIL e2e webpki-secp256r1: want a HelloRetryRequest and a second ClientHello"
    cat "$LOG_WEBPKI_SECP256R1"
    exit 1
}
MSG='no debe pasar'
WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
    expect_fail webpki-secp256r1-require-pq -2 "$DIR/err_wp_secp256r1_require" \
    env REQUIRE_PQ=1 ./bin/tlsclient_webpki 127.0.0.1 "$PORT_WEBPKI_SECP256R1" "$WEBPKI_ANCHOR" -

# --- The web PKI client that offers the three cipher suites
# (docs/decisions.md entries 45, 58 and 80). A server that accepts
# TLS_AES_128_GCM_SHA256 alone selects it, and the client keys every
# record with it. The ChaCha20 chain server selects ChaCha20, which the
# client lists. An s_server that holds all three follows the client's
# order, OpenSSL's default for TLS 1.3, so it selects the suite the
# client lists first: its build's first, and TLS_AES_128_GCM_SHA256 for a
# client whose WEBPKI_SUITES list, ch_cfg.cipher_suites, puts that suite
# first. The tests run once per client binary: bin/tlsclient_webpki_aes
# runs AES on the instructions in a host object and exists only where the
# compiler passes the host test, and bin/tlsclient_webpki_aes_extern runs
# it through ch_aes_block,
# which test/aes_extern_hook.c answers, on every host (docs/decisions.md
# 68). $1 is the client, $2 the label each test carries and $3 the code
# point the client's build lists first: TLS_AES_256_GCM_SHA384 in the
# host object and TLS_CHACHA20_POLY1305_SHA256 on AES=extern.
webpki_aes_tests() {
    local client=$1 tag=$2 first=$3
    start_server -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
    PORT_WEBPKI_AES=$SRV_PORT
    MSG='dos suites'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect "$tag" "setius sod" "$DIR/err_$tag" \
        "$client" 127.0.0.1 "$PORT_WEBPKI_AES" "$WEBPKI_ANCHOR" -
    grep -q "^suite 0x1301$" "$DIR/err_$tag" || {
        echo "FAIL e2e $tag: client did not report TLS_AES_128_GCM_SHA256"
        cat "$DIR/err_$tag"
        exit 1
    }
    start_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
    PORT_WEBPKI_CHACHA=$SRV_PORT
    MSG='primero chacha'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect "$tag-chacha" "ahcahc oremirp" "$DIR/err_$tag-chacha" \
        "$client" 127.0.0.1 "$PORT_WEBPKI_CHACHA" "$WEBPKI_ANCHOR" -
    grep -q "^suite 0x1303$" "$DIR/err_$tag-chacha" || {
        echo "FAIL e2e $tag-chacha: client did not report TLS_CHACHA20_POLY1305_SHA256"
        cat "$DIR/err_$tag-chacha"
        exit 1
    }
    # TLS_AES_256_GCM_SHA384 runs the transcript and the key schedule on
    # SHA-384, and the ticket OpenSSL issues under it carries a 48-byte
    # PSK, so the resumption proves the SHA-384 binder too.
    start_server -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
    PORT_WEBPKI_AES256=$SRV_PORT
    MSG='suite larga'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect "$tag-256" "agral etius" "$DIR/err_$tag-256" \
        "$client" 127.0.0.1 "$PORT_WEBPKI_AES256" "$WEBPKI_ANCHOR" - "$DIR/ticket_$tag-384"
    grep -q "^suite 0x1302$" "$DIR/err_$tag-256" || {
        echo "FAIL e2e $tag-256: client did not report TLS_AES_256_GCM_SHA384"
        cat "$DIR/err_$tag-256"
        exit 1
    }
    MSG='suite larga otra vez'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect "$tag-256-resume" "zev arto agral etius" "$DIR/err_$tag-256-resume" \
        "$client" 127.0.0.1 "$PORT_WEBPKI_AES256" "$WEBPKI_ANCHOR" "@$DIR/ticket_$tag-384"
    if ! grep -q "^psk selected 1$" "$DIR/err_$tag-256-resume" ||
        ! grep -q "^suite 0x1302$" "$DIR/err_$tag-256-resume"; then
        echo "FAIL e2e $tag-256-resume: did not resume under TLS_AES_256_GCM_SHA384"
        cat "$DIR/err_$tag-256-resume"
        exit 1
    fi
    start_server -tls1_3 -cert "$DIR/wpleaf.pem" -key "$DIR/wpleaf.key" -cert_chain "$DIR/wpint.pem" -rev
    PORT_WEBPKI_ALL=$SRV_PORT
    MSG='orden del cliente'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW \
        expect "$tag-order" "etneilc led nedro" "$DIR/err_$tag-order" \
        "$client" 127.0.0.1 "$PORT_WEBPKI_ALL" "$WEBPKI_ANCHOR" -
    grep -q "^suite $first$" "$DIR/err_$tag-order" || {
        echo "FAIL e2e $tag-order: client did not report $first, the suite its build lists first"
        cat "$DIR/err_$tag-order"
        exit 1
    }
    MSG='lista propia'
    WEBPKI_HOST=$WEBPKI_HOSTNAME WEBPKI_NOW=$NOW WEBPKI_SUITES=1301,1303 \
        expect "$tag-list" "aiporp atsil" "$DIR/err_$tag-list" \
        "$client" 127.0.0.1 "$PORT_WEBPKI_ALL" "$WEBPKI_ANCHOR" -
    grep -q "^suite 0x1301$" "$DIR/err_$tag-list" || {
        echo "FAIL e2e $tag-list: client did not report TLS_AES_128_GCM_SHA256, its list's first"
        cat "$DIR/err_$tag-list"
        exit 1
    }
}
if [ -x ./bin/tlsclient_webpki_aes ]; then
    webpki_aes_tests ./bin/tlsclient_webpki_aes webpki-aes 0x1302
    AES_SUITE_TESTS=" + webpki-aes x6"
else
    AES_SUITE_TESTS=""
    skip "webpki-aes tests: bin/tlsclient_webpki_aes is absent (no AES instructions)"
fi
[ -x ./bin/tlsclient_webpki_aes_extern ] || {
    echo "FAIL e2e webpki-aes-extern: bin/tlsclient_webpki_aes_extern is absent; make ci-slow builds it"
    exit 1
}
webpki_aes_tests ./bin/tlsclient_webpki_aes_extern webpki-aes-extern 0x1303
AES_SUITE_TESTS="$AES_SUITE_TESTS + webpki-aes-extern x6"

# --- This tree's SUITE=aesgcm server against s_client restricted to one
# suite at a time, a full handshake and then the ticket it issued resumed
# (docs/decisions.md 58). Each of those offers names one suite, so the
# server has one to select. Then s_client offers all three,
# TLS_AES_128_GCM_SHA256 first, and the server ignores that order and
# selects the first of its default one (docs/decisions.md 80). The tests
# run once per server binary, bin/tlsserver_aes on the AES instructions
# in a host object where the compiler passes the host test and
# bin/tlsserver_aes_extern through the hook on every host. $1 is the
# server, $2 the label each test carries and $3 the suite the server's
# default order puts first: TLS_AES_256_GCM_SHA384 in the host object and
# TLS_CHACHA20_POLY1305_SHA256 on AES=extern. ---
chsrv_aes_tests() {
    local server=$1 tag=$2 first=$3
    CHSRV_BIN=$server start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
    PORT_CHSRV_AES=$SRV_PORT
    CHSRV_AES_LOG=$SRV_LOG
    for suite in TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384; do
        for state in New Reused; do
            session="-sess_out"
            [ "$state" = Reused ] && session="-sess_in"
            label="$tag-$suite-$state"
            printf '%s\n' 'una suite' | "$OPENSSL" s_client -connect "127.0.0.1:$PORT_CHSRV_AES" \
                -tls1_3 -ciphersuites "$suite" -ign_eof "$session" "$DIR/sess_$tag-$suite.pem" \
                > "$DIR/$label.log" 2>&1 || {
                echo "FAIL $label: s_client exited nonzero"
                cat "$DIR/$label.log" "$CHSRV_AES_LOG"
                exit 1
            }
            if ! grep -q "^$state, TLSv1.3, Cipher is $suite" "$DIR/$label.log" ||
                ! grep -q "^etius anu$" "$DIR/$label.log"; then
                echo "FAIL $label: want a $state session under $suite"
                cat "$DIR/$label.log" "$CHSRV_AES_LOG"
                exit 1
            fi
        done
    done
    label="$tag-default-order"
    printf '%s\n' 'una suite' | "$OPENSSL" s_client -connect "127.0.0.1:$PORT_CHSRV_AES" -tls1_3 \
        -ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256 \
        -ign_eof > "$DIR/$label.log" 2>&1 || {
        echo "FAIL $label: s_client exited nonzero"
        cat "$DIR/$label.log" "$CHSRV_AES_LOG"
        exit 1
    }
    if ! grep -q "^New, TLSv1.3, Cipher is $first" "$DIR/$label.log" ||
        ! grep -q "^etius anu$" "$DIR/$label.log"; then
        echo "FAIL $label: want $first, the first suite of the server's default order"
        cat "$DIR/$label.log" "$CHSRV_AES_LOG"
        exit 1
    fi
}
if [ -x ./bin/tlsserver_aes ]; then
    chsrv_aes_tests ./bin/tlsserver_aes chsrv-aes TLS_AES_256_GCM_SHA384
    CHSRV_AES_TESTS=" + chapulin server aesgcm x7"
else
    CHSRV_AES_TESTS=""
    skip "chapulin server aesgcm tests: bin/tlsserver_aes is absent (no AES instructions)"
fi
# --- The host server's ML-DSA-87 identity beside its ECDSA P-256 one
# (docs/decisions.md 180). bin/tlsserver_aes holds both. A client that
# offers mldsa87 gets an ML-DSA-87 CertificateVerify under each suite, so
# under a SHA-256 transcript hash and a SHA-384 one, and resumes its
# ticket. A client that offers ECDSA alone still gets ECDSA. The server's
# "sigalg:" line names the scheme that signed. ---
chsrv_mldsa_line() {
    local label=$1 state=$2 suite=$3 sigalg=$4
    shift 4
    printf '%s\n' 'dos firmas' | "$OPENSSL" s_client -connect "127.0.0.1:$PORT_CHSRV_MD" -tls1_3 \
        -ciphersuites "$suite" -ign_eof "$@" > "$DIR/$label.log" 2>&1 || {
        echo "FAIL $label: s_client exited nonzero"
        cat "$DIR/$label.log" "$CHSRV_MD_LOG"
        exit 1
    }
    if ! grep -q "^$state, TLSv1.3, Cipher is $suite" "$DIR/$label.log" ||
        ! grep -q "^samrif sod$" "$DIR/$label.log" ||
        [ "$(grep '^sigalg: ' "$CHSRV_MD_LOG" | tail -1)" != "sigalg: $sigalg" ]; then
        echo "FAIL $label: want a $state session under $suite signed with $sigalg"
        cat "$DIR/$label.log" "$CHSRV_MD_LOG"
        exit 1
    fi
    echo "ok   $label"
}
if [ -x ./bin/tlsserver_aes ] &&
    grep -qix mldsa87 < <("$OPENSSL" list -tls-signature-algorithms 2>/dev/null | tr ':' '\n'); then
    "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$DIR/chsrv_md.key" 2>/dev/null
    "$OPENSSL" req -new -x509 -key "$DIR/chsrv_md.key" -subj /CN=sapo -days 1 \
        -outform DER -out "$DIR/chsrv_md.der" 2>/dev/null
    CHSRV_BIN=./bin/tlsserver_aes start_chserver "$DIR/cert.der" "$PRIV" "$PUB" \
        "$DIR/chsrv_md.der" "$DIR/chsrv_md.key"
    PORT_CHSRV_MD=$SRV_PORT
    CHSRV_MD_LOG=$SRV_LOG
    for suite in TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384; do
        chsrv_mldsa_line "chsrv-mldsa-$suite" New "$suite" 0x0906 \
            -sigalgs mldsa87:ecdsa_secp256r1_sha256 -sess_out "$DIR/sess_chsrv_md_$suite.pem"
        chsrv_mldsa_line "chsrv-mldsa-$suite-resume" Reused "$suite" 0x0000 \
            -sigalgs mldsa87:ecdsa_secp256r1_sha256 -sess_in "$DIR/sess_chsrv_md_$suite.pem"
    done
    chsrv_mldsa_line chsrv-mldsa-ecdsa-first New TLS_AES_256_GCM_SHA384 0x0906 \
        -sigalgs ecdsa_secp256r1_sha256:mldsa87
    chsrv_mldsa_line chsrv-mldsa-ecdsa-alone New TLS_AES_256_GCM_SHA384 0x0403 \
        -sigalgs ecdsa_secp256r1_sha256
    # This tree's raw-mldsa client outside PROFILE=cnsa2 pins the server's
    # ML-DSA-87 key, which is the last 2592 bytes of its certificate's
    # SubjectPublicKeyInfo, and resumes its ticket (docs/decisions.md 295).
    CHSRV_MDPUB=$(mldsa_pub "$DIR/chsrv_md.key")
    MSG='dos firmas'
    expect chsrv-mldsa-chapulin "samrif sod" "$DIR/err_chsrv_md" \
        ./bin/tlsclient_mldsa 127.0.0.1 "$PORT_CHSRV_MD" "pin:$CHSRV_MDPUB" - "$DIR/ticket_chsrv_md"
    [ "$(grep '^sigalg: ' "$CHSRV_MD_LOG" | tail -1)" = "sigalg: 0x0906" ] || {
        echo "FAIL e2e chsrv-mldsa-chapulin: want the server's line 'sigalg: 0x0906'"
        cat "$CHSRV_MD_LOG"
        exit 1
    }
    MSG='otra firma'
    expect chsrv-mldsa-chapulin-resume "amrif arto" "$DIR/err_chsrv_md_resume" \
        ./bin/tlsclient_mldsa 127.0.0.1 "$PORT_CHSRV_MD" "pin:$CHSRV_MDPUB" "@$DIR/ticket_chsrv_md"
    grep -q "^resuming" "$DIR/err_chsrv_md_resume" || {
        echo "FAIL e2e chsrv-mldsa-chapulin-resume: the client did not resume its ticket"
        cat "$DIR/err_chsrv_md_resume"
        exit 1
    }
    # --- The host server asks its client for an ML-DSA-87 certificate
    # (docs/decisions.md 297). A pin is the SHA-256 of the client's
    # SubjectPublicKeyInfo, as for the other two algorithms, and the CA key
    # is the root's whole ML-DSA-87 key. Under pins, s_client presents an
    # ML-DSA-87 leaf and a P-256 leaf, and a leaf that no pin names is
    # refused. Under the CA key, a leaf for the server purpose is refused,
    # and a P-256 leaf finds no scheme of its key in the request. This
    # tree's raw-mldsa client presents the ML-DSA-87 leaf from its DER and
    # its key file under both. ---
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=clientAuth" > "$DIR/hmd-client.cnf"
    for k in hmd-ca hmd-client hmd-web; do
        "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$DIR/$k.key" 2>/dev/null
    done
    "$OPENSSL" req -new -x509 -key "$DIR/hmd-ca.key" -subj /CN=hmd-ca -days 30 \
        -out "$DIR/hmd-ca.pem" 2>/dev/null
    "$OPENSSL" req -new -key "$DIR/hmd-client.key" -subj /CN=device-11 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/hmd-ca.pem" -CAkey "$DIR/hmd-ca.key" -days 14 \
        -extfile "$DIR/hmd-client.cnf" -out "$DIR/hmd-client.pem" 2>/dev/null
    "$OPENSSL" req -new -key "$DIR/hmd-web.key" -subj /CN=device-12 2>/dev/null |
    "$OPENSSL" x509 -req -CA "$DIR/hmd-ca.pem" -CAkey "$DIR/hmd-ca.key" -days 14 \
        -extfile "$DIR/leaf.cnf" -out "$DIR/hmd-web.pem" 2>/dev/null
    "$OPENSSL" x509 -in "$DIR/hmd-client.pem" -outform DER -out "$DIR/hmd-client.der" 2>/dev/null
    PIN_HMD=$(client_pin hmd-client)
    HMD_CA_PUB=$(mldsa_pub "$DIR/hmd-ca.key")
    [ ${#PIN_HMD} -eq 64 ] && [ ${#HMD_CA_PUB} -eq 5184 ] && [ -s "$DIR/hmd-client.der" ] || {
        echo "FAIL e2e chsrv-mldsa-client: could not mint the ML-DSA-87 client or its CA"
        exit 1
    }
    # Runs the raw-mldsa client with hmd-client against the server at
    # SRV_PORT and requires the server's line. Args: label, what matched.
    hmd_device_line() {
        MSG='firma del cliente'
        expect "$1" "etneilc led amrif" "$DIR/err_$1" \
            env DEVICE_CLIENT_CERT="$DIR/hmd-client.der" DEVICE_CLIENT_KEY="$DIR/hmd-client.key" \
            ./bin/tlsclient_mldsa 127.0.0.1 "$SRV_PORT" "pin:$CHSRV_MDPUB" -
        [ "$(grep '^client: ' "$SRV_LOG" | tail -1)" = "client: $2 key $PIN_HMD" ] || {
            echo "FAIL e2e $1: want the server's line 'client: $2 key $PIN_HMD'"
            cat "$SRV_LOG"
            exit 1
        }
        echo "ok   $1"
    }
    CHSRV_BIN=./bin/tlsserver_aes CHSRV_CLIENT_PINS="$PIN_P256$PIN_HMD" CHSRV_CLIENT_AUTH=required \
        start_chserver "$DIR/cert.der" "$PRIV" "$PUB" "$DIR/chsrv_md.der" "$DIR/chsrv_md.key"
    client_cert_line chsrv-mldsa-client-pin hmd-client "pin 1"
    client_cert_line chsrv-mldsa-client-pin-p256 client-p256 "pin 0"
    client_cert_refused chsrv-mldsa-client-unpinned "bad certificate" \
        -cert "$DIR/hmd-web.pem" -key "$DIR/hmd-web.key"
    hmd_device_line chsrv-mldsa-device-pin "pin 1"
    echo "ok   chsrv-mldsa-client-pins"
    CHSRV_BIN=./bin/tlsserver_aes CHSRV_CLIENT_CA_KEY="$HMD_CA_PUB" CHSRV_CLIENT_AUTH=required \
        start_chserver "$DIR/cert.der" "$PRIV" "$PUB" "$DIR/chsrv_md.der" "$DIR/chsrv_md.key"
    client_cert_line chsrv-mldsa-client-ca hmd-client "CA"
    client_cert_refused chsrv-mldsa-client-server-purpose "unsupported certificate" \
        -cert "$DIR/hmd-web.pem" -key "$DIR/hmd-web.key"
    client_cert_refused chsrv-mldsa-client-p256-leaf "certificate required" \
        -cert "$DIR/client-p256.pem" -key "$DIR/client-p256.key"
    hmd_device_line chsrv-mldsa-device-ca "CA"
    echo "ok   chsrv-mldsa-client-ca"
    CHSRV_AES_TESTS="$CHSRV_AES_TESTS + chapulin server mldsa87 x10 + mldsa87 client certificates x8"
else
    skip "chapulin server mldsa87 tests: bin/tlsserver_aes is absent or $("$OPENSSL" version) lists no mldsa87"
fi
# --- The host server's fifth group, secp521r1, which it selects last
# (docs/decisions.md 261). bin/tlsserver_aes is a host server object, so it
# holds the group, and the server's own "group:" line says which one ran.
# s_client shares the first group it lists alone. Args: label, the group
# code the server must report, then the s_client arguments. ---
chsrv_p521_group() {
    local label=$1 group=$2
    shift 2
    printf '%s\n' 'grupo' | "$OPENSSL" s_client -connect "127.0.0.1:$PORT_CHSRV_P521" -tls1_3 \
        -ign_eof "$@" > "$DIR/$label.log" 2>&1 || {
        echo "FAIL $label: s_client exited nonzero"
        cat "$DIR/$label.log" "$CHSRV_P521_LOG"
        exit 1
    }
    if ! grep -q '^opurg$' "$DIR/$label.log" ||
        [ "$(grep '^group: ' "$CHSRV_P521_LOG" | tail -1)" != "group: $group" ]; then
        echo "FAIL $label: want the server to select group $group and answer 'opurg'"
        cat "$DIR/$label.log" "$CHSRV_P521_LOG"
        exit 1
    fi
}
# A HelloRetryRequest before the ServerHello: two ServerHellos in the trace.
chsrv_p521_retried() {
    [ "$(grep -c '<<< TLS 1.3, Handshake \[length [0-9a-f]*\], ServerHello' "$DIR/$1.log")" = 2 ] || {
        echo "FAIL $1: want a HelloRetryRequest before the ServerHello"
        cat "$DIR/$1.log"
        exit 1
    }
}
if [ -x ./bin/tlsserver_aes ]; then
    CHSRV_BIN=./bin/tlsserver_aes start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
    PORT_CHSRV_P521=$SRV_PORT
    CHSRV_P521_LOG=$SRV_LOG
    # secp521r1 alone, listed and shared: the server selects it.
    chsrv_p521_group chsrv-p521 0x0019 -groups secp521r1
    # secp256r1 first and shared: the server prefers it to secp521r1.
    chsrv_p521_group chsrv-p521-after-p256 0x0017 -groups P-256:secp521r1
    # secp521r1 shared and secp256r1 listed after it: a HelloRetryRequest
    # asks for secp256r1.
    chsrv_p521_group chsrv-p521-retry-p256 0x0017 -groups secp521r1:P-256 -msg
    chsrv_p521_retried chsrv-p521-retry-p256
    # A set of secp521r1 alone, and a client that shares secp256r1 and lists
    # secp521r1 after it: a HelloRetryRequest asks for secp521r1, and the
    # second hello's cookie names it.
    CHSRV_GROUPS=0019 CHSRV_BIN=./bin/tlsserver_aes start_chserver "$DIR/cert.der" "$PRIV" "$PUB"
    PORT_CHSRV_P521=$SRV_PORT
    CHSRV_P521_LOG=$SRV_LOG
    chsrv_p521_group chsrv-p521-set-retry 0x0019 -groups P-256:secp521r1 -msg
    chsrv_p521_retried chsrv-p521-set-retry
    CHSRV_AES_TESTS="$CHSRV_AES_TESTS + chapulin server secp521r1 x4"
fi
[ -x ./bin/tlsserver_aes_extern ] || {
    echo "FAIL e2e chsrv-aes-extern: bin/tlsserver_aes_extern is absent; make ci-slow builds it"
    exit 1
}
chsrv_aes_tests ./bin/tlsserver_aes_extern chsrv-aes-extern TLS_CHACHA20_POLY1305_SHA256
CHSRV_AES_TESTS="$CHSRV_AES_TESTS + chapulin server aesgcm AES=extern x7"

echo "e2e: record + psk + tickets + resumption + pinned ecdsa + chapulin server resume x2 + chapulin server x25519 + chapulin server secp256r1 x2${CHSRV_PQ_TESTS} + pinned rsa + require-pq refused + rotation + ca rsa x2 + ca ecdsa x2 + ca rotation + ca negatives x3${EPOCH_TESTS} + webpki rsa + webpki-resume x3 + webpki-rpk x8 + webpki ecdsa x2 + webpki negatives x4 + webpki alpn x3 + webpki-secp256r1 x2${GO_TESTS}${OPENSSL_PQ_TESTS}${CNSA2_TESTS}${CNSA2_MLDSA_TESTS}${MLDSA_TESTS}${AES_SUITE_TESTS}${CHSRV_AES_TESTS} + examples x4 OK"
