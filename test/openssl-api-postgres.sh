#!/usr/bin/env bash
# Builds PostgreSQL against the OpenSSL API and runs its server, psql and
# its own SSL suite over it, at each line of the API (docs/openssl.md, "The
# programs it is built toward"; docs/decisions.md 256).
#
#   test/openssl-api-postgres.sh        lines 3 and 4
#   test/openssl-api-postgres.sh 4      line 4 alone
#
# For each line it:
#
#   1. Configures PostgreSQL with --with-ssl=openssl over a prefix that
#      holds the layer's headers and its two archives, and requires
#      configure to find the OpenSSL functions this script names. Its
#      assertions are on, because one in libpq calls OpenSSL. It
#      builds the server, libpq, psql and contrib/sslinfo with -Werror.
#      The layer's headers are plain headers there, so a warning in one
#      fails the build too. Each header of OpenSSL that PostgreSQL names
#      and the layer lacks is a stub that stops a compile, no file of the
#      build may read a header of another OpenSSL, and no program may link
#      a shared libssl or libcrypto.
#   2. Starts the server under the layer's P-256 test identity, with
#      `cert` authentication and X25519MLKEM768 as its one group. psql
#      connects over TLS 1.3 with an ECDSA P-256 and with an RSA client
#      certificate, and pg_stat_ssl names each client and its serial
#      number. psql fails with a wrong host name, with a wrong root, with
#      no root under sslmode=require, with no client certificate, with the
#      key of another certificate, with a certificate the server refuses,
#      and with a server of ML-KEM-1024 alone, each with its message.
#   3. Runs the suite, src/test/ssl. test/openssl_api_postgres_tests.txt
#      names each case that must fail, with its cause, and the script reads
#      each cause back in the case's message. Every other case must pass.
#
# It makes two edits, both in the suite's tree. 001_ssltests.pl's block
# that loads a key under a password with the right password loads the
# same certificate's key with no password, because chapulin reads no key
# under a password. And each key file of the suite in PKCS #1 form, PEM or
# DER, is written again as PKCS #8 in the same form, the form chapulin
# reads (docs/decisions.md 184): openssl pkcs8 writes the same key.
#
# It fetches PostgreSQL once, at the commit that tools/toolchain.env pins,
# into bin/openssl-api-postgres/. A commit's id is the hash of its
# content, so git checks the fetch. It needs a C compiler, make, flex,
# bison, perl with IPC::Run, openssl, git and, on the first run, the
# network. initdb refuses to run as root, so the script does too. A
# missing tool is a skip on a development machine and a failure on CI.
# The nightly runs it.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=tools/toolchain.env
. tools/toolchain.env

skip() {
    if [ -n "${CI:-}" ]; then
        echo "FAIL openssl-api-postgres: CI must not skip: $1" >&2
        exit 1
    fi
    echo "SKIP openssl-api-postgres: $1"
    exit 0
}

fail() {
    echo "FAIL openssl-api-postgres: $1" >&2
    exit 1
}

LINES=${*:-3 4}
for line in $LINES; do
    case $line in
    3 | 4) ;;
    *) fail "no line $line of the API: name 3 or 4" ;;
    esac
done
for tool in make flex bison perl openssl git; do
    command -v "$tool" > /dev/null 2>&1 || skip "no $tool"
done
perl -MIPC::Run -e 1 > /dev/null 2>&1 || skip "no IPC::Run, which PostgreSQL's TAP suites need"
[ "$(id -u)" != 0 ] || skip "initdb refuses to run as root"
case "$(uname -m)" in
x86_64 | aarch64 | arm64) ;;
*) skip "the layer sits on a host object: arm64 or x86-64" ;;
esac

CACHE=bin/openssl-api-postgres
SOURCE=$CACHE/postgres
CASES=test/openssl_api_postgres_tests.txt
FIXTURES=test/openssl_api_fixtures
# The axes of the layer's object, as test/openssl-api.sh and the Makefile's
# OPENSSL_API_AXES name them.
AXES="RAND=session TRUST=webpki TRANSPORT=tcp-nonblocking ROLE=both SUITE=aesgcm EXPORTER=on TX_RECORD=16384 HASH=on SCRAM=on X509_FIELDS=on"
JOBS=$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 2)
# The work directory's real path, since the build records each header by
# the path of the prefix that the compiler read it through.
WORK=$(cd "$(mktemp -d)" && pwd -P)
SERVER_DATA=
cleanup() {
    if [ -n "$SERVER_DATA" ]; then
        "$SERVER_BIN/pg_ctl" -D "$SERVER_DATA" -m immediate -w stop > /dev/null 2>&1 || true
    fi
    case "$WORK" in
    /*/*) [ -d "$WORK" ] && rm -rf "$WORK" ;;
    esac
}
trap cleanup EXIT

# Fetches PostgreSQL at the pinned commit, once.
fetch_postgres() {
    if [ "$(git -C "$SOURCE" rev-parse HEAD 2> /dev/null)" = "$OPENSSL_API_POSTGRES_COMMIT" ]; then
        return
    fi
    mkdir -p "$SOURCE"
    git -C "$SOURCE" init -q
    git -C "$SOURCE" fetch -q --depth 1 https://github.com/postgres/postgres \
        "$OPENSSL_API_POSTGRES_COMMIT" || skip "cannot fetch PostgreSQL at $OPENSSL_API_POSTGRES_COMMIT"
    git -C "$SOURCE" checkout -q FETCH_HEAD
    [ "$(git -C "$SOURCE" rev-parse HEAD)" = "$OPENSSL_API_POSTGRES_COMMIT" ] ||
        fail "PostgreSQL is not at the commit tools/toolchain.env pins"
}

# Changes the suite's block that loads a key under a password with the
# right password to load the same certificate's key with no password.
edit_password_block() {
    local file=$WORK/src/src/test/ssl/t/001_ssltests.pl
    perl -e '
        local $/;
        my $text = <STDIN>;
        my $count = $text =~ s/(\tcafile => .root\+client_ca.,\n)\tkeyfile => .server-password.,\n(\tpassphrase_cmd => .echo secret1.,\n)/$1\tkeyfile => \x27server-cn-only\x27,\n$2/g;
        die "the block holds no one key under the right password\n" unless $count == 1;
        print $text;' < "$file" > "$file.new" ||
        fail "001_ssltests.pl holds no one block of the right password: read it again for this PostgreSQL"
    mv "$file.new" "$file"
}

# Whether the file $1 starts as the DER of a PKCS #1 RSAPrivateKey (RFC
# 8017 appendix A.1.2): a SEQUENCE whose version 0 comes before the
# modulus, an INTEGER. A PKCS #8 key has an AlgorithmIdentifier there, a
# SEQUENCE.
pkcs1_der() {
    local start
    start=$(head -c 8 "$1" | od -An -tx1 | tr -d ' \n')
    [[ $start == 3082????02010002 ]]
}

# Writes each key file of the suite in PKCS #1 form again as PKCS #8: a PEM
# file as PEM, and a DER file as DER.
convert_keys() {
    local key count=0 der=0
    for key in "$WORK"/src/src/test/ssl/ssl/*.key; do
        if LC_ALL=C awk 'NR == 1 { exit $0 != "-----BEGIN RSA PRIVATE KEY-----" }' "$key"; then
            openssl pkcs8 -topk8 -nocrypt -in "$key" -out "$key.new" ||
                fail "openssl cannot write ${key##*/} as PKCS #8"
        elif pkcs1_der "$key"; then
            openssl pkcs8 -topk8 -nocrypt -inform DER -in "$key" -outform DER -out "$key.new" ||
                fail "openssl cannot write ${key##*/} as PKCS #8 DER"
            der=$((der + 1))
        else
            continue
        fi
        mv "$key.new" "$key"
        count=$((count + 1))
    done
    [ "$count" -gt "$der" ] || fail "the suite holds no PEM key in PKCS #1 form: read the header again"
    [ "$der" -gt 0 ] || fail "the suite holds no DER key in PKCS #1 form: read the header again"
    echo "ok   PostgreSQL $OPENSSL_API_POSTGRES_RELEASE: $count keys of the suite written as" \
        "PKCS #8, $der of them DER"
}

# Copies PostgreSQL's tree to the work directory and makes the two edits.
prepare_source() {
    mkdir -p "$WORK/src"
    git -C "$SOURCE" archive HEAD | tar -x -C "$WORK/src"
    edit_password_block
    convert_keys
}

# Each header of OpenSSL that PostgreSQL's sources name.
postgres_headers() {
    grep -rhoE 'openssl/[A-Za-z0-9_]+\.h' "$WORK/src/src" "$WORK/src/contrib" --include='*.c' \
        --include='*.h' | sed 's|^openssl/||' | sort -u
}

# The prefix of one line: the layer's headers, a stub for each header that
# PostgreSQL names and the layer lacks, and the layer's two archives.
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

# Configures, builds and installs PostgreSQL over one line's prefix, in a
# build directory of its own.
build_postgres() { # $1 = line
    local build=$WORK/build$1 prefix=$WORK/prefix$1
    mkdir -p "$build"
    (cd "$build" && "$WORK/src/configure" --prefix="$WORK/install$1" --with-ssl=openssl \
        --enable-cassert --enable-tap-tests --enable-depend \
        --without-icu --without-readline --without-zlib \
        CPPFLAGS="-I$prefix/include -DCH_OPENSSL_API=$1" LDFLAGS="-L$prefix/lib") \
        > "$WORK/configure$1.log" 2>&1 || {
        tail -30 "$WORK/configure$1.log" >&2
        fail "configure cannot configure PostgreSQL over the layer at API $1"
    }
    { make -C "$build" -s -j"$JOBS" COPT=-Werror && make -C "$build/contrib/sslinfo" -s COPT=-Werror &&
        make -C "$build" -s install && make -C "$build/contrib/sslinfo" -s install; } \
        > "$WORK/build$1.log" 2>&1 || {
        grep -E 'error|warning' "$WORK/build$1.log" | head -30 >&2
        fail "PostgreSQL does not build against the layer at API $1, with no warning"
    }
    echo "ok   API $1: the server, libpq, psql and sslinfo build with no warning"
}

# The OpenSSL functions that configure looks for, as pg_config.h records
# each. It finds every one but SSL_CTX_set_cert_cb, and the suite then
# takes the paths of a library without it (docs/openssl.md).
check_configure() { # $1 = line
    local expected found
    expected=$(printf '%s\n' '#define HAVE_LIBCRYPTO 1' '#define HAVE_LIBSSL 1' \
        '#define HAVE_SSL_CTX_SET_CIPHERSUITES 1' '#define HAVE_SSL_CTX_SET_KEYLOG_CALLBACK 1' \
        '#define HAVE_SSL_CTX_SET_NUM_TICKETS 1' '#define HAVE_X509_GET_SIGNATURE_INFO 1' \
        '#define USE_OPENSSL 1' '/* #undef HAVE_SSL_CTX_SET_CERT_CB */' | LC_ALL=C sort)
    found=$(grep -E '^(#define|/\* #undef) (HAVE_LIB(CRYPTO|SSL)|HAVE_SSL_CTX_SET_[A-Z_]+|HAVE_X509_[A-Z_]+|USE_OPENSSL)\b' \
        "$WORK/build$1/src/include/pg_config.h" | LC_ALL=C sort)
    [ "$found" = "$expected" ] ||
        fail "configure at API $1 found other OpenSSL functions: $(printf '%s' "$found" | tr '\n' ';')"
    echo "ok   API $1: configure finds each OpenSSL function but SSL_CTX_set_cert_cb"
}

# Requires each OpenSSL header of the build to be one of the prefix's. A
# list that names no header of the prefix is a build that recorded no
# header at all, and fails too.
check_headers() { # $1 = line
    local inside=$WORK/prefix$1/include/openssl/ outside read
    find "$WORK/build$1" -name '*.Po' -exec cat {} + |
        grep -oE '[^ :\\]*openssl/[A-Za-z0-9_]+\.h' | sort -u > "$WORK/deps$1.txt" || true
    read=$(grep -cxF "${inside}ssl.h" "$WORK/deps$1.txt" || true)
    [ "$read" = 1 ] || fail "no file of the build at API $1 read the layer's <openssl/ssl.h>"
    outside=$(grep -vF "$inside" "$WORK/deps$1.txt" || true)
    [ -z "$outside" ] || fail "the build at API $1 read another OpenSSL's headers: $outside"
    echo "ok   API $1: the build read the layer's <openssl/ssl.h>, and no other OpenSSL's headers"
}

# The shared libraries that a program or a library loads.
shared_libraries() { # $1 = file
    if command -v ldd > /dev/null 2>&1; then
        ldd "$1"
    else
        otool -L "$1"
    fi
}

check_links() { # $1 = line
    local install=$WORK/install$1 file libpq
    libpq=
    for file in "$install/lib/libpq.so" "$install/lib/libpq.dylib"; do
        [ -f "$file" ] && libpq=$file
    done
    [ -n "$libpq" ] || fail "the install at API $1 holds no shared libpq"
    for file in "$install/bin/postgres" "$install/bin/psql" "$libpq"; do
        if grep -qE 'lib(ssl|crypto)[.-]' < <(shared_libraries "$file"); then
            fail "${file##*/} at API $1 loads a shared OpenSSL"
        fi
    done
    echo "ok   API $1: postgres, psql and libpq load no shared OpenSSL"
}

# A TCP port of the loopback that no socket holds now.
free_port() {
    perl -MIO::Socket::INET -e '
        my $socket = IO::Socket::INET->new(Listen => 1, LocalAddr => "127.0.0.1", LocalPort => 0)
            or die "no free port\n";
        print $socket->sockport, "\n";'
}

# Starts a server of the line's install under the layer's P-256 test
# identity. It asks each client for a certificate under the two clients'
# roots, and `cert` authentication maps each client's common name to the
# user postgres. It holds X25519MLKEM768 alone, so each connection that
# psql makes runs the hybrid key exchange (docs/openssl.md, "Groups").
start_server() { # $1 = line
    local data=$WORK/data$1
    SERVER_BIN=$WORK/install$1/bin
    PORT=$(free_port)
    "$SERVER_BIN/initdb" -D "$data" -A trust -U postgres > "$WORK/initdb$1.log" 2>&1 || {
        tail -20 "$WORK/initdb$1.log" >&2
        fail "initdb failed at API $1"
    }
    cp "$FIXTURES/chain.pem" "$data/server.crt"
    cp "$FIXTURES/key.pem" "$data/server.key"
    chmod 600 "$data/server.key"
    cat "$FIXTURES/client_root.pem" "$FIXTURES/client_rsa_root.pem" > "$data/clients.pem"
    printf '%s\n' "listen_addresses = '127.0.0.1'" "port = $PORT" \
        "unix_socket_directories = '$WORK'" "ssl = on" "ssl_ca_file = 'clients.pem'" \
        "ssl_groups = 'X25519MLKEM768'" >> "$data/postgresql.conf"
    printf '%s\n' 'local all all trust' 'hostssl all all 127.0.0.1/32 cert map=names' \
        > "$data/pg_hba.conf"
    printf '%s\n' 'names "test client" postgres' 'names "rsa client" postgres' \
        > "$data/pg_ident.conf"
    SERVER_DATA=$data
    "$SERVER_BIN/pg_ctl" -D "$data" -l "$WORK/server$1.log" -w start > /dev/null || {
        tail -20 "$WORK/server$1.log" >&2
        fail "the server does not start under the layer's test identity at API $1"
    }
    "$SERVER_BIN/psql" -h "$WORK" -p "$PORT" -U postgres -d postgres -qc 'create extension sslinfo' ||
        fail "the server at API $1 cannot create the extension sslinfo"
}

stop_server() {
    "$SERVER_BIN/pg_ctl" -D "$SERVER_DATA" -w stop > /dev/null
    SERVER_DATA=
}

# Runs psql with the connection string of one case and a query of the
# connection's own row of pg_stat_ssl and of the server's groups.
connect() { # $1 = the case's own parameters, $2 = the query, by default the row
    "$SERVER_BIN/psql" "hostaddr=127.0.0.1 port=$PORT user=postgres dbname=postgres $1" -Atc \
        "${2:-select version, cipher, current_setting('ssl_groups'), client_dn, client_serial from pg_stat_ssl where pid = pg_backend_pid()}" 2>&1
}

# The decimal serial number of a fixture's certificate.
serial_of() { # $1 = fixture
    perl -MMath::BigInt -e 'print Math::BigInt->from_hex($ARGV[0])->bstr, "\n"' \
        "$(openssl x509 -in "$FIXTURES/$1" -noout -serial | sed 's/^serial=//')"
}

expect_connects() { # $1 = case, $2 = parameters, $3 = client's DN, $4 = its chain
    local got expected
    got=$(connect "$2") || fail "psql cannot connect with $1: $got"
    expected="TLSv1.3|TLS_AES_256_GCM_SHA384|X25519MLKEM768|$3|$(serial_of "$4")"
    [ "$got" = "$expected" ] || fail "pg_stat_ssl with $1 gives '$got', not '$expected'"
}

expect_refused() { # $1 = case, $2 = parameters, $3 = the message psql must print, $4 = query
    local got
    if got=$(connect "$2" "${4:-}"); then
        fail "psql connects with $1"
    fi
    case "$got" in
    *"$3"*) ;;
    *) fail "psql with $1 prints '$got', not '$3'" ;;
    esac
}

# Starts the server again with ML-KEM-1024 alone, which the layer's client
# does not offer, and requires psql to fail. A server that read no list
# would select X25519MLKEM768 or X25519, and psql would connect.
expect_group_refused() { # $1 = line, $2 = parameters
    echo "ssl_groups = 'MLKEM1024'" >> "$SERVER_DATA/postgresql.conf"
    "$SERVER_BIN/pg_ctl" -D "$SERVER_DATA" -l "$WORK/server$1.log" -w restart > /dev/null || {
        tail -20 "$WORK/server$1.log" >&2
        fail "the server does not start with ML-KEM-1024 alone at API $1"
    }
    expect_refused "a server of ML-KEM-1024 alone" "$2" "SSL error: tls alert handshake failure"
}

# A fixture's subjectKeyIdentifier or authorityKeyIdentifier, as openssl
# writes a keyIdentifier alone.
key_identifier_of() { # $1 = fixture, $2 = the extension's name
    openssl x509 -in "$FIXTURES/$1" -noout -ext "$2" | sed -n '2s/^ *//p'
}

# sslinfo's calls over the connection of the ECDSA client: the layer
# gives the session's version and cipher, and the client's certificate,
# serial number, names and fields. ssl_extension_info() gives each
# extension of the certificate, with OpenSSL's text of its value
# (docs/openssl.md, "A certificate's extensions").
check_sslinfo() { # $1 = parameters
    local got expected
    got=$(connect "$1" "select ssl_is_used(), ssl_version(), ssl_cipher(), ssl_client_cert_present(),
        ssl_client_serial(), ssl_client_dn(), ssl_issuer_dn(), ssl_client_dn_field('commonName'),
        ssl_client_dn_field('organizationName'), ssl_issuer_field('commonName')") ||
        fail "sslinfo's calls fail: $got"
    expected="t|TLSv1.3|TLS_AES_256_GCM_SHA384|t|$(serial_of client_chain.pem)|/O=chapulin test/CN=test client"
    expected="$expected|/O=chapulin test/CN=OpenSSL API client root|test client|chapulin test|OpenSSL API client root"
    [ "$got" = "$expected" ] || fail "sslinfo's calls give '$got', not '$expected'"
    got=$(connect "$1" "select name, value, critical from ssl_extension_info()") ||
        fail "ssl_extension_info() fails: $got"
    expected="basicConstraints|CA:FALSE|t
keyUsage|Digital Signature|t
extendedKeyUsage|TLS Web Client Authentication|f
subjectKeyIdentifier|$(key_identifier_of client_chain.pem subjectKeyIdentifier)|f
authorityKeyIdentifier|$(key_identifier_of client_chain.pem authorityKeyIdentifier)|f"
    [ "$got" = "$expected" ] || fail "ssl_extension_info() gives '$got', not '$expected'"
}

# The cases of the run with the layer's own fixtures.
fixtures_line() { # $1 = line
    local keys=$WORK/keys root="sslrootcert=$FIXTURES/root.pem" named
    # libpq refuses a key file that its group or others can read.
    mkdir -p "$keys"
    cp "$FIXTURES/client_key.pem" "$FIXTURES/client_rsa_key.pem" "$FIXTURES/key.pem" "$keys/"
    chmod 600 "$keys"/*.pem
    named="host=layer.example.test sslmode=verify-full $root"
    start_server "$1"
    expect_connects "an ECDSA P-256 client certificate" \
        "$named sslcert=$FIXTURES/client_chain.pem sslkey=$keys/client_key.pem" \
        "/O=chapulin test/CN=test client" client_chain.pem
    expect_connects "an RSA client certificate" \
        "$named sslcert=$FIXTURES/client_rsa_chain.pem sslkey=$keys/client_rsa_key.pem" \
        "/O=chapulin test/CN=rsa client" client_rsa_chain.pem
    check_sslinfo "$named sslcert=$FIXTURES/client_chain.pem sslkey=$keys/client_key.pem"
    local client="sslcert=$FIXTURES/client_chain.pem sslkey=$keys/client_key.pem"
    expect_refused "a wrong host name" \
        "host=wrong.example.test sslmode=verify-full $root $client" \
        "SSL error: certificate verify failed"
    expect_refused "a wrong root" \
        "host=layer.example.test sslmode=verify-full sslrootcert=$FIXTURES/other_root.pem $client" \
        "SSL error: certificate verify failed"
    expect_refused "no root under sslmode=require" \
        "host=layer.example.test sslmode=require sslrootcert=$WORK/none.pem $client" \
        "SSL error: certificate verify failed"
    expect_refused "no client certificate" \
        "$named sslcert=$WORK/none.crt sslkey=$WORK/none.key" \
        "FATAL:  connection requires a valid client certificate"
    expect_refused "the key of another certificate" \
        "$named sslcert=$FIXTURES/client_chain.pem sslkey=$keys/client_rsa_key.pem" \
        "could not load private key file"
    # The server's own chain carries no id-kp-clientAuth, and no root of
    # the clients signed it. The client reads the server's alert.
    expect_refused "a certificate the server refuses" \
        "$named sslcert=$FIXTURES/chain.pem sslkey=$keys/key.pem" \
        "SSL error: tls alert unsupported certificate"
    expect_group_refused "$1" "$named $client"
    stop_server
    grep -qF 'Client certificate verification failed at depth 0: certificate rejected.' \
        "$WORK/server$1.log" || fail "the server's log at API $1 holds no verdict on the refused client"
    echo "ok   API $1: psql connects over X25519MLKEM768 with an ECDSA and an RSA client" \
        "certificate, sslinfo reads the first and its extensions, and 7 cases fail"
}

# The cases of one file of the list with a word, or the cases that fail
# with the word of each.
listed() { # $1 = the file's number, $2 = word, or "fail"
    awk -v file="$1" -v word="$2" '$1 == file && ($2 == word || (word == "fail" && $2 != "stop")) {
        name = $0
        sub(/^[^ ]+ [^ ]+ /, "", name)
        print $2 "\t" name }' "$CASES"
}

# One line for each test of a regress log: its number, 1 for a pass or 0
# for a failure, its name and its diagnostic text. The log stamps each
# line with the time, and a test the suite marks TODO passes.
results_of() { # $1 = regress log
    awk '
    function flush() {
        if (number != "") {
            printf "%s\t%d\t%s\t%s\n", number, ok, name, diag
        }
    }
    { sub(/^\[[0-9:.]+\]\([0-9.]+s\) ?/, "") }
    /^(not )?ok [0-9]+( |$)/ {
        flush()
        ok = ($1 == "ok") || / # TODO /
        line = $0
        sub(/^(not )?ok /, "", line)
        number = line
        sub(/[^0-9].*$/, "", number)
        name = substr(line, length(number) + 1)
        sub(/ # (skip|TODO).*$/, "", name)
        sub(/^ - /, "", name)
        diag = ""
        next
    }
    /^#/ && number != "" { diag = diag " " $0 }
    END { flush() }' "$1"
}

# One line for each case of a regress log: its name, 1 when a test of it
# failed, and the diagnostic text of its failed tests. A case is a call of
# connect_ok or connect_fails, whose tests share its name and add a suffix.
# A test with no name is a case of its own, named by its number.
cases_of() { # $1 = regress log
    results_of "$1" | awk -F '\t' '
    {
        name = $3
        sub(/: (no stderr|matches|stdout matches|stderr matches|log matches|log does not match|exit code 0)$/, "", name)
        if (name == "") {
            name = "#" $1
        }
        if (!(name in seen)) {
            seen[name] = 1
            order[++count] = name
        }
        if ($2 == 0) {
            failed[name] = 1
            text[name] = text[name] " " $4
        }
    }
    END {
        for (i = 1; i <= count; i++) {
            printf "%s\t%d\t%s\n", order[i], failed[order[i]] + 0, text[order[i]]
        }
    }'
}

# The message that each word's case prints.
message_of() { # $1 = word
    case $1 in
    verify | no-root) echo "SSL error: certificate verify failed" ;;
    client-crl) echo "SSL error: unsupported" ;;
    tls-max) echo "could not set maximum SSL protocol version" ;;
    key) echo "could not load private key file" ;;
    no-ca) echo "SSL error: unexpected eof while reading" ;;
    *) fail "$CASES names a case with an unknown word: $1" ;;
    esac
}

# Requires each of the suite's server certificates to be one that
# chapulin's client refuses as the suite's server sends it: a version 1
# leaf, which it refuses under every root (docs/decisions.md 296), or a
# version 3 leaf alone under server_ca, which is not self-signed. chapulin
# takes no issuer from outside the peer's chain (docs/openssl.md, "The
# store"), so a root file that holds server_ca gives that leaf no path.
check_server_certificates() {
    local ssl=$WORK/src/src/test/ssl/ssl certificate text issuer ca_subject ca_issuer
    local count=0 version_one=0 alone=0
    ca_subject=$(openssl x509 -in "$ssl/server_ca.crt" -noout -subject) ||
        fail "openssl cannot read server_ca.crt"
    ca_subject=${ca_subject#subject=}
    ca_issuer=$(openssl x509 -in "$ssl/server_ca.crt" -noout -issuer)
    [ "${ca_issuer#issuer=}" != "$ca_subject" ] ||
        fail "server_ca.crt is self-signed: $CASES states a wrong cause"
    for certificate in "$ssl"/server-*.crt; do
        text=$(openssl x509 -in "$certificate" -noout -text) ||
            fail "openssl cannot read ${certificate##*/}"
        case "$text" in
        *"Version: 1 (0x0)"*)
            version_one=$((version_one + 1))
            ;;
        *)
            issuer=$(openssl x509 -in "$certificate" -noout -issuer)
            [ "${issuer#issuer=}" = "$ca_subject" ] &&
                [ "$(grep -c 'BEGIN CERTIFICATE' "$certificate")" = 1 ] ||
                fail "${certificate##*/} is no version 1 leaf and no leaf alone under server_ca: $CASES states a wrong cause"
            alone=$((alone + 1))
            ;;
        esac
        count=$((count + 1))
    done
    [ "$count" -gt 0 ] || fail "the suite holds no server certificate"
    echo "ok   PostgreSQL $OPENSSL_API_POSTGRES_RELEASE: of the suite's $count server certificates, $version_one are version 1 and $alone are leaves alone under server_ca"
}

# Requires each regress log to hold as many tests as its plan names: a
# file that stopped early holds fewer and no plan. A file that the list
# names with stop must stop after that case.
check_ran() { # $1 = line, $2 = regress log, $3 = the file's number
    local file=${2##*regress_log_} planned ran stop last
    planned=$(sed -n 's/^\[[^]]*\]([^)]*) 1\.\.\([0-9]*\)$/\1/p; s/^1\.\.\([0-9]*\)$/\1/p' "$2" | tail -1)
    ran=$(results_of "$2" | wc -l | tr -d ' ')
    stop=$(listed "$3" stop | cut -f2)
    if [ -z "$stop" ]; then
        [ -n "$planned" ] && [ "$planned" = "$ran" ] ||
            fail "at API $1 $file.pl ran $ran tests of a plan of ${planned:-none}"
        return
    fi
    last=$(cases_of "$2" | tail -1 | cut -f1)
    [ -z "$planned" ] && [ "$last" = "$stop" ] ||
        fail "at API $1 $file.pl did not stop after '$stop': its plan is ${planned:-none}, and its last case is '$last'"
}

# Holds each file's cases to the list: each listed case fails, with its
# word's message, and every other case passes.
check_file() { # $1 = line, $2 = regress log
    local file=${2##*regress_log_} number name failed text word message stale unlisted
    number=${file%%_*}
    check_ran "$1" "$2" "$number"
    cases_of "$2" > "$WORK/cases.txt"
    awk -F '\t' '$2 == 1 { print $1 }' "$WORK/cases.txt" | LC_ALL=C sort > "$WORK/failed.txt"
    listed "$number" fail | cut -f2 | LC_ALL=C sort > "$WORK/listed.txt"
    stale=$(LC_ALL=C comm -23 "$WORK/listed.txt" "$WORK/failed.txt" | tr '\n' ';')
    [ -z "$stale" ] || fail "at API $1 these cases of $file.pl in $CASES did not fail: $stale"
    unlisted=$(LC_ALL=C comm -13 "$WORK/listed.txt" "$WORK/failed.txt")
    if [ -n "$unlisted" ]; then
        printf '%s\n' "$unlisted" | while read -r name; do
            awk -F '\t' -v name="$name" '$1 == name { print "     " $1 ":" substr($3, 1, 400) }' \
                "$WORK/cases.txt" >&2
        done
        fail "at API $1 these cases of $file.pl failed, and $CASES does not name them: $(printf '%s' "$unlisted" | tr '\n' ';')"
    fi
    while IFS=$'\t' read -r word name; do
        message=$(message_of "$word")
        text=$(awk -F '\t' -v name="$name" '$1 == name { print $3 }' "$WORK/cases.txt")
        case "$text" in
        *"$message"*) ;;
        *) fail "at API $1 the case '$name' of $file.pl does not print '$message': $CASES states a wrong cause" ;;
        esac
    done < <(listed "$number" fail)
    failed=$(wc -l < "$WORK/failed.txt" | tr -d ' ')
    echo "ok   API $1: $file.pl ran $(wc -l < "$WORK/cases.txt" | tr -d ' ') cases, and the $failed that $CASES names fail"
}

suite_line() { # $1 = line
    local build=$WORK/build$1 log
    # The suite reads the system's roots in one case, and the roots that
    # the environment names would stand in for them.
    env -u SSL_CERT_FILE -u SSL_CERT_DIR PG_TEST_EXTRA=ssl \
        make -C "$build/src/test/ssl" -s check > "$WORK/suite$1.log" 2>&1 || true
    for log in 001_ssltests 002_scram 003_sslinfo; do
        [ -f "$build/src/test/ssl/tmp_check/log/regress_log_$log" ] || {
            tail -30 "$WORK/suite$1.log" >&2
            fail "the suite wrote no log of $log.pl at API $1"
        }
        check_file "$1" "$build/src/test/ssl/tmp_check/log/regress_log_$log"
    done
}

fetch_postgres
prepare_source
check_server_certificates
postgres_headers > "$WORK/headers.txt"
for line in $LINES; do
    # make check-slow runs scripts under make, and a make under another
    # prints the directory it leaves after the library's path.
    # --no-print-directory keeps the path the last line.
    # shellcheck disable=SC2086
    library=$(make -s --no-print-directory openssl-api $AXES OPENSSL_API="$line" | tail -1) ||
        fail "make openssl-api failed for API $line"
    [ -f "$library" ] || fail "make openssl-api built no library for API $line"
    make_prefix "$line" "$library"
    build_postgres "$line"
    check_configure "$line"
    check_headers "$line"
    check_links "$line"
    fixtures_line "$line"
    suite_line "$line"
done
