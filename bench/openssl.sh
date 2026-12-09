# shellcheck shell=bash
# The OpenSSL a bench times beside chapulin on the same machine.
# bench/record.sh and bench/primitives.sh source this file.
#
# openssl_find prints the OpenSSL a bench times. The charts of each release
# compare chapulin with OpenSSL's 4.x line, the release tools/toolchain.env
# pins as OPENSSL_4_VERSION, which the bench workflow puts on PATH
# (docs/decisions.md 302). The search takes OPENSSL from the environment
# first, so a caller can name a build of OpenSSL 3 or 4. Then it takes the
# first OpenSSL 4 on Homebrew's paths, then on PATH. It prints nothing when
# it finds none, and the caller then writes no OpenSSL row. test/e2e.sh
# searches for OpenSSL 3, so a bench and the e2e suite can take two builds.
openssl_find() {
    local candidate
    if [ -n "${OPENSSL:-}" ] && command -v "$OPENSSL" >/dev/null 2>&1 &&
        "$OPENSSL" version 2>/dev/null | grep -q '^OpenSSL [34]\.'; then
        printf '%s\n' "$OPENSSL"
        return 0
    fi
    for candidate in /opt/homebrew/opt/openssl/bin/openssl /usr/local/opt/openssl/bin/openssl \
        openssl; do
        if command -v "$candidate" >/dev/null 2>&1 &&
            "$candidate" version 2>/dev/null | grep -q '^OpenSSL 4\.'; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 0
}

# The name and version of the binary openssl_find printed, such as
# "OpenSSL 4.1.1": the build column of every row that binary fills.
openssl_label() { # $1 = the binary
    "$1" version | awk '{ print $1 " " $2 }'
}
