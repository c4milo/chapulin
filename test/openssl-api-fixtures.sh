#!/usr/bin/env bash
# Writes test/openssl_api_fixtures/: the test identity that the tests of
# the OpenSSL API (test/openssl_api_test.c, test/openssl-api.sh) run
# under. The files are committed, so `make check` needs no openssl
# binary. Run this script again only to replace them.
#
#   root.pem        a P-256 root, which the tests' clients trust
#   other_root.pem  a second P-256 root, which signed nothing
#   chain.pem       a P-256 leaf for layer.example.test and localhost,
#                   under root.pem
#   key.pem         its key, PKCS #8, as `openssl genpkey` writes it
#   rsa_chain.pem   an RSA-2048 leaf for the same names, under root.pem
#   rsa_key.pem     its key, PKCS #8
#
# Each certificate is valid from the day it is made for 36,500 days, so
# no test meets an expired one. The keys are test keys: they sign for
# names no public root certifies, and anybody may read them.
set -euo pipefail
cd "$(dirname "$0")/openssl_api_fixtures"
OPENSSL=${OPENSSL:-openssl}
DAYS=36500

make_root() { # $1: file stem, $2: common name
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"
    "$OPENSSL" req -x509 -new -key "$1.key" -sha256 -days "$DAYS" -subj "/O=chapulin test/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$1.pem"
}

make_leaf() { # $1: key file, $2: chain file
    "$OPENSSL" req -new -key "$1" -subj "/CN=layer.example.test" -out leaf.csr
    printf '%s\n' "subjectAltName=DNS:layer.example.test,DNS:localhost" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial \
        -days "$DAYS" -sha256 -extfile leaf.cnf -out "$2"
}

make_root root "OpenSSL API test root"
make_root other_root "OpenSSL API other root"
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
make_leaf key.pem chain.pem
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_key.pem
make_leaf rsa_key.pem rsa_chain.pem
# The roots' keys signed what they had to sign, and no test reads them.
rm -f root.key other_root.key root.srl leaf.csr leaf.cnf
