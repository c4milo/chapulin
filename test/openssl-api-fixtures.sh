#!/usr/bin/env bash
# Writes test/openssl_api_fixtures/: the test identity that the tests of
# the OpenSSL API (test/openssl_api_test.c, test/openssl-api.sh) run
# under. The files are committed, so `make check` needs no openssl
# binary. Run this script again only to replace them: with no argument it
# writes every file, with `names` the three names_ files alone, with
# `clients` the files of a server's clients alone, with `serials` the
# five serial_ files alone, with `refused` the two files that the layer
# refuses, with `text` the six text_ files alone, and with `dh` the four
# dh_ files alone.
#
#   root.pem        a P-256 root, which the tests' clients trust
#   other_root.pem  a second P-256 root, which signed nothing
#   chain.pem       a P-256 leaf for layer.example.test and localhost,
#                   under root.pem
#   key.pem         its key, PKCS #8, as `openssl genpkey` writes it
#   rsa_chain.pem   an RSA-2048 leaf for the same names, under root.pem
#   rsa_key.pem     its key, PKCS #8
#   names_root.pem  a P-256 root of its own
#   names_chain.pem a P-256 leaf under names_root.pem, whose subject has
#                   five attributes, two of them in one set, and whose
#                   subjectAltName has nine names of seven kinds
#   names_key.pem   its key
#   client_root.pem a P-256 root of its own, which a server that asks its
#                   clients for a certificate trusts
#   client_chain.pem a P-256 leaf under client_root.pem with keyUsage
#                   digitalSignature and extendedKeyUsage clientAuth,
#                   which chapulin's server takes
#   client_key.pem  its key
#   client_plain_chain.pem a P-256 leaf under client_root.pem with no
#                   keyUsage and no extendedKeyUsage, as many private CAs
#                   issue one, which chapulin's server refuses
#   client_plain_key.pem its key
#   ca_names.pem    root.pem, other_root.pem and root.pem again: three
#                   certificates with two subjects
#   serial_root.pem a P-256 root of its own
#   serial_chain.pem a P-256 leaf for layer.example.test under
#                   serial_root.pem, whose serial number is 20 bytes with
#                   the top bit set, the longest that RFC 5280 admits
#   serial_key.pem  the key of the three serial_ leaves
#   serial_negative_chain.pem a leaf of the same key whose serial number
#                   is -129, which RFC 5280 forbids and OpenSSL reads
#   serial_zero_chain.pem a leaf of the same key whose serial number is 0
#   revocation_list.pem a certificate revocation list with no entry,
#                   under a root that signed nothing else: the layer
#                   takes no such list
#   password_key.pem key.pem under the password "layer": the layer reads
#                   no key under a password
#   text_key.pem    the key of the five text_ certificates
#   text_chain.pem  a certificate that signed itself, whose subject has
#                   each character RFC 2253 escapes, a control character,
#                   characters of two and of three bytes of UTF-8, and
#                   two attributes in one set
#   text_bmp_chain.pem the same key with a subject in BMPStrings
#   text_t61_chain.pem the same key with a subject in T61Strings
#   text_unknown_chain.pem the same key with an attribute of the type
#                   1.2.3.4.5, which the layer has no name for
#   text_bad_chain.pem text_t61_chain.pem with each T61String's tag
#                   changed to a UTF8String's, so its subject holds bytes
#                   that are no UTF-8. Its signature does not verify,
#                   and no test verifies it
#   dh_params.pem   the DH parameters of RFC 7919's group ffdhe2048, as
#                   `openssl genpkey -genparam` writes them
#   dh_crlf_params.pem the same block with a carriage return before each
#                   line break
#   dh_mixed.pem    a line of text, root.pem, dh_params.pem and the
#                   parameters of ffdhe3072: two blocks of DH parameters
#                   after a block of another label
#   dh_x942_params.pem the X9.42 parameters of RFC 5114's group of 2048
#                   bits with a subgroup of 224, whose label the layer
#                   does not read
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

# The identity the tests read a certificate's names from. Its subject
# and its names are test/openssl_api_names_tests.h's expected values.
make_names() {
    make_root names_root "OpenSSL API names root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out names_key.pem
    "$OPENSSL" req -new -key names_key.pem -multivalue-rdn \
        -subj "/C=CO/O=Example Org/OU=first+CN=second of one set/CN=layer.example.test" -out leaf.csr
    printf '%s\n' \
        "subjectAltName=DNS:layer.example.test,DNS:*.example.test,IP:192.0.2.7,IP:2001:db8::7,email:admin@example.test,URI:https://example.test/a,RID:1.2.3.4,dirName:directory,otherName:1.3.6.1.4.1.311.20.2.3;UTF8:user@example.test" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" "[directory]" "O=Directory" "CN=entry" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA names_root.pem -CAkey names_root.key -CAcreateserial \
        -days "$DAYS" -sha256 -extfile leaf.cnf -out names_chain.pem
    rm -f names_root.key names_root.srl leaf.csr leaf.cnf
}

# The identities of a server's clients (docs/decisions.md 254), and the
# bundle test/openssl_api_client_auth_tests.h reads names from.
make_clients() {
    make_root client_root "OpenSSL API client root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client_key.pem
    "$OPENSSL" req -new -key client_key.pem -subj "/O=chapulin test/CN=test client" -out leaf.csr
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=clientAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA client_root.pem -CAkey client_root.key -CAcreateserial \
        -days "$DAYS" -sha256 -extfile leaf.cnf -out client_chain.pem
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client_plain_key.pem
    "$OPENSSL" req -new -key client_plain_key.pem -subj "/O=chapulin test/CN=plain client" \
        -out leaf.csr
    printf '%s\n' "basicConstraints=critical,CA:FALSE" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA client_root.pem -CAkey client_root.key -CAcreateserial \
        -days "$DAYS" -sha256 -extfile leaf.cnf -out client_plain_chain.pem
    cat root.pem other_root.pem root.pem > ca_names.pem
    rm -f client_root.key client_root.srl leaf.csr leaf.cnf
}

# The leaves test/openssl_api_serial_tests.h reads serial numbers from.
# Each number here is that file's expected value.
make_serial_leaf() { # $1: serial number, $2: chain file
    "$OPENSSL" x509 -req -in leaf.csr -CA serial_root.pem -CAkey serial_root.key \
        -set_serial "$1" -days "$DAYS" -sha256 -extfile leaf.cnf -out "$2"
}

make_serials() {
    make_root serial_root "OpenSSL API serial root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out serial_key.pem
    "$OPENSSL" req -new -key serial_key.pem -subj "/CN=layer.example.test" -out leaf.csr
    printf '%s\n' "subjectAltName=DNS:layer.example.test,DNS:localhost" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" > leaf.cnf
    make_serial_leaf 0xffeeddccbbaa99887766554433221100ffeeddcc serial_chain.pem
    make_serial_leaf -129 serial_negative_chain.pem
    make_serial_leaf 0 serial_zero_chain.pem
    rm -f serial_root.key leaf.csr leaf.cnf
}

# The two files the layer refuses (docs/openssl.md): a certificate
# revocation list, and a key under a password. make_refused reads
# key.pem, so the full run calls it after that file is written.
make_refused() {
    make_root revocation_root "OpenSSL API revocation root"
    : > index.txt
    printf '%s\n' "[ca]" "default_ca=layer" "[layer]" "database=index.txt" "default_md=sha256" \
        "default_crl_days=$DAYS" > revocation.cnf
    "$OPENSSL" ca -gencrl -config revocation.cnf -cert revocation_root.pem \
        -keyfile revocation_root.key -out revocation_list.pem
    "$OPENSSL" pkcs8 -topk8 -v2 aes-256-cbc -passout pass:layer -in key.pem -out password_key.pem
    rm -f revocation_root.key revocation_root.pem index.txt index.txt.attr revocation.cnf
}

# The certificates test/openssl_api_text_tests.h prints names of. Each
# signs itself: a server loads it as its own, and no client verifies it.
# The subjects are that file's expected texts.
make_text_leaf() { # $1: string_mask, $2: chain file, then the lines of the subject
    local mask=$1 out=$2
    shift 2
    {
        printf '%s\n' "[req]" "distinguished_name = dn" "prompt = no" "utf8 = yes" \
            "string_mask = $mask" "[dn]"
        printf '%b\n' "$@"
    } > text.cnf
    "$OPENSSL" req -x509 -new -key text_key.pem -config text.cnf -days "$DAYS" -out "$out"
}

# The files test/openssl_api_dh_tests.h reads. A named group's parameters
# are the same bytes on every run. make_dh reads root.pem, so the full
# run calls it after that file is written.
make_dh() {
    "$OPENSSL" genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out dh_params.pem
    "$OPENSSL" genpkey -genparam -algorithm DH -pkeyopt group:ffdhe3072 -out dh_second.pem
    "$OPENSSL" genpkey -genparam -algorithm DHX -pkeyopt group:dh_2048_224 -out dh_x942_params.pem
    sed 's/$/\r/' dh_params.pem > dh_crlf_params.pem
    { echo "Two blocks of DH parameters after a certificate"; cat root.pem dh_params.pem dh_second.pem; } \
        > dh_mixed.pem
    rm -f dh_second.pem
}

make_text() {
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out text_key.pem
    make_text_leaf utf8only text_chain.pem 'C = CO' 'O = "A, B+C"' '0.OU = "#hash"' \
        '1.OU = " lead and trail "' '2.OU = "say \\"q\\" <x>; y\\\\z = w"' \
        '3.OU = "tab\there"' 'CN = "\xc3\xb1and\xc3\xba \xe6\x97\xa5\xe6\x9c\xac"' '+UID = u1' \
        'emailAddress = a@b.c'
    make_text_leaf MASK:0x800 text_bmp_chain.pem 'O = "A, B"' \
        'CN = "\xc3\xb1and\xc3\xba \xe6\x97\xa5"'
    make_text_leaf MASK:0x4 text_t61_chain.pem 'O = "A, B"' 'CN = "\xc3\xb1and\xc3\xba"'
    # A number and a dot before a field's name only order the fields, so
    # the type 1.2.3.4.5 takes such a prefix.
    make_text_leaf utf8only text_unknown_chain.pem '0.1.2.3.4.5 = value' 'CN = x'
    # The T61String of 5 bytes is the common name, in the subject and in
    # the issuer: tag 0x14, length 5, then the byte 0xf1. OpenSSL reads no
    # certificate whose UTF8String holds other bytes than UTF-8, so
    # Python writes the PEM.
    "$OPENSSL" x509 -in text_t61_chain.pem -outform DER | python3 -c '
import base64, sys, textwrap
der = sys.stdin.buffer.read()
assert der.count(b"\x14\x05\xf1") == 2
text = base64.b64encode(der.replace(b"\x14\x05\xf1", b"\x0c\x05\xf1")).decode()
print("-----BEGIN CERTIFICATE-----")
print("\n".join(textwrap.wrap(text, 64)))
print("-----END CERTIFICATE-----")' > text_bad_chain.pem
    rm -f text.cnf
}

if [ "${1:-}" = names ]; then
    make_names
    exit 0
fi
if [ "${1:-}" = clients ]; then
    make_clients
    exit 0
fi
if [ "${1:-}" = serials ]; then
    make_serials
    exit 0
fi
if [ "${1:-}" = refused ]; then
    make_refused
    exit 0
fi
if [ "${1:-}" = text ]; then
    make_text
    exit 0
fi
if [ "${1:-}" = dh ]; then
    make_dh
    exit 0
fi
make_root root "OpenSSL API test root"
make_root other_root "OpenSSL API other root"
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
make_leaf key.pem chain.pem
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_key.pem
make_leaf rsa_key.pem rsa_chain.pem
make_names
make_clients
make_serials
make_refused
make_text
make_dh
# The roots' keys signed what they had to sign, and no test reads them.
rm -f root.key other_root.key root.srl leaf.csr leaf.cnf
