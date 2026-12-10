#!/usr/bin/env bash
# Writes test/openssl_api_fixtures/: the test identity that the tests of
# the OpenSSL API (test/openssl_api_test.c, test/openssl-api.sh) run
# under. The files are committed, so `make check` needs no openssl
# binary. Run this script again only to replace them: with no argument it
# writes every file, with `names` the three names_ files alone, with
# `clients` the files of a server's clients alone, with `client_kinds`
# the five files of a client's RSA and ML-DSA-87 identities alone, with
# `serials` the
# five serial_ files alone, with `refused` revocation_list.pem and the key
# under a password, with `crls` the six crl_ files alone, with `text` the
# ten text_ files alone, with `text_forms` the four of them that
# test/openssl_api_text_forms_tests.h reads, under the text_key.pem that
# is there, with `dh` the four dh_ files alone, with
# `extensions` the eighteen ext_ files alone, with `keyids` the nine
# ext_keyid_ files alone, under the ext_key.pem that is there, with
# `renewed` the four
# renewed_ files alone, with `store` the thirteen store_ files alone,
# with `pem` the two pem_ files alone, with `decode` the six decode_
# files alone, with `issued` the twenty-three issued_ files alone, with
# `info` the six info_ files alone, with `keys` the fifteen keys_
# files alone, with `parts` parts_other_root.pem alone, with
# `signature` the three signature_ files alone, with `private` the
# three private_ files alone, and with `directories` the two directories
# alone, from the root.pem, store_root.pem and crl_list.pem that are
# there.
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
#   client_rsa_root.pem a P-256 root of its own
#   client_rsa_chain.pem an RSA-2048 leaf under client_rsa_root.pem with
#                   keyUsage digitalSignature and extendedKeyUsage
#                   clientAuth, which chapulin's client presents and its
#                   server takes
#   client_rsa_key.pem its key, PKCS #8
#   client_mldsa_chain.pem an ML-DSA-87 certificate that signs itself,
#                   with extendedKeyUsage clientAuth: chapulin's client
#                   presents no ML-DSA-87 chain, and the layer refuses it
#   client_mldsa_key.pem its key, PKCS #8 with the seed and the expanded key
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
#                   under a root that signed nothing else, so it covers
#                   no client of the tests
#   crl_root.pem    a P-256 root of its own, which signs the two crl_
#                   leaves and crl_list.pem
#   crl_chain.pem   a P-256 leaf under crl_root.pem with clientAuth, whose
#                   serial number is 0x1001, which crl_list.pem lists
#   crl_current_chain.pem a leaf of the same key with clientAuth, whose
#                   serial number is 0x1002, which crl_list.pem does not
#                   list
#   crl_key.pem     the key of the two crl_ leaves
#   crl_list.pem    a v2 certificate revocation list of crl_root.pem,
#                   valid for 36,500 days, which lists 0x1001
#   crl_list.der    crl_list.pem's list in DER
#   crl_mixed.pem   crl_root.pem and crl_list.pem in one file: blocks of
#                   two labels, which the layer refuses
#   password_key.pem key.pem under the password "layer": the layer reads
#                   no key under a password
#   text_key.pem    the key of the nine text_ certificates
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
#                   that are no UTF-8. OpenSSL and the layer read no such
#                   certificate
#   text_edge_chain.pem the same key with the values whose first and
#                   last characters decide an escape: a lone '#', a lone
#                   space, two '#', a '"', and a '#' before a last space
#   text_arcs_chain.pem the same key with two attribute types that the
#                   layer has no name for and writes as arcs: one with
#                   the arc 2^64 - 1, and one whose arcs take 79
#                   characters
#   text_arcs_long_chain.pem the same key with a type whose arcs take 80
#                   characters, one more than OpenSSL writes in a name
#   text_arcs_wide_chain.pem the same key with a type that has the arc
#                   2^64, a type of 586 bytes, the most OpenSSL writes as
#                   text, and a type of 587 bytes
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
#   pem_trusted_root.pem root.pem as a TRUSTED CERTIFICATE block, which
#                   holds trust settings after the certificate
#   pem_mixed.pem   a line of text, key.pem in its older form under a
#                   password, whose block has header lines, then root.pem
#                   and chain.pem
#   ext_key.pem     the key of the seven ext_ certificates, each of which
#                   signs itself
#   ext_chain.pem   a subjectAltName of five names of four kinds,
#                   basicConstraints, keyUsage and extendedKeyUsage, and an
#                   extension of the type 1.2.3.4.5, which OpenSSL knows no
#                   printer for
#   ext_ca_chain.pem a subjectKeyIdentifier, basicConstraints with a
#                   pathLenConstraint, keyUsage with its nine bits, and
#                   extendedKeyUsage with eight purposes of three arcs
#   ext_edge_chain.pem a 5-byte IP address and an empty DNS name, the
#                   largest pathLenConstraint of 8 bytes, a keyUsage with
#                   no bit and an empty extendedKeyUsage
#   ext_unprinted_chain.pem a registeredID, a purpose the layer has no name
#                   for, a pathLenConstraint of 2^64 and a keyUsage that is
#                   not DER
#   ext_nul_chain.pem a DNS name with a byte of 0
#   ext_empty_chain.pem an empty subjectAltName
#   ext_none_chain.pem no extension
#   ext_bad_chain.pem ext_chain.pem with basicConstraints' critical flag
#                   written as FALSE, which DER leaves out, so chapulin's
#                   reader refuses its list of extensions. Its signature
#                   does not verify, and no test verifies it
#   ext_keyid_chain.pem a subjectKeyIdentifier and an
#                   authorityKeyIdentifier of a keyIdentifier alone
#   ext_keyid_issuer_chain.pem an authorityKeyIdentifier of a
#                   keyIdentifier, and an issuer of a DNS name and an IP
#                   address
#   ext_keyid_negative_chain.pem an authorityKeyIdentifier of a
#                   keyIdentifier and a negative serial number of 21 bytes
#   ext_keyid_serial_chain.pem an authorityKeyIdentifier of a serial
#                   number alone, of 4 bytes whose first is 0
#   ext_keyid_long_chain.pem an authorityKeyIdentifier of a serial number
#                   of 22 bytes
#   ext_keyid_dirname_chain.pem an authorityKeyIdentifier whose issuer is
#                   a directoryName
#   ext_keyid_empty_chain.pem an empty subjectKeyIdentifier, and an
#                   authorityKeyIdentifier of an empty keyIdentifier
#   ext_keyid_none_chain.pem a subjectKeyIdentifier that is an INTEGER,
#                   and an authorityKeyIdentifier with no field
#   ext_keyid_bad_chain.pem an authorityKeyIdentifier that is an INTEGER
#   renewed_expired.pem a P-256 root valid in 2020 alone
#   renewed_roots.pem renewed_expired.pem, then the same root renewed under
#                   its Name and its key, valid from the day it is made:
#                   two anchors that differ in their certificates alone
#                   (docs/decisions.md 263)
#   renewed_chain.pem a P-256 leaf for layer.example.test and localhost
#                   under that root
#   renewed_key.pem its key
#   store_chain.pem a P-256 leaf for layer.example.test and localhost, then
#                   the intermediate CA that signed it, under the store root
#   store_key.pem   the leaf's key
#   store_intermediate.pem the intermediate CA alone, with no
#                   authorityKeyIdentifier: its issuer is not its subject,
#                   so OpenSSL does not call it self-signed
#   store_root.pem  the store root, P-256: its authorityKeyIdentifier names
#                   its own key, so OpenSSL calls it self-signed
#   store_no_authority_root.pem the same subject and key with no
#                   authorityKeyIdentifier: self-signed
#   store_full_authority_root.pem the same subject and key, whose
#                   authorityKeyIdentifier names its key, its issuer and its
#                   serial number: self-signed
#   store_other_serial_root.pem the same, with another serial number than
#                   the one its authorityKeyIdentifier names: not self-signed
#   store_other_issuer_root.pem the same subject and key, whose
#                   authorityKeyIdentifier names another issuer: not
#                   self-signed
#   store_other_key_root.pem the same subject and key, whose
#                   authorityKeyIdentifier names another key: not
#                   self-signed
#   store_rsa_signed_root.pem the same subject and key with no
#                   authorityKeyIdentifier, signed under RSA, which does not
#                   name the type of its P-256 key: not self-signed
#   store_twice_root.pem store_root.pem with its subjectKeyIdentifier twice,
#                   which OpenSSL never takes as an issuer. Its signature
#                   does not verify, and no test verifies it
#   store_bad_key_id_root.pem the store root with a subjectKeyIdentifier
#                   that holds an INTEGER and no authorityKeyIdentifier,
#                   which OpenSSL never takes as an issuer. Its signature
#                   does not verify
#   store_bad_authority_root.pem the same with an authorityKeyIdentifier
#                   that holds an OCTET STRING and no subjectKeyIdentifier
#   roots_directory/ a directory of roots. The name of one file has the
#                   form that OpenSSL's rehash writes, 8 hexadecimal
#                   digits, a period and a number: root.pem, under the
#                   hash of its subject. Seven more files hold
#                   store_root.pem under names of no such form, which no
#                   store may read
#   lists_directory/ crl_list.pem under the name that rehash gives a
#                   list, whose number follows the letter r
#   decode_root.pem a P-256 root of its own
#   decode_chain.pem a P-256 leaf for localhost and layer.example.test
#                   under decode_root.pem, for servers and clients, whose
#                   subject's countryName is a VisibleString, which
#                   OpenSSL's d2i_X509 refuses in a name. Its signature
#                   verifies: decode_root.key signed it again after the
#                   tag changed
#   decode_key.pem  its key
#   decode_key_bits_chain.pem the same leaf before its tag changed, with 8
#                   unused bits in its key's BIT STRING, which OpenSSL's
#                   d2i_X509 refuses. Its signature does not verify, and
#                   no test verifies it
#   decode_good_chain.pem the same leaf before any change, which every
#                   decoder takes, under decode_key.pem
#   decode_bundle.pem decode_root.pem then decode_chain.pem: a file of
#                   roots that OpenSSL's loader refuses whole
#   issued_*.pem    the certificates of test/openssl_api_issued_tests.h,
#                   whose table names what X509_check_issued answers for
#                   each pair (docs/decisions.md 267):
#     issued_root.pem a P-256 root
#     issued_intermediate.pem a P-256 CA under it, serial 8
#     issued_leaf.pem a P-256 leaf under the intermediate, whose
#                   authorityKeyIdentifier names the intermediate's key
#     issued_serial_leaf.pem the same leaf, whose authorityKeyIdentifier
#                   also names the intermediate's issuer and serial number.
#                   Its own serial number is the intermediate's, 8
#     issued_reserial_intermediate.pem the intermediate's subject and key,
#                   serial 11
#     issued_twin_intermediate.pem the intermediate's subject under another
#                   P-256 key
#     issued_rsa_intermediate.pem the intermediate's subject under an RSA
#                   key, with no subjectKeyIdentifier
#     issued_signing_intermediate.pem the intermediate's subject and key,
#                   whose keyUsage sets digitalSignature alone
#     issued_cert_sign_leaf.pem the leaf's subject and key, whose keyUsage
#                   sets keyCertSign alone
#     issued_proxy.pem a proxy certificate (RFC 3820) under the leaf
#     issued_proxy_alt_name.pem the same with a subjectAltName, which
#                   OpenSSL marks invalid
#     issued_proxy_ca.pem the same with basicConstraints cA TRUE, which
#                   OpenSSL marks invalid
#     issued_pss_leaf.pem a leaf under issued_rsa_root.pem, signed under
#                   RSASSA-PSS
#     issued_bad_key_intermediate.pem the intermediate with its point moved
#                   off the curve. Its signature does not verify
#     issued_unknown_signature_leaf.pem the leaf with its signature
#                   algorithm renamed 1.2.840.10045.4.3.127, which no
#                   table names. Its signature does not verify
#     issued_p384_root.pem, issued_p521_root.pem, issued_ed25519_root.pem,
#     issued_rsa_root.pem roots that sign themselves under each key
#     issued_secp256k1_root.pem a root under secp256k1, which OpenSSL
#                   decodes and chapulin does not compute on
#     issued_signing_root.pem a P-256 root whose keyUsage sets
#                   digitalSignature alone
#     issued_no_usage_root.pem a P-256 root with no keyUsage
#     issued_bad_alt_name_root.pem a P-256 root whose subjectAltName does
#                   not decode, which OpenSSL marks invalid
#   info_*.pem      the texts of test/openssl_api_info_tests.h, whose
#                   table names what PEM_X509_INFO_read_bio gives for each:
#     info_bundle.pem a line of text, root.pem, crl_list.pem, chain.pem,
#                   dh_params.pem and revocation_list.pem: two entries of a
#                   certificate and a list each
#     info_lists.pem crl_list.pem, revocation_list.pem, then crl_root.pem
#                   under the label X509 CERTIFICATE: two entries
#     info_unapplied_list.pem a v2 list with a critical extension of the
#                   type 1.2.3.4.5, which OpenSSL reads and chapulin's
#                   server does not apply
#     info_skipped.pem a line of text, dh_params.pem, and a block of another
#                   label with header lines: no entry
#     info_header_root.pem root.pem with a header line, which OpenSSL reads
#                   as no encryption header and refuses
#     info_label_swap.pem root.pem's bytes under the label X509 CRL, which
#                   no decoder reads as a list
#   keys_*          the keys and certificates that
#                   test/openssl_api_key_tests.h and
#                   test/openssl_api_key_chain_tests.h read from memory
#                   (docs/decisions.md 277):
#     keys_key.der, keys_rsa_key.der key.pem and rsa_key.pem in PKCS #8 DER
#     keys_sec1_key.pem, keys_sec1_key.der key.pem in SEC 1, as `openssl
#                   ec` writes it
#     keys_pkcs1_key.pem, keys_pkcs1_key.der rsa_key.pem in PKCS #1, which
#                   OpenSSL reads and chapulin does not
#     keys_params_key.pem a P-256 key as `openssl ecparam -genkey` writes
#                   it: EC PARAMETERS, then EC PRIVATE KEY, which OpenSSL's
#                   PEM_read_bio_PrivateKey refuses
#     keys_p384_key.pem, keys_ed25519_key.pem keys that OpenSSL reads and
#                   chapulin does not sign with
#     keys_skipped.pem chain.pem, crl_list.pem and key.pem's public key,
#                   then key.pem: the blocks a key read skips
#     keys_chain.der chain.pem's certificate in DER
#     keys_rsa2047_chain.pem an RSA leaf of 2047 bits under keys_root.pem,
#                   one bit under OpenSSL's level 2
#     keys_rsa1024_root.pem an RSA-1024 root, a CA under the level
#     keys_weak_ca_chain.pem chain.pem, then keys_rsa1024_root.pem
#     keys_root.pem   a P-256 root of its own
#   parts_other_root.pem an RSA-2048 root that signs itself, whose two
#                   signature algorithms hold an OCTET STRING of no byte
#                   in place of their NULL, and whose key's algorithm
#                   holds a value of the context tag 0 in place of its
#                   NULL: the parameters test/openssl_api_parts_tests.h
#                   reads as V_ASN1_OTHER
#   signature_root.pem a P-256 root of its own
#   signature_p384_chain.pem a P-384 leaf under signature_root.pem with
#                   keyUsage digitalSignature and extendedKeyUsage
#                   clientAuth, which chapulin's server takes: a client
#                   that holds it signs under ecdsa_secp384r1_sha384
#   signature_p384_key.pem its key, which chapulin does not sign with
#   private_root.pem a P-256 root of its own whose extensions are a
#                   critical basicConstraints and the key identifiers,
#                   with no keyUsage, as PostgreSQL's "Creating
#                   Certificates" makes one
#   private_chain.pem a P-256 leaf for layer.example.test under
#                   private_root.pem, whose extensions are the key
#                   identifiers alone: no subjectAltName, keyUsage or
#                   extendedKeyUsage. Its commonName names the host. A
#                   client of the layer takes it under RFC 5280's rules
#                   (docs/decisions.md 296)
#   private_key.pem its key
#
# Each certificate is valid from the day it is made for 36,500 days, so
# no test meets an expired one, but renewed_expired.pem's. The keys are test keys: they sign for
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

make_leaf() { # $1: key file, $2: chain file, $3: the root's file stem, root by default
    local root=${3:-root}
    "$OPENSSL" req -new -key "$1" -subj "/CN=layer.example.test" -out leaf.csr
    printf '%s\n' "subjectAltName=DNS:layer.example.test,DNS:localhost" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA "$root.pem" -CAkey "$root.key" -CAcreateserial \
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

# The identities of a server's clients (docs/decisions.md 257), and the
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

# A client's RSA-PSS identity, and an ML-DSA-87 one that a client of the
# layer refuses (docs/decisions.md 257).
make_client_kinds() {
    make_root client_rsa_root "OpenSSL API RSA client root"
    "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out client_rsa_key.pem
    "$OPENSSL" req -new -key client_rsa_key.pem -subj "/O=chapulin test/CN=rsa client" \
        -out leaf.csr
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=clientAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA client_rsa_root.pem -CAkey client_rsa_root.key \
        -CAcreateserial -days "$DAYS" -sha256 -extfile leaf.cnf -out client_rsa_chain.pem
    "$OPENSSL" genpkey -algorithm ML-DSA-87 -out client_mldsa_key.pem
    "$OPENSSL" req -x509 -new -key client_mldsa_key.pem -days "$DAYS" \
        -subj "/O=chapulin test/CN=mldsa client" -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=clientAuth" \
        -out client_mldsa_chain.pem
    rm -f client_rsa_root.key client_rsa_root.srl leaf.csr leaf.cnf
}

# A root renewed under its own Name and key, and a leaf under it, for the
# test of test/openssl_api_verify_tests.h that loads both copies.
make_renewed() {
    local subject="/O=chapulin test/CN=OpenSSL API renewed root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out renewed_root.key
    "$OPENSSL" req -x509 -new -key renewed_root.key -sha256 -subj "$subject" \
        -not_before 20200101000000Z -not_after 20201231235959Z \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -out renewed_expired.pem
    "$OPENSSL" req -x509 -new -key renewed_root.key -sha256 -days "$DAYS" -subj "$subject" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -out renewed_root.pem
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out renewed_key.pem
    "$OPENSSL" req -new -key renewed_key.pem -subj "/CN=layer.example.test" -out leaf.csr
    printf '%s\n' "subjectAltName=DNS:layer.example.test,DNS:localhost" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA renewed_root.pem -CAkey renewed_root.key \
        -CAcreateserial -days "$DAYS" -sha256 -extfile leaf.cnf -out renewed_chain.pem
    cat renewed_expired.pem renewed_root.pem > renewed_roots.pem
    rm -f renewed_root.pem renewed_root.key renewed_root.srl leaf.csr leaf.cnf
}

# The roots of test/openssl_api_store_tests.h. Each one but the
# intermediate names the store root's subject and holds its key, so the
# intermediate's signature verifies under each, and they differ in what
# OpenSSL reads to call a certificate self-signed (openssl/self_signed.h).
make_store_root() { # $1: root file, $2: issuer file, $3: issuer key, $4: serial, $5: authority
    printf '%s\n' "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" \
        "subjectKeyIdentifier=hash" "authorityKeyIdentifier=$5" > store.cnf
    "$OPENSSL" x509 -req -in store_root.csr -CA "$2" -CAkey "$3" -set_serial "$4" -days "$DAYS" \
        -sha256 -extfile store.cnf -out "$1"
}

# A store root whose extension 2.5.29.99 the edit renames 2.5.29.$2, with
# $2 in hexadecimal. 2.5.29.99 has three bytes of content, as each
# identifier of 2.5.29 under 128 has, so the edit keeps every length.
# $1: the root file, $3: that extension, then more extensions.
make_store_edited() {
    local out=$1 last=$2
    shift 2
    local extensions=(-addext "basicConstraints=critical,CA:TRUE"
        -addext "keyUsage=critical,keyCertSign,cRLSign")
    for extension in "$@"; do
        extensions+=(-addext "$extension")
    done
    "$OPENSSL" req -x509 -new -key store_root.key -sha256 -days "$DAYS" \
        -subj "/O=chapulin test/CN=OpenSSL API store root" -set_serial 7 "${extensions[@]}" \
        -out store_edited.pem
    "$OPENSSL" x509 -in store_edited.pem -outform DER | python3 -c '
import base64, sys, textwrap
der = sys.stdin.buffer.read()
new = b"\x06\x03\x55\x1d" + bytes.fromhex(sys.argv[1])
assert der.count(b"\x06\x03\x55\x1d\x63") == 1
text = base64.b64encode(der.replace(b"\x06\x03\x55\x1d\x63", new)).decode()
print("-----BEGIN CERTIFICATE-----")
print("\n".join(textwrap.wrap(text, 64)))
print("-----END CERTIFICATE-----")' "$last" > "$out"
}

make_store() {
    local subject="/O=chapulin test/CN=OpenSSL API store root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out store_root.key
    "$OPENSSL" req -x509 -new -key store_root.key -sha256 -days "$DAYS" -subj "$subject" \
        -set_serial 7 -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -out store_root.pem
    "$OPENSSL" req -x509 -new -key store_root.key -sha256 -days "$DAYS" -subj "$subject" \
        -set_serial 7 -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "authorityKeyIdentifier=none" \
        -out store_no_authority_root.pem
    "$OPENSSL" req -new -key store_root.key -subj "$subject" -out store_root.csr
    make_store_root store_full_authority_root.pem store_root.pem store_root.key 7 \
        "keyid:always,issuer:always"
    make_store_root store_other_serial_root.pem store_root.pem store_root.key 11 \
        "keyid:always,issuer:always"
    # An issuer of the root's subject and key whose own issuer is another name.
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out store_other.key
    "$OPENSSL" req -x509 -new -key store_other.key -sha256 -days "$DAYS" \
        -subj "/O=chapulin test/CN=OpenSSL API store other" -out store_other.pem
    make_store_root store_issued.pem store_other.pem store_other.key 12 "keyid"
    make_store_root store_other_issuer_root.pem store_issued.pem store_root.key 12 \
        "keyid:always,issuer:always"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out store_twin.key
    "$OPENSSL" req -x509 -new -key store_twin.key -sha256 -days "$DAYS" -subj "$subject" \
        -out store_twin.pem
    make_store_root store_other_key_root.pem store_twin.pem store_twin.key 13 "keyid:always"
    "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out store_rsa.key
    "$OPENSSL" req -x509 -new -key store_rsa.key -sha256 -days "$DAYS" -subj "$subject" \
        -out store_rsa.pem
    make_store_root store_rsa_signed_root.pem store_rsa.pem store_rsa.key 14 "none"
    local key_id
    key_id=$("$OPENSSL" x509 -in store_root.pem -noout -ext subjectKeyIdentifier | tail -n 1 |
        tr -d ' :')
    make_store_edited store_twice_root.pem 0e "2.5.29.99=ASN1:FORMAT:HEX,OCTETSTRING:$key_id"
    make_store_edited store_bad_key_id_root.pem 0e "2.5.29.99=DER:02:01:05" \
        "subjectKeyIdentifier=none" "authorityKeyIdentifier=none"
    make_store_edited store_bad_authority_root.pem 23 "2.5.29.99=DER:04:01:05" \
        "subjectKeyIdentifier=none" "authorityKeyIdentifier=none"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out store_intermediate.key
    "$OPENSSL" req -new -key store_intermediate.key \
        -subj "/O=chapulin test/CN=OpenSSL API store intermediate" -out store_intermediate.csr
    printf '%s\n' "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" \
        "subjectKeyIdentifier=hash" "authorityKeyIdentifier=none" > store.cnf
    "$OPENSSL" x509 -req -in store_intermediate.csr -CA store_root.pem -CAkey store_root.key \
        -set_serial 8 -days "$DAYS" -sha256 -extfile store.cnf -out store_intermediate.pem
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out store_key.pem
    "$OPENSSL" req -new -key store_key.pem -subj "/CN=layer.example.test" -out leaf.csr
    printf '%s\n' "subjectAltName=DNS:layer.example.test,DNS:localhost" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA store_intermediate.pem -CAkey store_intermediate.key \
        -set_serial 9 -days "$DAYS" -sha256 -extfile leaf.cnf -out store_leaf.pem
    cat store_leaf.pem store_intermediate.pem > store_chain.pem
    rm -f store_root.key store_root.csr store.cnf store_other.key store_other.pem \
        store_issued.pem store_twin.key store_twin.pem store_rsa.key store_rsa.pem \
        store_edited.pem store_intermediate.key store_intermediate.csr store_leaf.pem leaf.csr \
        leaf.cnf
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

# A certificate revocation list of a root that signed nothing else,
# which covers no client, and the key the layer refuses (docs/openssl.md):
# key.pem under a password. make_refused reads key.pem, so the full run
# calls it after that file is written.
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

# The clients and the list of a server that checks revocation lists
# (docs/decisions.md 262). `openssl ca -revoke` records crl_chain.pem in
# the database, and `-gencrl` writes the list with a CRL number, so the
# list is a v2 list.
make_crls() {
    make_root crl_root "OpenSSL API CRL root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out crl_key.pem
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=clientAuth" > leaf.cnf
    "$OPENSSL" req -new -key crl_key.pem -subj "/O=chapulin test/CN=revoked client" -out leaf.csr
    "$OPENSSL" x509 -req -in leaf.csr -CA crl_root.pem -CAkey crl_root.key -set_serial 0x1001 \
        -days "$DAYS" -sha256 -extfile leaf.cnf -out crl_chain.pem
    "$OPENSSL" req -new -key crl_key.pem -subj "/O=chapulin test/CN=current client" -out leaf.csr
    "$OPENSSL" x509 -req -in leaf.csr -CA crl_root.pem -CAkey crl_root.key -set_serial 0x1002 \
        -days "$DAYS" -sha256 -extfile leaf.cnf -out crl_current_chain.pem
    : > index.txt
    echo 1000 > crlnumber
    printf '%s\n' "[ca]" "default_ca=layer" "[layer]" "database=index.txt" "crlnumber=crlnumber" \
        "default_md=sha256" "default_crl_days=$DAYS" > crl.cnf
    "$OPENSSL" ca -config crl.cnf -cert crl_root.pem -keyfile crl_root.key -revoke crl_chain.pem
    "$OPENSSL" ca -gencrl -config crl.cnf -cert crl_root.pem -keyfile crl_root.key \
        -out crl_list.pem
    cat crl_root.pem crl_list.pem > crl_mixed.pem
    "$OPENSSL" crl -in crl_list.pem -outform DER -out crl_list.der
    rm -f crl_root.key leaf.csr leaf.cnf index.txt index.txt.attr index.txt.old crlnumber \
        crlnumber.old index.txt.attr.old crl.cnf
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

# The files test/openssl_api_pem_tests.h reads. make_pem reads root.pem,
# chain.pem and key.pem, so the full run calls it after they are written.
make_pem() {
    "$OPENSSL" x509 -in root.pem -trustout -addtrust serverAuth -out pem_trusted_root.pem
    {
        echo "A key under a password, then two certificates"
        "$OPENSSL" ec -in key.pem -aes256 -passout pass:pem
        cat root.pem chain.pem
    } > pem_mixed.pem
}

# The certificates test/openssl_api_extension_tests.h prints the
# extensions of. Each signs itself: a server loads it as its own. Each
# argument after the file is one -addext, and a value of DER: writes its
# bytes as they are, as the edge cases need. No certificate has a key
# identifier but the one ext_ca_chain.pem asks for and the ext_keyid_
# certificates' own.
make_ext_leaf() { # $1: chain file, then the extensions
    local out=$1 args=()
    shift
    printf '%s\n' "[req]" "distinguished_name = dn" "prompt = no" "[dn]" "CN = ext" > ext.cnf
    for extension in "$@"; do
        args+=(-addext "$extension")
    done
    "$OPENSSL" req -x509 -new -key ext_key.pem -config ext.cnf -days "$DAYS" \
        -addext "authorityKeyIdentifier=none" "${args[@]}" -out "$out"
    rm -f ext.cnf
}

make_extensions() {
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ext_key.pem
    make_ext_leaf ext_chain.pem "subjectKeyIdentifier=none" \
        "subjectAltName=DNS:a.example.test,IP:127.0.0.1,IP:2001:db8::1,email:x@example.test,URI:https://example.test/p" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature,keyEncipherment" \
        "extendedKeyUsage=serverAuth,clientAuth" "1.2.3.4.5=ASN1:UTF8String:hello"
    make_ext_leaf ext_ca_chain.pem "subjectKeyIdentifier=hash" "basicConstraints=critical,CA:TRUE,pathlen:3" \
        "keyUsage=digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyAgreement,keyCertSign,cRLSign,encipherOnly,decipherOnly" \
        "extendedKeyUsage=codeSigning,emailProtection,timeStamping,OCSPSigning,msCodeInd,msSGC,nsSGC,anyExtendedKeyUsage"
    make_ext_leaf ext_edge_chain.pem "subjectKeyIdentifier=none" "2.5.29.17=DER:30:09:87:05:01:02:03:04:05:82:00" \
        "2.5.29.19=DER:30:0d:01:01:ff:02:08:7f:ff:ff:ff:ff:ff:ff:ff" "2.5.29.15=DER:03:01:00" "2.5.29.37=DER:30:00"
    make_ext_leaf ext_unprinted_chain.pem "subjectKeyIdentifier=none" "subjectAltName=RID:1.2.3.4" \
        "extendedKeyUsage=1.2.3.4" "2.5.29.19=DER:30:0e:01:01:ff:02:09:01:00:00:00:00:00:00:00:00" \
        "2.5.29.15=DER:03:02:00:80"
    make_ext_leaf ext_nul_chain.pem "subjectKeyIdentifier=none" "2.5.29.17=DER:30:05:82:03:61:00:62"
    make_ext_leaf ext_empty_chain.pem "subjectKeyIdentifier=none" "2.5.29.17=DER:30:00"
    make_ext_leaf ext_none_chain.pem "subjectKeyIdentifier=none"
    # basicConstraints' flag is the only BOOLEAN TRUE of ext_chain.pem.
    "$OPENSSL" x509 -in ext_chain.pem -outform DER | python3 -c '
import base64, sys, textwrap
der = sys.stdin.buffer.read()
assert der.count(b"\x06\x03\x55\x1d\x13\x01\x01\xff") == 1
text = base64.b64encode(der.replace(b"\x06\x03\x55\x1d\x13\x01\x01\xff",
                                    b"\x06\x03\x55\x1d\x13\x01\x01\x00")).decode()
print("-----BEGIN CERTIFICATE-----")
print("\n".join(textwrap.wrap(text, 64)))
print("-----END CERTIFICATE-----")' > ext_bad_chain.pem
    make_key_identifiers
}

# The ext_keyid_ certificates, under ext_key.pem. openssl req drops an
# empty subjectKeyIdentifier and an authorityKeyIdentifier with no field,
# so each is written under a placeholder identifier, 2.5.29.98 or
# 2.5.29.99, whose encoding is as long, and the identifier's last byte is
# then changed. Those two signatures do not verify, and no test verifies
# them.
make_key_identifiers() {
    local zeros20 zeros21
    zeros20=$(printf ':00%.0s' $(seq 20))
    zeros21=$(printf ':00%.0s' $(seq 21))
    make_ext_leaf ext_keyid_chain.pem "subjectKeyIdentifier=none" "2.5.29.14=DER:04:03:00:ab:10" \
        "2.5.29.35=DER:30:05:80:03:0a:0b:0c"
    make_ext_leaf ext_keyid_issuer_chain.pem "subjectKeyIdentifier=none" \
        "2.5.29.35=DER:30:10:80:01:07:a1:0b:82:03:61:62:63:87:04:01:02:03:04"
    make_ext_leaf ext_keyid_negative_chain.pem "subjectKeyIdentifier=none" \
        "2.5.29.35=DER:30:1a:80:01:01:82:15:80$zeros20"
    make_ext_leaf ext_keyid_serial_chain.pem "subjectKeyIdentifier=none" \
        "2.5.29.35=DER:30:06:82:04:00:80:00:01"
    make_ext_leaf ext_keyid_long_chain.pem "subjectKeyIdentifier=none" \
        "2.5.29.35=DER:30:18:82:16:01$zeros21"
    make_ext_leaf ext_keyid_dirname_chain.pem "subjectKeyIdentifier=none" \
        "2.5.29.35=DER:30:18:80:01:07:a1:10:a4:0e:30:0c:31:0a:30:08:06:03:55:04:03:0c:01:41:82:01:05"
    make_ext_leaf ext_keyid_placeholder.pem "subjectKeyIdentifier=none" "2.5.29.98=DER:04:00" \
        "2.5.29.35=DER:30:02:80:00"
    keyid_rename ext_keyid_placeholder.pem 62:0e > ext_keyid_empty_chain.pem
    make_ext_leaf ext_keyid_placeholder.pem "subjectKeyIdentifier=none" "2.5.29.14=DER:02:01:05" \
        "2.5.29.99=DER:30:00"
    keyid_rename ext_keyid_placeholder.pem 63:23 > ext_keyid_none_chain.pem
    make_ext_leaf ext_keyid_bad_chain.pem "subjectKeyIdentifier=none" "2.5.29.35=DER:02:01:05"
    rm -f ext_keyid_placeholder.pem
}

# Writes the certificate $1 with the last byte of one identifier 2.5.29.x
# changed: $2 names the byte and its new value, in hexadecimal.
keyid_rename() { # $1: certificate, $2: from:to
    "$OPENSSL" x509 -in "$1" -outform DER | python3 -c '
import base64, sys, textwrap
from_byte, to_byte = (int(part, 16) for part in sys.argv[1].split(":"))
der = sys.stdin.buffer.read()
old = bytes([0x06, 0x03, 0x55, 0x1D, from_byte])
assert der.count(old) == 1
text = base64.b64encode(der.replace(old, old[:-1] + bytes([to_byte]))).decode()
print("-----BEGIN CERTIFICATE-----")
print("\n".join(textwrap.wrap(text, 64)))
print("-----END CERTIFICATE-----")' "$2"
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
    make_text_forms
}

# The arcs "1.2" and then count times ".$2": an identifier of count + 1
# bytes where the arc is below 128, and of 3 + count * (1 + digits)
# characters.
repeated_arcs() { # $1: count, $2: the arc
    local arcs=1.2 i
    for ((i = 0; i < $1; i++)); do
        arcs+=.$2
    done
    printf '%s' "$arcs"
}

# The certificates test/openssl_api_text_forms_tests.h reads, under the
# key of the other text_ certificates.
make_text_forms() {
    make_text_leaf utf8only text_edge_chain.pem '0.OU = "#"' '1.OU = " "' '2.OU = "##"' \
        '3.OU = "a\\"b"' 'CN = "# "'
    # 1.2 and 19 arcs of 999 are 3 + 19 * 4 = 79 characters, and one arc
    # of 9999 in place of one of 999 makes them 80.
    make_text_leaf utf8only text_arcs_chain.pem '0.1.2.18446744073709551615 = max' \
        "1.$(repeated_arcs 19 999) = fits" 'CN = x'
    make_text_leaf utf8only text_arcs_long_chain.pem "0.$(repeated_arcs 18 999).9999 = long" \
        'CN = x'
    make_text_leaf utf8only text_arcs_wide_chain.pem '0.1.2.18446744073709551616 = wide' \
        "1.$(repeated_arcs 585 1) = most" "2.$(repeated_arcs 586 1) = more" 'CN = x'
    rm -f text.cnf
}

# A leaf that chapulin's walk verifies and OpenSSL's decoder refuses: its
# countryName's PrintableString tag becomes a VisibleString's, which has
# the same length, and the root signs the changed TBSCertificate again.
# Writes $1: the request of key $2 for subject $3, signed under the
# certificate $4 and its key $5 with serial $6 and the extensions after it.
make_issued_cert() {
    local out=$1 key=$2 subject=$3 issuer=$4 issuer_key=$5 serial=$6
    shift 6
    printf '%s\n' "$@" > issued.cnf
    "$OPENSSL" req -new -key "$key" -subj "$subject" -out issued.csr
    "$OPENSSL" x509 -req -in issued.csr -CA "$issuer" -CAkey "$issuer_key" -set_serial "$serial" \
        -days "$DAYS" -sha256 -extfile issued.cnf -out "$out"
}

# Writes $1: a root that signs itself under key $2, with the subject $3,
# the keyUsage $4 and the digest options after it.
make_issued_root() {
    local out=$1 key=$2 subject=$3 usage=$4
    shift 4
    "$OPENSSL" req -x509 -new -key "$key" "$@" -days "$DAYS" -subj "$subject" -set_serial 7 \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,$usage" -out "$out"
}

# Writes $2: the certificate $1 with each byte string $3 replaced by $4,
# hex, where $1 holds it $5 times.
make_issued_edited() {
    "$OPENSSL" x509 -in "$1" -outform DER | python3 -c '
import base64, sys, textwrap
der = sys.stdin.buffer.read()
old, new = bytes.fromhex(sys.argv[1]), bytes.fromhex(sys.argv[2])
assert len(old) == len(new) and der.count(old) == int(sys.argv[3])
text = base64.b64encode(der.replace(old, new)).decode()
print("-----BEGIN CERTIFICATE-----")
print("\n".join(textwrap.wrap(text, 64)))
print("-----END CERTIFICATE-----")' "$3" "$4" "$5" > "$2"
}

# The point of the P-256 key in $1, and the same point with the last byte
# of Y changed so that the point is off the curve, both in hex.
issued_point_moved() {
    "$OPENSSL" x509 -in "$1" -noout -pubkey | "$OPENSSL" pkey -pubin -outform DER | python3 -c '
import sys
der = sys.stdin.buffer.read()
point = der[-65:]
assert point[0] == 4
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
x = int.from_bytes(point[1:33], "big")
for change in range(1, 256):
    moved = point[:64] + bytes([(point[64] + change) % 256])
    y = int.from_bytes(moved[33:], "big")
    if (y * y - (x ** 3 - 3 * x + b)) % p != 0:
        break
print(point.hex(), moved.hex())'
}

make_issued() {
    local root="/O=chapulin test/CN=OpenSSL API issued root"
    local middle="/O=chapulin test/CN=OpenSSL API issued intermediate"
    local leaf="/O=chapulin test/CN=OpenSSL API issued leaf"
    local ca=("basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign"
        "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid:always")
    local end_entity=("basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature"
        "subjectKeyIdentifier=hash")
    local key
    for key in root intermediate leaf twin proxy; do
        "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "issued_$key.key"
    done
    "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out issued_rsa.key
    make_issued_root issued_root.pem issued_root.key "$root" keyCertSign,cRLSign -sha256
    make_issued_cert issued_intermediate.pem issued_intermediate.key "$middle" issued_root.pem \
        issued_root.key 8 "${ca[@]}"
    make_issued_cert issued_leaf.pem issued_leaf.key "$leaf" issued_intermediate.pem \
        issued_intermediate.key 9 "${end_entity[@]}" "authorityKeyIdentifier=keyid:always"
    make_issued_cert issued_serial_leaf.pem issued_leaf.key "$leaf" issued_intermediate.pem \
        issued_intermediate.key 8 "${end_entity[@]}" \
        "authorityKeyIdentifier=keyid:always,issuer:always"
    make_issued_cert issued_reserial_intermediate.pem issued_intermediate.key "$middle" \
        issued_root.pem issued_root.key 11 "${ca[@]}"
    make_issued_cert issued_twin_intermediate.pem issued_twin.key "$middle" issued_root.pem \
        issued_root.key 12 "${ca[@]}"
    make_issued_cert issued_rsa_intermediate.pem issued_rsa.key "$middle" issued_root.pem \
        issued_root.key 13 "basicConstraints=critical,CA:TRUE" \
        "keyUsage=critical,keyCertSign,cRLSign" "subjectKeyIdentifier=none" \
        "authorityKeyIdentifier=keyid:always"
    make_issued_cert issued_signing_intermediate.pem issued_intermediate.key "$middle" \
        issued_root.pem issued_root.key 14 "basicConstraints=critical,CA:TRUE" \
        "keyUsage=critical,digitalSignature" "subjectKeyIdentifier=hash" \
        "authorityKeyIdentifier=keyid:always"
    make_issued_cert issued_cert_sign_leaf.pem issued_leaf.key "$leaf" issued_intermediate.pem \
        issued_intermediate.key 15 "basicConstraints=critical,CA:FALSE" \
        "keyUsage=critical,keyCertSign" "subjectKeyIdentifier=hash" \
        "authorityKeyIdentifier=keyid:always"
    local proxy=("proxyCertInfo=critical,language:id-ppl-inheritAll"
        "keyUsage=critical,digitalSignature" "authorityKeyIdentifier=keyid:always")
    make_issued_cert issued_proxy.pem issued_proxy.key "$leaf/CN=proxy" issued_leaf.pem \
        issued_leaf.key 16 "${proxy[@]}"
    make_issued_cert issued_proxy_alt_name.pem issued_proxy.key "$leaf/CN=proxy" issued_leaf.pem \
        issued_leaf.key 17 "${proxy[@]}" "subjectAltName=DNS:proxy.example.test"
    make_issued_cert issued_proxy_ca.pem issued_proxy.key "$leaf/CN=proxy" issued_leaf.pem \
        issued_leaf.key 18 "${proxy[@]}" "basicConstraints=critical,CA:TRUE"
    local points
    read -r -a points < <(issued_point_moved issued_intermediate.pem)
    make_issued_edited issued_intermediate.pem issued_bad_key_intermediate.pem \
        "${points[0]}" "${points[1]}" 1
    # ecdsa-with-SHA256, 1.2.840.10045.4.3.2, in the TBSCertificate and in
    # the Certificate, renamed 1.2.840.10045.4.3.127.
    make_issued_edited issued_leaf.pem issued_unknown_signature_leaf.pem \
        06082a8648ce3d040302 06082a8648ce3d04037f 2
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out issued_p384.key
    make_issued_root issued_p384_root.pem issued_p384.key "$root" keyCertSign -sha384
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out issued_p521.key
    make_issued_root issued_p521_root.pem issued_p521.key "$root" keyCertSign -sha512
    "$OPENSSL" genpkey -algorithm ED25519 -out issued_ed25519.key
    make_issued_root issued_ed25519_root.pem issued_ed25519.key "$root" keyCertSign
    make_issued_root issued_rsa_root.pem issued_rsa.key "$root" keyCertSign -sha256
    "$OPENSSL" req -new -key issued_leaf.key -subj "$leaf" -out issued.csr
    printf '%s\n' "${end_entity[@]}" "authorityKeyIdentifier=keyid:always" > issued.cnf
    "$OPENSSL" x509 -req -in issued.csr -CA issued_rsa_root.pem -CAkey issued_rsa.key \
        -set_serial 19 -days "$DAYS" -sha256 -sigopt rsa_padding_mode:pss -extfile issued.cnf \
        -out issued_pss_leaf.pem
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out issued_k1.key
    make_issued_root issued_secp256k1_root.pem issued_k1.key "$root" keyCertSign -sha256
    make_issued_root issued_signing_root.pem issued_root.key "$root" digitalSignature -sha256
    "$OPENSSL" req -x509 -new -key issued_root.key -sha256 -days "$DAYS" -subj "$root" \
        -set_serial 7 -addext "basicConstraints=critical,CA:TRUE" -out issued_no_usage_root.pem
    # subjectAltName, 2.5.29.17, whose one GeneralName claims 5 bytes and
    # holds 1.
    "$OPENSSL" req -x509 -new -key issued_root.key -sha256 -days "$DAYS" -subj "$root" \
        -set_serial 7 -addext "basicConstraints=critical,CA:TRUE" \
        -addext "2.5.29.17=DER:30:03:82:05:61" -out issued_bad_alt_name_root.pem
    rm -f issued_*.key issued.csr issued.cnf
}

make_decode() {
    make_root decode_root "OpenSSL API decode root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out decode_key.pem
    "$OPENSSL" req -new -key decode_key.pem -subj "/C=CO/CN=localhost" -out leaf.csr
    printf '%s\n' "subjectAltName=DNS:localhost,DNS:layer.example.test" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth,clientAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA decode_root.pem -CAkey decode_root.key \
        -CAcreateserial -days "$DAYS" -sha256 -extfile leaf.cnf -outform DER -out decode.der
    "$OPENSSL" x509 -inform DER -in decode.der -out decode_good_chain.pem
    python3 -c '
import sys
der = open("decode.der", "rb").read()
def end_of(at):
    first = der[at + 1]
    if first < 0x80:
        return at + 2 + first
    count = first & 0x7f
    return at + 2 + count + int.from_bytes(der[at + 2:at + 2 + count], "big")
tbs_at = 4 if der[1] == 0x82 else 3
tbs = der[tbs_at:end_of(tbs_at)]
assert tbs.count(b"\x13\x02CO") == 1
open("decode.tbs", "wb").write(tbs.replace(b"\x13\x02CO", b"\x1a\x02CO"))
open("decode.algorithm", "wb").write(der[end_of(tbs_at):end_of(end_of(tbs_at))])'
    # A P-256 key is a BIT STRING of 66 bytes whose count of unused bits
    # is 0, then the point's form byte 4.
    python3 -c '
import base64, textwrap
der = open("decode.der", "rb").read()
assert der.count(b"\x03\x42\x00\x04") == 1
text = base64.b64encode(der.replace(b"\x03\x42\x00\x04", b"\x03\x42\x08\x04")).decode()
print("-----BEGIN CERTIFICATE-----")
print("\n".join(textwrap.wrap(text, 64)))
print("-----END CERTIFICATE-----")' > decode_key_bits_chain.pem
    "$OPENSSL" dgst -sha256 -sign decode_root.key -out decode.signature decode.tbs
    python3 -c '
import base64, textwrap
def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content
parts = [open(name, "rb").read() for name in ("decode.tbs", "decode.algorithm")]
signature = tlv(0x03, b"\x00" + open("decode.signature", "rb").read())
text = base64.b64encode(tlv(0x30, parts[0] + parts[1] + signature)).decode()
print("-----BEGIN CERTIFICATE-----")
print("\n".join(textwrap.wrap(text, 64)))
print("-----END CERTIFICATE-----")' > decode_chain.pem
    "$OPENSSL" verify -CAfile decode_root.pem decode_chain.pem > /dev/null 2>&1 &&
        { echo "openssl took decode_chain.pem" >&2; exit 1; }
    cat decode_root.pem decode_chain.pem > decode_bundle.pem
    rm -f decode_root.key decode_root.srl decode.der decode.tbs decode.algorithm decode.signature \
        leaf.csr leaf.cnf
}

# The texts test/openssl_api_info_tests.h reads. make_info reads root.pem,
# chain.pem, crl_root.pem, crl_list.pem, revocation_list.pem and
# dh_params.pem, so the full run calls it after they are written.
make_info() {
    { echo "Two certificates and two lists, with DH parameters between them"
      cat root.pem crl_list.pem chain.pem dh_params.pem revocation_list.pem; } > info_bundle.pem
    { cat crl_list.pem revocation_list.pem
      sed 's/ CERTIFICATE-----$/ X509 CERTIFICATE-----/' crl_root.pem; } > info_lists.pem
    make_root info_root "OpenSSL API info root"
    : > index.txt
    echo 1000 > crlnumber
    printf '%s\n' "[ca]" "default_ca=layer" "[layer]" "database=index.txt" "crlnumber=crlnumber" \
        "default_md=sha256" "default_crl_days=$DAYS" "crl_extensions=crl_ext" "[crl_ext]" \
        "1.2.3.4.5=critical,DER:05:00" > info.cnf
    "$OPENSSL" ca -gencrl -config info.cnf -cert info_root.pem -keyfile info_root.key \
        -out info_unapplied_list.pem
    { echo "DH parameters, then a block of another label with header lines"
      cat dh_params.pem
      echo "-----BEGIN LAYER NOTE-----"
      echo "Comment: a header line of a label no read takes"
      echo
      sed -n '2,3p' root.pem
      echo "-----END LAYER NOTE-----"; } > info_skipped.pem
    { sed -n '1p' root.pem
      echo "Comment: a header line"
      echo
      sed '1d' root.pem; } > info_header_root.pem
    sed 's/ CERTIFICATE-----$/ X509 CRL-----/' root.pem > info_label_swap.pem
    rm -f info_root.key info_root.pem index.txt index.txt.attr index.txt.old crlnumber \
        crlnumber.old info.cnf
}

# The keys and certificates a program reads from memory (docs/decisions.md
# 277). make_keys reads key.pem, rsa_key.pem, chain.pem and crl_list.pem,
# so the full run calls it after they are written.
make_keys() {
    "$OPENSSL" pkey -in key.pem -outform DER -out keys_key.der
    "$OPENSSL" pkey -in rsa_key.pem -outform DER -out keys_rsa_key.der
    "$OPENSSL" ec -in key.pem -out keys_sec1_key.pem
    "$OPENSSL" ec -in key.pem -outform DER -out keys_sec1_key.der
    "$OPENSSL" rsa -in rsa_key.pem -traditional -out keys_pkcs1_key.pem
    "$OPENSSL" rsa -in rsa_key.pem -traditional -outform DER -out keys_pkcs1_key.der
    "$OPENSSL" ecparam -name prime256v1 -genkey -out keys_params_key.pem
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out keys_p384_key.pem
    "$OPENSSL" genpkey -algorithm ED25519 -out keys_ed25519_key.pem
    "$OPENSSL" pkey -in key.pem -pubout -out keys_public.pem
    cat chain.pem crl_list.pem keys_public.pem key.pem > keys_skipped.pem
    "$OPENSSL" x509 -in chain.pem -outform DER -out keys_chain.der
    make_root keys_root "OpenSSL API keys root"
    "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2047 -out keys_rsa2047.key
    make_leaf keys_rsa2047.key keys_rsa2047_chain.pem keys_root
    "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out keys_rsa1024.key
    "$OPENSSL" req -x509 -new -key keys_rsa1024.key -sha256 -days "$DAYS" \
        -subj "/O=chapulin test/CN=OpenSSL API weak root" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -out keys_rsa1024_root.pem
    cat chain.pem keys_rsa1024_root.pem > keys_weak_ca_chain.pem
    rm -f keys_root.key keys_root.srl keys_rsa2047.key keys_rsa1024.key keys_public.pem leaf.csr \
        leaf.cnf
}

# A client whose CertificateVerify is an ECDSA P-384 signature, which
# OpenSSL's s_client presents to a server of the layer
# (test/openssl-api.sh, SSL_get_peer_signature_type_nid).
make_signature() {
    make_root signature_root "OpenSSL API signature root"
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out signature_p384_key.pem
    "$OPENSSL" req -new -key signature_p384_key.pem -subj "/O=chapulin test/CN=p384 client" \
        -out leaf.csr
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=clientAuth" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA signature_root.pem -CAkey signature_root.key \
        -CAcreateserial -days "$DAYS" -sha256 -extfile leaf.cnf -out signature_p384_chain.pem
    rm -f signature_root.key signature_root.srl leaf.csr leaf.cnf
}

# A server certificate as PostgreSQL's guide makes it, which the web
# profile refuses and RFC 5280's rules take (docs/decisions.md 296). The
# extensions are named, so the files do not depend on the openssl.cnf of
# the machine.
make_private() {
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private_root.key
    printf '%s\n' "[req]" "distinguished_name=dn" "[dn]" > private.cnf
    "$OPENSSL" req -x509 -new -config private.cnf -key private_root.key -sha256 -days "$DAYS" \
        -subj "/O=chapulin test/CN=OpenSSL API private root" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "subjectKeyIdentifier=hash" \
        -addext "authorityKeyIdentifier=keyid:always" -out private_root.pem
    "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private_key.pem
    "$OPENSSL" req -new -config private.cnf -key private_key.pem -subj "/CN=layer.example.test" \
        -out leaf.csr
    printf '%s\n' "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" > leaf.cnf
    "$OPENSSL" x509 -req -in leaf.csr -CA private_root.pem -CAkey private_root.key \
        -CAcreateserial -days "$DAYS" -sha256 -extfile leaf.cnf -out private_chain.pem
    rm -f private_root.key private_root.srl private.cnf leaf.csr leaf.cnf
}

# An algorithm's parameters of a type that is no NULL, OBJECT IDENTIFIER
# or SEQUENCE. sha256WithRSAEncryption with its NULL stands in the
# TBSCertificate and after it, and rsaEncryption with its NULL in the key.
make_parts() {
    "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out parts.key
    make_issued_root parts_plain_root.pem parts.key "/O=chapulin test/CN=OpenSSL API parts root" \
        keyCertSign -sha256
    make_issued_edited parts_plain_root.pem parts_signature_root.pem \
        06092a864886f70d01010b0500 06092a864886f70d01010b0400 2
    make_issued_edited parts_signature_root.pem parts_other_root.pem \
        06092a864886f70d0101010500 06092a864886f70d0101018000 1
    rm -f parts.key parts_plain_root.pem parts_signature_root.pem
}

# The names of store_root.pem's copies. Each one differs from rehash's
# form in one way: no hash, no number, a number that is no number, a
# letter that is no hexadecimal digit, text after the number, the letter
# of a list with no number, and seven digits.
STORE_ROOT_NAMES="store_root.pem a148ce83 a148ce83.x g148ce83.0 a148ce83.0.pem a148ce83.r a148ce8.0"
make_directories() {
    rm -rf roots_directory lists_directory
    mkdir roots_directory lists_directory
    cp root.pem "roots_directory/$("$OPENSSL" x509 -in root.pem -noout -subject_hash).0"
    for name in $STORE_ROOT_NAMES; do
        cp store_root.pem "roots_directory/$name"
    done
    cp crl_list.pem "lists_directory/$("$OPENSSL" crl -in crl_list.pem -noout -hash).r0"
}
if [ "${1:-}" = directories ]; then
    make_directories
    exit 0
fi
if [ "${1:-}" = keys ]; then
    make_keys
    exit 0
fi
if [ "${1:-}" = parts ]; then
    make_parts
    exit 0
fi
if [ "${1:-}" = signature ]; then
    make_signature
    exit 0
fi
if [ "${1:-}" = private ]; then
    make_private
    exit 0
fi
if [ "${1:-}" = info ]; then
    make_info
    exit 0
fi
if [ "${1:-}" = issued ]; then
    make_issued
    exit 0
fi
if [ "${1:-}" = decode ]; then
    make_decode
    exit 0
fi
if [ "${1:-}" = names ]; then
    make_names
    exit 0
fi
if [ "${1:-}" = clients ]; then
    make_clients
    exit 0
fi
if [ "${1:-}" = client_kinds ]; then
    make_client_kinds
    exit 0
fi
if [ "${1:-}" = renewed ]; then
    make_renewed
    exit 0
fi
if [ "${1:-}" = store ]; then
    make_store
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
if [ "${1:-}" = crls ]; then
    make_crls
    exit 0
fi
if [ "${1:-}" = text ]; then
    make_text
    exit 0
fi
if [ "${1:-}" = text_forms ]; then
    make_text_forms
    exit 0
fi
if [ "${1:-}" = dh ]; then
    make_dh
    exit 0
fi
if [ "${1:-}" = extensions ]; then
    make_extensions
    exit 0
fi
if [ "${1:-}" = keyids ]; then
    make_key_identifiers
    exit 0
fi
if [ "${1:-}" = pem ]; then
    make_pem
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
make_client_kinds
make_serials
make_refused
make_crls
make_text
make_dh
make_pem
make_extensions
make_renewed
make_store
make_decode
make_issued
make_info
make_keys
make_parts
make_signature
make_private
make_directories
# The roots' keys signed what they had to sign, and no test reads them.
rm -f root.key other_root.key root.srl leaf.csr leaf.cnf
