#!/usr/bin/env python3
"""Counts the OpenSSL functions a program's sources name, and how many of
them the OpenSSL API of chapulin has (docs/openssl.md, "The programs it is
built toward"). test/openssl-api-programs.sh runs it once for each part
of each program.

    openssl_api_gap.py [--names] <openssl source> <layer> <label> <file>...

A function is a name that OpenSSL's two libraries export: a line of
util/libssl.num or util/libcrypto.num in its source. A program names a
function when the name is a token of its sources, with comments and
string literals removed. The layer has a function when the name is in
openssl/calls_api3.txt or openssl/calls_api4.txt, or when a header of the
layer defines it as a macro, which is how OpenSSL itself gives some calls.

The count is of names, and no compiler read the sources. So a name under
an #ifdef that a build leaves out still counts, and the count is an upper
bound on what a build needs.

The output is one row of a Markdown table. With --names, the functions
the layer lacks follow, grouped by the prefix of their names.
"""

import pathlib
import re
import sys

TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_][A-Za-z0-9_]*)", re.M)

# The prefixes that group the names of a report, longest first.
FAMILIES = (
    "X509_STORE_CTX_", "X509_VERIFY_PARAM_", "X509_STORE_", "X509_NAME_", "X509V3_", "X509_",
    "SSL_SESSION_", "SSL_CIPHER_", "SSL_CTX_", "SSL_", "EVP_PKEY_", "EVP_MAC_", "EVP_MD_",
    "EVP_", "OSSL_", "OPENSSL_", "GENERAL_NAME", "ASN1_", "PKCS12_", "ENGINE_", "CRYPTO_",
    "HMAC_", "RAND_", "OCSP_", "BIO_", "ERR_", "PEM_", "OBJ_", "DES_", "DSA_", "RSA_", "d2i_",
    "i2d_", "BN_", "DH_", "EC_", "UI_",
)


def without_comments_and_strings(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    text = re.sub(r'"(\\.|[^"\\])*"', '""', text)
    return re.sub(r"'(\\.|[^'\\])*'", "''", text)


def tokens_of(paths):
    found = set()
    for path in paths:
        text = pathlib.Path(path).read_text(errors="replace")
        found |= set(TOKEN.findall(without_comments_and_strings(text)))
    return found


def exported_functions(openssl_source):
    """The names OpenSSL's libraries export as functions, from its two lists."""
    names = set()
    for name in ("libssl.num", "libcrypto.num"):
        for line in (pathlib.Path(openssl_source) / "util" / name).read_text().splitlines():
            fields = line.split()
            if len(fields) == 4 and ":FUNCTION:" in fields[3]:
                names.add(fields[0])
    return names


def layer_names(layer):
    """The calls the layer exports at either line, and the macros its headers define."""
    layer = pathlib.Path(layer)
    names = set()
    for calls in ("calls_api3.txt", "calls_api4.txt"):
        names |= set((layer / calls).read_text().split())
    for header in (layer / "include" / "openssl").glob("*.h"):
        names |= set(DEFINE.findall(header.read_text()))
    return names


def family_of(name):
    for prefix in FAMILIES:
        if name.startswith(prefix):
            return prefix.rstrip("_")
    return name.split("_")[0]


def main(arguments):
    with_names = "--names" in arguments
    arguments = [a for a in arguments if a != "--names"]
    if len(arguments) < 4:
        sys.exit(__doc__)
    openssl_source, layer, label = arguments[:3]
    named = tokens_of(arguments[3:]) & exported_functions(openssl_source)
    lacking = sorted(named - layer_names(layer))
    print(f"| {label} | {len(named)} | {len(named) - len(lacking)} | {len(lacking)} |")
    if not with_names:
        return
    by_family = {}
    for name in lacking:
        by_family.setdefault(family_of(name), []).append(name)
    for family in sorted(by_family, key=lambda f: (-len(by_family[f]), f)):
        print(f"  {family} ({len(by_family[family])}): {' '.join(by_family[family])}")


if __name__ == "__main__":
    main(sys.argv[1:])
