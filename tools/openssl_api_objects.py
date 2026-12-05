#!/usr/bin/env python3
"""Regenerates the OpenSSL API's object identifiers.

Usage: python3 tools/openssl_api_objects.py <OpenSSL source directory>

OpenSSL names each object identifier it knows three ways: a short name,
a long name and a number, the NID (include/openssl/obj_mac.h). A program
written against OpenSSL names the NID_, SN_ and LN_ macros. This script
writes the part of them the layer has, from a release of OpenSSL, so no
name, number or byte is typed by hand:

- openssl/include/openssl/obj_mac.h: the macros of each name in NAMES
  below, each line as OpenSSL's header has it.
- openssl/objects_table.h: one row for each name with its number, its
  names and the content of its OBJECT IDENTIFIER in DER, and one row for
  each signature algorithm with its digest and its key type, from
  crypto/objects/obj_xref.txt.

The directory is the release that test/openssl-api.sh fetches, under
bin/openssl-api/. The script expands each OBJ_ macro with the C
preprocessor, `cc -E`, and encodes the arcs it gives. Format both files
with the pinned clang-format after a run. test/openssl-api.sh compiles
the first beside OpenSSL's own header, at both lines of the API, so a
line that is not OpenSSL's fails there.
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MACROS_OUT = ROOT / "openssl" / "include" / "openssl" / "obj_mac.h"
TABLE_OUT = ROOT / "openssl" / "objects_table.h"

# The names the layer has, by what a program reads them for.
ATTRIBUTES = [
    "commonName", "surname", "serialNumber", "countryName", "localityName", "stateOrProvinceName",
    "streetAddress", "organizationName", "organizationalUnitName", "title", "description",
    "postalCode", "givenName", "initials", "generationQualifier", "dnQualifier", "pseudonym",
    "pkcs9_emailAddress", "domainComponent", "userId", "organizationIdentifier", "businessCategory",
    "jurisdictionLocalityName", "jurisdictionStateOrProvinceName", "jurisdictionCountryName",
]
EXTENSIONS = [
    "subject_key_identifier", "key_usage", "subject_alt_name", "issuer_alt_name",
    "basic_constraints", "crl_distribution_points", "certificate_policies",
    "authority_key_identifier", "ext_key_usage", "info_access", "name_constraints",
    "policy_constraints", "ct_precert_scts", "tlsfeature",
]
SIGNATURES = [
    "md5WithRSAEncryption", "sha1WithRSAEncryption", "sha224WithRSAEncryption",
    "sha256WithRSAEncryption", "sha384WithRSAEncryption", "sha512WithRSAEncryption", "rsassaPss",
    "ecdsa_with_SHA1", "ecdsa_with_SHA224", "ecdsa_with_SHA256", "ecdsa_with_SHA384",
    "ecdsa_with_SHA512", "ED25519", "ML_DSA_87",
]
# The KeyPurposeId values OpenSSL names, which X509V3_EXT_print writes by
# their long names in an extendedKeyUsage: the id-kp arc of RFC 5280
# section 4.2.1.12, anyExtendedKeyUsage, and Microsoft's and Netscape's.
PURPOSES = [
    "server_auth", "client_auth", "code_sign", "email_protect", "ipsecEndSystem", "ipsecTunnel",
    "ipsecUser", "time_stamp", "OCSP_sign", "dvcs", "ipsec_IKE", "capwapAC", "capwapWTP",
    "sshClient", "sshServer", "sendRouter", "sendProxiedRouter", "sendOwner", "sendProxiedOwner",
    "cmcCA", "cmcRA", "cmcArchive", "id_kp_bgpsec_router",
    "id_kp_BrandIndicatorforMessageIdentification", "cmKGA", "anyExtendedKeyUsage",
    "ms_code_ind", "ms_code_com", "ms_ctl_sign", "ms_sgc", "ms_efs", "ms_smartcard_login", "ns_sgc",
]
DIGESTS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_256"]
KEYS = ["rsaEncryption", "X9_62_id_ecPublicKey", "dhKeyAgreement"]
# The groups chapulin runs that OpenSSL gives a NID, which
# SSL_get_negotiated_group returns (ssl/t1_lib.c's nid_to_group).
GROUPS = ["X25519", "X9_62_prime256v1", "secp521r1"]
NAMES = ATTRIBUTES + EXTENSIONS + PURPOSES + SIGNATURES + DIGESTS + KEYS + GROUPS


def macro_lines(header_text, name):
    """The SN_, LN_ and NID_ lines of one name, as the header has them."""
    lines = []
    for prefix in ("SN", "LN", "NID"):
        found = re.search(rf"^#define {prefix}_{re.escape(name)}[ \t].*$", header_text, re.M)
        if found:
            lines.append(found.group(0))
    if not any(line.startswith(f"#define NID_{name}") for line in lines):
        raise SystemExit(f"obj_mac.h has no NID_{name}")
    return lines


def arcs_of(header, names):
    """Each name's arcs, from the preprocessor's expansion of its OBJ_ macro."""
    source = f'#include "{header}"\n' + "".join(f"@{name}: OBJ_{name}\n" for name in names)
    out = subprocess.run(["cc", "-E", "-P", "-x", "c", "-"], input=source, capture_output=True,
                         text=True, check=True).stdout
    arcs = {}
    for line in out.splitlines():
        found = re.match(r"@(\w+): (.*)$", line)
        if found:
            numbers = re.findall(r"(\d+)L", found.group(2))
            if not numbers or f"OBJ_{found.group(1)}" in found.group(2):
                raise SystemExit(f"obj_mac.h has no OBJ_{found.group(1)}")
            arcs[found.group(1)] = [int(n) for n in numbers]
    return arcs


def oid_content(arcs):
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return bytes(out)


def cross_references(path):
    """obj_xref.txt's rows: a signature's name, its digest's and its key's."""
    rows = {}
    for line in path.read_text().splitlines():
        fields = line.split("#")[0].split()
        if len(fields) == 3:
            rows[fields[0]] = (fields[1], fields[2])
    return rows


def write_macros(version, header_text):
    lines = [
        f"// Generated by tools/openssl_api_objects.py from OpenSSL {version}; regenerate, never edit.",
        "//",
        "// The names and the numbers of the object identifiers the layer has",
        "// (docs/openssl.md, \"A certificate's names\"): each line as OpenSSL's",
        "// obj_mac.h has it. A name that is not here is one the layer has no",
        "// object for, and a program that names it fails to compile.",
        "#ifndef OPENSSL_OBJ_MAC_H",
        "#define OPENSSL_OBJ_MAC_H",
        "",
    ]
    for name in ["undef"] + NAMES:
        lines += macro_lines(header_text, name)
        lines.append("")
    lines.append("#endif")
    MACROS_OUT.write_text("\n".join(lines) + "\n")


def write_table(version, header_text, arcs, xref):
    lines = [
        f"// Generated by tools/openssl_api_objects.py from OpenSSL {version}; regenerate, never edit.",
        "//",
        "// The rows of openssl/objects.c: each object identifier the layer has,",
        "// with the content of its OBJECT IDENTIFIER in DER, and each signature",
        "// algorithm with its digest and its key type.",
        "#ifndef CHAPULIN_OPENSSL_OBJECTS_TABLE_H",
        "#define CHAPULIN_OPENSSL_OBJECTS_TABLE_H",
        "",
    ]
    rows = []
    for name in NAMES:
        content = oid_content(arcs[name])
        lines.append(f"static const uint8_t object_oid_{name}[] = {{" + ", ".join(f"0x{b:02x}" for b in content) + "};")
        has = {prefix: re.search(rf"^#define {prefix}_{re.escape(name)}[ \t]", header_text, re.M) for prefix in ("SN", "LN")}
        # OpenSSL gives a name that has one of the two forms that form for both.
        short = f"SN_{name}" if has["SN"] else f"LN_{name}"
        long = f"LN_{name}" if has["LN"] else f"SN_{name}"
        rows.append(f"    {{NID_{name}, {short}, {long}, object_oid_{name}, sizeof object_oid_{name}}},")
    lines += ["", "static const object_row object_rows[] = {"] + rows + ["};", ""]
    lines.append("static const signature_row signature_rows[] = {")
    for name in SIGNATURES:
        if name not in xref:
            raise SystemExit(f"obj_xref.txt has no row for {name}")
        digest, key = xref[name]
        for other in (digest, key):
            if other != "undef" and other not in NAMES:
                raise SystemExit(f"{name} names {other}, which NAMES lacks")
        lines.append(f"    {{NID_{name}, NID_{digest}, NID_{key}}},")
    lines += ["};", "", "#endif"]
    TABLE_OUT.write_text("\n".join(lines) + "\n")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    source = pathlib.Path(sys.argv[1])
    header = source / "include" / "openssl" / "obj_mac.h"
    header_text = header.read_text()
    version = re.search(r"openssl-([0-9.]+)$", source.name)
    version = version.group(1) if version else source.name
    arcs = arcs_of(header, NAMES)
    write_macros(version, header_text)
    write_table(version, header_text, arcs, cross_references(source / "crypto" / "objects" / "obj_xref.txt"))


if __name__ == "__main__":
    main()
