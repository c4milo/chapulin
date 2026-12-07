#!/usr/bin/env python3
"""Regenerates test/webpki_corpus.h, the chain fixtures for TRUST=webpki.

Usage: python3 test/gen_webpki_corpus.py

Two tables come out, as docs/webpki.md's "Verification" section lays
them out. The minted corpus mirrors the four captured shapes and takes
one rule per negative row; the captures under test/webpki_captures/
carry the real extension bulk. The generator renders both into the
exact RFC 9846 section 4.5.1 Certificate message bytes.

Fixed inputs keep the header stable between runs: the keys under
test/webpki_corpus/keys/ (webpki_corpus_mint.py mints each once, and
the tree keeps them), fixed notBefore and notAfter values, fixed
serials, a fixed now_seconds, and RFC 6979 nonces for ECDSA. The
generator also runs every chain through `openssl verify -purpose
sslserver -verify_hostname` at the row's now_seconds, and the run
fails unless the set of rows where openssl disagrees with this mode is
exactly EXPECTED_DISAGREEMENTS below: the rows docs/webpki.md's "Where
this profile is stricter than OpenSSL" section lists in its table,
plus the three that section records after the table.

The generator runs the openssl CLI and opens no network connection.
"""

import calendar
import pathlib
import sys
import tempfile
import time

import webpki_corpus_der as der
import webpki_corpus_emit as emit
import webpki_corpus_mint as mint

OUT = pathlib.Path(__file__).with_name("webpki_corpus.h")
CAPTURE_DIR = pathlib.Path(__file__).with_name("webpki_captures")

HOST = "s3.example.test"


def epoch(utc_time):
    """Seconds since 1970-01-01T00:00:00Z of a [CC]YYMMDDHHMMSSZ value,
    the form openssl x509 -not_before and -not_after take."""
    return calendar.timegm(time.strptime(utc_time, "%Y%m%d%H%M%SZ"))


# The corpus clock and the leaf's validity. The CA certificates are valid
# over a wider window, so each date row moves only the leaf's verdict.
# One intermediate, int_aws_rsa2048_short, is valid over a window inside
# the leaf's, so a clock at its edges moves only the issuer's verdict.
LEAF_NOT_BEFORE = "20260101000000Z"
LEAF_NOT_AFTER = "20261231235959Z"
CA_NOT_BEFORE = "20250101000000Z"
CA_NOT_AFTER = "20401231235959Z"
SHORT_NOT_BEFORE = "20260301000000Z"
SHORT_NOT_AFTER = "20260930235959Z"
NOW = epoch("20260701000000Z")

# Labels whose validity is not the one their prefix picks.
VALIDITY = {"int_aws_rsa2048_short": (SHORT_NOT_BEFORE, SHORT_NOT_AFTER),
            "root_p384_expired": ("20200101000000Z", "20251231235959Z")}

# When the four captures were taken, in UTC; the row clock for them.
CAPTURE_TIME_UTC = "20260915111915Z"
CAPTURE_TIME = epoch(CAPTURE_TIME_UTC)

# label -> ("rsa", bits) or ("ec", curve). A missing file is minted once.
KEYS = {
    "root_aws_rsa2048": ("rsa", 2048),
    "root_cross_rsa2048": ("rsa", 2048),
    "root_gcs_rsa4096": ("rsa", 4096),
    "root_p384": ("ec", "P-384"),
    "impostor_p384": ("ec", "P-384"),
    "int_aws_rsa2048": ("rsa", 2048),
    "int_aws_rsa2048_v2": ("rsa", 2048),
    "int_gcs_rsa2048": ("rsa", 2048),
    "int_r2_p256": ("ec", "P-256"),
    "int_le1_p384": ("ec", "P-384"),
    "int_le2_p384": ("ec", "P-384"),
    "leaf_rsa2048": ("rsa", 2048),
    "leaf_rsa1024": ("rsa", 1024),
    "leaf_p256": ("ec", "P-256"),
    "leaf_p384": ("ec", "P-384"),
}

SUBJECT = {
    "root_aws_rsa2048": "/C=US/O=Corpus/CN=Corpus AWS Root",
    "root_cross_rsa2048": "/C=US/O=Corpus/CN=Corpus Cross Root",
    "root_gcs_rsa4096": "/C=US/O=Corpus/CN=Corpus GCS Root",
    "root_p384": "/C=US/O=Corpus/CN=Corpus P-384 Root",
    "int_aws_rsa2048": "/C=US/O=Corpus/CN=Corpus AWS Intermediate",
    "int_aws_rsa2048_short": "/C=US/O=Corpus/CN=Corpus AWS Short Intermediate",
    "int_gcs_rsa2048": "/C=US/O=Corpus/CN=Corpus GCS Intermediate",
    "int_r2_p256": "/C=US/O=Corpus/CN=Corpus R2 Intermediate",
    "int_r2_p256_constrained": "/C=US/O=Corpus/CN=Corpus R2 Constrained Intermediate",
    "int_r2_p256_not_ca": "/C=US/O=Corpus/CN=Corpus R2 Non-CA Intermediate",
    "int_r2_p256_alias": "/C=US/O=Corpus/CN=Corpus R2 Intermediate Alias",
    "int_r2_p256_client_only": "/C=US/O=Corpus/CN=Corpus R2 Client Auth Intermediate",
    "int_r2_p256_noncritical_constrained": "/C=US/O=Corpus/CN=Corpus R2 Non-Critical Constrained Intermediate",
    "int_r2_p256_client_purpose": "/C=US/O=Corpus/CN=Corpus R2 Client Intermediate",
    "int_r2_p256_server_only": "/C=US/O=Corpus/CN=Corpus R2 Server Intermediate",
    "int_r2_p256_constrained_plain": "/C=US/O=Corpus/CN=Corpus R2 Plain Constrained Intermediate",
    "int_r2_p256_repeated_key_identifier": "/C=US/O=Corpus/CN=Corpus R2 Repeated Key Identifier Intermediate",
    "int_r2_p256_bad_key_identifier": "/C=US/O=Corpus/CN=Corpus R2 Bad Key Identifier Intermediate",
    "int_r2_p256_bad_distribution_points": "/C=US/O=Corpus/CN=Corpus R2 Bad Distribution Points Intermediate",
    "int_le1_p384": "/C=US/O=Corpus/CN=Corpus LE Intermediate 1",
    "int_le2_p384": "/C=US/O=Corpus/CN=Corpus LE Intermediate 2",
    "int_r2_p256_rfc5280": "/C=US/O=Corpus/CN=Corpus R2 RFC 5280 Intermediate",
}

ROOT_EXT = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"


def intermediate_ext(path_len, ca="TRUE", extra="", eku="serverAuth,clientAuth"):
    return (
        f"basicConstraints=critical,CA:{ca},pathlen:{path_len}\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        f"extendedKeyUsage={eku}\n" + extra
    )


def leaf_ext(key_usage="digitalSignature", eku="serverAuth,clientAuth", san="DNS:" + HOST, ca="FALSE"):
    lines = [f"basicConstraints=critical,CA:{ca}", f"keyUsage=critical,{key_usage}", f"extendedKeyUsage={eku}"]
    if san:
        lines.append(f"subjectAltName={san}")
    return "\n".join(lines) + "\n"


def impostor_ext(minter):
    """The P-384 root's subjectKeyIdentifier over another key, so openssl
    finds this anchor by name and identifier and fails on the signature,
    the same step this mode fails on."""
    return ROOT_EXT + f"subjectKeyIdentifier={minter.subject_key_identifier('root_p384')}\n"


RSA_LEAF_KU = "digitalSignature,keyEncipherment"
NAME_CONSTRAINTS = "nameConstraints=critical,permitted;DNS:.example.test\n"
# A constraint left non-critical, which RFC 5280 section 4.2.1.10 asks
# against and public CAs still issue, that does not permit the corpus
# host.
NONCRITICAL_NAME_CONSTRAINTS = "nameConstraints=permitted;DNS:.allowed.test\n"
# The same constraint, not critical, which the corpus leaf satisfies.
PLAIN_NAME_CONSTRAINTS = "nameConstraints=permitted;DNS:.example.test\n"


def long_dns_name(index):
    """A 250-byte DNS name: three 63-byte labels, the first carrying the
    index, a 45-byte label, and example.test."""
    first = f"n{index:02d}".ljust(63, "a")
    return ".".join([first, "b" * 63, "c" * 63, "d" * 45, "example.test"])


# The content of four OBJECT IDENTIFIERs: two that no rule of RFC 5280
# names, 2.5.29.98 and 2.5.29.99, subjectKeyIdentifier, and
# authorityKeyIdentifier. openssl x509 writes an extension under
# 2.5.29.99, and rename_extension gives it one of the other three.
OID_UNKNOWN = bytes([0x55, 0x1D, 0x62])
OID_PLACEHOLDER = bytes([0x55, 0x1D, 0x63])
OID_SUBJECT_KEY_IDENTIFIER = bytes([0x55, 0x1D, 0x0E])
OID_AUTHORITY_KEY_IDENTIFIER = bytes([0x55, 0x1D, 0x23])
OID_CERTIFICATE_POLICIES = bytes([0x55, 0x1D, 0x20])
OID_DISTRIBUTION_POINTS = bytes([0x55, 0x1D, 0x1F])
OID_INHIBIT_ANY_POLICY = bytes([0x55, 0x1D, 0x36])
PLACEHOLDER = "2.5.29.99"
# The organization of the leaf whose subject RETYPED gives a BMPString of
# an odd count of bytes.
BMP_PLACEHOLDER = "Corpus Odd BMPs"


def repeated_key_identifier_ext(minter):
    """An intermediate whose second extension under 2.5.29.99 holds the
    subjectKeyIdentifier that openssl x509 writes for the R2 key."""
    key_identifier = minter.subject_key_identifier("int_r2_p256").replace(":", "")
    return intermediate_ext(0, extra=f"{PLACEHOLDER}=ASN1:FORMAT:HEX,OCTETSTRING:{key_identifier}\n")


# The subjectAltName of the leaf over CH_WEBPKI_CERT_MAX: the corpus host,
# then twenty 250-byte names, the names the QUIC Interop Runner's
# amplificationlimit leaf carries in count and size.
LARGE_LEAF_SAN = ",".join(["DNS:" + HOST] + [f"DNS:{long_dns_name(i)}" for i in range(20)])

# (label, key, subject, issuer label or None, extensions, digest), in
# issuing order. The serial is the position in this list plus one.
CERTS = [
    ("root_aws_rsa2048", "root_aws_rsa2048", SUBJECT["root_aws_rsa2048"], None, ROOT_EXT, "sha256"),
    ("root_cross_rsa2048", "root_cross_rsa2048", SUBJECT["root_cross_rsa2048"], None, ROOT_EXT, "sha256"),
    ("root_gcs_rsa4096", "root_gcs_rsa4096", SUBJECT["root_gcs_rsa4096"], None, ROOT_EXT, "sha256"),
    ("root_p384", "root_p384", SUBJECT["root_p384"], None, ROOT_EXT, "sha384"),
    ("impostor_p384", "impostor_p384", SUBJECT["root_p384"], None, impostor_ext, "sha384"),
    ("root_aws_rsa2048_cross", "root_aws_rsa2048", SUBJECT["root_aws_rsa2048"], "root_cross_rsa2048", ROOT_EXT, "sha256"),
    ("int_aws_rsa2048", "int_aws_rsa2048", SUBJECT["int_aws_rsa2048"], "root_aws_rsa2048", intermediate_ext(0), "sha256"),
    ("int_gcs_rsa2048", "int_gcs_rsa2048", SUBJECT["int_gcs_rsa2048"], "root_gcs_rsa4096", intermediate_ext(0), "sha256"),
    ("int_r2_p256", "int_r2_p256", SUBJECT["int_r2_p256"], "root_p384", intermediate_ext(0), "sha384"),
    ("int_r2_p256_constrained", "int_r2_p256", SUBJECT["int_r2_p256_constrained"], "root_p384",
     intermediate_ext(0, extra=NAME_CONSTRAINTS), "sha384"),
    ("int_r2_p256_not_ca", "int_r2_p256", SUBJECT["int_r2_p256_not_ca"], "root_p384",
     intermediate_ext(0, ca="FALSE"), "sha384"),
    ("int_r2_p256_alias", "int_r2_p256", SUBJECT["int_r2_p256_alias"], "root_p384", intermediate_ext(0), "sha384"),
    ("int_le2_p384", "int_le2_p384", SUBJECT["int_le2_p384"], "root_p384", intermediate_ext(1), "sha384"),
    ("int_le2_p384_pathlen0", "int_le2_p384", SUBJECT["int_le2_p384"], "root_p384", intermediate_ext(0), "sha384"),
    ("int_le1_p384", "int_le1_p384", SUBJECT["int_le1_p384"], "int_le2_p384", intermediate_ext(0), "sha384"),
    ("leaf_aws", "leaf_rsa2048", "/CN=" + HOST, "int_aws_rsa2048", leaf_ext(RSA_LEAF_KU), "sha256"),
    ("leaf_aws_key_encipherment", "leaf_rsa2048", "/CN=" + HOST, "int_aws_rsa2048", leaf_ext("keyEncipherment"), "sha256"),
    ("leaf_aws_sha1", "leaf_rsa2048", "/CN=" + HOST, "int_aws_rsa2048", leaf_ext(RSA_LEAF_KU), "sha1"),
    ("leaf_aws_rsa1024", "leaf_rsa1024", "/CN=" + HOST, "int_aws_rsa2048", leaf_ext(RSA_LEAF_KU), "sha256"),
    ("leaf_gcs", "leaf_p256", "/CN=" + HOST, "int_gcs_rsa2048", leaf_ext(), "sha256"),
    ("leaf_r2", "leaf_p256", "/CN=" + HOST, "int_r2_p256", leaf_ext(), "sha256"),
    ("leaf_le", "leaf_p256", "/CN=" + HOST, "int_le1_p384", leaf_ext(), "sha384"),
    ("leaf_r2_wildcard", "leaf_p256", "/CN=*.example.test", "int_r2_p256", leaf_ext(san="DNS:*.example.test"), "sha256"),
    ("leaf_r2_wildcard_public_suffix", "leaf_p256", "/CN=*.com", "int_r2_p256", leaf_ext(san="DNS:*.com"), "sha256"),
    ("leaf_r2_no_san", "leaf_p256", "/CN=" + HOST, "int_r2_p256", leaf_ext(san=None), "sha256"),
    ("leaf_r2_client_auth", "leaf_p256", "/CN=" + HOST, "int_r2_p256", leaf_ext(eku="clientAuth"), "sha256"),
    ("leaf_r2_ca", "leaf_p256", "/CN=" + HOST, "int_r2_p256", leaf_ext(ca="TRUE"), "sha256"),
    ("leaf_r2_constrained", "leaf_p256", "/CN=" + HOST, "int_r2_p256_constrained", leaf_ext(), "sha256"),
    ("leaf_r2_under_not_ca", "leaf_p256", "/CN=" + HOST, "int_r2_p256_not_ca", leaf_ext(), "sha256"),
    ("leaf_r2_under_alias", "leaf_p256", "/CN=" + HOST, "int_r2_p256_alias", leaf_ext(), "sha256"),
    # Last, so every serial above keeps the value it had. The only P-384
    # leaf key in the corpus: RFC 9846 section 4.5.2 binds that key to
    # ecdsa_secp384r1_sha384, the one CertificateVerify scheme whose
    # signed content this client hashes with SHA-384.
    ("leaf_r2_p384", "leaf_p384", "/CN=" + HOST, "int_r2_p256", leaf_ext(), "sha256"),
    # The intermediate whose validity lies inside the leaf's, and a leaf
    # under it, for the issuer validity rows.
    ("int_aws_rsa2048_short", "int_aws_rsa2048", SUBJECT["int_aws_rsa2048_short"], "root_aws_rsa2048",
     intermediate_ext(0), "sha256"),
    ("leaf_aws_short", "leaf_rsa2048", "/CN=" + HOST, "int_aws_rsa2048_short", leaf_ext(RSA_LEAF_KU), "sha256"),
    # The aws intermediate re-keyed under its own Name: the new key's
    # certificate is signed by the old key, so its subject Name equals its
    # issuer Name, which is what RFC 5280 section 6.1 calls self-issued.
    ("int_aws_rsa2048_rekey", "int_aws_rsa2048_v2", SUBJECT["int_aws_rsa2048"], "int_aws_rsa2048",
     intermediate_ext(0), "sha256"),
    ("leaf_aws_rekey", "leaf_rsa2048", "/CN=" + HOST, "int_aws_rsa2048_rekey", leaf_ext(RSA_LEAF_KU), "sha256"),
    # A leaf over the walk's CH_WEBPKI_CERT_MAX of 3072 bytes, carried
    # there by its subjectAltName, which SPKI pins alone take
    # (docs/decisions.md 65).
    ("leaf_r2_large", "leaf_p256", "/CN=" + HOST, "int_r2_p256", leaf_ext(san=LARGE_LEAF_SAN), "sha256"),
    # An intermediate whose critical extendedKeyUsage names clientAuth
    # alone, and a TLS server leaf under it.
    ("int_r2_p256_client_only", "int_r2_p256", SUBJECT["int_r2_p256_client_only"], "root_p384",
     intermediate_ext(0, eku="critical,clientAuth"), "sha384"),
    ("leaf_r2_under_client_only", "leaf_p256", "/CN=" + HOST, "int_r2_p256_client_only", leaf_ext(), "sha256"),
    # An intermediate whose non-critical nameConstraints permits
    # .allowed.test alone, and a leaf under it for the corpus host.
    ("int_r2_p256_noncritical_constrained", "int_r2_p256", SUBJECT["int_r2_p256_noncritical_constrained"],
     "root_p384", intermediate_ext(0, extra=NONCRITICAL_NAME_CONSTRAINTS), "sha384"),
    ("leaf_r2_under_noncritical_constrained", "leaf_p256", "/CN=" + HOST, "int_r2_p256_noncritical_constrained",
     leaf_ext(), "sha256"),
    # Two intermediates whose extendedKeyUsage lists one purpose each, and a
    # leaf under each, for the issuer purpose rows (docs/decisions.md 263).
    ("int_r2_p256_client_purpose", "int_r2_p256", SUBJECT["int_r2_p256_client_purpose"], "root_p384",
     intermediate_ext(0, eku="clientAuth"), "sha384"),
    ("leaf_r2_under_client_purpose", "leaf_p256", "/CN=" + HOST, "int_r2_p256_client_purpose", leaf_ext(), "sha256"),
    ("int_r2_p256_server_only", "int_r2_p256", SUBJECT["int_r2_p256_server_only"], "root_p384",
     intermediate_ext(0, eku="serverAuth"), "sha384"),
    ("leaf_r2_under_server_only", "leaf_p256", "/CN=" + HOST, "int_r2_p256_server_only", leaf_ext(), "sha256"),
    # Six more certificates of the P-384 root, under its Name and its key,
    # for the rows whose anchor carries its certificate (docs/decisions.md
    # 263): expired, cA FALSE, no keyCertSign, the client purpose alone, a
    # pathLenConstraint of 0, and a name constraint the leaf satisfies.
    ("root_p384_expired", "root_p384", SUBJECT["root_p384"], None, ROOT_EXT, "sha384"),
    ("root_p384_not_ca", "root_p384", SUBJECT["root_p384"], None,
     "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign,cRLSign\n", "sha384"),
    ("root_p384_no_cert_sign", "root_p384", SUBJECT["root_p384"], None,
     "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,cRLSign\n", "sha384"),
    ("root_p384_client_only", "root_p384", SUBJECT["root_p384"], None,
     ROOT_EXT + "extendedKeyUsage=clientAuth\n", "sha384"),
    ("root_p384_path_len_0", "root_p384", SUBJECT["root_p384"], None,
     "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n", "sha384"),
    ("root_p384_name_constraints", "root_p384", SUBJECT["root_p384"], None,
     ROOT_EXT + PLAIN_NAME_CONSTRAINTS, "sha384"),
    # An intermediate whose nameConstraints is not critical, and a leaf
    # under it.
    ("int_r2_p256_constrained_plain", "int_r2_p256", SUBJECT["int_r2_p256_constrained_plain"], "root_p384",
     intermediate_ext(0, extra=PLAIN_NAME_CONSTRAINTS), "sha384"),
    ("leaf_r2_constrained_plain", "leaf_p256", "/CN=" + HOST, "int_r2_p256_constrained_plain", leaf_ext(),
     "sha256"),
    # Four certificates whose extensions RFC 5280 section 4.2 forbids,
    # which RENAMED makes once every certificate is issued: a leaf with one
    # unknown extension twice, an intermediate with subjectKeyIdentifier
    # twice, an intermediate whose subjectKeyIdentifier holds an INTEGER,
    # a leaf under each intermediate, and the P-384 root whose
    # authorityKeyIdentifier holds an OCTET STRING (docs/decisions.md 263).
    ("leaf_r2_repeated_extension", "leaf_p256", "/CN=" + HOST, "int_r2_p256",
     leaf_ext() + f"2.5.29.98=ASN1:NULL\n{PLACEHOLDER}=ASN1:NULL\n", "sha256"),
    ("int_r2_p256_repeated_key_identifier", "int_r2_p256", SUBJECT["int_r2_p256_repeated_key_identifier"],
     "root_p384", repeated_key_identifier_ext, "sha384"),
    ("leaf_r2_under_repeated_key_identifier", "leaf_p256", "/CN=" + HOST, "int_r2_p256_repeated_key_identifier",
     leaf_ext(), "sha256"),
    ("int_r2_p256_bad_key_identifier", "int_r2_p256", SUBJECT["int_r2_p256_bad_key_identifier"], "root_p384",
     intermediate_ext(0, extra=f"subjectKeyIdentifier=none\n{PLACEHOLDER}=ASN1:INTEGER:1\n"), "sha384"),
    ("leaf_r2_under_bad_key_identifier", "leaf_p256", "/CN=" + HOST, "int_r2_p256_bad_key_identifier",
     leaf_ext(), "sha256"),
    ("root_p384_bad_authority_key_identifier", "root_p384", SUBJECT["root_p384"], None,
     ROOT_EXT + f"authorityKeyIdentifier=none\n{PLACEHOLDER}=ASN1:FORMAT:HEX,OCTETSTRING:01\n", "sha384"),
    # Five certificates with one value that X.690 or RFC 5280 section 4.2
    # refuses, in a field that the walk reads for no other rule
    # (docs/decisions.md 265). RENAMED and RETYPED make them once every
    # certificate is issued: a leaf whose certificatePolicies names an
    # OBJECT IDENTIFIER that DER does not write, an intermediate whose
    # cRLDistributionPoints holds an INTEGER, a leaf under it, the P-384
    # root whose inhibitAnyPolicy is below zero, and a leaf whose subject
    # holds a BMPString of 15 bytes.
    ("leaf_r2_bad_policies", "leaf_p256", "/CN=" + HOST, "int_r2_p256",
     leaf_ext() + f"{PLACEHOLDER}=DER:3007300506032a8001\n", "sha256"),
    ("int_r2_p256_bad_distribution_points", "int_r2_p256", SUBJECT["int_r2_p256_bad_distribution_points"],
     "root_p384", intermediate_ext(0, extra=f"{PLACEHOLDER}=DER:3003020101\n"), "sha384"),
    ("leaf_r2_under_bad_distribution_points", "leaf_p256", "/CN=" + HOST, "int_r2_p256_bad_distribution_points",
     leaf_ext(), "sha256"),
    ("root_p384_bad_inhibit_any_policy", "root_p384", SUBJECT["root_p384"], None,
     ROOT_EXT + f"{PLACEHOLDER}=ASN1:INTEGER:-1\n", "sha384"),
    ("leaf_r2_bad_name", "leaf_p256", f"/CN={HOST}/O={BMP_PLACEHOLDER}", "int_r2_p256", leaf_ext(), "sha256"),
]

# The extensions of a certificate of a private CA that names its key
# identifiers alone, as OpenSSL 3.6.5 writes the server certificate of
# PostgreSQL's guide (docs/decisions.md 296).
KEY_IDENTIFIERS = "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"

# Decision 296's certificates of a private CA: an intermediate whose
# basicConstraints is not critical and that has no keyUsage, a version 3
# leaf under it with key identifiers alone, a leaf of the web profile under
# it, a leaf whose subjectAltName names another host, a leaf with two
# commonNames and no subjectAltName, and two certificates of the P-384
# root: no keyUsage, and a basicConstraints that is not critical.
CERTS += [
    ("int_r2_p256_rfc5280", "int_r2_p256", SUBJECT["int_r2_p256_rfc5280"], "root_p384",
     "basicConstraints=CA:TRUE\n" + KEY_IDENTIFIERS, "sha384"),
    ("leaf_r2_rfc5280", "leaf_p256", "/CN=" + HOST, "int_r2_p256_rfc5280", KEY_IDENTIFIERS, "sha256"),
    ("leaf_r2_under_rfc5280", "leaf_p256", "/CN=" + HOST, "int_r2_p256_rfc5280", leaf_ext(), "sha256"),
    ("leaf_r2_san_other", "leaf_p256", "/CN=" + HOST, "int_r2_p256", leaf_ext(san="DNS:other.example.test"),
     "sha256"),
    ("leaf_r2_two_common_names", "leaf_p256", f"/CN={HOST}/CN={HOST}", "int_r2_p256", leaf_ext(san=None),
     "sha256"),
    ("root_p384_no_key_usage", "root_p384", SUBJECT["root_p384"], None, "basicConstraints=critical,CA:TRUE\n",
     "sha384"),
    ("root_p384_noncritical_basic_constraints", "root_p384", SUBJECT["root_p384"], None,
     "basicConstraints=CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n", "sha384"),
]

# (label, the OBJECT IDENTIFIER content to give its 2.5.29.99 extension).
RENAMED = [
    ("leaf_r2_repeated_extension", OID_UNKNOWN),
    ("int_r2_p256_repeated_key_identifier", OID_SUBJECT_KEY_IDENTIFIER),
    ("int_r2_p256_bad_key_identifier", OID_SUBJECT_KEY_IDENTIFIER),
    ("root_p384_bad_authority_key_identifier", OID_AUTHORITY_KEY_IDENTIFIER),
    ("leaf_r2_bad_policies", OID_CERTIFICATE_POLICIES),
    ("int_r2_p256_bad_distribution_points", OID_DISTRIBUTION_POINTS),
    ("root_p384_bad_inhibit_any_policy", OID_INHIBIT_ANY_POLICY),
]

# (label, the bytes of one TLV in its TBSCertificate, the bytes that take
# its place). openssl x509 writes a subject's attribute as a UTF8String,
# and a BMPString writes each character in two bytes, so the corpus makes
# one of an odd count of bytes this way.
RETYPED = [
    ("leaf_r2_bad_name", bytes([0x0C, len(BMP_PLACEHOLDER)]) + BMP_PLACEHOLDER.encode(),
     bytes([0x1E, len(BMP_PLACEHOLDER)]) + BMP_PLACEHOLDER.encode()),
]

AWS = ["leaf_aws", "int_aws_rsa2048", "root_aws_rsa2048_cross"]
AWS_SHORT = ["leaf_aws_short", "int_aws_rsa2048_short"]
AWS_REKEY = ["leaf_aws_rekey", "int_aws_rsa2048_rekey", "int_aws_rsa2048"]
R2 = ["leaf_r2", "int_r2_p256"]
LE = ["leaf_le", "int_le1_p384", "int_le2_p384", "root_p384"]
PRIVATE = ["leaf_r2_rfc5280", "int_r2_p256_rfc5280"]
PRIVATE_ISSUER = ["leaf_r2_under_rfc5280", "int_r2_p256_rfc5280"]


# An anchor label that ends in CARRIES names an anchor that carries its
# certificate (docs/decisions.md 263). Every other anchor is its Name and
# its key alone. RFC5280 after it names an anchor that holds
# CH_ANCHOR_RFC5280 (docs/decisions.md 296).
CARRIES = "+certificate"
RFC5280 = "+rfc5280"


def anchor_label(anchor):
    """The certificate label of an anchor, whether it carries it, and
    whether it holds CH_ANCHOR_RFC5280."""
    rfc5280 = anchor.endswith(RFC5280)
    if rfc5280:
        anchor = anchor[: -len(RFC5280)]
    if anchor.endswith(CARRIES):
        return anchor[: -len(CARRIES)], True, rfc5280
    return anchor, False, rfc5280


def chain(name, entries, anchors, expected, note, hostname=HOST, now=NOW, anchor_set=None):
    """One table row. anchor_set names the C anchor array; the default is
    the anchor labels joined, which reads well for one or two anchors."""
    joined = "_".join(a.replace(CARRIES, "_certificate").replace(RFC5280, "_rfc5280") for a in anchors)
    return dict(name=name, entries=entries, anchors=anchors, hostname=hostname,
                now=now, expected=expected, note=note, anchor_set=anchor_set or joined)


CHAINS = [
    chain("aws", AWS, ["root_aws_rsa2048"], "ok",
          "aws: RSA-2048 leaf, sha256WithRSA <- RSA-2048 intermediate <- RSA-2048 anchor.\n"
          "Entry 2 is the root cross-signed by the cross root; the walk stops at entry 1\n"
          "and never reads it."),
    chain("gcs", ["leaf_gcs", "int_gcs_rsa2048"], ["root_gcs_rsa4096"], "ok",
          "gcs: P-256 leaf, sha256WithRSA <- RSA-2048 intermediate <- RSA-4096 anchor."),
    chain("r2", R2, ["root_p384"], "ok",
          "r2: P-256 leaf, ecdsa-with-SHA256 <- P-256 intermediate, ecdsa-with-SHA384\n"
          "<- P-384 anchor."),
    chain("letsencrypt", LE, ["root_p384"], "ok",
          "letsencrypt: P-256 leaf, ecdsa-with-SHA384 <- P-384 intermediate 1 <- P-384\n"
          "intermediate 2 <- P-384 anchor. Entry 3 is the anchor's own certificate; the\n"
          "walk stops at entry 2 and never reads it."),
    chain("p384_leaf", ["leaf_r2_p384", "int_r2_p256"], ["root_p384"], "ok",
          "p384_leaf: P-384 leaf, ecdsa-with-SHA256 <- P-256 intermediate, ecdsa-with-SHA384\n"
          "<- P-384 anchor. The r2 shape with the leaf key family the other rows never\n"
          "carry, which is what binds a CertificateVerify to ecdsa_secp384r1_sha384\n"
          "(test/webpki_auth_vectors.h)."),
    chain("wildcard", ["leaf_r2_wildcard", "int_r2_p256"], ["root_p384"], "ok",
          "wildcard: the r2 shape with subjectAltName *.example.test, asked for s3.example.test."),
    chain("not_after_boundary", AWS, ["root_aws_rsa2048"], "ok",
          "not_after_boundary: the aws chain at now_seconds = notAfter, the last valid\n"
          "instant (RFC 5280 section 4.1.2.5).", now=epoch(LEAF_NOT_AFTER)),
    chain("not_before_boundary", AWS, ["root_aws_rsa2048"], "ok",
          "not_before_boundary: the aws chain at now_seconds = notBefore, the first valid instant.",
          now=epoch(LEAF_NOT_BEFORE)),
    chain("expired", AWS, ["root_aws_rsa2048"], "expired",
          "expired: the aws chain at now_seconds = notAfter + 1.", now=epoch(LEAF_NOT_AFTER) + 1),
    chain("not_yet_valid", AWS, ["root_aws_rsa2048"], "not_yet_valid",
          "not_yet_valid: the aws chain at now_seconds = notBefore - 1.", now=epoch(LEAF_NOT_BEFORE) - 1),
    chain("hostname_mismatch", AWS, ["root_aws_rsa2048"], "hostname_mismatch",
          "hostname_mismatch: the aws chain, whose subjectAltName is s3.example.test,\n"
          "asked for other.example.test.", hostname="other.example.test"),
    chain("wildcard_two_labels", ["leaf_r2_wildcard", "int_r2_p256"], ["root_p384"], "wildcard_two_labels",
          "wildcard_two_labels: *.example.test asked for a.b.example.test; a wildcard\n"
          "matches one label.", hostname="a.b.example.test"),
    chain("wildcard_public_suffix", ["leaf_r2_wildcard_public_suffix", "int_r2_p256"], ["root_p384"],
          "wildcard_public_suffix",
          "wildcard_public_suffix: subjectAltName *.com asked for example.com; a pattern\n"
          "with fewer than two labels after the wildcard matches nothing.", hostname="example.com"),
    chain("no_subject_alt_name", ["leaf_r2_no_san", "int_r2_p256"], ["root_p384"], "no_subject_alt_name",
          "no_subject_alt_name: the leaf names s3.example.test in its subject common name\n"
          "only. openssl falls back to the common name; this mode matches dNSName only."),
    chain("key_usage_no_digital_signature",
          ["leaf_aws_key_encipherment", "int_aws_rsa2048", "root_aws_rsa2048_cross"], ["root_aws_rsa2048"],
          "key_usage_no_digital_signature",
          "key_usage_no_digital_signature: keyUsage asserts keyEncipherment alone. openssl\n"
          "admits it for sslserver; TLS 1.3 has no RSA key transport."),
    chain("no_server_auth_eku", ["leaf_r2_client_auth", "int_r2_p256"], ["root_p384"], "no_server_auth_eku",
          "no_server_auth_eku: extendedKeyUsage asserts id-kp-clientAuth alone."),
    chain("leaf_asserts_ca", ["leaf_r2_ca", "int_r2_p256"], ["root_p384"], "leaf_asserts_ca",
          "leaf_asserts_ca: the leaf's basicConstraints asserts CA. openssl reads no\n"
          "basicConstraints on a leaf; this mode refuses it."),
    chain("sha1_signature", ["leaf_aws_sha1", "int_aws_rsa2048", "root_aws_rsa2048_cross"], ["root_aws_rsa2048"],
          "sha1_signature", "sha1_signature: the leaf is signed sha1WithRSAEncryption."),
    chain("rsa_1024_leaf", ["leaf_aws_rsa1024", "int_aws_rsa2048", "root_aws_rsa2048_cross"], ["root_aws_rsa2048"],
          "rsa_1024_leaf", "rsa_1024_leaf: the leaf key is RSA-1024, below the 2048-bit floor."),
    chain("critical_name_constraints", ["leaf_r2_constrained", "int_r2_p256_constrained"], ["root_p384"],
          "critical_name_constraints",
          "critical_name_constraints: the intermediate carries a critical nameConstraints\n"
          "permitting .example.test. openssl honours it; this mode refuses a critical\n"
          "extension it cannot honour."),
    chain("intermediate_not_ca", ["leaf_r2_under_not_ca", "int_r2_p256_not_ca"], ["root_p384"],
          "intermediate_not_ca", "intermediate_not_ca: the intermediate's basicConstraints is critical and CA:FALSE."),
    chain("path_len_exceeded", ["leaf_le", "int_le1_p384", "int_le2_p384_pathlen0", "root_p384"], ["root_p384"],
          "path_len_exceeded",
          "path_len_exceeded: the letsencrypt shape with intermediate 2 at pathLenConstraint\n"
          "0, so intermediate 1 below it is one certificate too many."),
    chain("issuer_name_mismatch", ["leaf_r2_under_alias", "int_r2_p256"], ["root_p384"], "issuer_name_mismatch",
          "issuer_name_mismatch: the leaf's issuer Name is Corpus R2 Intermediate Alias, a\n"
          "second certificate over the intermediate's key. The sent intermediate's key\n"
          "verifies the signature, and its subject Name is not the leaf's issuer Name."),
    chain("issuer_not_after_boundary", AWS_SHORT, ["root_aws_rsa2048"], "ok",
          "issuer_not_after_boundary: the leaf under the short intermediate at now_seconds\n"
          "= the intermediate's notAfter, the last valid instant; the leaf is valid for\n"
          "three more months.", now=epoch(SHORT_NOT_AFTER)),
    chain("issuer_expired", AWS_SHORT, ["root_aws_rsa2048"], "expired",
          "issuer_expired: the same chain at the intermediate's notAfter + 1, inside the\n"
          "leaf's validity.", now=epoch(SHORT_NOT_AFTER) + 1),
    chain("issuer_not_before_boundary", AWS_SHORT, ["root_aws_rsa2048"], "ok",
          "issuer_not_before_boundary: the same chain at the intermediate's notBefore, the\n"
          "first valid instant; the leaf has been valid for two months.",
          now=epoch(SHORT_NOT_BEFORE)),
    chain("issuer_not_yet_valid", AWS_SHORT, ["root_aws_rsa2048"], "not_yet_valid",
          "issuer_not_yet_valid: the same chain at the intermediate's notBefore - 1, inside\n"
          "the leaf's validity.", now=epoch(SHORT_NOT_BEFORE) - 1),
    chain("rekeyed_intermediate", AWS_REKEY, ["root_aws_rsa2048"], "ok",
          "rekeyed_intermediate: the aws leaf under the intermediate's new key, whose\n"
          "certificate is self-issued under the old key, then the old key's certificate at\n"
          "pathLenConstraint 0. RFC 5280 section 6.1.4 (l) does not count the self-issued\n"
          "certificate, so the constraint holds (docs/webpki.md, \"Decisions\")."),
    chain("anchor_key_mismatch", R2, ["impostor_p384"], "anchor_key_mismatch",
          "anchor_key_mismatch: the r2 chain against an anchor carrying the P-384 root's\n"
          "Name over a different key."),
    chain("corrupt_signature", ["leaf_aws_corrupt", "int_aws_rsa2048", "root_aws_rsa2048_cross"],
          ["root_aws_rsa2048"], "corrupt_signature",
          "corrupt_signature: the aws leaf with the last byte of its signature flipped."),
    chain("leaf_over_cert_max", ["leaf_r2_large", "int_r2_p256"], ["root_p384"], "leaf_over_cert_max",
          "leaf_over_cert_max: the r2 shape with a leaf over CH_WEBPKI_CERT_MAX, carried there\n"
          "by twenty 250-byte dNSNames after s3.example.test, the shape of the QUIC Interop\n"
          "Runner's amplificationlimit leaf. The walk refuses the entry for its size, and SPKI\n"
          "pins alone take it (docs/decisions.md 65)."),
    chain("issuer_no_server_auth_eku", ["leaf_r2_under_client_only", "int_r2_p256_client_only"], ["root_p384"],
          "issuer_no_server_auth_eku",
          "issuer_no_server_auth_eku: the intermediate's critical extendedKeyUsage asserts\n"
          "id-kp-clientAuth alone, so it issues no TLS server certificate."),
    chain("noncritical_name_constraints",
          ["leaf_r2_under_noncritical_constrained", "int_r2_p256_noncritical_constrained"], ["root_p384"],
          "noncritical_name_constraints",
          "noncritical_name_constraints: the intermediate carries a non-critical\n"
          "nameConstraints permitting .allowed.test, and the leaf names s3.example.test.\n"
          "openssl refuses the name; this mode refuses nameConstraints critical or not,\n"
          "since a constraint it skipped would let the CA issue for every name."),
    chain("issuer_eku_client_only", ["leaf_r2_under_client_purpose", "int_r2_p256_client_purpose"], ["root_p384"],
          "issuer_eku_client_only",
          "issuer_eku_client_only: the intermediate's extendedKeyUsage lists id-kp-clientAuth\n"
          "alone, so it serves no server's chain (RFC 5280 section 4.2.1.12)."),
    chain("issuer_eku_server_only", ["leaf_r2_under_server_only", "int_r2_p256_server_only"], ["root_p384"],
          "ok",
          "issuer_eku_server_only: the intermediate's extendedKeyUsage lists id-kp-serverAuth\n"
          "alone. A server's chain passes, and the walk over a client's chain refuses it."),
    chain("anchor_certificate", R2, ["root_p384" + CARRIES], "ok",
          "anchor_certificate: the r2 shape, under an anchor that carries its certificate,\n"
          "which passes the checks of an issuer (docs/decisions.md 263)."),
    chain("anchor_expired", R2, ["root_p384_expired" + CARRIES], "anchor_expired",
          "anchor_expired: the anchor's own certificate expired before now_seconds."),
    chain("anchor_not_ca", R2, ["root_p384_not_ca" + CARRIES], "anchor_not_ca",
          "anchor_not_ca: the anchor's own certificate asserts cA FALSE."),
    chain("anchor_no_cert_sign", R2, ["root_p384_no_cert_sign" + CARRIES], "anchor_no_cert_sign",
          "anchor_no_cert_sign: the anchor's own keyUsage leaves out keyCertSign."),
    chain("anchor_eku_client_only", R2, ["root_p384_client_only" + CARRIES], "anchor_eku_client_only",
          "anchor_eku_client_only: the anchor's own extendedKeyUsage lists id-kp-clientAuth\n"
          "alone. A server's chain fails, and a client's chain under it passes."),
    chain("anchor_path_len_exceeded", R2, ["root_p384_path_len_0" + CARRIES], "anchor_path_len_exceeded",
          "anchor_path_len_exceeded: the anchor's own pathLenConstraint of 0 admits no CA\n"
          "certificate under it, and the intermediate is one."),
    chain("anchor_name_constraints", R2, ["root_p384_name_constraints" + CARRIES], "anchor_name_constraints",
          "anchor_name_constraints: the anchor's own certificate carries a nameConstraints\n"
          "that the leaf satisfies. This mode applies none, so it refuses the anchor."),
    chain("anchor_renewed", R2, ["root_p384_expired" + CARRIES, "root_p384" + CARRIES], "ok",
          "anchor_renewed: two anchors under one Name and one key, the first with an expired\n"
          "certificate and the second with a valid one. The second ends the path."),
    chain("satisfied_name_constraints", ["leaf_r2_constrained_plain", "int_r2_p256_constrained_plain"],
          ["root_p384"], "noncritical_name_constraints",
          "satisfied_name_constraints: the intermediate's nameConstraints is not critical,\n"
          "and the leaf satisfies it. This mode applies none, so it refuses the certificate."),
    chain("leaf_repeated_extension", ["leaf_r2_repeated_extension", "int_r2_p256"], ["root_p384"],
          "leaf_repeated_extension",
          "leaf_repeated_extension: the leaf carries the unknown extension 2.5.29.98 twice,\n"
          "which RFC 5280 section 4.2 forbids. openssl marks a repeat of the extensions it\n"
          "decodes alone; this mode refuses a repeat of any extension."),
    chain("issuer_repeated_key_identifier",
          ["leaf_r2_under_repeated_key_identifier", "int_r2_p256_repeated_key_identifier"], ["root_p384"],
          "issuer_repeated_key_identifier",
          "issuer_repeated_key_identifier: the intermediate carries subjectKeyIdentifier\n"
          "twice, so neither openssl nor this mode takes it as an issuer."),
    chain("issuer_bad_key_identifier",
          ["leaf_r2_under_bad_key_identifier", "int_r2_p256_bad_key_identifier"], ["root_p384"],
          "issuer_bad_key_identifier",
          "issuer_bad_key_identifier: the intermediate's subjectKeyIdentifier holds an INTEGER\n"
          "where RFC 5280 section 4.2.1.2 puts an OCTET STRING."),
    chain("anchor_bad_authority_key_identifier", R2, ["root_p384_bad_authority_key_identifier" + CARRIES],
          "anchor_bad_authority_key_identifier",
          "anchor_bad_authority_key_identifier: the anchor's own authorityKeyIdentifier holds\n"
          "an OCTET STRING where RFC 5280 section 4.2.1.1 puts a SEQUENCE."),
    chain("leaf_bad_policies", ["leaf_r2_bad_policies", "int_r2_p256"], ["root_p384"], "leaf_bad_value",
          "leaf_bad_policies: the leaf's certificatePolicies names the OBJECT IDENTIFIER 2a 80 01,\n"
          "whose second subidentifier DER writes in one byte (X.690 section 8.19.2)."),
    chain("leaf_bad_name", ["leaf_r2_bad_name", "int_r2_p256"], ["root_p384"], "leaf_bad_value",
          "leaf_bad_name: the leaf's subject holds a BMPString of 15 bytes, and a BMPString\n"
          "writes each character in two bytes."),
    chain("issuer_bad_distribution_points",
          ["leaf_r2_under_bad_distribution_points", "int_r2_p256_bad_distribution_points"], ["root_p384"],
          "issuer_bad_value",
          "issuer_bad_distribution_points: the intermediate's cRLDistributionPoints holds an INTEGER\n"
          "where RFC 5280 section 4.2.1.13 puts a DistributionPoint."),
    chain("anchor_bad_inhibit_any_policy", R2, ["root_p384_bad_inhibit_any_policy" + CARRIES],
          "anchor_bad_value",
          "anchor_bad_inhibit_any_policy: the anchor's own inhibitAnyPolicy is -1, where RFC 5280\n"
          "section 4.2.1.14 puts an INTEGER (0..MAX)."),
    chain("unread_bad_value", R2 + ["int_r2_p256_bad_distribution_points"], ["root_p384"], "ok",
          "unread_bad_value: the r2 chain, then the intermediate of issuer_bad_distribution_points.\n"
          "The walk stops at entry 1 and reads no value of entry 2."),
]

# Decision 296: an anchor that holds CH_ANCHOR_RFC5280 holds the chains it
# ends to RFC 5280's rules, and an anchor without it keeps the web profile.
CHAINS += [
    chain("rfc5280", PRIVATE, ["root_p384" + RFC5280], "ok",
          "rfc5280: a leaf with key identifiers alone, under an intermediate with a basicConstraints\n"
          "that is not critical and no keyUsage, under an anchor with CH_ANCHOR_RFC5280. The\n"
          "leaf matches the host by its commonName."),
    chain("rfc5280_unflagged", PRIVATE, ["root_p384"], "web_profile",
          "rfc5280_unflagged: the rfc5280 chain under an anchor without the flag. The web profile\n"
          "refuses the leaf, which has no keyUsage."),
    chain("rfc5280_other_anchor", PRIVATE, ["root_aws_rsa2048" + RFC5280, "root_p384"], "web_profile",
          "rfc5280_other_anchor: one anchor holds the flag, so the walk reads the chain under\n"
          "RFC 5280's rules, and the anchor that ends it, without the flag, refuses it."),
    chain("rfc5280_second_anchor", PRIVATE, ["root_p384", "root_p384" + RFC5280], "ok",
          "rfc5280_second_anchor: two anchors of one Name and one key. The first, without the\n"
          "flag, refuses the path, and the second ends it."),
    chain("rfc5280_issuer", PRIVATE_ISSUER, ["root_p384" + RFC5280], "ok",
          "rfc5280_issuer: a leaf of the web profile under the rfc5280 intermediate."),
    chain("rfc5280_issuer_other_anchor", PRIVATE_ISSUER, ["root_aws_rsa2048" + RFC5280, "root_p384"],
          "web_profile",
          "rfc5280_issuer_other_anchor: the rfc5280_issuer chain, whose anchor has no flag beside\n"
          "an anchor that holds it. The intermediate fails the web profile."),
    chain("rfc5280_leaf_other_anchor", ["leaf_r2_no_san", "int_r2_p256"],
          ["root_aws_rsa2048" + RFC5280, "root_p384"], "web_profile",
          "rfc5280_leaf_other_anchor: the rfc5280_common_name chain, whose anchor has no flag\n"
          "beside an anchor that holds it. The leaf fails the web profile, which needs a\n"
          "subjectAltName."),
    chain("rfc5280_common_name", ["leaf_r2_no_san", "int_r2_p256"], ["root_p384" + RFC5280], "ok",
          "rfc5280_common_name: the leaf of no_subject_alt_name under an anchor with the flag,\n"
          "which matches the host by the commonName."),
    chain("rfc5280_common_name_mismatch", ["leaf_r2_no_san", "int_r2_p256"], ["root_p384" + RFC5280],
          "hostname_mismatch",
          "rfc5280_common_name_mismatch: the same chain for another host.",
          hostname="other.example.test"),
    chain("rfc5280_san_names_other", ["leaf_r2_san_other", "int_r2_p256"], ["root_p384" + RFC5280],
          "hostname_mismatch",
          "rfc5280_san_names_other: the subjectAltName names another host, and the commonName\n"
          "names this one. A leaf with a subjectAltName matches by its dNSName entries alone."),
    chain("rfc5280_two_common_names", ["leaf_r2_two_common_names", "int_r2_p256"], ["root_p384" + RFC5280],
          "hostname_mismatch",
          "rfc5280_two_common_names: two commonNames that both name the host, and no\n"
          "subjectAltName. openssl matches either; this mode matches a subject of one."),
    chain("rfc5280_anchor_no_key_usage", R2, ["root_p384_no_key_usage" + CARRIES + RFC5280], "ok",
          "rfc5280_anchor_no_key_usage: the anchor's own certificate has no keyUsage, under the flag."),
    chain("anchor_no_key_usage", R2, ["root_p384_no_key_usage" + CARRIES], "anchor_web_profile",
          "anchor_no_key_usage: the same anchor without the flag."),
    chain("anchor_no_key_usage_other_anchor", R2,
          ["root_aws_rsa2048" + RFC5280, "root_p384_no_key_usage" + CARRIES], "anchor_web_profile",
          "anchor_no_key_usage_other_anchor: the same anchor without the flag, beside an anchor\n"
          "that holds it. Its own certificate keeps the web profile."),
    chain("rfc5280_anchor_noncritical", R2, ["root_p384_noncritical_basic_constraints" + CARRIES + RFC5280],
          "ok",
          "rfc5280_anchor_noncritical: the anchor's own basicConstraints is not critical, under the\n"
          "flag."),
    chain("anchor_noncritical_basic_constraints", R2, ["root_p384_noncritical_basic_constraints" + CARRIES],
          "anchor_web_profile",
          "anchor_noncritical_basic_constraints: the same anchor without the flag."),
    chain("rfc5280_key_usage_no_digital_signature",
          ["leaf_aws_key_encipherment", "int_aws_rsa2048", "root_aws_rsa2048_cross"],
          ["root_aws_rsa2048" + RFC5280], "key_usage_no_digital_signature",
          "rfc5280_key_usage_no_digital_signature: a keyUsage that is present asserts\n"
          "digitalSignature under the flag too."),
    chain("rfc5280_no_server_auth_eku", ["leaf_r2_client_auth", "int_r2_p256"], ["root_p384" + RFC5280],
          "no_server_auth_eku",
          "rfc5280_no_server_auth_eku: an extendedKeyUsage that is present lists id-kp-serverAuth."),
    chain("rfc5280_leaf_asserts_ca", ["leaf_r2_ca", "int_r2_p256"], ["root_p384" + RFC5280], "leaf_asserts_ca",
          "rfc5280_leaf_asserts_ca: the leaf's basicConstraints asserts CA, which the flag refuses too."),
    chain("rfc5280_intermediate_not_ca", ["leaf_r2_under_not_ca", "int_r2_p256_not_ca"],
          ["root_p384" + RFC5280], "intermediate_not_ca",
          "rfc5280_intermediate_not_ca: an issuer's basicConstraints asserts cA under the flag too."),
    chain("rfc5280_issuer_eku_client_only", ["leaf_r2_under_client_purpose", "int_r2_p256_client_purpose"],
          ["root_p384" + RFC5280], "issuer_eku_client_only",
          "rfc5280_issuer_eku_client_only: an issuer's extendedKeyUsage limits its chain under the\n"
          "flag too."),
    chain("rfc5280_anchor_no_cert_sign", R2, ["root_p384_no_cert_sign" + CARRIES + RFC5280],
          "anchor_no_cert_sign",
          "rfc5280_anchor_no_cert_sign: a keyUsage that is present asserts keyCertSign under the\n"
          "flag too."),
]

# Rows where openssl verify's verdict is not this mode's. Twenty are
# docs/webpki.md's table, where openssl accepts what this mode refuses; its
# nameConstraints row covers three rows, and its row of an anchor without
# the flag seven. That section records the other four after the table.
# leaf_asserts_ca and rfc5280_leaf_asserts_ca: openssl reads no
# basicConstraints on a leaf under -purpose sslserver.
# not_after_boundary and issuer_not_after_boundary: openssl's
# X509_cmp_time reports now_seconds equal to notAfter as expired, and RFC
# 5280 section 4.1.2.5 makes notAfter the last valid instant, which
# docs/webpki.md's "Validity" keeps. leaf_bad_policies and
# anchor_bad_inhibit_any_policy: openssl verify runs its policy check, the
# one reader of certificatePolicies and inhibitAnyPolicy, only when asked
# for one (docs/decisions.md 265).
EXPECTED_DISAGREEMENTS = {
    "no_subject_alt_name", "key_usage_no_digital_signature", "sha1_signature",
    "rsa_1024_leaf", "critical_name_constraints", "leaf_over_cert_max", "leaf_asserts_ca",
    "not_after_boundary", "issuer_not_after_boundary", "anchor_name_constraints",
    "satisfied_name_constraints", "leaf_repeated_extension", "leaf_bad_policies",
    "anchor_bad_inhibit_any_policy",
    # Decision 296: the web profile under an anchor without the flag, and
    # the rules the flag keeps that openssl does not.
    "rfc5280_unflagged", "rfc5280_other_anchor", "rfc5280_issuer_other_anchor",
    "rfc5280_leaf_other_anchor", "anchor_no_key_usage", "anchor_no_key_usage_other_anchor",
    "anchor_noncritical_basic_constraints", "rfc5280_two_common_names",
    "rfc5280_key_usage_no_digital_signature", "rfc5280_leaf_asserts_ca",
}

CAPTURE_ANCHORS = ["AmazonRootCA1", "SFSRootCAG2", "GTSRootR1", "GTSRootR4", "ISRGRootX2"]

# Cloudflare served r2.cloudflarestorage.com a leaf whose notAfter was
# 2026-09-09T06:59:11Z, six days before the capture, on two handshakes to
# two edges. Its row at the capture time therefore expects "expired", and
# a second row sets the clock inside the leaf's validity so the walk runs
# over the real R2 bulk. test/webpki_captures/README.md records the dates.
R2_VALID_CLOCK_UTC = "20260901000000Z"

# (row name, host, clock, expected). The clock is the capture time unless
# a row says otherwise.
CAPTURE_ROWS = [
    ("s3.amazonaws.com", "s3.amazonaws.com", CAPTURE_TIME_UTC, "ok"),
    ("storage.googleapis.com", "storage.googleapis.com", CAPTURE_TIME_UTC, "ok"),
    ("r2.cloudflarestorage.com", "r2.cloudflarestorage.com", R2_VALID_CLOCK_UTC, "ok"),
    ("r2.cloudflarestorage.com.at_capture", "r2.cloudflarestorage.com", CAPTURE_TIME_UTC, "expired"),
    ("acme-v02.api.letsencrypt.org", "acme-v02.api.letsencrypt.org", CAPTURE_TIME_UTC, "ok"),
]


def mint_all(minter):
    for serial, (label, key, subject, issuer, ext, digest) in enumerate(CERTS, 1):
        if callable(ext):
            ext = ext(minter)
        if label in VALIDITY:
            not_before, not_after = VALIDITY[label]
        elif label.startswith("leaf"):
            not_before, not_after = LEAF_NOT_BEFORE, LEAF_NOT_AFTER
        else:
            not_before, not_after = CA_NOT_BEFORE, CA_NOT_AFTER
        minter.issue(label, key, subject, issuer, ext, serial, not_before, not_after, digest)
    for label, oid in RENAMED:
        minter.rename_extension(label, OID_PLACEHOLDER, oid)
    for label, old, new in RETYPED:
        minter.replace_in_tbs(label, old, new)
    corrupt = bytearray(minter.der["leaf_aws"])
    corrupt[-1] ^= 0x01
    minter.der["leaf_aws_corrupt"] = bytes(corrupt)


def build_rows(ossl, tmp, certs, chains, prefix, anchor_pems):
    """Renders chains over certs (label -> DER) into table rows and the
    byte pools they point at. anchor_pems maps an anchor label to the PEM
    text openssl verify takes for it. Returns (rows, text)."""
    names = emit.Pool(f"{prefix}_name")
    spkis = emit.Pool(f"{prefix}_spki")
    roots = emit.Pool(f"{prefix}_anchor_certificate")
    messages = {}
    message_text = []
    anchor_sets = {}
    anchor_text = []
    rows = []
    for c in chains:
        entries = tuple(c["entries"])
        if entries not in messages:
            symbol = f"{prefix}_message_{c['name'].replace('.', '_').replace('-', '_')}"
            messages[entries] = symbol
            ders = [certs[e] for e in entries]
            sizes = ", ".join(f"{len(d)} B" for d in ders)
            message_text.append(f"// Certificate message over {', '.join(entries)} ({sizes}).")
            message_text.append(emit.c_array(symbol, der.certificate_message(ders)))
        anchors = tuple(c["anchors"])
        if anchors not in anchor_sets:
            symbol = f"{prefix}_anchors_{c['anchor_set']}"
            anchor_sets[anchors] = symbol
            members = []
            for a in anchors:
                label, carries, rfc5280 = anchor_label(a)
                name = names.add(label, der.subject_name_tlv(certs[label]), f"{label}: subject Name TLV")
                spki = spkis.add(label, der.spki_tlv(certs[label]), f"{label}: subjectPublicKeyInfo TLV")
                root = roots.add(label, certs[label], f"{label}: the whole certificate") if carries else None
                members.append((name, spki, root, rfc5280, a))
            anchor_text.append(emit.anchor_set(symbol, members))
        leaf = der.pem_certificate(certs[entries[0]])
        untrusted = "".join(der.pem_certificate(certs[e]) for e in entries[1:])
        accepts, reason = mint.openssl_verify(
            ossl, tmp, leaf, untrusted, "".join(anchor_pems[anchor_label(a)[0]] for a in anchors),
            c["hostname"], c["now"])
        rows.append(dict(
            name=c["name"], message=messages[entries], anchors=anchor_sets[anchors],
            anchor_count=len(anchors), hostname=c["hostname"], now_seconds=c["now"],
            expected=c["expected"], openssl_accepts=accepts, note=c["note"] + f"\nopenssl: {reason}"))
    text = (names.render() + spkis.render() + roots.render() + "\n".join(message_text)
            + "\n".join(anchor_text))
    return rows, text


def check_oracle(rows):
    disagree = {r["name"] for r in rows if r["openssl_accepts"] != (r["expected"] == "ok")}
    if disagree != EXPECTED_DISAGREEMENTS:
        sys.exit(f"openssl disagrees on {sorted(disagree)}, expected {sorted(EXPECTED_DISAGREEMENTS)}")
    print(f"openssl agrees on {len(rows) - len(disagree)} of {len(rows)} corpus chains; "
          f"disagreements: {', '.join(sorted(disagree))}")


def load_captures():
    """Reads the captured chains and their anchors, prints the measurements
    docs/webpki.md's bounds table is checked against, and returns (certs,
    chains, anchor_pems) in build_rows's shapes."""
    certs = {}
    anchor_pems = {}
    for a in CAPTURE_ANCHORS:
        text = (CAPTURE_DIR / "anchors" / f"{a}.pem").read_text()
        (certs[a],) = der.pem_certificates(text)
        anchor_pems[a] = text
    anchor_names = {der.subject_name_tlv(certs[a]): a for a in CAPTURE_ANCHORS}
    labels = {}
    for host in dict.fromkeys(row[1] for row in CAPTURE_ROWS):
        entries = der.pem_certificates((CAPTURE_DIR / f"{host}.pem").read_text())
        labels[host] = []
        for i, cert in enumerate(entries):
            label = f"{host.replace('.', '_').replace('-', '_')}_{i}"
            certs[label] = cert
            labels[host].append(label)
            anchor = anchor_names.get(der.subject_name_tlv(cert))
            if anchor and der.spki_tlv(cert) != der.spki_tlv(certs[anchor]):
                sys.exit(f"{host} entry {i} names {anchor} over a different key")
        body = len(der.certificate_message(entries)) - 4
        ext_count, ext_tlv = zip(*(der.extension_measurements(c) for c in entries))
        print(f"{host}: {len(entries)} entries, largest entry {max(len(c) for c in entries)} B, "
              f"Certificate body {body} B, largest extension count {max(ext_count)}, "
              f"largest extension TLV {max(ext_tlv)} B")
    chains = []
    for name, host, clock, expected in CAPTURE_ROWS:
        chains.append(chain(name, labels[host], CAPTURE_ANCHORS, expected,
                            f"{name}: the {host} capture of {CAPTURE_TIME_UTC}, {len(labels[host])} entries,\n"
                            f"now_seconds {epoch(clock)} ({clock}); the anchors are the five published roots.",
                            hostname=host, now=epoch(clock), anchor_set="published_roots"))
    return certs, chains, anchor_pems


# The key a test server signs its CertificateVerify with when it presents
# the r2 chain, so a TRUST=webpki client runs a whole handshake against
# this tree's own server (test/webpki_loop.h). The key file already sits
# under test/webpki_corpus/keys/; this writes its private scalar and its
# public point in the shapes ch_identity's ecdsa_p256 slot takes
# (srv_cfg.h): 32 big-endian bytes, and X||Y without the 0x04 prefix.
SERVER_CHAIN = "r2"
SERVER_KEY = "leaf_p256"


def key_field(text, field, next_field):
    """The hex bytes `openssl pkey -text` prints between two field lines."""
    body = text.split(f"{field}:\n", 1)[1].split(next_field, 1)[0]
    return bytes.fromhex("".join(body.split()).replace(":", ""))


def server_identity(ossl, certs):
    text = mint.sh(ossl, "pkey", "-in", str(mint.key_path(SERVER_KEY)), "-text", "-noout").decode()
    priv = key_field(text, "priv", "pub:")
    pub = key_field(text, "pub", "ASN1 OID")
    # openssl prints the scalar with a leading 00 when its top bit is set,
    # and may drop leading zero bytes; the slot takes exactly 32.
    priv = priv[-32:].rjust(32, b"\0")
    if len(pub) != 65 or pub[0] != 4:
        sys.exit(f"{SERVER_KEY}: expected an uncompressed P-256 point")
    leaf = [c for c in CHAINS if c["name"] == SERVER_CHAIN][0]["entries"][0]
    if not der.spki_tlv(certs[leaf]).endswith(pub):
        sys.exit(f"{SERVER_KEY} is not the key of the {SERVER_CHAIN} chain's leaf, {leaf}")
    return (f"// The server identity for the {SERVER_CHAIN} chain: {SERVER_KEY}'s private scalar,\n"
            f"// big-endian, and its public point X||Y, the key of {leaf}.\n"
            + emit.c_array("webpki_corpus_server_priv", priv)
            + emit.c_array("webpki_corpus_server_pub", pub[1:]))


def main():
    ossl, version = mint.find_openssl()
    mint.ensure_keys(ossl, KEYS)
    print(f"leaf validity {epoch(LEAF_NOT_BEFORE)}..{epoch(LEAF_NOT_AFTER)}, now_seconds {NOW}, "
          f"capture time {CAPTURE_TIME}")
    with tempfile.TemporaryDirectory() as tmp:
        minter = mint.Minter(ossl, tmp, KEYS)
        mint_all(minter)
        roots = ["root_aws_rsa2048", "root_gcs_rsa4096", "root_p384", "impostor_p384", "root_p384_expired",
                 "root_p384_not_ca", "root_p384_no_cert_sign", "root_p384_client_only", "root_p384_path_len_0",
                 "root_p384_name_constraints", "root_p384_bad_authority_key_identifier",
                 "root_p384_bad_inhibit_any_policy", "root_p384_no_key_usage",
                 "root_p384_noncritical_basic_constraints"]
        anchor_pems = {a: der.pem_certificate(minter.der[a]) for a in roots}
        corpus_rows, corpus_text = build_rows(ossl, tmp, minter.der, CHAINS, "webpki_corpus", anchor_pems)
        check_oracle(corpus_rows)
        identity_text = server_identity(ossl, minter.der)
        certs, chains, anchor_pems = load_captures()
        capture_rows, capture_text = build_rows(ossl, tmp, certs, chains, "webpki_capture", anchor_pems)
    disagree = [r["name"] for r in capture_rows if r["openssl_accepts"] != (r["expected"] == "ok")]
    if disagree:
        sys.exit(f"openssl's verdict on captured rows {disagree} is not the row's expected verdict")
    out = emit.HEADER.format(version=version)
    out += corpus_text + emit.chain_table("webpki_corpus_chains", corpus_rows) + "\n"
    out += identity_text + "\n"
    out += capture_text + emit.chain_table("webpki_capture_chains", capture_rows) + "\n"
    out += emit.FOOTER
    OUT.write_text(out)
    positive = sum(1 for r in corpus_rows if r["expected"] == "ok")
    print(f"wrote {OUT}: {len(corpus_rows)} corpus chains ({positive} positive, "
          f"{len(corpus_rows) - positive} negative), {len(capture_rows)} capture rows")


if __name__ == "__main__":
    main()
