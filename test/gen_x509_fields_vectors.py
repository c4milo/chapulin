#!/usr/bin/env python3
"""Regenerates test/x509_fields_vectors.h.

Usage: python3 test/gen_x509_fields_vectors.py

The vectors of x509_fields.h's calls (docs/decisions.md 259). The script
mints certificates with OpenSSL, and reads each one back with the Python
package `cryptography`. So each expected field is what a second reader
gave, and no value is typed by hand:

- p256: an ECDSA P-256 certificate. Its subject has a
  RelativeDistinguishedName of two attributes. Its subjectAltName holds
  each kind of GeneralName that OpenSSL writes from a configuration, and
  two of its extensions are critical.
- rsa: sha256WithRSAEncryption, whose parameters are NULL.
- rsa_pss: RSASSA-PSS with SHA-384, whose parameters are a SEQUENCE.
- ed25519: no parameters.
- version_1: a certificate with no version field and no extensions.
- generalized_time: a notAfter past 2049, which is a GeneralizedTime.
- empty_subject: a subject of no RelativeDistinguishedName.
- long_serial: a serial of 20 bytes whose first bit is 1, so its INTEGER
  has 21.

The script needs `openssl` 3.4 or newer on the path and `cryptography`.
It writes the header's long rows on one line each, so format the header
with the pinned clang-format after a run:

  clang-format -i test/x509_fields_vectors.h

The keys are fresh on every run, so the header changes when it is
regenerated; vectors are regenerate-never-edit snapshots. No make target
runs this script.
"""

import pathlib
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization

HERE = pathlib.Path(__file__).parent
OUT = HERE / "x509_fields_vectors.h"

SAN = (
    "DNS:db.example.test,DNS:*.example.test,IP:192.0.2.7,IP:2001:db8::7,"
    "email:admin@example.test,URI:https://example.test/a,RID:1.2.3.4,"
    "dirName:directory,otherName:1.3.6.1.4.1.311.20.2.3;UTF8:user@example.test"
)
CONFIG = f"""
[req]
distinguished_name = dn
prompt = no
[dn]
C = CO
O = Example Org
0.OU = first
+CN = second of one set
1.CN = db.example.test
[directory]
O = Directory
CN = entry
[full]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = {SAN}
[san_only]
subjectAltName = critical,DNS:only.example.test
"""

# (name, the arguments that make the key, the arguments that make the
# certificate)
CERTS = [
    ("p256", ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], ["-extensions", "full", "-sha256"]),
    ("rsa", ["rsa:2048"], ["-extensions", "full", "-sha256"]),
    (
        "rsa_pss",
        ["rsa:2048"],
        ["-extensions", "full", "-sha384", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48"],
    ),
    ("ed25519", ["ed25519"], ["-extensions", "full"]),
    ("generalized_time", ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], ["-extensions", "full", "-not_after", "20600102030405Z"]),
    ("empty_subject", ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], ["-extensions", "san_only", "-subj", "/"]),
    (
        "long_serial",
        ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
        ["-extensions", "full", "-set_serial", "0x" + "f1" * 20],
    ),
]


def run(*args):
    subprocess.run(args, check=True, capture_output=True)


def mint(directory, name, key_args, cert_args):
    config = directory / "openssl.cnf"
    config.write_text(CONFIG)
    key = directory / f"{name}.key"
    der = directory / f"{name}.der"
    run("openssl", "req", "-x509", "-config", str(config), "-newkey", *key_args, "-nodes",
        "-keyout", str(key), "-out", str(der), "-outform", "DER", "-days", "3650", *cert_args)
    return der.read_bytes()


def mint_version_1(directory):
    """A certificate with no extensions, which OpenSSL writes as version 1."""
    config = directory / "openssl.cnf"
    key = directory / "v1.key"
    der = directory / "v1.der"
    run("openssl", "req", "-x509", "-x509v1", "-config", str(config), "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(key), "-out", str(der), "-outform", "DER",
        "-days", "3650")
    return der.read_bytes()


def der_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def oid_content(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return bytes(out)


def integer_content(value):
    length = max(1, (value.bit_length() + 8) // 8)
    return value.to_bytes(length, "big", signed=True)


def time_content(moment):
    if moment.year < 2050:
        return moment.strftime("%y%m%d%H%M%SZ").encode()
    return moment.strftime("%Y%m%d%H%M%SZ").encode()


def attributes(name):
    rows = []
    for index, rdn in enumerate(name.rdns):
        for attribute in rdn:
            value = attribute.value
            if isinstance(value, str):
                value = value.encode()
            rows.append((index, oid_content(attribute.oid.dotted_string), attribute._type.value, value))
    return rows


def general_names(cert):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    rows = []
    for name in san:
        if isinstance(name, x509.DNSName):
            rows.append((0x82, name.value.encode()))
        elif isinstance(name, x509.RFC822Name):
            rows.append((0x81, name.value.encode()))
        elif isinstance(name, x509.UniformResourceIdentifier):
            rows.append((0x86, name.value.encode()))
        elif isinstance(name, x509.IPAddress):
            rows.append((0x87, name.value.packed))
        elif isinstance(name, x509.RegisteredID):
            rows.append((0x88, oid_content(name.value.dotted_string)))
        elif isinstance(name, x509.DirectoryName):
            rows.append((0xA4, name.value.public_bytes()))
        elif isinstance(name, x509.OtherName):
            rows.append((0xA0, tlv(0x06, oid_content(name.type_id.dotted_string)) + tlv(0xA0, name.value)))
        else:
            raise SystemExit(f"a GeneralName this script does not write: {name!r}")
    return rows


def extension_value(extension):
    if isinstance(extension.value, x509.UnrecognizedExtension):
        return extension.value.value
    return extension.value.public_bytes()


def fields_of(der):
    cert = x509.load_der_x509_certificate(der)
    tbs = cert.tbs_certificate_bytes
    signature = tlv(0x03, b"\x00" + cert.signature)
    # The outer signatureAlgorithm stands between the TBSCertificate and
    # the signature: a SEQUENCE of under 128 bytes, whose content is the
    # OBJECT IDENTIFIER and then the parameters.
    start = der.index(tbs) + len(tbs)
    algorithm = der[start : len(der) - len(signature)]
    assert der.endswith(signature) and algorithm[0] == 0x30 and algorithm[1] == len(algorithm) - 2
    algorithm_content = algorithm[2:]
    oid = oid_content(cert.signature_algorithm_oid.dotted_string)
    assert algorithm_content.startswith(tlv(0x06, oid))
    return {
        "version": {x509.Version.v1: 1, x509.Version.v3: 3}[cert.version],
        "serial": integer_content(cert.serial_number),
        "signature_algorithm": oid,
        "signature_parameters": algorithm_content[len(tlv(0x06, oid)) :],
        "issuer": cert.issuer.public_bytes(),
        "subject": cert.subject.public_bytes(),
        "not_before": time_content(cert.not_valid_before_utc),
        "not_after": time_content(cert.not_valid_after_utc),
        "public_key_info": cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        "tbs": tbs,
        "signature": cert.signature,
        "subject_attributes": attributes(cert.subject),
        "issuer_attributes": attributes(cert.issuer),
        "extensions": [
            (oid_content(e.oid.dotted_string), 1 if e.critical else 0, extension_value(e)) for e in cert.extensions
        ],
        "names": general_names(cert),
    }


class Writer:
    def __init__(self):
        self.lines = []
        self.names = {}

    def array(self, data):
        """Writes one byte array, once, and returns its initializer as a range."""
        if not data:
            return "{NULL, 0}"
        if data in self.names:
            name = self.names[data]
            return f"{{{name}, sizeof {name}}}"
        name = f"fields_bytes_{len(self.names)}"
        self.names[data] = name
        self.lines.append(f"static const uint8_t {name}[{len(data)}] = {{")
        for i in range(0, len(data), 16):
            self.lines.append("    " + " ".join(f"0x{b:02x}," for b in data[i : i + 16]))
        self.lines.append("};")
        self.lines.append("")
        return f"{{{name}, sizeof {name}}}"

    def part(self, whole, data):
        """A range of an array that is written already: data's first place in whole."""
        return f"{{{self.names[whole]} + {whole.index(data)}, {len(data)}}}"

    def table(self, kind, name, rows):
        if not rows:
            return "NULL", "0"
        self.lines.append(f"static const {kind} {name}[] = {{")
        self.lines += [f"    {{{row}}}," for row in rows]
        self.lines.append("};")
        self.lines.append("")
        return name, f"sizeof {name} / sizeof {name}[0]"


TYPES = """// A range of a vector's bytes.
typedef struct {
    const uint8_t *bytes;
    size_t len;
} fields_bytes;

// One attribute of a Name: the index of its RelativeDistinguishedName,
// the content of its type, the tag of its value and the value's content.
typedef struct {
    size_t rdn;
    fields_bytes type;
    uint8_t tag;
    fields_bytes value;
} fields_attribute;

typedef struct {
    fields_bytes id;
    uint8_t critical;
    fields_bytes value;
} fields_extension;

typedef struct {
    uint8_t tag;
    fields_bytes value;
} fields_general_name;

// One certificate and what the Python package `cryptography` read from
// it. names is its subjectAltName.
typedef struct {
    const char *name;
    fields_bytes der;
    uint8_t version;
    fields_bytes serial;
    fields_bytes signature_algorithm;
    fields_bytes signature_parameters;
    fields_bytes issuer;
    fields_bytes subject;
    fields_bytes not_before;
    fields_bytes not_after;
    fields_bytes public_key_info;
    fields_bytes tbs;
    fields_bytes signature;
    const fields_attribute *subject_attributes;
    size_t subject_attribute_count;
    const fields_attribute *issuer_attributes;
    size_t issuer_attribute_count;
    const fields_extension *extensions;
    size_t extension_count;
    const fields_general_name *names;
    size_t name_count;
} fields_vector;
"""


def write_vector(w, name, der):
    f = fields_of(der)
    subject = w.table(
        "fields_attribute",
        f"fields_{name}_subject",
        [f"{rdn}, {w.array(oid)}, 0x{tag:02x}, {w.array(value)}" for rdn, oid, tag, value in f["subject_attributes"]],
    )
    issuer = w.table(
        "fields_attribute",
        f"fields_{name}_issuer",
        [f"{rdn}, {w.array(oid)}, 0x{tag:02x}, {w.array(value)}" for rdn, oid, tag, value in f["issuer_attributes"]],
    )
    extensions = w.table(
        "fields_extension",
        f"fields_{name}_extensions",
        [f"{w.array(oid)}, {critical}, {w.array(value)}" for oid, critical, value in f["extensions"]],
    )
    names = w.table(
        "fields_general_name",
        f"fields_{name}_names",
        [f"0x{tag:02x}, {w.array(value)}" for tag, value in f["names"]],
    )
    whole = w.array(der)
    ranges = [
        w.array(f[key])
        for key in (
            "serial",
            "signature_algorithm",
            "signature_parameters",
            "issuer",
            "subject",
            "not_before",
            "not_after",
        )
    ]
    # The three long fields are written as places in the certificate's
    # own array. The test compares their bytes, as it does the others'.
    ranges += [w.part(der, f[key]) for key in ("public_key_info", "tbs", "signature")]
    row = [f'"{name}"', whole, str(f["version"])] + ranges
    for table in (subject, issuer, extensions, names):
        row += list(table)
    return "    {" + ", ".join(row) + "},"


def main():
    w = Writer()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        directory = pathlib.Path(tmp)
        for name, key_args, cert_args in CERTS:
            rows.append(write_vector(w, name, mint(directory, name, key_args, cert_args)))
        rows.append(write_vector(w, "version_1", mint_version_1(directory)))
    lines = [
        "// Generated by test/gen_x509_fields_vectors.py; regenerate, never edit.",
        "#ifndef CH_X509_FIELDS_VECTORS_H",
        "#define CH_X509_FIELDS_VECTORS_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        TYPES,
    ]
    lines += w.lines
    lines.append("static const fields_vector fields_vectors[] = {")
    lines += rows
    lines.append("};")
    lines.append("")
    lines.append("#endif")
    OUT.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
