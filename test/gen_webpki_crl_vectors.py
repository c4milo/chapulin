#!/usr/bin/env python3
"""Prints test/webpki_crl_vectors.h: certificate revocation lists over the r2 chain.

The CRLs are RFC 5280 section 5.1 CertificateLists that this script writes in DER
itself, so each row can break one rule. The issuers are the r2 chain's two CAs:
int_r2_p256, which issued leaf_r2, and root_p384, which issued int_r2_p256. Their
keys are the corpus's (test/webpki_corpus/keys/), and `openssl dgst -sigopt
nonce-type:1` signs with RFC 6979's deterministic nonce, so a run over unchanged
keys writes the same bytes. The chain's names, serial numbers and instant come from
test/webpki_corpus.h, so a regenerated corpus is read, not restated.

Usage: [OPENSSL=<path>] python3 test/gen_webpki_crl_vectors.py > test/webpki_crl_vectors.h

OPENSSL names the openssl to run, which must take `dgst -sigopt nonce-type:1`
(OpenSSL 3.2 or newer). Without it the script runs the corpus's choice.
"""

import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

import webpki_corpus_der as der
import webpki_corpus_mint as mint

HERE = pathlib.Path(__file__).resolve().parent
DAY = 86400

OID_ECDSA_SHA256 = bytes.fromhex("2a8648ce3d040302")
OID_ECDSA_SHA384 = bytes.fromhex("2a8648ce3d040303")
OID_CRL_NUMBER = bytes.fromhex("551d14")
OID_REASON_CODE = bytes.fromhex("551d15")
OID_DELTA_CRL = bytes.fromhex("551d1b")
OID_ISSUING_DP = bytes.fromhex("551d1c")
OID_CERT_ISSUER = bytes.fromhex("551d1d")


def find_openssl():
    """OPENSSL when set, else the openssl the corpus generator runs."""
    path = os.environ.get("OPENSSL")
    if path is None:
        return mint.find_openssl()
    version = subprocess.run([path, "version"], capture_output=True, text=True).stdout.strip()
    return path, version.split(" (")[0]


def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        head = bytes([tag, n])
    elif n < 0x100:
        head = bytes([tag, 0x81, n])
    else:
        head = bytes([tag, 0x82, n >> 8, n & 0xFF])
    return head + content


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def integer(value):
    """A minimal DER INTEGER of a non-negative value."""
    body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return tlv(0x02, body)


def utc(seconds):
    return tlv(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(seconds)).encode())


def extension(oid, value, critical=False):
    flag = b"\x01\x01\xff" if critical else b""
    return seq(tlv(0x06, oid), flag, tlv(0x04, value))


def corpus_chain():
    """The r2 Certificate message's two certificates and the row's instant."""
    text = (HERE / "webpki_corpus.h").read_text()
    body = re.search(r"webpki_corpus_message_r2\[\d+\] = \{(.*?)\};", text, re.S).group(1)
    message = bytes(int(b, 16) for b in re.findall(r"0x([0-9a-f]{2})", body))
    row = re.search(r'"r2",\s*webpki_corpus_message_r2.*?(\d+)ULL', text, re.S)
    entries, off = [], 8
    while off < len(message):
        n = int.from_bytes(message[off : off + 3], "big")
        entries.append(message[off + 3 : off + 3 + n])
        off += 3 + n + 2
    return entries[0], entries[1], int(row.group(1))


def issuer_and_serial(cert):
    fields = der.tbs_fields(cert)
    _, _, c_off, c_len = fields[0]
    return der.tlv_bytes(cert, fields[2]), cert[c_off : c_off + c_len]


def sign(ossl, key, digest, tbs):
    with tempfile.NamedTemporaryFile() as f:
        f.write(tbs)
        f.flush()
        return mint.sh(ossl, "dgst", f"-{digest}", "-sign", str(mint.key_path(key)),
                       "-sigopt", "nonce-type:1", f.name)


def crl(ossl, issuer, key, now, **rule):
    """One CertificateList. rule names the field a row changes."""
    alg = seq(tlv(0x06, OID_ECDSA_SHA384 if key == "root_p384" else OID_ECDSA_SHA256))
    digest = "sha384" if key == "root_p384" else "sha256"
    version = b"" if rule.get("v1") else integer(1)
    this_update = utc(now + rule.get("this_offset", -DAY))
    next_update = b"" if rule.get("no_next") else utc(now + rule.get("next_offset", 30 * DAY))
    entries = rule.get("entries", [])
    revoked = seq(*entries) if entries or rule.get("empty_list") else b""
    exts = rule.get("exts", [extension(OID_CRL_NUMBER, integer(1))])
    crl_exts = b"" if rule.get("v1") else tlv(0xA0, seq(*exts))
    tbs = seq(version, alg, issuer, this_update, next_update, revoked, crl_exts)
    signer = rule.get("signer", key)
    sig = sign(ossl, signer, digest, tbs)
    return seq(tbs, alg, tlv(0x03, b"\x00" + sig))


def entry(serial_content, now, exts=None):
    reason = extension(OID_REASON_CODE, tlv(0x0A, b"\x01"))
    ext = b"" if exts == [] else seq(*(exts if exts is not None else [reason]))
    return seq(tlv(0x02, serial_content), utc(now - 2 * DAY), ext)


def rows(ossl, leaf, inter, now):
    leaf_issuer, leaf_serial = issuer_and_serial(leaf)
    int_issuer, int_serial = issuer_and_serial(inter)
    other = entry(bytes([0x7F, 0x11]), now)
    i, r = (leaf_issuer, "int_r2_p256"), (int_issuer, "root_p384")
    critical = [extension(OID_ISSUING_DP, seq(), critical=True)]
    delta = [extension(OID_DELTA_CRL, integer(1), critical=True)]
    out = [
        ("int_none", 1, crl(ossl, *i, now)),
        ("int_other", 1, crl(ossl, *i, now, entries=[other])),
        ("int_revokes_leaf", 1, crl(ossl, *i, now, entries=[other, entry(leaf_serial, now)])),
        ("int_v1_revokes_leaf", 1, crl(ossl, *i, now, v1=True, entries=[entry(leaf_serial, now, [])])),
        ("int_expired", 1, crl(ossl, *i, now, this_offset=-30 * DAY, next_offset=-1)),
        ("int_not_yet", 1, crl(ossl, *i, now, this_offset=1)),
        ("int_wrong_signer", 1, crl(ossl, *i, now, signer="root_p384")),
        ("int_named_root", 1, crl(ossl, int_issuer, "int_r2_p256", now, entries=[entry(leaf_serial, now)])),
        ("root_none", 1, crl(ossl, *r, now)),
        ("root_revokes_int", 1, crl(ossl, *r, now, entries=[entry(int_serial, now)])),
        ("int_critical_idp", 0, crl(ossl, *i, now, exts=critical)),
        ("int_delta", 0, crl(ossl, *i, now, exts=delta)),
        ("int_no_next", 0, crl(ossl, *i, now, no_next=True)),
        ("int_empty_list", 0, crl(ossl, *i, now, empty_list=True)),
        ("int_entry_critical", 0, crl(ossl, *i, now, entries=[
            entry(leaf_serial, now, [extension(OID_CERT_ISSUER, seq(), critical=True)])])),
        ("int_padded_serial", 0, crl(ossl, *i, now, entries=[entry(b"\x00\x11", now)])),
        ("int_v1_with_extensions", 0, crl(ossl, *i, now, v1=True, entries=[entry(leaf_serial, now)])),
    ]
    return out


def emit(name, data):
    lines = [", ".join("0x%02x" % b for b in data[i : i + 16]) for i in range(0, len(data), 16)]
    return [f"static const uint8_t webpki_crl_{name}[{len(data)}] = {{"] + [
        "    " + line + "," for line in lines] + ["};", ""]


def main():
    ossl, version = find_openssl()
    leaf, inter, now = corpus_chain()
    table = rows(ossl, leaf, inter, now)
    out = [
        "// Generated by test/gen_webpki_crl_vectors.py; regenerate, never edit.",
        f"// CRLs over the r2 chain of test/webpki_corpus.h, signed by {version}.",
        "#ifndef CH_TEST_WEBPKI_CRL_VECTORS_H",
        "#define CH_TEST_WEBPKI_CRL_VECTORS_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "// clang-format off",
        "",
    ]
    for name, _, data in table:
        out += emit(name, data)
    out += ["// Each CRL, and whether webpki_crl_read takes it.",
            "static const struct {", "    const char *name;", "    const uint8_t *der;",
            "    size_t len;", "    int reads;", "} webpki_crl_rows[] = {"]
    out += [f'    {{"{n}", webpki_crl_{n}, sizeof webpki_crl_{n}, {ok}}},' for n, ok, _ in table]
    out += ["};", "", "// The r2 row's instant, which every date above is set from.",
            f"#define WEBPKI_CRL_NOW {now}ULL", "", "// clang-format on", "", "#endif"]
    print("\n".join(out))


if __name__ == "__main__":
    sys.exit(main())
