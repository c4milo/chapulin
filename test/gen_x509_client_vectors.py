#!/usr/bin/env python3
"""Regenerates test/x509_client_vectors.h.

Usage: python3 test/gen_x509_client_vectors.py

The vectors are the chains a client sends to a server that trusts its
clients through one CA key (src/x509_client.h, docs/decisions.md 257).
The script mints a fresh hierarchy with OpenSSL 3 for each algorithm, an
RSA-3072 CA that signs with RSA-PSS and a P-256 CA, as
test/gen_x509vectors.py does for a server's chains. The committed header
changes on each run because the keys are fresh: the vectors are
snapshots, so regenerate them and never edit them.

For each algorithm the header holds:

  ca_*                the CA's key: an RSA modulus or a P-256 point, X then Y
  leaf_*              a leaf whose extendedKeyUsage is clientAuth alone
  leaf_*_key          that leaf's key, as the verifier copies it out
  leaf_*_key_pem      the private key of every leaf here, as OpenSSL wrote its PEM file
  leaf_p256_priv      the scalar of that P-256 key, which a client's ECDSA slot takes
  leaf_*_pin          the SHA-256 of that key's DER SubjectPublicKeyInfo, a pin of the key
  int_*               an intermediate that the CA signed
  leaf_via_int_*      a client leaf that the intermediate signed
  leaf_via_int_*_key  that leaf's key
  leaf_server_*       a leaf whose extendedKeyUsage is serverAuth alone
  leaf_both_*         a leaf with clientAuth and serverAuth
  leaf_no_eku_*       a leaf with no extendedKeyUsage
  leaf_cap_*          a client leaf of exactly the algorithm's cap
  leaf_over_*         a client leaf one byte longer than the cap

The last two carry extensions that the profile skips, which bring the
certificate to its length. The caps are CH_X509_DEFAULT_MAX_ECDSA and
CH_X509_DEFAULT_MAX_RSA of include/chapulin/cfg.h.
"""

import hashlib
import pathlib
import shutil
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import gen_x509vectors as server  # noqa: E402

OUT = pathlib.Path(__file__).with_name("x509_client_vectors.h")

# include/chapulin/cfg.h's CH_X509_DEFAULT_MAX_ECDSA and _RSA.
CAP = {"p256": 768, "rsa": 1536}

KEY_USAGE = "keyUsage = critical, digitalSignature\n"
NOT_CA = "basicConstraints = CA:FALSE\n"
CLIENT_CNF = KEY_USAGE + "extendedKeyUsage = clientAuth\n" + NOT_CA
SERVER_CNF = KEY_USAGE + "extendedKeyUsage = serverAuth\n" + NOT_CA
BOTH_CNF = KEY_USAGE + "extendedKeyUsage = clientAuth, serverAuth\n" + NOT_CA
NO_EKU_CNF = KEY_USAGE + NOT_CA

# id-kp-clientAuth and id-kp-serverAuth as ExtKeyUsageSyntax values.
EKU_CLIENT = bytes.fromhex("300a06082b06010505070302")
EKU_SERVER = bytes.fromhex("300a06082b06010505070301")

# The most bytes of one extension that pads a certificate. The profile
# skips an unknown extension of up to 256 bytes (src/x509.h).
PAD_MAX = 200
# How many times the script signs again to hit a length. An ECDSA
# signature's DER length changes from one signature to the next.
SIZE_TRIES = 200

PSS = ["-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"]


class Hierarchy:
    """One algorithm's CA, intermediate and leaf key in a directory."""

    def __init__(self, directory, algorithm, ossl):
        self.dir = pathlib.Path(directory)
        self.algorithm = algorithm
        self.ossl = ossl
        self.sig = PSS if algorithm == "rsa" else []
        for name in ["ca", "int", "leaf"]:
            self.key(name)
        server.sh(ossl, "req", "-new", "-x509", "-key", self.path("ca.key"), "-subj",
                  "/CN=client-ca", "-days", "3650", "-out", self.path("ca.pem"), *self.sig)
        self.issue("int", "ca", server.INT_CNF, "int")

    def path(self, name):
        return str(self.dir / f"{self.algorithm}_{name}")

    def key(self, name):
        if self.algorithm == "rsa":
            server.sh(self.ossl, "genpkey", "-algorithm", "RSA", "-pkeyopt",
                      "rsa_keygen_bits:3072", "-out", self.path(name + ".key"))
        else:
            server.sh(self.ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out",
                      self.path(name + ".key"))

    def issue(self, key, signer, cnf, out):
        """Signs key's request with signer under the extensions of cnf. Returns the DER."""
        pathlib.Path(self.path(out + ".cnf")).write_text(cnf)
        csr = server.sh(self.ossl, "req", "-new", "-key", self.path(key + ".key"), "-subj",
                        "/CN=client")
        server.sh(self.ossl, "x509", "-req", "-CA", self.path(signer + ".pem"), "-CAkey",
                  self.path(signer + ".key"), "-days", "14", "-extfile", self.path(out + ".cnf"),
                  "-out", self.path(out + ".pem"), *self.sig, stdin=csr)
        return server.sh(self.ossl, "x509", "-in", self.path(out + ".pem"), "-outform", "DER")

    def sized(self, want):
        """A client leaf of exactly want bytes, padded with extensions the profile skips."""
        pads = [PAD_MAX, 0]
        for _ in range(SIZE_TRIES):
            cnf = CLIENT_CNF
            for index, pad in enumerate(pads):
                if pad > 0:
                    cnf += f"1.3.6.1.4.1.55555.{index + 1} = DER:{'00' * pad}\n"
            der = self.issue("leaf", "ca", cnf, "sized")
            if len(der) == want:
                return der
            pads[1] += want - len(der)
            if not 0 < pads[1] <= PAD_MAX:
                sys.exit(f"{self.algorithm}: no padding brings a leaf to {want} bytes")
        sys.exit(f"{self.algorithm}: no leaf of {want} bytes in {SIZE_TRIES} signatures")

    def leaf_key_pem(self):
        """The PEM file of the key that every leaf holds."""
        return pathlib.Path(self.path("leaf.key")).read_bytes()

    def leaf_scalar(self):
        """The 32-byte scalar of the P-256 leaf key, from its SEC 1 ECPrivateKey."""
        der = server.sh(self.ossl, "ec", "-in", self.path("leaf.key"), "-outform", "DER")
        # SEQUENCE, version 1, then the OCTET STRING of 32 bytes (RFC 5915 section 3).
        head = bytes.fromhex("30770201010420")
        if not der.startswith(head) or len(der) < len(head) + 32:
            sys.exit("the P-256 leaf key is not a SEC 1 ECPrivateKey of a 32-byte scalar")
        return der[len(head):len(head) + 32]

    def leaf_pin(self):
        """The SHA-256 of the leaf key's DER SubjectPublicKeyInfo, as OpenSSL writes it."""
        spki = server.sh(self.ossl, "pkey", "-in", self.path("leaf.key"), "-pubout", "-outform",
                         "DER")
        return hashlib.sha256(spki).digest()

    def ca_key(self):
        if self.algorithm == "rsa":
            modulus = server.sh(self.ossl, "rsa", "-in", self.path("ca.key"), "-noout", "-modulus")
            return bytes.fromhex(modulus.decode().split("=")[1].strip())
        spki = server.sh(self.ossl, "ec", "-in", self.path("ca.key"), "-pubout", "-outform", "DER")
        return spki[-64:]


def check_leaf(cert, name, rsa, eku):
    """Checks a leaf's key shape and its extendedKeyUsage value. Returns the key."""
    key = server.leaf_spki_key(cert, rsa)
    if rsa:
        server.check_modulus(key, name)
    if server.ext_value(cert, server.EKU_OID_CONTENT) != eku:
        sys.exit(f"{name}: the extendedKeyUsage is not the one this vector is for")
    return key


def load(hierarchy):
    """Mints, checks and names one algorithm's vectors. Returns (name, bytes) pairs."""
    algorithm = hierarchy.algorithm
    rsa = algorithm == "rsa"
    cap = CAP[algorithm]
    leaf = hierarchy.issue("leaf", "ca", CLIENT_CNF, "client")
    via = hierarchy.issue("leaf", "int", CLIENT_CNF, "via")
    for_server = hierarchy.issue("leaf", "ca", SERVER_CNF, "server")
    both = hierarchy.issue("leaf", "ca", BOTH_CNF, "both")
    no_eku = hierarchy.issue("leaf", "ca", NO_EKU_CNF, "no_eku")
    at_cap = hierarchy.sized(cap)
    over = hierarchy.sized(cap + 1)
    intermediate = pathlib.Path(hierarchy.path("int.pem"))
    int_der = server.sh(hierarchy.ossl, "x509", "-in", str(intermediate), "-outform", "DER")

    server.check_intermediate(int_der, f"int_{algorithm}")
    key = check_leaf(leaf, f"leaf_{algorithm}", rsa, EKU_CLIENT)
    via_key = check_leaf(via, f"leaf_via_int_{algorithm}", rsa, EKU_CLIENT)
    check_leaf(for_server, f"leaf_server_{algorithm}", rsa, EKU_SERVER)
    check_leaf(no_eku, f"leaf_no_eku_{algorithm}", rsa, None)
    check_leaf(at_cap, f"leaf_cap_{algorithm}", rsa, EKU_CLIENT)
    check_leaf(over, f"leaf_over_{algorithm}", rsa, EKU_CLIENT)
    both_eku = server.ext_value(both, server.EKU_OID_CONTENT)
    if both_eku is None or both_eku in (EKU_CLIENT, EKU_SERVER):
        sys.exit(f"leaf_both_{algorithm}: the extendedKeyUsage does not hold two purposes")
    if len(leaf) > cap or len(via) > cap or len(int_der) > cap:
        sys.exit(f"{algorithm}: a plain certificate passes the cap of {cap} bytes")
    ca_key = hierarchy.ca_key()
    if rsa:
        server.check_modulus(ca_key, "the RSA CA's modulus")
    elif len(ca_key) != 64:
        sys.exit(f"the P-256 CA's point: {len(ca_key)} bytes, expected 64")

    scalar = [] if rsa else [(f"leaf_{algorithm}_priv", hierarchy.leaf_scalar())]
    return [
        (f"ca_{algorithm}", ca_key),
        (f"leaf_{algorithm}", leaf),
        (f"leaf_{algorithm}_key", key),
        (f"leaf_{algorithm}_key_pem", hierarchy.leaf_key_pem()),
        *scalar,
        (f"leaf_{algorithm}_pin", hierarchy.leaf_pin()),
        (f"int_{algorithm}", int_der),
        (f"leaf_via_int_{algorithm}", via),
        (f"leaf_via_int_{algorithm}_key", via_key),
        (f"leaf_server_{algorithm}", for_server),
        (f"leaf_both_{algorithm}", both),
        (f"leaf_no_eku_{algorithm}", no_eku),
        (f"leaf_cap_{algorithm}", at_cap),
        (f"leaf_over_{algorithm}", over),
    ]


def emit(vectors):
    lines = [
        "// The chains a client sends to a server: the vectors of",
        "// test/x509_client_test.c and test/srv_client_device_test.c. Generated by",
        "// test/gen_x509_client_vectors.py from a hierarchy it mints, test keys",
        "// that protect nothing. The script's docstring describes each",
        "// array. Regenerate the file with the script and never edit it. The",
        "// script is also the formatter, so the off marker keeps a new copy",
        "// equal under any clang-format version.",
        "#ifndef CH_X509_CLIENT_VECTORS_H",
        "#define CH_X509_CLIENT_VECTORS_H",
        "",
        "#include <stdint.h>",
        "",
        "// clang-format off",
    ]
    for name, data in vectors:
        lines.append(f"static const uint8_t clientv_{name}[{len(data)}] = {{")
        for off in range(0, len(data), 16):
            row = ", ".join(f"0x{b:02x}" for b in data[off : off + 16])
            comma = "," if off + 16 < len(data) else ""
            lines.append(f"    {row}{comma}")
        lines.append("};")
        lines.append("")
    lines.append("// clang-format on")
    lines.append("")
    lines.append("#endif")
    return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) != 1:
        sys.exit("usage: gen_x509_client_vectors.py")
    ossl = shutil.which("openssl")
    if ossl is None:
        sys.exit("openssl not found")
    directory = tempfile.mkdtemp(prefix="x509_client_vec_")
    vectors = []
    for algorithm in ["p256", "rsa"]:
        vectors += load(Hierarchy(directory, algorithm, ossl))
    OUT.write_text(emit(vectors))
    print(f"{OUT}: {len(vectors)} arrays")


if __name__ == "__main__":
    main()
