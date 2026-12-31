#!/usr/bin/env python3
"""Check that the differential residue check covers every call that takes a secret.

bin/residue_diff_test and bin/residue_diff_host run each row's call twice,
with two secrets, and fail on a byte of dead stack that differs between the
two runs (test/residue_diff.h, docs/decisions.md 269). A call with no row is
never run there, so a wipe it misses goes unseen, as SHA-256's portable
entries went until docs/decisions.md 268. This script fails when a function
that a header of HEADERS declares has no row and no line in
test/residue_exempt.txt.

A row names its function in the first field of its ROW(...) line, or in the
first field of a canary row. A function whose name ends with one of
COPY_SUFFIXES is covered when the function without the suffix is: the copies
on the instructions, the wide multiply's copies and the rank entries are
what the base function's dispatcher runs, and the host build runs each row
under each ch_cfg.cpu value that picks them.

Each line of test/residue_exempt.txt reads `<function> <kind> <why>`, with
one of the kinds of KINDS, and covers the function's copies as a row does.
The script also fails on a line that names a
function no header declares, a function that has a row, an unknown kind, or
a line without a reason, so the file cannot hold a line that no longer means
anything.

Run through `make lint-residue-cover`.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The headers whose functions take a secret: the hashes and MACs, the key
# schedule, the ciphers and the record layer, the key exchanges, the
# signers, and the public calls of the objects with HASH=on, XCHACHA20=on,
# XWING=on, AES256_GCM=on, CERTIFICATE_REQUEST=on, SCRAM=on and JWS=on.
HEADERS = [
    "src/sha256.h",
    "src/sha512.h",
    "src/sha3.h",
    "src/hkdf.h",
    "src/keysched.h",
    "src/transcript.h",
    "src/chacha20.h",
    "src/poly1305.h",
    "src/aead.h",
    "src/aes.h",
    "src/gcm.h",
    "src/record.h",
    "src/quic_keys.h",
    "src/quic_packet.h",
    "src/x25519.h",
    "src/p256_ecdh.h",
    "src/p521_ecdh.h",
    "src/mlkem.h",
    "src/p256_sign.h",
    "src/rsa_sign.h",
    "src/mldsa_signer.h",
    "src/keccak_avx2.h",
    "src/keccak_neon.h",
    "src/ed25519_sign.h",
    "src/pbkdf2.h",
    "src/srv_ticket.h",
    "src/srv_cookie.h",
    "include/chapulin/drbg.h",
    "include/chapulin/hash.h",
    "include/chapulin/xchacha20.h",
    "include/chapulin/xwing.h",
    "include/chapulin/aes256_gcm.h",
    "include/chapulin/certificate_request.h",
    "include/chapulin/scram.h",
    "include/chapulin/jws.h",
    "include/chapulin/quic_token.h",
]

ROW_FILES = sorted(ROOT.glob("test/residue_diff_rows_*.c")) + [ROOT / "test/residue_diff_test.c"]
EXEMPT = ROOT / "test/residue_exempt.txt"
# The names of test/residue_diff_test.c's canary rows, whose calls are its
# own.
CANARY_PREFIX = "residue_canary_"

# The suffixes of a copy of a function, which the base function's row runs.
COPY_SUFFIXES = ("_cpu", "_hw", "_native", "_avx2", "_avx512", "_neon", "_sve2", "_adx", "_rank")

# Why a function needs no row.
KINDS = {
    # It takes no secret: a public key, a verification, a length, a check.
    "public",
    # It forwards to a function that has a row, with nothing of its own on
    # the stack. The reason names that function.
    "through",
    # A row's call runs it with the secret, as a stream's init runs inside
    # its update's row. The reason names the row.
    "inside",
    # It takes a secret, and a row is still needed. The reason says what stands in
    # the way.
    "pending",
}

COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*", re.M)
NAME_BEFORE_PAREN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\($")
ROW_NAME = re.compile(r'(?:\bROW\(|^\s*\{)\s*"([A-Za-z0-9_]+)"', re.M)


def statements(text):
    """The statements at file scope: each ends at a ';' or at a body's '{'."""
    text = DIRECTIVE.sub("", COMMENT.sub(" ", text))
    depth = 0
    current = []
    for char in text:
        if depth > 0:
            depth += {"{": 1, "}": -1}.get(char, 0)
            continue
        if char in ";{":
            yield "".join(current).strip(), char
            current = []
            depth = 1 if char == "{" else 0
            continue
        current.append(char)


def declared_function(statement):
    """The name a function declaration declares, or None."""
    words = statement.split()
    if not words or words[0] in ("typedef", "static", "struct", "union", "enum"):
        return None
    head = statement.split("(", 1)
    if len(head) != 2 or "=" in head[0] or "*)" in statement.split(")", 1)[0] + ")":
        return None
    match = NAME_BEFORE_PAREN.search(head[0] + "(")
    if match is None or match.group(1) == "_Static_assert":
        return None
    return match.group(1)


def declarations():
    """Each function the headers declare, with the header that declares it."""
    found = {}
    for header in HEADERS:
        for statement, end in statements((ROOT / header).read_text()):
            name = declared_function(statement) if end == ";" else None
            if name is not None:
                found.setdefault(name, header)
    return found


def rows():
    """The functions the rows name, but for the canary's, which name none."""
    names = set()
    for path in ROW_FILES:
        names.update(ROW_NAME.findall(path.read_text()))
    return {name for name in names if not name.startswith(CANARY_PREFIX)}


def exemptions(problems):
    exempt = {}
    for number, line in enumerate(EXEMPT.read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(None, 2)
        where = f"{EXEMPT.relative_to(ROOT)}:{number}"
        if len(fields) < 3:
            problems.append(f"{where}: a line needs a function, a kind and a reason")
            continue
        name, kind, _ = fields
        if kind not in KINDS:
            problems.append(f"{where}: {kind} is not a kind: use one of {sorted(KINDS)}")
        if name in exempt:
            problems.append(f"{where}: {name} has a line already")
        exempt[name] = where
    return exempt


def covered(name, names):
    """Whether names holds name, or the name of the function it copies."""
    if name in names:
        return True
    for suffix in COPY_SUFFIXES:
        if name.endswith(suffix) and covered(name[: -len(suffix)], names):
            return True
    return False


def main():
    problems = []
    declared = declarations()
    row_names = rows()
    exempt = exemptions(problems)
    for name in sorted(row_names - set(declared)):
        problems.append(f"a row names {name}, which no header of HEADERS declares")
    for name, where in sorted(exempt.items()):
        if not any(covered(function, {name}) for function in declared):
            problems.append(f"{where}: {name} names no function of HEADERS, nor one they copy")
        elif covered(name, row_names):
            problems.append(f"{where}: {name} has a row: drop its line")
    for name, header in sorted(declared.items()):
        if not covered(name, row_names) and not covered(name, exempt):
            problems.append(
                f"{header}: {name} has no row in test/residue_diff_rows_*.c and no line in "
                f"{EXEMPT.relative_to(ROOT)}"
            )
    for problem in problems:
        print(f"residue-cover: {problem}")
    if problems:
        return 1
    print(f"residue-cover: {len(declared)} functions: each has a row or a reason")
    return 0


if __name__ == "__main__":
    sys.exit(main())
