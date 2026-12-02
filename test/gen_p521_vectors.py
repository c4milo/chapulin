#!/usr/bin/env python3
"""Prints test/p521_vectors.h: arithmetic modulo the P-521 prime and key exchanges.

Every number here comes from Python's arbitrary-precision integers, not from the C under
test, so the vectors are an independent answer rather than a recording of what
p521_field.c and p521_ecdh.c do. The prime, b, G and n are SEC 2's values (SEC 2 v2
§2.6.1). The script reads the words p521_field.c, p521_point.c and p521_ecdh.c carry from
their source text and stops when one differs, so a typo in either place fails here.

Usage: python3 test/gen_p521_vectors.py > test/p521_vectors.h
"""

import pathlib
import random
import re

P = 2**521 - 1
B = int(
    "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b16"
    "52c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
    16,
)
GX = int(
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe"
    "1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
    16,
)
GY = int(
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c5"
    "50b9013fad0761353c7086a272c24088be94769fd16650",
    16,
)
N = int(
    "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7f"
    "cc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    16,
)
LEN = 66
ROOT = pathlib.Path(__file__).resolve().parent.parent


def words_in(path, name):
    """The 32-bit words of the array or the field element `name` in a C file."""
    text = (ROOT / path).read_text()
    match = re.search(name + r"[^=]*=\s*\{+([^;]*?)\}+;", text, re.S)
    assert match is not None, f"{path}: no {name}"
    return [int(w, 16) for w in re.findall(r"0x[0-9a-fA-F]+", match.group(1))]


def value_of(words):
    return sum(w << (32 * i) for i, w in enumerate(words))


def check_constants():
    assert (GY * GY - (GX**3 - 3 * GX + B)) % P == 0, "G is not on the curve"
    assert value_of(words_in("src/p521_field.c", r"static const uint32_t P\[WORDS\]")) == P, (
        "p521_field.c's P is not 2^521 - 1"
    )
    assert value_of(words_in("src/p521_point.c", r"static const p521_fe B")) == B, (
        "p521_point.c's B is not SEC 2's b"
    )
    generator = (ROOT / "src/p521_point.c").read_text()
    block = generator[generator.index("p521_point_generator = {") :]
    coordinates = re.findall(r"\{\{([^}]*)\}\}", block)
    gx = value_of([int(w, 16) for w in re.findall(r"0x[0-9a-fA-F]+", coordinates[0])])
    gy = value_of([int(w, 16) for w in re.findall(r"0x[0-9a-fA-F]+", coordinates[1])])
    assert gx == GX and gy == GY, "p521_point.c's G is not SEC 2's"
    assert value_of(words_in("src/p521_ecdh.c", r"static const uint32_t N\[WORDS\]")) == N, (
        "p521_ecdh.c's N is not SEC 2's n"
    )


def add(p1, p2):
    """Affine addition, None for the point at infinity."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        slope = (3 * p1[0] * p1[0] - 3) * pow(2 * p1[1], P - 2, P) % P
    else:
        slope = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x = (slope * slope - p1[0] - p2[0]) % P
    return (x, (slope * (p1[0] - x) - p1[1]) % P)


def mul(k, point):
    result = None
    for bit in bin(k)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, point)
    return result


def bytes_of(value, length):
    """One big-endian value, fourteen bytes to a line, so a line stays under 100 columns."""
    data = value.to_bytes(length, "big")
    rows = [", ".join("0x%02x" % b for b in data[i : i + 14]) for i in range(0, length, 14)]
    return "{" + ",\n         ".join(rows) + "}"


def field_cases(rng):
    edges = [0, 1, 2, P - 1, P - 2, 2**520, 2**32 - 1, 2**512, 2**521 - 2**260]
    cases = [(a, b) for a in edges for b in edges[:3]]
    cases += [(rng.randrange(P), rng.randrange(P)) for _ in range(24)]
    out = ["static const struct {", "    uint8_t a[66], b[66], sum[66], difference[66], product[66],"]
    out += ["        inverse[66];", "} p521_field_vectors[] = {"]
    for a, b in cases:
        values = (a, b, (a + b) % P, (a - b) % P, a * b % P, pow(a, P - 2, P))
        out.append("    {" + ",\n     ".join(bytes_of(v, LEN) for v in values) + "},")
    out.append("};")
    return out


def ecdh_cases(rng):
    draws = [bytes([0xFE]) + (1).to_bytes(LEN - 1, "big"), (N - 1).to_bytes(LEN, "big")]
    draws += [rng.randbytes(LEN) for _ in range(4)]
    out = ["static const struct {", "    uint8_t draw[66], pub[133], peer[133], secret[66];"]
    out += ["} p521_ecdh_vectors[] = {"]
    for draw in draws:
        k = int.from_bytes(draw, "big") % 2**521
        assert 1 <= k < N
        public = mul(k, (GX, GY))
        peer = mul(rng.randrange(1, N), (GX, GY))
        secret = mul(k, peer)[0]
        point = lambda q: (4 << (8 * 2 * LEN)) | (q[0] << (8 * LEN)) | q[1]  # noqa: E731
        values = [
            bytes_of(int.from_bytes(draw, "big"), LEN),
            bytes_of(point(public), 2 * LEN + 1),
            bytes_of(point(peer), 2 * LEN + 1),
            bytes_of(secret, LEN),
        ]
        out.append("    {" + ",\n     ".join(values) + "},")
    out.append("};")
    return out


def main():
    check_constants()
    rng = random.Random(521)
    lines = [
        "// Generated by test/gen_p521_vectors.py; regenerate, never edit.",
        "// Arithmetic modulo p = 2^521 - 1 and secp521r1 key exchanges, from Python's integers.",
        "// The script is also the formatter: the off marker keeps regeneration byte-identical",
        "// under any clang-format version, as test/p256_ecdh_vectors.h does.",
        "#ifndef CH_TEST_P521_VECTORS_H",
        "#define CH_TEST_P521_VECTORS_H",
        "",
        "#include <stdint.h>",
        "",
        "// clang-format off",
        "",
    ]
    lines += field_cases(rng)
    lines.append("")
    lines += ecdh_cases(rng)
    lines += ["", "// clang-format on", "", "#endif"]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
