#!/usr/bin/env python3
"""tools/standard-terms.py, held to the names and words it must refuse."""

import importlib.util
import pathlib
import sys

TOOL = pathlib.Path(__file__).resolve().parent.parent / "tools" / "standard-terms.py"
spec = importlib.util.spec_from_file_location("standard_terms", TOOL)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

# A line, and the words the check refuses in it.
CASES = [
    ("size_t ch_seal_room(ch_tls *t);", ["room"]),
    ("int key_update_owed;", ["owed"]),
    ("#define CH_REQUEST_ROOM 24", ["room"]),
    ("sealRoomInPlace", ["room"]),
    ("theorem roomMax_le", ["room"]),
    ("// the answer it owes", ["owes"]),
    ("silence_ns", ["silence"]),
    ("CH_QUIET_CAP", ["quiet"]),
    ("last_told", ["told"]),
    ("// the caller is told", []),
    ("// hear of a level", []),
    ("size_t buffer_cap; int key_update_pending;", []),
    ("headroom, mushroom and showed", []),
    ("the borrowed bytes, equivalent and silent", []),
]

# A path, and whether the check reads it.
FILES = {
    "src/tcp_seal.c": True,
    "Makefile": True,
    "README.md": False,
    "test/jws_vectors.h": False,
}


def main():
    failed = 0
    for line, wanted in CASES:
        got = [word for _, _, word in tool.findings(line)]
        if got != wanted:
            failed += 1
            print(f"standard_terms_test: {line!r}: got {got}, wanted {wanted}")
    if [number for number, _, _ in tool.findings("a\nroom\n")] != [2]:
        failed += 1
        print("standard_terms_test: a finding names the wrong line")
    for path, wanted in FILES.items():
        if tool.is_code(path) != wanted:
            failed += 1
            print(f"standard_terms_test: is_code({path!r}) is not {wanted}")
    if failed:
        return 1
    print(f"standard_terms_test: {len(CASES) + len(FILES) + 1} cases pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
