#!/usr/bin/env python3
"""Checks the rule of tools/insn-gate.py (docs/decisions.md 235).

Run from the repository root: python3 test/insn_gate_test.py

The gate holds each fresh count of instructions to its recorded value.
This test writes a recorded file and a fresh file for each case, runs the
gate on them and reads its exit status:

- Equal counts pass.
- A count above its recorded value fails.
- A count below its recorded value fails too, so the change that lowered
  it records the new value.
- A row in one file alone fails.
- A compiler line that differs, with equal counts, passes.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GATE = ROOT / "tools" / "insn-gate.py"

COMPILER = "# gcc 15.2.0"
HEADER = "op,cpu_0x1,cpu_0x7"
ROWS = ["sha256_1k/0,1000,500", "x25519/0,2000,900"]

# Each case: name, the fresh file's compiler line, its rows, and the exit
# status the gate must return.
CASES = [
    ("equal counts", COMPILER, ROWS, 0),
    ("a count that rose", COMPILER, ["sha256_1k/0,1001,500", ROWS[1]], 1),
    ("a count that fell", COMPILER, [ROWS[0], "x25519/0,2000,899"], 1),
    ("a row in the fresh file alone", COMPILER, ROWS + ["p256/0,3000,1200"], 1),
    ("another compiler line", "# gcc 15.2.1", ROWS, 0),
]


def write(path, compiler, rows):
    path.write_text("\n".join([compiler, HEADER, *rows]) + "\n", encoding="utf-8")


def gate_failures():
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        recorded = Path(tmp) / "recorded.csv"
        fresh = Path(tmp) / "fresh.csv"
        write(recorded, COMPILER, ROWS)
        for name, compiler, rows, expected in CASES:
            write(fresh, compiler, rows)
            run = subprocess.run([sys.executable, str(GATE), str(recorded), str(fresh)],
                                 capture_output=True, text=True, check=False)
            if run.returncode != expected:
                failures.append("%s: the gate returned %d, not %d\n%s"
                                % (name, run.returncode, expected, run.stdout.rstrip()))
    return failures


def main():
    failures = gate_failures()
    for failure in failures:
        print("insn_gate_test: FAIL " + failure)
    if failures:
        return 1
    print("insn_gate_test: a count above or below its recorded value fails, "
          "and a compiler line alone fails nothing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
