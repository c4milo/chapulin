#!/usr/bin/env python3
"""Checks how tools/stamp.py reads MAKEFLAGS.

Run from the repository root: python3 test/stamp_test.py

tools/stamp.py reads two things from MAKEFLAGS. The first is whether make
runs under -n, -q or -t. make still runs a recipe line that holds
$(MAKE) under those flags, so tools/stamp.py runs too, but the make it
starts runs no command and exits 0. A stamp written then records a pass
that no check made, and the next real run checks nothing. The second is
the variables of make's command line, which every key covers.

This test holds tools/stamp.py's reader to a table of the forms make
writes. Then it drives the make on PATH, because that make writes the
MAKEFLAGS that tools/stamp.py reads: GNU Make 3.81 on macOS, and 4 on CI.

- A plain run writes a stamp, so the test can see a stamp when one exists.
- A run under -n, -q or -t writes none.
- A run under other variables of make's command line writes a stamp of
  its own and does not take the first run's stamp.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import stamp  # noqa: E402

# The inner target is a file that exists, so make -q finds it up to date
# and exits 0, as -n and -t do: each run would write a stamp if
# tools/stamp.py did not read the flag.
MAKEFILE = """\
outer:
\t@python3 {stamp} {name} --text {text} -- $(MAKE) -f {makefile} {inner}

{inner}:
\t@echo inner ran
"""

# MAKEFLAGS as make passes it down, whether make runs nothing, and the
# variables of make's command line, sorted. GNU Make 3.81 wrote the rows
# above the last four, which are GNU Make 4's form. With no flag, 3.81
# writes the variables alone, and with --no-print-directory it writes a
# hyphen before each group of one-letter flags.
MAKEFLAGS_FORMS = [
    ("", False, []),
    ("n", True, []),
    ("nk", True, []),
    ("sn", True, []),
    ("q", True, []),
    ("t", True, []),
    ("k", False, []),
    ("w", False, []),
    ("n --jobserver-fds=3,4 -j", True, []),
    ("n -- FOO=bar", True, ["FOO=bar"]),
    ("nI /tmp", True, []),
    ("nkI /tmp", True, []),
    ("kI /tmp/notes", False, []),
    ("RAND=extern", False, ["RAND=extern"]),
    ("TRUST=webpki RAND=extern", False, ["RAND=extern", "TRUST=webpki"]),
    ("CFLAGS=-O2\\ -g", False, ["CFLAGS=-O2 -g"]),
    ("k -- RAND=extern", False, ["RAND=extern"]),
    ("s -- TRUST=webpki RAND=extern", False, ["RAND=extern", "TRUST=webpki"]),
    (" --jobserver-fds=3,4 -j -- RAND=extern", False, ["RAND=extern"]),
    (" --no-print-directory -n", True, []),
    (" --no-print-directory -snk", True, []),
    (" --no-print-directory -s", False, []),
    (" --no-print-directory -n --jobserver-fds=3,4 -j", True, []),
    (" --no-print-directory -n -- RAND=extern", True, ["RAND=extern"]),
    (" --no-print-directory -- RAND=extern", False, ["RAND=extern"]),
    ("n -j8 --jobserver-auth=fifo:/tmp/GMfifo1", True, []),
    ("rRn", True, []),
    (" -j8 --jobserver-auth=fifo:/tmp/GMfifo1 -- RAND=extern", False, ["RAND=extern"]),
    (" -- RAND=extern", False, ["RAND=extern"]),
]


def make_env():
    """The environment of a make that no other make started: a parent's
    MAKEFLAGS would add its own flags to every case."""
    env = dict(os.environ)
    for key in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "CHECK_NO_STAMPS"):
        env.pop(key, None)
    return env


def stamps_written(tmp, arguments, name, text):
    """Run `make outer` in TMP with ARGUMENTS and return the stamps NAME
    holds after the run. Every run reads the same makefile path, so the
    command each key covers stays the same."""
    makefile = tmp / "Makefile"
    inner = tmp / "inner"
    inner.write_text("")
    makefile.write_text(MAKEFILE.format(stamp=ROOT / "tools" / "stamp.py", name=name,
                                        text=text, makefile=makefile, inner=inner))
    # make -t touches outer, so make runs where that file can land, and the
    # file goes after each run, or the next make finds outer up to date.
    r = subprocess.run(["make", "-f", str(makefile), *arguments, "outer"],
                       cwd=tmp, env=make_env(), capture_output=True, text=True)
    (tmp / "outer").unlink(missing_ok=True)
    if r.returncode not in (0, 1):
        sys.exit(f"stamp_test: make {' '.join(arguments)} outer exited {r.returncode}:\n"
                 f"{r.stdout}{r.stderr}")
    directory = stamp.STAMPS / name
    return sorted(p.name for p in directory.iterdir()) if directory.exists() else []


def table_failures():
    failures = []
    for flags, runs_nothing, overrides in MAKEFLAGS_FORMS:
        os.environ["MAKEFLAGS"] = flags
        if stamp.make_runs_nothing() != runs_nothing:
            failures.append(f"MAKEFLAGS={flags!r} read as runs_nothing={not runs_nothing}")
        if stamp.make_overrides() != overrides:
            failures.append(f"MAKEFLAGS={flags!r} read as the variables {stamp.make_overrides()}")
    os.environ.pop("MAKEFLAGS", None)
    return failures


def make_failures(tmp, name):
    failures = []
    if not stamps_written(tmp, [], name, "plain"):
        failures.append("a plain run wrote no stamp, so this test cannot see one")
    for flag in ("-n", "-q", "-t"):
        for arguments in ([flag], ["--no-print-directory", flag]):
            shutil.rmtree(stamp.STAMPS / name, ignore_errors=True)
            written = stamps_written(tmp, arguments, name, flag.lstrip("-"))
            if written:
                failures.append(f"make {' '.join(arguments)} wrote the stamp {written[0][:12]}")
    shutil.rmtree(stamp.STAMPS / name, ignore_errors=True)
    stamps_written(tmp, ["RAND=a"], name, "variables")
    if len(stamps_written(tmp, ["RAND=b"], name, "variables")) != 2:
        failures.append("make RAND=b took the stamp that make RAND=a wrote")
    return failures


def main():
    name = f"stamp-test-{os.getpid()}"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            failures = table_failures() + make_failures(Path(tmp), name)
    finally:
        shutil.rmtree(stamp.STAMPS / name, ignore_errors=True)
    for failure in failures:
        print(f"stamp_test: {failure}")
    if failures:
        return 1
    print("stamp_test: make -n, -q and -t write no stamp, and each key reads make's variables")
    return 0


if __name__ == "__main__":
    sys.exit(main())
