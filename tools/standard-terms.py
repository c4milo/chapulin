#!/usr/bin/env python3
"""Refuses a name that uses an everyday word where programmers have a term.

A reader outside the project knows a buffer, a pending answer and free
space. An everyday word in their place has to be looked up. TERMS holds
each word this check refuses with the term to use.

The check reads the code files that git tracks. It refuses a word of TERMS
in two places:

- in a compound name, such as key_update_owed or sealRoom;
- alone, comments included, for the words of ALONE. The other words are
  usual in a comment ("a caller is told"), so only a name fails for them.
"""

import re
import subprocess
import sys

TERMS = {
    "room": "buffer, capacity, space or a _len_max",
    "rooms": "buffers",
    "owe": "pending or required",
    "owes": "pending or required",
    "owed": "pending or required",
    "owing": "pending",
    "hear": "read, receive or log",
    "hears": "reads, receives or gets",
    "heard": "read, received or log",
    "silence": "idle or timeout",
    "quiet": "idle, or the thing that is missing",
    "news": "state or event",
    "told": "sent, notified or confirmed",
    "tenure": "term or lease",
    "lent": "borrowed",
    "unlend": "release",
}

ALONE = {"room", "rooms", "owe", "owes", "owed", "owing", "hears", "heard"}

SUFFIXES = (".c", ".h", ".hpp", ".cpp", ".zig", ".py", ".sh", ".lean", ".mk")

# This file and its test hold the words as data. A header of test vectors
# is left out too (is_code): base64 text can spell any word.
EXEMPT = {"tools/standard-terms.py", "test/standard_terms_test.py"}

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")


def findings(text):
    """Each (line number, name, word) of text that the check refuses."""
    found = []
    for number, line in enumerate(text.split("\n"), 1):
        for name in NAME.findall(line):
            parts = [part.lower() for part in PART.findall(name)]
            for part in parts:
                if part in TERMS and (len(parts) > 1 or part in ALONE):
                    found.append((number, name, part))
    return found


def is_code(path):
    if path in EXEMPT or path.endswith("_vectors.h"):
        return False
    return path == "Makefile" or path.endswith(SUFFIXES)


def main():
    listed = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True, text=True)
    paths = [path for path in listed.stdout.split("\0") if path and is_code(path)]
    failed = False
    for path in paths:
        with open(path, encoding="utf-8") as source:
            text = source.read()
        for number, name, word in findings(text):
            failed = True
            print(f"lint-standard-terms: {path}:{number}: {name}: for '{word}', use {TERMS[word]}")
    if failed:
        return 1
    print(f"lint-standard-terms: {len(paths)} code files use the usual terms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
