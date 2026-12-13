#!/usr/bin/env bash
# The catch target for the lint-pins violations in test/violations/.
# test/violations.py runs a script by path with no arguments and reads its
# exit status, and a make target is not a path, so this is the path. It
# runs tools/toolchain-pins.py itself, not make: a violation can edit
# tools/toolchain.env, which the Makefile includes, and a make run would
# read the edited pins for every other target too.
cd "$(dirname "$0")/.." || exit 1
exec python3 tools/toolchain-pins.py
