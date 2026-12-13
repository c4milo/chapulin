#!/usr/bin/env bash
# The catch target for the lint-pins violations in test/violations/.
# test/violations.py runs a script by path with no arguments and reads its
# exit status, and a make target is not a path, so this is the path. It
# runs tools/toolchain-pins.py over the files on disk, which are the
# edited files while a violation is applied.
cd "$(dirname "$0")/.." || exit 1
exec make -s lint-pins
