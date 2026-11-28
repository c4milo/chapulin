#!/usr/bin/env bash
# Holds test/zig-build-check.sh to one Zig cache directory for one content
# of the files an #include can name (use_cache in that script, which says
# why Zig 0.16.0 needs it). make lint-zig-build runs it, and it runs no
# zig: it asks the script for the directory of a small tree of its own
# under bin/zig-cache-check, with --cache-of, and edits the tree between
# the calls.
#
# The tree holds a.c, which includes a.h, and b.c, which includes b.h and
# the source inner.c. The directory must:
#
#   - stay the same for the same bytes, for a file dated again, and for an
#     edit to a.c, a source that nothing includes;
#   - change for an edit to a header, for an edit to inner.c, and for a
#     header under another name;
#   - come back when the header's bytes do, with its files;
#   - be one of two at most, the two used last.
#
# The script must refuse a tree whose #include names its file through a
# macro. And each --cache-dir of the script must name the directory
# use_cache chose.
#
# test/violations.py runs a script by path and reads its exit status.
cd "$(dirname "$0")/.." || exit 1
export LC_ALL=C
work=bin/zig-cache-check
tree=$work/tree
caches=$work/caches

fail() {
    echo "zig-cache-check: $*" >&2
    exit 1
}

# The directory the script names for the tree as it is.
cache_of() {
    test/zig-build-check.sh --cache-of "$tree" "$caches" || fail "the script refused the tree"
}

# The cache directories there are, on one line.
kept() {
    find "$caches" -mindepth 1 -maxdepth 1 | sort | tr '\n' ' '
}

rm -rf "$work"
mkdir -p "$tree/src" "$caches"
printf '#define A_VALUE 1\n' > "$tree/src/a.h"
printf '#define B_VALUE 10\n' > "$tree/src/b.h"
printf '#include "a.h"\nint a_value(void) { return A_VALUE; }\n' > "$tree/src/a.c"
printf 'static int inner(void) { return 2; }\n' > "$tree/src/inner.c"
printf '#include "b.h"\n#include "inner.c"\nint b_value(void) { return B_VALUE + inner(); }\n' > "$tree/src/b.c"

first=$(cache_of)
case ${first##*/} in
cache-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
*) fail "the directory's name is $first, not cache- and 16 hex digits" ;;
esac
[ -d "$first" ] || fail "the script named $first and did not make it"
# What a build leaves in its directory, which must be there when the
# directory comes back.
: > "$first/built"

[ "$(cache_of)" = "$first" ] || fail "the same bytes got another directory"

touch -t 203001010000 "$tree/src/a.h"
[ "$(cache_of)" = "$first" ] || fail "a header dated again got another directory"

printf '#include "a.h"\nint a_value(void) { return A_VALUE + 100; }\n' > "$tree/src/a.c"
[ "$(cache_of)" = "$first" ] || fail "an edit to a source that nothing includes got another directory"

printf '#define A_VALUE 2\n' > "$tree/src/a.h"
second=$(cache_of)
[ "$second" != "$first" ] || fail "an edit to a header kept the directory"
[ -e "$first/built" ] || fail "the directory used before the last one is gone"

printf '#define A_VALUE 1\n' > "$tree/src/a.h"
[ "$(cache_of)" = "$first" ] || fail "the header's first bytes did not get the first directory"
[ -e "$first/built" ] || fail "the first directory came back without its files"
[ -d "$second" ] || fail "the directory used before the last one is gone"

printf 'static int inner(void) { return 3; }\n' > "$tree/src/inner.c"
third=$(cache_of)
[ "$third" != "$first" ] && [ "$third" != "$second" ] ||
    fail "an edit to a source that another source includes kept the directory"
[ "$(kept)" = "$(printf '%s\n' "$first" "$third" | sort | tr '\n' ' ')" ] ||
    fail "the script left $(kept), not the two directories used last"

mv "$tree/src/a.h" "$tree/src/a_values.h"
printf '#include "a_values.h"\nint a_value(void) { return A_VALUE; }\n' > "$tree/src/a.c"
fourth=$(cache_of)
[ "$fourth" != "$third" ] || fail "a header under another name kept the directory"

printf '#define B_HEADER "b.h"\n#include B_HEADER\nint b_value(void) { return B_VALUE; }\n' > "$tree/src/b.c"
if test/zig-build-check.sh --cache-of "$tree" "$caches" > /dev/null 2>&1; then
    fail "the script took an #include that names its file through a macro"
fi

# The words that name use_cache's directory to zig.
named="--cache-dir \"\$cache\""
other=$(grep -n -e '--cache-dir' test/zig-build-check.sh | grep -vF -e "$named")
[ -z "$other" ] || fail "test/zig-build-check.sh runs zig on another cache directory than use_cache's: $other"
uses=$(grep -cF -e "$named" test/zig-build-check.sh)
[ "$uses" -ge 4 ] || fail "test/zig-build-check.sh names use_cache's directory in $uses zig commands, not its four"

rm -rf "$work"
echo "zig-cache-check: one Zig cache directory for one content of the files an #include can name, two kept, and the $uses zig commands of test/zig-build-check.sh name it"
