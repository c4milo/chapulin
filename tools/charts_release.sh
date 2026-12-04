#!/bin/sh
# Usage: tools/charts_release.sh previous <tag> <folder>
#        tools/charts_release.sh publish <out> <tag>
#
# The shell half of a release's charts beside OpenSSL (docs/decisions.md
# 254). .github/workflows/bench.yml runs it in its charts job, around
# tools/speed_release.py.
#
# `previous` names the release before <tag> in <folder>/tag, and extracts
# that release's archive of CSVs into <folder>: its CSVs under bench/ and
# its history-speed-vs-openssl.csv. A release without the archive leaves
# the folder with its tag alone, and tools/speed_release.py then marks no
# bar. A tag with no release before it leaves the folder empty.
#
# `publish` takes the folder that tools/speed_release.py draw wrote. It
# fails when <tag> has no release, so it adds nothing to a release that
# a person did not publish. It attaches each chart and the archive to the
# release, and a file replaces the asset of its name. It writes the charts
# and the history as the one commit of the branch `charts`, which the
# README shows each chart from: GitHub serves a release's files as
# downloads, which no page shows as an image. Last, notes.md replaces the
# release notes' section of an earlier run, and goes to the run's summary.
#
# It needs git with a remote origin it may push to, and gh with GH_TOKEN
# and GH_REPO set.
set -eu

# The branch that holds the latest release's charts, and the name its
# commit carries.
charts_branch=charts
charts_author_name="github-actions[bot]"
charts_author_email="41898182+github-actions[bot]@users.noreply.github.com"
# The heading of the notes' section, which tools/speed_release.py writes
# first.
notes_heading="## Speed beside OpenSSL"

# The release tag before $1, in the order of their versions, or nothing.
previous_tag() {
    git tag --list 'v*' --sort=-version:refname |
        awk -v tag="$1" 'found { print; exit } $0 == tag { found = 1 }'
}

# The archive's name for the tag $1.
archive_name() {
    echo "speed-csvs-$1.tar.gz"
}

# Names the release before the tag $1 in the folder $2, and extracts its
# archive there.
release_previous() {
    mkdir -p "$2"
    tag=$(previous_tag "$1")
    if [ -z "$tag" ]; then
        echo "charts_release.sh: no release tag comes before $1" >&2
        return 0
    fi
    echo "$tag" >"$2/tag"
    if ! gh release download "$tag" --pattern "$(archive_name "$tag")" --dir "$2" --clobber >/dev/null 2>&1; then
        echo "charts_release.sh: the release of $tag holds no archive of CSVs" >&2
        return 0
    fi
    tar -xzf "$2/$(archive_name "$tag")" -C "$2"
    rm -f "$2/$(archive_name "$tag")"
}

# Attaches the charts and the archive of the folder $1 to the release of
# the tag $2.
release_attach() {
    tar -czf "$1/$(archive_name "$2")" -C "$1/archive" .
    gh release upload "$2" "$1"/*.svg "$1/$(archive_name "$2")" --clobber
    rm -f "$1/$(archive_name "$2")"
}

# Writes the charts and the history of the folder $1 as the one commit of
# the branch charts, for the tag $2, and pushes it over the branch's last
# commit. The commit is built in an index of its own, so the checkout and
# its HEAD stay as they were.
charts_commit() {
    index="$1.index"
    rm -f "$index"
    for file in "$1"/*.svg "$1/archive/history-speed-vs-openssl.csv"; do
        blob=$(git hash-object -w "$file")
        GIT_INDEX_FILE="$index" git update-index --add --cacheinfo "100644,$blob,${file##*/}"
    done
    tree=$(GIT_INDEX_FILE="$index" git write-tree)
    rm -f "$index"
    commit=$(git -c user.name="$charts_author_name" -c user.email="$charts_author_email" \
        commit-tree "$tree" -m "chore: draw the charts of $2")
    git push --force origin "$commit:refs/heads/$charts_branch"
}

# Prints the release notes on standard input with the file $1 in place of
# the section that starts at the heading. One blank line separates the file
# from the notes above it, so a run that replaces the section again leaves
# those notes as they were. Notes written on GitHub's page end each line
# with a carriage return, which the heading's match leaves out.
notes_with_section() {
    awk -v heading="$notes_heading" '
        { line = $0; sub(/\r$/, "", line) }
        line == heading { exit }
        line == "" { blank = blank $0 "\n"; next }
        { printf "%s", blank; blank = ""; print; kept = 1 }
        END { if (kept) print "" }'
    cat "$1"
}

# Replaces the section of the release's notes that starts at the heading
# with the file $1, for the tag $2, and adds the file to the run's summary.
release_notes() {
    gh release view "$2" --json body --jq .body | notes_with_section "$1" >"$1.notes"
    gh release edit "$2" --notes-file "$1.notes"
    rm -f "$1.notes"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        cat "$1" >>"$GITHUB_STEP_SUMMARY"
    fi
}

release_publish() {
    if ! gh release view "$2" >/dev/null 2>&1; then
        echo "charts_release.sh: $2 has no release; publish it, then run the bench workflow with release: $2 and reports: this run" >&2
        exit 1
    fi
    release_attach "$1" "$2"
    charts_commit "$1" "$2"
    release_notes "$1/notes.md" "$2"
}

main() {
    case "${1:-}" in
    previous)
        [ "$#" -eq 3 ] || { echo "usage: tools/charts_release.sh previous <tag> <folder>" >&2; exit 2; }
        release_previous "$2" "$3"
        ;;
    publish)
        [ "$#" -eq 3 ] || { echo "usage: tools/charts_release.sh publish <out> <tag>" >&2; exit 2; }
        release_publish "$2" "$3"
        ;;
    *)
        echo "usage: tools/charts_release.sh previous <tag> <folder> | publish <out> <tag>" >&2
        exit 2
        ;;
    esac
}

# A test sources this file for its functions, and then runs nothing.
case "${0##*/}" in
charts_release.sh) main "$@" ;;
esac
