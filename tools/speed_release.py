#!/usr/bin/env python3
"""Draws a release's charts beside OpenSSL, compares each with the previous release, and writes
the section of the release's notes (docs/decisions.md 254).

    python3 tools/speed_release.py gather <artifacts> <run> <tag>
    python3 tools/speed_release.py draw <run> <previous> <out> <tag>

`gather` copies each CSV under <artifacts>, the bench workflow's record jobs' artifacts, into
<run>/bench/. It also takes from the tag's tree the CSVs of each CPU in HAND, which the workflow
does not measure: the M1 Pro's and those of the x86-64 CPU without AVX-512.

`draw` reads the CSVs of <run>/bench/, and <previous>, the folder that tools/charts_release.sh
previous writes: a file `tag` that names the previous release, and that release's archive, its
CSVs under bench/ and its history-speed-vs-openssl.csv. <out> receives each chart, each history
chart, the history, the CSVs under csvs/bench/ for this release's archive, and notes.md.

A bar of a CPU that the workflow measures is marked when its speed moved CHANGE_PCT or more since
the previous release, and more than the noise: the spread of chapulin's cell and of OpenSSL's
cell, in both releases. No bar of a chart is marked when the previous release ran on another CPU
model, or holds no CSVs of that CPU, or when the CPU is in HAND.

tools/bench-numbers.py calls check_release, so `make lint-bench-numbers` runs test's cases.
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

from bench_scoreboard import (AEADS, MACHINES, PRIMITIVES, facts, openssl_row, primitive_ns,
                              primitive_row, read_csv, record_ns, record_row, widest)
from speed_chart import CHARTS, cpu_name, draw as draw_chart, series
from speed_history import add, current, read_history, write_history
from speed_history import draw as draw_history

# The least change of a bar's speed, in percent, that a release marks.
CHANGE_PCT = 5
# The column groups that the bench workflow does not measure, each with the line its chart shows.
# A release draws their CSVs at its tag's tree and marks none of their bars. A person measures the
# M1 Pro by hand (decision 237). A runner draws a CPU without AVX-512 by chance, so no release
# measures it, and its chart shows its last run (decisions 254 and 335).
DRAWN_BY_CHANCE = ("GitHub's runners draw this CPU by chance, so no release measures it. "
                   "The chart shows its last run.")
HAND = {
    "M1 Pro": "A person measures this CPU by hand, so no release marks it.",
    "x86-64 gcc": DRAWN_BY_CHANCE,
    "x86-64 clang": DRAWN_BY_CHANCE,
}
# The heading of the release notes' section, which tools/charts_release.sh replaces.
NOTES_HEADING = "## Speed beside OpenSSL"
HISTORY_FILE = "history-speed-vs-openssl.csv"


def spread(row, column):
    """A row's spread in percent, or 0 where the CSV gives none."""
    if row is None or not row.get(column):
        return 0.0
    return float(row[column])


def cell(label, ours_ns, theirs_ns, noise):
    return label, (theirs_ns / ours_ns if ours_ns and theirs_ns else None), noise


def cells(primitives, record):
    """Each row of a group: its label, chapulin's speed in multiples of OpenSSL's as
    tools/speed_chart.py computes it, and the sum of the two cells' spreads in percent."""
    out = []
    rows = [] if primitives is None else primitives[1]
    for label, ours_name, theirs_name, size, *other in PRIMITIVES:
        if other:
            continue
        ours = widest(rows, primitive_row(ours_name, size))
        theirs = openssl_row(rows, primitive_row(theirs_name, size))
        out.append(cell(label, primitive_ns(ours), primitive_ns(theirs),
                        spread(ours, "run_spread_pct") + spread(theirs, "run_spread_pct")))
    rows = [] if record is None else record[1]
    for label, aead, stage in AEADS:
        ours = widest(rows, record_row(aead, stage))
        theirs = openssl_row(rows, record_row(aead, "openssl_" + stage))
        out.append(cell(label, record_ns(ours), record_ns(theirs),
                        spread(ours, "spread_pct") + spread(theirs, "spread_pct")))
    return out


def group(root, name):
    """A column group's two parsed CSVs under root, or None for each that is absent."""
    paths = next((p, r) for n, p, r in MACHINES if n == name)
    return tuple(read_csv(os.path.join(root, path)) for path in paths)


def change(now, before):
    """The change of one bar in percent, signed, or None when the release marks none."""
    _, speed, noise = now
    _, speed_before, noise_before = before
    if not speed or not speed_before:
        return None
    pct = (speed / speed_before - 1) * 100
    if abs(pct) < CHANGE_PCT or abs(pct) <= noise + noise_before:
        return None
    return pct


def versions(names, run, previous, tag):
    """The sentences that name OpenSSL's or a compiler's version where it differs between the
    two releases."""
    out = []
    for (compiler, known, _), (compiler_before, known_before, _) in zip(series(names, run),
                                                                         series(names, previous)):
        if known and known_before and known["openssl"] != known_before["openssl"]:
            out.append("%s was %s at %s." % (known["openssl"], known_before["openssl"].split()[-1], tag))
        if compiler != compiler_before:
            out.append("%s was %s at %s." % (compiler, compiler_before.split()[-1], tag))
    return sorted(set(out))


def reason(names, run, previous, tag):
    """Why no bar of a chart is marked, or None when its bars compare."""
    hand = next((HAND[name] for name in names if name in HAND), None)
    if hand is not None:
        return hand
    if not tag:
        return "No release before this one to compare with."
    now = next((f for _, f, _ in series(names, run) if f), None)
    then = next((f for _, f, _ in series(names, previous) if f), None)
    if then is None:
        return "%s holds no CSVs of this CPU, so no bar is marked." % tag
    if now is None or now["cpu"] != then["cpu"]:
        return "%s ran on the %s, another CPU model, so no bar is marked." % (tag, cpu_name(then["cpu"]))
    return None


def compare(names, run, previous, tag):
    """A chart's comparison for tools/speed_chart.py's draw, and the lines of its notes."""
    groups = [cells(*group(run, name)) for name in names]
    unmarked = [[None] * len(cells_now) for cells_now in groups]
    why = reason(names, run, previous, tag)
    if why is not None:
        return {"line": why, "before": unmarked, "change": unmarked}, [why]
    befores = [cells(*group(previous, name)) for name in names]
    before = [[speed for _, speed, _ in each] for each in befores]
    changes = [[change(now, then) for now, then in zip(cells_now, cells_then)]
               for cells_now, cells_then in zip(groups, befores)]
    differ = versions(names, run, previous, tag)
    line = " ".join(["A dashed tick marks each bar at %s. ▲ and ▼ mark a change of %d%% or more "
                     "past both runs' spread." % (tag, CHANGE_PCT)] + differ)
    notes = moved(names, run, groups, before, changes) or [
        "No bar moved %d%% or more past both runs' spread." % CHANGE_PCT]
    return {"line": line, "before": before, "change": changes}, notes + differ


def moved(names, run, groups, before, changes):
    """A line of the notes for each marked bar."""
    out = []
    compilers = [compiler for compiler, _, _ in series(names, run)]
    for compiler, cells_now, speeds_before, changes_now in zip(compilers, groups, before, changes):
        for (label, speed, _), speed_before, pct in zip(cells_now, speeds_before, changes_now):
            if pct is not None:
                out.append("%s %s, under %s: %.2f× to %.2f×, %d%% %s." % (
                    "▲" if pct > 0 else "▼", label, compiler, speed_before, speed,
                    round(abs(pct)), "faster" if pct > 0 else "slower"))
    return out


def title(names, run):
    known = next((f for _, f, _ in series(names, run) if f), None)
    return cpu_name(known["cpu"]) if known else names[0]


def history(run, previous, out):
    """The previous release's history, or main's file at the first release, with a point for
    each group whose CSVs moved; and the history charts drawn from it."""
    start = os.path.join(previous, HISTORY_FILE)
    points = read_history(start) if os.path.exists(start) else read_history()
    for name, now in current(run).items():
        add(points, name, now)
    write_history(points, os.path.join(out, "archive", HISTORY_FILE))
    for slug, names in CHARTS:
        write(os.path.join(out, "speed-history-%s.svg" % slug), draw_history(names, points))


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def draw(run, previous, out, release):
    """Every chart of the release, its history, its CSVs and its notes, into out."""
    tag = read_tag(previous)
    os.makedirs(os.path.join(out, "archive", "bench"), exist_ok=True)
    notes = [NOTES_HEADING, "",
             "The charts of this release beside OpenSSL, against %s (docs/decisions.md 254)."
             % (tag or "no earlier release"), ""]
    for slug, names in CHARTS:
        comparison, lines = compare(names, run, previous, tag)
        write(os.path.join(out, "speed-vs-openssl-%s.svg" % slug),
              draw_chart(names, run, comparison))
        notes += ["### %s" % title(names, run), ""] + ["- %s" % line for line in lines] + [""]
    for path in sorted(glob.glob(os.path.join(run, "bench", "*.csv"))):
        shutil.copy(path, os.path.join(out, "archive", "bench"))
    history(run, previous, out)
    write(os.path.join(out, "notes.md"), "\n".join(notes))
    return tag


def read_tag(previous):
    try:
        return open(os.path.join(previous, "tag")).read().strip()
    except OSError:
        return ""


def gather(artifacts, run, tag, repository="."):
    """The record jobs' CSVs, and the CSVs of the hand-measured groups at the tag's tree in the
    git repository at repository."""
    os.makedirs(os.path.join(run, "bench"), exist_ok=True)
    for path in sorted(glob.glob(os.path.join(artifacts, "**", "*.csv"), recursive=True)):
        shutil.copy(path, os.path.join(run, "bench"))
    for name, primitives, record in MACHINES:
        for path in (primitives, record) if name in HAND else ():
            text = subprocess.run(["git", "show", "%s:%s" % (tag, path)], cwd=repository,
                                  check=True, capture_output=True, text=True).stdout
            write(os.path.join(run, path), text)


def main(argv):
    if len(argv) == 4 and argv[0] == "gather":
        gather(*argv[1:])
        return 0
    if len(argv) == 5 and argv[0] == "draw":
        tag = draw(*argv[1:])
        print("speed_release: drew the charts of %s against %s" % (argv[4], tag or "no release"))
        return 0
    print("usage: speed_release.py gather <artifacts> <run> <tag> | draw <run> <previous> <out> <tag>",
          file=sys.stderr)
    return 2


def scale(path, primitive, size, factor, spread_pct=None, pick=widest):
    """Multiplies the ns of one primitive's row by factor, and sets its run_spread_pct when
    spread_pct is given: a run in which that primitive moved. The row is chapulin's widest, or
    OpenSSL's with pick=openssl_row."""
    _, rows = read_csv(path)
    row = pick(rows, primitive_row(primitive, size))
    lines = open(path).read().splitlines()
    at = next(i for i, line in enumerate(lines)
              if line.startswith("%s,%s,%s,%s," % (primitive, row["build"], row["unit"], size)))
    fields = lines[at].split(",")
    fields[4] = "%.4f" % (float(fields[4]) * factor)
    if spread_pct is not None:
        fields[8] = "%.1f" % spread_pct
    lines[at] = ",".join(fields)
    write(path, "\n".join(lines) + "\n")


def scale_record(path, aead, stage, factor, spread_pct):
    """Multiplies the ns of chapulin's widest row of one record stage by factor, and sets its
    spread_pct."""
    _, rows = read_csv(path)
    row = widest(rows, record_row(aead, stage))
    lines = open(path).read().splitlines()
    key = "%s,%s,%s,%s," % (aead, row["build"], stage, row["record_bytes"])
    at = next(i for i, line in enumerate(lines) if line.startswith(key))
    fields = lines[at].split(",")
    fields[4] = "%.1f" % (float(fields[4]) * factor)
    fields[7] = "%.1f" % spread_pct
    lines[at] = ",".join(fields)
    write(path, "\n".join(lines) + "\n")


def copy_bench(root):
    os.makedirs(os.path.join(root, "bench"))
    for _, primitives, record in MACHINES:
        for path in (primitives, record):
            if os.path.exists(path):
                shutil.copy(path, os.path.join(root, "bench"))


def previous_case(scratch):
    """This release and the previous one, each with bench/'s CSVs, and the previous release's tag
    and history. The previous history is main's file with a point of bench/'s CSVs, as the
    previous release archived them. It holds no point of the M1 Pro, so a release that read
    main's file in its place would hold all of main's."""
    run, previous, out = (os.path.join(scratch, name) for name in ("run", "previous", "out"))
    copy_bench(run)
    copy_bench(previous)
    points = read_history()
    points.pop("M1 Pro", None)
    for name, now in current().items():
        if name != "M1 Pro":
            add(points, name, now)
    write_history(points, os.path.join(previous, HISTORY_FILE))
    write(os.path.join(previous, "tag"), "v0.1.0\n")
    return run, previous, out


def openssl_version(path):
    """The OpenSSL version a primitives CSV states."""
    return re.search(r"OpenSSL ([0-9]+\.[0-9]+\.[0-9]+)", open(path).read()).group(1)


def next_version(version):
    """The version of the patch release after version."""
    major, minor, patch = version.split(".")
    return "%s.%s.%d" % (major, minor, int(patch) + 1)


def release_case(scratch):
    """A release against bench/'s CSVs as the previous one. On the N2 under gcc, SHA-256 of 64
    bytes runs 20% faster. Three rows run 8% faster inside a spread of 9%: chapulin's in this
    release, chapulin's in the previous one, and OpenSSL's, and so does an AES-128-GCM seal inside
    a record spread of 9%. Under clang SHA-256 of 64 bytes runs 4% faster with no spread.
    OpenSSL's version moved under gcc. The two x86-64 CPUs keep their CSVs."""
    run, previous, out = previous_case(scratch)
    gcc, gcc_before = (os.path.join(root, "bench/results-primitives-linux-arm64-n2-gcc.csv")
                       for root in (run, previous))
    version = openssl_version(gcc)
    write(gcc, open(gcc).read().replace("OpenSSL " + version, "OpenSSL " + next_version(version)))
    scale(gcc, "sha256", 64, 1 / 1.2)
    scale(gcc, "sha256", 16384, 1 / 1.08, spread_pct=9.0)
    scale(gcc, "sha384", 16384, 1 / 1.08, spread_pct=0.0)
    scale(gcc_before, "sha384", 16384, 1.0, spread_pct=9.0)
    scale(gcc, "sha3_256", 16384, 1 / 1.08, spread_pct=0.0)
    scale(gcc, "sha3_256", 16384, 1.0, spread_pct=9.0, pick=openssl_row)
    scale_record(os.path.join(run, "bench/results-record-linux-arm64-n2-gcc.csv"), "aes128gcm",
                 "seal_aes_gcm", 1 / 1.08, 9.0)
    for root, factor in ((run, 1 / 1.04), (previous, 1.0)):
        clang = os.path.join(root, "bench/results-primitives-linux-arm64-n2-clang.csv")
        scale(clang, "sha256", 64, factor, spread_pct=0.0)
        scale(clang, "sha256", 64, 1.0, spread_pct=0.0, pick=openssl_row)
    draw(run, previous, out, "v0.2.0")
    return run, previous, out


def test_release(scratch):
    run, previous, out = release_case(scratch)
    notes = open(os.path.join(out, "notes.md")).read()
    arm64 = open(os.path.join(out, "speed-vs-openssl-arm64.svg")).read()
    # 20% faster under gcc is marked; 4% under clang and 8% inside a spread of 9% are not.
    assert "▲ SHA-256, 64 bytes, under gcc" in notes and "20% faster" in notes, notes
    assert "under clang" not in notes and "16 KiB" not in notes, notes
    assert arm64.count('<tspan class="up"> ▲ 20%</tspan>') == 1 and arm64.count("<tspan") == 1, arm64
    assert arm64.count('stroke-dasharray="2 2"') == sum(
        1 for name in ("arm64 gcc", "arm64 clang") for _, v, _ in cells(*group(previous, name)) if v)
    assert "A dashed tick marks each bar at v0.1.0." in arm64, arm64
    # OpenSSL's version moved under gcc: the subtitle and the notes say so.
    version = openssl_version(
        os.path.join(previous, "bench/results-primitives-linux-arm64-n2-gcc.csv"))
    moved = "OpenSSL %s was %s" % (next_version(version), version)
    assert moved + " at v0.1.0." in arm64, arm64
    assert "20% faster.\n- " + moved in notes, notes
    # A chart whose bars compare and did not move says so.
    avx512 = open(os.path.join(out, "speed-vs-openssl-x86-64-avx512.svg")).read()
    assert "<tspan" not in avx512 and 'stroke-dasharray="2 2"' in avx512, avx512
    assert "- No bar moved 5% or more past both runs' spread.\n" in notes, notes
    # The CPUs that the workflow does not measure mark nothing, and say why.
    x86 = open(os.path.join(out, "speed-vs-openssl-x86-64.svg")).read()
    m1 = open(os.path.join(out, "speed-vs-openssl-m1-pro.svg")).read()
    assert "draw this CPU by chance, so no release measures it" in x86 and 'stroke-dasharray="2 2"' not in x86, x86
    assert "by hand, so no release marks it" in m1 and 'stroke-dasharray="2 2"' not in m1, m1
    return run, previous, out


def test_other_model(scratch):
    """A previous release that ran on another CPU model marks no bar of that chart."""
    run, previous, out = previous_case(scratch)
    for compiler in ("gcc", "clang"):
        path = os.path.join(run, "bench/results-primitives-linux-x86_64-avx512-%s.csv" % compiler)
        write(path, open(path).read().replace(" on ", " on Other CPU Model 9999 ", 1))
        scale(path, "sha256", 64, 1 / 1.2)
    draw(run, previous, out, "v0.2.0")
    avx512 = open(os.path.join(out, "speed-vs-openssl-x86-64-avx512.svg")).read()
    assert "another CPU model, so no bar is marked" in avx512, avx512
    assert "<tspan" not in avx512 and 'stroke-dasharray="2 2"' not in avx512, avx512


def test_history(run, previous, out):
    """A point for each group whose CSVs moved, and none for one that did not."""
    before, after = read_history(os.path.join(previous, HISTORY_FILE)), read_history(
        os.path.join(out, "archive", HISTORY_FILE))
    for name in ("arm64 gcc", "arm64 clang"):
        assert len(after[name]) == len(before[name]) + 1, name
    for name in ("x86-64 gcc", "x86-64 AVX-512 clang"):
        assert after[name] == before[name], name
    assert "M1 Pro" not in before and len(after["M1 Pro"]) == 1, after.get("M1 Pro")
    assert sorted(os.listdir(os.path.join(out, "archive", "bench"))) == sorted(
        os.listdir(os.path.join(run, "bench")))
    assert os.path.exists(os.path.join(out, "speed-history-arm64.svg"))


def test_first(scratch):
    """With no previous release, each chart draws the bars alone and says so, and the history
    starts from main's file."""
    run, previous, out = (os.path.join(scratch, name) for name in ("run", "previous", "out"))
    copy_bench(run)
    os.makedirs(previous)
    draw(run, previous, out, "v0.1.0")
    arm64 = open(os.path.join(out, "speed-vs-openssl-arm64.svg")).read()
    assert "No release before this one" in arm64 and 'stroke-dasharray="2 2"' not in arm64, arm64
    history = read_history(os.path.join(out, "archive", HISTORY_FILE))
    assert all(history[name][:len(points)] == points for name, points in read_history().items()), \
        history
    values = re.compile(r'class="val" x="[0-9.]+" y="[0-9]+">([^<]*)<')
    assert values.findall(draw_chart(dict(CHARTS)["arm64"], run)) == values.findall(arm64), arm64


def test_gather(scratch):
    """Each CSV of the artifacts, at any depth, and the CSVs of each group of HAND at the tag's
    tree. The tree is a repository the case makes, so the case runs where the checkout is no
    git repository, as in test/violations.py's copies of the tree."""
    artifacts, run = os.path.join(scratch, "artifacts"), os.path.join(scratch, "run")
    repository = os.path.join(scratch, "repository")
    os.makedirs(os.path.join(artifacts, "results-linux-arm64-n2"))
    write(os.path.join(artifacts, "results-linux-arm64-n2", "results-one.csv"), "# one\n")
    hand = ("M1 Pro", "x86-64 gcc", "x86-64 clang")
    paths = [path for name, primitives, record in MACHINES if name in hand
             for path in (primitives, record)]
    os.makedirs(os.path.join(repository, "bench"))
    for path in paths:
        write(os.path.join(repository, path), "# %s at the tag\n" % path)

    def git(*args):
        subprocess.run(("git", "-c", "user.name=test", "-c", "user.email=test@example.com",
                        "-c", "commit.gpgsign=false") + args, cwd=repository, check=True,
                       capture_output=True)

    git("init", "-q")
    git("add", *paths)
    git("commit", "-q", "-m", "at the tag")
    git("tag", "v0.1.0")
    for path in paths:
        write(os.path.join(repository, path), "# %s after the tag\n" % path)
    git("commit", "-q", "-a", "-m", "after the tag")
    gather(artifacts, run, "v0.1.0", repository)
    assert open(os.path.join(run, "bench", "results-one.csv")).read() == "# one\n"
    for name, primitives, record in MACHINES:
        for path in (primitives, record):
            here = os.path.join(run, path)
            assert os.path.exists(here) == (name in hand), path
            assert name not in hand or open(here).read() == "# %s at the tag\n" % path, path


def test_previous(scratch):
    """tools/charts_release.sh's previous_tag orders the release tags by their versions."""
    script = os.path.abspath("tools/charts_release.sh")

    def run(*args):
        return subprocess.run(args, cwd=scratch, check=True, capture_output=True, text=True).stdout

    run("git", "init", "-q")
    run("git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-c",
        "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "test")
    for tag in ("v0.1.0", "v0.2.0", "v0.10.0", "other"):
        run("git", "tag", tag)
    for tag, want in (("v0.10.0", "v0.2.0"), ("v0.2.0", "v0.1.0"), ("v0.1.0", ""), ("v9.0.0", "")):
        got = run("sh", "-c", '. "$1"; previous_tag "$2"', "sh", script, tag).strip()
        assert got == want, "previous_tag %s gave %r, not %r" % (tag, got, want)


def test_notes(scratch):
    """tools/charts_release.sh's notes_with_section puts the section after the notes above the
    old one and one blank line, so a run that adds it again leaves the notes as they were."""
    script = os.path.abspath("tools/charts_release.sh")
    section = "%s\n\nNew.\n" % NOTES_HEADING
    write(os.path.join(scratch, "notes.md"), section)
    for notes, want in (("Notes.\r\n\r\n- One.\r\n\r\n%s\r\n\r\n- Old.\r\n" % NOTES_HEADING,
                         "Notes.\r\n\r\n- One.\r\n\n"),
                        ("Notes.\n- One.\n", "Notes.\n- One.\n\n"),
                        ("\n\n%s\n" % NOTES_HEADING, "")):
        got = subprocess.run(["sh", "-c", '. "$1"; notes_with_section notes.md', "sh", script],
                             cwd=scratch, input=notes.encode(), check=True,
                             capture_output=True).stdout.decode()
        assert got == want + section, "notes_with_section gave %r, not %r" % (got, want + section)


def check_release():
    """The release's cases, in a scratch folder; 0 when each passes."""
    for case in (lambda s: test_history(*test_release(s)), test_other_model, test_first,
                 test_gather, test_previous, test_notes):
        with tempfile.TemporaryDirectory() as scratch:
            try:
                case(scratch)
            except AssertionError as failure:
                print("lint-bench-numbers: tools/speed_release.py: %s" % failure)
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
