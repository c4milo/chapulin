#!/usr/bin/env python3
"""Draws docs/img/inplace-<os>-<arch>-<compiler>.svg: the in-place read and write beside the
calls that copy, before and after, one chart for each bench/results-inplace-*.csv that
bench/inplace.sh wrote.

    python3 tools/inplace_chart.py

A row draws two times on one scale, on which the copying call's time is 100%. The pale bar is
the copying call's time, so it ends at 100%. The solid bar is the in-place call's time: its
length is 1 over the CSV's speed, the median over pairs of runs, one of each program back to
back, of the copying run's time over the in-place run's. Its whisker spans 1 over the pairs'
75th percentile to 1 over their 25th. Beside the bars the row gives both times in ns, the CSV's
copy_ns and in_place_ns, and the speed. The copying calls are ch_read and ch_write over
callbacks that copy (TRANSPORT=tcp-blocking), and the in-place calls are ch_read_in_place and
ch_seal_in_place (TRANSPORT=tcp-nonblocking, docs/decisions.md 247 and 248). A chart holds a
section for reads, per record, and one for writes, per call, and for each size a row for each
AEAD.

tools/bench-numbers.py calls check_charts, so `make lint-bench-numbers` fails when a committed
SVG is not what this file draws from its CSV, when an SVG has no CSV, or when docs/performance.md
does not show a chart. After a run of bench/inplace.sh, run this file and commit its SVGs with
the CSV. The output holds no date or time of its own, so the same CSV draws the same bytes.
"""
import csv
import glob
import math
import os
import re
import sys

from speed_chart import bar, cpu_name, escape

CSV_GLOB = "bench/results-inplace-*.csv"
IMG = "docs/img"
DOC = "docs/performance.md"

# The AEADs, in the order of their bars, with each one's name and fill.
AEADS = [
    ("aes128gcm", "AES-128-GCM", "--first"),
    ("aes256gcm", "AES-256-GCM", "--second"),
    ("chacha20poly1305", "ChaCha20-Poly1305", "--third"),
]

# The sections, in order: the CSV's direction, the heading and the two calls of a row.
SECTIONS = [
    ("read", "Reads, per record", "ch_read, then ch_read_in_place"),
    ("write", "Writes, per call", "ch_write, then ch_seal_in_place"),
]

# The chart's width, its left margin, the buffer for a size's label, and the right edge of each
# column of figures: the copying call's ns, the in-place call's ns and the speed. The plot ends
# COLUMN_W before the first column's right edge, which is that column's buffer.
WIDTH = 960
LEFT = 24
LABEL_W = 150
COPY_X = 800
IN_PLACE_X = 874
SPEED_X = WIDTH - LEFT
COLUMN_W = 76
PLOT_W = COPY_X - COLUMN_W - LEFT - LABEL_W
# The second line of the legend: each key's text, and whether its swatch holds the solid bar.
KEYS = [
    ("the copying call's time: 100%, where the dashed line is", False),
    ("the in-place call's time, on the same scale", True),
]
# A bar's height, the gap between an AEAD's bars, the gap between sizes, and a section
# heading's height.
BAR_H = 10
BAR_GAP = 3
GROUP_GAP = 12
SECTION_H = 34
GROUP_H = len(AEADS) * BAR_H + (len(AEADS) - 1) * BAR_GAP
# The y of the first section, under the title, the notes and the two legend lines.
TOP = 206
# The least share the plot's right edge stands for, and the step it grows by.
SHARE_MIN = 1.05
SHARE_STEP = 0.05
# The height of the note under the axis, which a chart with a row marked † holds.
NOTE_H = 20

STYLE = '''<style>
svg { --surface:#fcfcfb; --ink:#0b0b0b; --ink2:#52514e; --muted:#8a8984; --grid:#e4e3df; --first:#2a78d6; --second:#eb6834; --third:#009e73; --unit:#52514e; }
@media (prefers-color-scheme: dark) {
  svg { --surface:#1a1a19; --ink:#f0efec; --ink2:#c3c2b7; --muted:#8f8e86; --grid:#33332f; --first:#3987e5; --second:#d95926; --third:#1fb386; --unit:#c3c2b7; }
}
text { font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; fill: var(--ink); }
.title { font-size: 17px; font-weight: 600; }
.sub { font-size: 12.5px; fill: var(--ink2); }
.section { font-size: 13.5px; font-weight: 600; }
.row { font-size: 12.5px; fill: var(--ink2); }
.num { font-size: 11.5px; font-variant-numeric: tabular-nums; }
.speed { font-weight: 600; }
.arrow { font-size: 11.5px; fill: var(--muted); }
.col { font-size: 11px; fill: var(--muted); }
.tick { font-size: 11px; fill: var(--muted); }
.legend { font-size: 12.5px; fill: var(--ink2); }
.track { opacity: 0.28; }
.whisker { stroke: var(--ink2); stroke-width: 1.2; }
</style>'''


def chart_path(csv_path):
    """The SVG a CSV draws: its name with results- replaced by docs/img's inplace-."""
    stem = os.path.basename(csv_path)[len("results-"):-len(".csv")]
    return "%s/%s.svg" % (IMG, stem)


def read_run(path):
    """A CSV's facts and rows: the CPU, the system, the date and the tree from its first
    comment line, the compiler from its second, and each row as a dict."""
    with open(path) as f:
        lines = f.read().splitlines()
    comments = [line[2:] for line in lines if line.startswith("# ")]
    m = re.match(r"bench/inplace\.sh on (.+) \((\w+)\)(?:, [^,]+)?, (\S+) \S+, (\d{4}-\d\d-\d\d), "
                 r"tree (\S+)$", comments[0])
    if m is None:
        raise ValueError("%s: its first line does not name the machine" % path)
    pairs = re.search(r"the median over (\d+) runs of each program", comments[3])
    facts = {"cpu": cpu_name(m.group(1)), "os": m.group(3), "date": m.group(4),
             "tree": m.group(5), "compiler": compiler_name(comments[1].split(";")[0]),
             "pairs": pairs.group(1) if pairs else "the"}
    data = [line for line in lines if line and not line.startswith("#")]
    return facts, list(csv.DictReader(data))


def compiler_name(text):
    """A compiler's name and version from the first line of its --version: gcc's last word,
    clang's word after "version", or the line itself."""
    if re.match(r"gcc(-\d+)? ", text):
        return "gcc " + text.split()[-1]
    m = re.search(r"clang version (\S+)", text)
    if m:
        return "clang " + m.group(1)
    return text


def size_label(bytes_text):
    n = int(bytes_text)
    if n < 1024:
        return "%d bytes" % n
    if n > 16384:
        return "%d KiB, %d records" % (n // 1024, n // 16384)
    return "%d KiB" % (n // 1024)


def share(speed):
    """The in-place call's time as a share of the copying call's: 1 over the speed."""
    return 1 / speed


def times(rows, direction):
    """The section's sizes as (label, [the row of each AEAD, or None]), in the CSV's order of
    sizes. A row is (the copying call's ns, the in-place call's ns, the speed, its 25th
    percentile, its 75th percentile)."""
    sizes = []
    found = {}
    for row in rows:
        if row["direction"] != direction:
            continue
        if row["bytes"] not in sizes:
            sizes.append(row["bytes"])
        found[(row["bytes"], row["aead"])] = (float(row["copy_ns"]), float(row["in_place_ns"]),
                                              float(row["speed"]), float(row["speed_p25"]),
                                              float(row["speed_p75"]))
    return [(size_label(b), [found.get((b, aead)) for aead, _, _ in AEADS]) for b in sizes]


def ns(value):
    """A time in ns as the chart prints it: a whole number with a comma at each thousand."""
    return format(value, ",.0f")


def disagrees(v):
    """Whether a row's two medians order the calls one way and its median pair the other. The
    runs of such a row fall into two groups of times, so no one figure states it."""
    return (v[0] - v[1]) * (round(v[2], 2) - 1) < 0


def title_of(sections):
    """The title: the rows whose speed reads above 1.00x, as its figure rounds it."""
    values = [v[2] for _, rows in sections for _, vs in rows for v in vs if v is not None]
    faster = sum(1 for v in values if round(v, 2) > 1)
    return "Reads and writes in place are faster than the copying calls in %d of %d rows" % (
        faster, len(values))


def row_text(name, v):
    """One row in words: both times, the speed and the pairs' quartiles."""
    return "%s copying %s ns, in place %s ns, %.2fx (%.2f to %.2f)" % (
        name, ns(v[0]), ns(v[1]), v[2], v[3], v[4])


def description(facts, sections):
    text = ["On the %s under %s, %s. Each row gives the copying call's time, the in-place call's "
            "time and the in-place call's speed in multiples of the copying call's, with the "
            "25th and 75th percentile of the speed." % (facts["cpu"], facts["compiler"],
                                                         title_of(sections))]
    for (_, heading, _), (_, rows) in zip(SECTIONS, sections):
        text.append("%s: %s." % (heading, "; ".join(
            "%s %s" % (label, ", ".join(row_text(name, v)
                                        for (_, name, _), v in zip(AEADS, vs) if v is not None))
            for label, vs in rows)))
    return " ".join(text)


def legend(parts):
    """The AEADs' colors, then what the pale bar, the solid bar and the dashed line are."""
    a = parts.append
    x = LEFT
    for _, name, fill in AEADS:
        a('<rect x="%d" y="144" width="12" height="12" rx="2" fill="var(%s)"/>' % (x, fill))
        a('<text class="legend" x="%d" y="154">%s</text>' % (x + 18, escape(name)))
        x += 18 + 7 * len(name) + 24
    x = LEFT
    for text, solid in KEYS:
        a('<rect class="track" x="%d" y="166" width="34" height="10" rx="2" '
          'fill="var(--ink2)"/>' % x)
        if solid:
            a('<rect x="%d" y="166" width="24" height="10" rx="2" fill="var(--ink2)"/>' % x)
        a('<text class="legend" x="%d" y="175">%s</text>' % (x + 42, escape(text)))
        x += 42 + 7 * len(text) + 24


def header(parts, facts, sections, height):
    a = parts.append
    a('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
      'role="img" aria-labelledby="t d">' % (WIDTH, height, WIDTH, height))
    a('<title id="t">Reads and writes in place on the %s</title>' % escape(facts["cpu"]))
    a('<desc id="d">%s</desc>' % escape(description(facts, sections)))
    a(STYLE)
    a('<rect width="%d" height="%d" rx="8" fill="var(--surface)"/>' % (WIDTH, height))
    a('<text class="title" x="%d" y="34">%s</text>' % (LEFT, escape(title_of(sections))))
    a('<text class="sub" x="%d" y="56">Each row draws two times on one scale. The pale bar is '
      'the copying call\'s time. The solid bar is the in-place call\'s time, so a shorter solid '
      'bar is faster.</text>' % LEFT)
    a('<text class="sub" x="%d" y="74">The whisker spans the 25th to the 75th percentile of %s '
      'pairs of runs. The figures are each call\'s median time in ns, and the median pair\'s '
      'speed.</text>' % (LEFT, facts["pairs"]))
    a('<text class="sub" x="%d" y="92">%s, %s, %s, run on %s, tree %s.</text>'
      % (LEFT, escape(facts["cpu"]), escape(facts["compiler"]), escape(facts["os"]),
         facts["date"], escape(facts["tree"])))
    a('<text class="sub" x="%d" y="110">Copying: ch_read and ch_write over callbacks that copy, '
      'TRANSPORT=tcp-blocking.</text>' % LEFT)
    a('<text class="sub" x="%d" y="128">In place: ch_read_in_place and ch_seal_in_place, '
      'TRANSPORT=tcp-nonblocking.</text>' % LEFT)
    legend(parts)


def axis(parts, ox, sx, top, bottom, x_max):
    """A line and a label at each quarter of the copying call's time, and the axis's name."""
    tick = 0
    while tick / 4 <= x_max + 1e-9:
        x = ox + sx(tick / 4)
        parts.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="var(--grid)" '
                     'stroke-width="1"/>' % (x, top - 4, x, bottom + 4))
        parts.append('<text class="tick" x="%.1f" y="%d" text-anchor="middle">%d%%</text>'
                     % (x, bottom + 18, 25 * tick))
        tick += 1
    parts.append('<text class="tick" x="%.1f" y="%d" text-anchor="middle">time, as a share of '
                 'the copying call\'s</text>' % (ox + sx(0.5), bottom + 34))


def whisker(parts, x1, x2, y):
    """A line from the 25th to the 75th percentile, with a short end at each."""
    parts.append('<path class="whisker" d="M%.1f,%.1f H%.1f M%.1f,%.1f v6 M%.1f,%.1f v6" '
                 'fill="none"/>' % (x1, y, x2, x1, y - 3, x2, y - 3))


def figures(parts, v, y):
    """A row's three figures: the copying call's ns, the in-place call's ns and the speed."""
    parts.append('<text class="num" x="%d" y="%.1f" text-anchor="end">%s</text>'
                 % (COPY_X, y, ns(v[0])))
    parts.append('<text class="arrow" x="%.1f" y="%.1f" text-anchor="middle">→</text>'
                 % (COPY_X + 14, y))
    parts.append('<text class="num" x="%d" y="%.1f" text-anchor="end">%s</text>'
                 % (IN_PLACE_X, y, ns(v[1])))
    parts.append('<text class="num speed" x="%d" y="%.1f" text-anchor="end">%.2f×</text>'
                 % (SPEED_X, y, v[2]))
    if disagrees(v):
        parts.append('<text class="num" x="%d" y="%.1f">†</text>' % (SPEED_X + 3, y))


def row_marks(parts, label, aead, v, ox, sx, by):
    """One row: the pale bar to 100%, the solid bar to the in-place call's share, its whisker
    and its figures. The title is what a pointer over the row reads."""
    _, name, fill = aead
    parts.append('<g><title>%s</title>' % escape("%s, %s" % (label, row_text(name, v))))
    parts.append('<g class="track">%s</g>' % bar(ox, by, sx(1), BAR_H, fill))
    parts.append(bar(ox, by, max(sx(share(v[2])), 1), BAR_H, fill))
    whisker(parts, ox + sx(share(v[4])), ox + sx(share(v[3])), by + BAR_H / 2)
    figures(parts, v, by + BAR_H - 1)
    parts.append('</g>')


def section_rows(parts, rows, ox, sx, y):
    for label, values in rows:
        parts.append('<text class="row" x="%d" y="%.1f" text-anchor="end">%s</text>'
                     % (ox - 10, y + GROUP_H / 2 + 4, escape(label)))
        for k, (aead, v) in enumerate(zip(AEADS, values)):
            by = y + k * (BAR_H + BAR_GAP)
            if v is None:
                parts.append('<text class="num" x="%.1f" y="%d">absent</text>'
                             % (ox + 6, by + BAR_H - 1))
                continue
            row_marks(parts, label, aead, v, ox, sx, by)
        y += GROUP_H + GROUP_GAP
    return y


def section_head(parts, heading, calls, ox, y):
    """A section's heading, its two calls, and the names of the three columns of figures."""
    base = y + SECTION_H - 13
    parts.append('<text class="section" x="%d" y="%d">%s</text>' % (LEFT, base, escape(heading)))
    parts.append('<text class="row" x="%d" y="%d">%s</text>' % (ox, base, escape(calls)))
    for x, name in ((COPY_X, "copying, ns"), (IN_PLACE_X, "in place, ns"), (SPEED_X, "speed")):
        parts.append('<text class="col" x="%d" y="%d" text-anchor="end">%s</text>'
                     % (x, base, name))


def plot_max(sections):
    """The share the plot's right edge stands for: past each whisker, and past 100%."""
    ends = [share(v[3]) for _, rs in sections for _, vs in rs for v in vs if v is not None]
    steps = math.ceil(max(ends, default=1) / SHARE_STEP - 1e-9)
    return max(SHARE_MIN, steps * SHARE_STEP)


def draw(path):
    """One chart's SVG text."""
    facts, rows = read_run(path)
    sections = [(direction, times(rows, direction)) for direction, _, _ in SECTIONS]
    x_max = plot_max(sections)
    rows_h = sum(SECTION_H + len(rs) * (GROUP_H + GROUP_GAP) for _, rs in sections)
    noted = any(disagrees(v) for _, rs in sections for _, vs in rs for v in vs if v is not None)
    height = TOP + rows_h + 44 + (NOTE_H if noted else 0)

    def sx(v):
        return v / x_max * PLOT_W

    ox = LEFT + LABEL_W
    parts = []
    header(parts, facts, sections, height)
    bottom = TOP + rows_h - GROUP_GAP
    axis(parts, ox, sx, TOP, bottom, x_max)
    y = TOP
    for (_, heading, calls), (_, rs) in zip(SECTIONS, sections):
        section_head(parts, heading, calls, ox, y)
        y = section_rows(parts, rs, ox, sx, y + SECTION_H)
    x1 = ox + sx(1)
    parts.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="var(--unit)" '
                 'stroke-width="1.5" stroke-dasharray="4 3"/>' % (x1, TOP - 8, x1, bottom + 4))
    if noted:
        parts.append('<text class="tick" x="%d" y="%d">† The two medians order this row\'s calls '
                     'one way and the median pair the other: its runs fall into two groups of '
                     'times.</text>' % (LEFT, bottom + 34 + NOTE_H))
    parts.append('</svg>')
    return "\n".join(parts) + "\n"


def check_charts():
    """Each CSV's committed chart against what this file draws, an SVG with no CSV, and
    docs/performance.md's image line for each chart."""
    rc = 0
    csvs = sorted(glob.glob(CSV_GLOB))
    want = {chart_path(p): p for p in csvs}
    doc = open(DOC).read()
    for svg in sorted(glob.glob("%s/inplace-*.svg" % IMG)):
        if svg not in want:
            print("lint-bench-numbers: %s has no CSV in bench/; delete it" % svg)
            rc = 1
    for svg, path in sorted(want.items()):
        try:
            got = open(svg).read()
        except OSError:
            got = None
        if got != draw(path):
            print("lint-bench-numbers: %s is not what tools/inplace_chart.py draws from %s; run "
                  "python3 tools/inplace_chart.py and commit the SVGs" % (svg, path))
            rc = 1
        if "(img/%s)" % os.path.basename(svg) not in doc:
            print("lint-bench-numbers: %s does not show %s" % (DOC, svg))
            rc = 1
    return rc


def main():
    for path in sorted(glob.glob(CSV_GLOB)):
        svg = chart_path(path)
        with open(svg, "w") as f:
            f.write(draw(path))
        print("wrote %s" % svg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
