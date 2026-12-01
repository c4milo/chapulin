#!/usr/bin/env python3
"""Writes the CSV of bench/openssl_api.sh from the figures its programs printed.

Usage: openssl_api_rows.py <figures.csv> <out.csv> --tree T --cpu C --cpu-value V
       --pinned LABEL --system LABEL --turns N

figures.csv holds one line for each figure: turn,suite,program,row,ns. A
cell of the output is the median of a program's figures for one row under
one suite, in nanoseconds. A ratio is the layer's cell over the other
program's: above 1, the layer takes longer.
"""
import argparse
import csv
import statistics
import sys

PROGRAMS = ["layer", "native", "openssl-pinned", "openssl-system"]


def read_figures(path):
    figures = {}
    with open(path, newline="") as f:
        for _turn, suite, program, row, ns in csv.reader(f):
            figures.setdefault((suite, row), {}).setdefault(program, []).append(float(ns))
    return figures


def cell(by_program, program):
    values = by_program.get(program)
    return statistics.median(values) if values else None


def text(value):
    return "" if value is None else f"{value:.0f}"


def ratio(layer, other):
    return "" if layer is None or other is None or other == 0 else f"{layer / other:.2f}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("figures")
    parser.add_argument("out")
    for name in ("tree", "cpu", "cpu-value", "pinned", "system", "turns"):
        parser.add_argument("--" + name, default="")
    args = parser.parse_args()
    figures = read_figures(args.figures)
    if not figures:
        sys.exit("openssl_api_rows: no figure to write")
    with open(args.out, "w", newline="") as f:
        f.write(f"# tree {args.tree}, {args.cpu}, ch_cfg.cpu {args.cpu_value}, "
                f"median of {args.turns} turns, nanoseconds\n")
        f.write(f"# openssl-pinned: {args.pinned or 'not run'}; "
                f"openssl-system: {args.system or 'not run'}\n")
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["suite", "row"] + PROGRAMS +
                        ["layer/native", "layer/openssl-pinned", "layer/openssl-system"])
        for (suite, row), by_program in figures.items():
            cells = [cell(by_program, program) for program in PROGRAMS]
            writer.writerow([suite, row] + [text(c) for c in cells] +
                            [ratio(cells[0], other) for other in cells[1:]])
    with open(args.out) as f:
        sys.stdout.write(f.read())


if __name__ == "__main__":
    main()
