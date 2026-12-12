"""Lab only: the median of each label and operation in times.csv."""
import csv
import statistics
import sys

rows = {}
with open(sys.argv[1], encoding="utf-8") as f:
    for r in csv.DictReader(f):
        rows.setdefault((r["op"], r["label"]), []).append(int(r["ns_per_op"]))
for (op, label), v in sorted(rows.items()):
    med = statistics.median(v) / 1000
    print(f"{op:7s} {label:24s} median {med:9.1f} us  all {[round(x / 1000, 1) for x in v]}")
