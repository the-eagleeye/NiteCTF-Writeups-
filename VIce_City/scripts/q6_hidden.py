#!/usr/bin/env python3
# Q6 - processes that psscan finds (pool-tag scan) but pslist doesn't (ActiveProcessLinks walk)
#      = processes that were unlinked (DKOM) to hide them.
#   vol -f $M windows.pslist > work/windows.pslist.txt
#   vol -f $M windows.psscan > work/windows.psscan.txt
import csv

def load(path):
    rows = {}
    with open(path) as f:
        lines = [l for l in f if l.count("\t") > 5]           # skip the banner lines
    for r in csv.DictReader(lines, delimiter="\t"):
        rows[r["PID"]] = r
    return rows

pslist = load("work/windows.pslist.txt")
psscan = load("work/windows.psscan.txt")
for pid, r in psscan.items():
    if pid not in pslist and r["ExitTime"] == "N/A":           # still running, but not in the list
        print(f"HIDDEN -> PID {pid}  PPID {r['PPID']}  {r['ImageFileName']}  "
              f"_EPROCESS {r['Offset(V)']}  created {r['CreateTime']}")
