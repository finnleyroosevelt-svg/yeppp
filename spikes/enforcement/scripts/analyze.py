#!/usr/bin/env python3
import os, sys, glob

d = sys.argv[1]
print(f"=== Enforcement analysis: {d} ===")
for t in ["A","B","C","F","G","H"]:
    p = os.path.join(d, "tests", t)
    if not os.path.isdir(p):
        print(f"  {t}: missing")
        continue
    exits = []
    for who in ("X","Y"):
        ef = os.path.join(p, f"{who}.exit")
        if os.path.exists(ef):
            exits.append(f"{who}={open(ef).read().strip()}")
    print(f"  {t}: " + " ".join(exits))
print("ANALYSIS_DONE")
