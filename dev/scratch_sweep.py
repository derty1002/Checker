"""Quick false-positive sweep over System32 executables."""
import glob
import os
import sys

sys.path.insert(0, ".")
from analyzer.config import Config
from main import analyze_file

paths = []
for path in sorted(glob.glob(r"C:\Windows\System32\*.exe")):
    try:
        if os.path.getsize(path) <= 25_000_000:
            paths.append(path)
    except OSError:
        pass
paths = paths[:40]

counts = {}
flagged = []
for index, path in enumerate(paths, 1):
    try:
        result = analyze_file(path, Config())
    except Exception as exc:
        print(f"[{index}] ERROR {os.path.basename(path)}: {exc}")
        continue
    verdict = result.verdict.verdict
    counts[verdict] = counts.get(verdict, 0) + 1
    if verdict in ("MATCH", "SUSPICIOUS"):
        flagged.append((os.path.basename(path), verdict, result.verdict.score, result.verdict.reasons))
    print(f"[{index}/{len(paths)}] {verdict:<10} {result.verdict.score:6.2f} {os.path.basename(path)}")

print("\nCounts:", counts)
print("Flagged:")
for name, verdict, score, reasons in flagged:
    print(f"  {verdict} {score:.2f} {name} {reasons}")
