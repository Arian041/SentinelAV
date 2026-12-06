"""Détail des alertes du dernier scan (D:/Games)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sentinel.scanner import ScanEngine

eng = ScanEngine()
r = eng.scan(["D:/Games"], workers=4)
print(f"RESULT|{r.files_scanned}|{r.duration:.0f}|{len(r.threats)}|{r.distinct_files()}", flush=True)
print(f"SEV|{r.severity_counts()}", flush=True)
for t in sorted(r.threats, key=lambda x: (-x.severity_rank, -x.score)):
    print(f"THREAT|{t.severity}|{t.score}|{t.name}|{t.layer}|{t.path}|{t.details[:120]}", flush=True)
