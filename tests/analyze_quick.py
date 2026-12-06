"""Analyse agrégée d'un scan rapide (Téléchargements + Bureau) : répartition des alertes."""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sentinel.scanner import ScanEngine

home = Path.home()
targets = [str(home / "Downloads"), str(home / "Desktop")]
eng = ScanEngine()
r = eng.scan(targets, workers=4)
print(f"RESULT|{r.files_scanned}|{r.duration:.0f}|{len(r.threats)}", flush=True)
for (name, sev, layer), n in Counter((t.name, t.severity, t.layer) for t in r.threats).most_common(20):
    print(f"RULE|{n}|{sev}|{name}|{layer}", flush=True)
for sev, n in Counter(t.severity for t in r.threats).most_common():
    print(f"SEV|{sev}|{n}", flush=True)
print(f"DISTINCT|{len({t.path for t in r.threats})}", flush=True)
# exemples de fichiers signalés par les règles les plus bruyantes
top = Counter((t.name, t.severity) for t in r.threats).most_common(3)
for (name, sev), _n in top:
    ex = next(t.path for t in r.threats if t.name == name)
    print(f"EXEMPLE|{name}|{ex}", flush=True)
