#!/usr/bin/env python3
"""SentinelAV — point d'entrée.

Usage :
  python sentinelav.py                  -> interface graphique
  python sentinelav.py scan <chemin>    -> scan en ligne de commande
  python sentinelav.py --quick          -> scan rapide
  python sentinelav.py --full           -> scan complet
  python sentinelav.py --list-quarantine
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sentinel.cli import main

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        sys.argv.pop(1)
    raise SystemExit(main())
