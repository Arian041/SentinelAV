#!/usr/bin/env python3
"""SentinelAV — lanceur sans console (pythonw / exe PyInstaller).

Sans argument  -> interface graphique.
Avec arguments  -> ligne de commande (comme sentinelav.py).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

if len(sys.argv) > 1:
    if sys.argv[1] == "scan":
        sys.argv.pop(1)
    from sentinel.cli import main
    raise SystemExit(main())

from sentinel.gui import launch_gui
raise SystemExit(launch_gui())
