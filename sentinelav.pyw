#!/usr/bin/env python3
"""SentinelAV — lanceur SANS fenêtre console (utiliser avec pythonw.exe).
Double-cliquez plutôt sur SentinelAV.bat qui appelle pythonw automatiquement.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sentinel.gui import launch_gui

if __name__ == "__main__":
    raise SystemExit(launch_gui())
