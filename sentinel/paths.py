"""Racine de l'application, compatible PyInstaller (frozen) et source."""
from __future__ import annotations

import sys
from pathlib import Path


def app_root() -> Path:
    """Dossier de l'app : _MEIPASS en exécutable PyInstaller, racine du projet en source."""
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent.parent
