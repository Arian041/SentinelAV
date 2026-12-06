"""Moniteur de processus : détecte les processus suspects au lancement.

Poll `tasklist` (Windows) toutes les N secondes, et pour chaque NOUveau processus :
- récupère son image, la scanne (hash/heuristique)
- alerte si exécutable non signé lancé depuis Temp/Downloads/AppData
"""
from __future__ import annotations

import os
import subprocess
import threading
import time
from pathlib import Path

from .authenticode import is_signed
from .logger import get_logger
from .scanner import ScanEngine

log = get_logger()
RISKY_DIRS = ("\\temp\\", "\\downloads\\", "appdata\\local\\temp", "\\appdata\\roaming\\")


class ProcessMonitor:
    def __init__(self, engine: ScanEngine | None = None, interval: float = 5.0, on_alert=None):
        self.engine = engine or ScanEngine()
        self.interval = interval
        self.on_alert = on_alert or (lambda info: None)
        self._known: set[str] = set()
        self._behavior_seen: set[tuple[str, str]] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self):
        self._known = set(self._list_processes())
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        log.info("moniteur de processus actif")

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _list_processes(self) -> list[str]:
        if os.name != "nt":
            return []
        try:
            out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=10).stdout
            return [l.split('","')[0].strip('"') for l in out.splitlines() if l.strip()]
        except Exception:
            return []

    def _process_path(self, name: str) -> str | None:
        """Chemin de l'exe d'un processus via PowerShell CIM (best effort)."""
        try:
            ps = (f"(Get-CimInstance Win32_Process -Filter \"Name='{name}'\" | "
                  f"Select-Object -First 1 -ExpandProperty ExecutablePath)")
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
            return out or None
        except Exception:
            return None

    def _loop(self):
        from .behavior import analyze_parent_child, list_processes_with_parents
        while not self._stop.is_set():
            current = self._list_processes()
            for name in current:
                if name in self._known or not name.lower().endswith(".exe"):
                    continue
                self._known.add(name)
                path = self._process_path(name)
                if not path:
                    continue
                low = path.lower()
                risky = any(d in low for d in RISKY_DIRS)
                signed = is_signed(path)
                if risky and signed is not True:
                    threats = self.engine.scan_file(Path(path))
                    info = {"process": name, "path": path, "signed": signed,
                            "threats": [t.name for t in threats]}
                    log.warning(f"processus suspect: {name} depuis {path} (signé={signed})")
                    self.on_alert(info)
            # couche comportementale : couples parent -> enfant suspects
            try:
                for pname, parent, _pid in list_processes_with_parents():
                    reason = analyze_parent_child(parent, pname)
                    if reason and (pname, parent) not in self._behavior_seen:
                        self._behavior_seen.add((pname, parent))
                        log.warning(f"comportement suspect: {reason}")
                        self.on_alert({"process": pname, "path": f"parent={parent}",
                                        "signed": None, "threats": [reason], "behavior": reason})
            except Exception:
                pass
            self._stop.wait(self.interval)
