"""Moniteur de fichiers en temps réel (scrutation périodique des changements)."""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Callable

from .scanner import ScanEngine, ScanResult, Threat

try:
    from .monitor_native import InotifyMonitor, IS_LINUX
except Exception:
    InotifyMonitor = None
    IS_LINUX = False


class FileMonitor:
    """Surveille un dossier et scanne tout fichier nouveau ou modifié.

    Linux : inotify natif (zéro polling). Autres OS : polling par intervalle.
    """

    def __init__(self, engine: ScanEngine | None = None, interval: float = 3.0):
        self.engine = engine or ScanEngine()
        self.interval = interval
        self._watch_dir: Path | None = None
        self._known: dict[str, float] = {}
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._inotify: "InotifyMonitor | None" = None
        self.on_threat: Callable[[Threat], None] = lambda t: None
        self.on_scan: Callable[[Path, bool], None] = lambda p, clean: None

    def start(self, directory: str | Path) -> None:
        self._watch_dir = Path(directory)
        self._stop.clear()
        # empreinte initiale
        for p in self._iter_files():
            try:
                self._known[str(p)] = p.stat().st_mtime
            except OSError:
                pass
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _iter_files(self):
        if not self._watch_dir or not self._watch_dir.exists():
            return
        for dirpath, dirnames, filenames in __import__("os").walk(self._watch_dir):
            for fn in filenames:
                yield Path(dirpath) / fn

    def _loop(self) -> None:
        if IS_LINUX and InotifyMonitor is not None:
            self._loop_inotify()
        else:
            self._loop_poll()

    def _loop_inotify(self) -> None:
        """Boucle événementielle inotify (Linux) : aucun balayage périodique."""
        try:
            self._inotify = InotifyMonitor(self._watch_dir)
        except Exception:
            self._loop_poll()
            return
        for full, kind in self._inotify.events(timeout=1.0):
            if self._stop.is_set():
                break
            if kind == "timeout" or not full or os.path.isdir(full):
                continue
            p = Path(full)
            threats = self.engine.scan_file(p)
            self.on_scan(p, not threats)
            for t in threats:
                self.on_threat(t)
        if self._inotify:
            self._inotify.close()

    def _loop_poll(self) -> None:
        while not self._stop.is_set():
            if self._watch_dir and self._watch_dir.exists():
                for p in self._iter_files():
                    try:
                        mtime = p.stat().st_mtime
                    except OSError:
                        self._known.pop(str(p), None)
                        continue
                    key = str(p)
                    if key not in self._known or self._known[key] != mtime:
                        self._known[key] = mtime
                        threats = self.engine.scan_file(p)
                        clean = not threats
                        self.on_scan(p, clean)
                        for t in threats:
                            self.on_threat(t)
            self._stop.wait(self.interval)

    def scan_now(self, directory: str | Path | None = None) -> ScanResult:
        """Scan ponctuel immédiat du dossier surveillé."""
        target = Path(directory) if directory else self._watch_dir
        return self.engine.scan([str(target)] if target else [])
