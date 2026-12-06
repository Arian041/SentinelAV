"""Scan planifié (scan rapide automatique, ex. tous les jours à 9h00).

Thread de fond qui vérifie toutes les 30 s si l'heure prévue est atteinte,
puis lance le scan dans un thread et notifie via le callback on_scan(label, result).
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta
from typing import Callable

from .logger import get_logger
from .scanner import ScanEngine, ScanResult

log = get_logger()


class ScanScheduler:
    def __init__(self, engine: ScanEngine, config,
                 on_scan: Callable[[str, ScanResult], None]):
        self.engine = engine
        self.config = config
        self.on_scan = on_scan
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_run: datetime | None = None

    def enabled(self) -> bool:
        return bool(self.config.get("schedule_enabled", False))

    def _compute_next_run(self) -> datetime:
        hour = int(self.config.get("schedule_hour", 9))
        minute = int(self.config.get("schedule_minute", 0))
        now = datetime.now()
        nxt = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if nxt <= now:
            nxt += timedelta(days=1)
        return nxt

    def start(self) -> None:
        if not self.enabled() or (self._thread and self._thread.is_alive()):
            return
        self._next_run = self._compute_next_run()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        log.info(f"scan planifié actif, prochaine exécution : {self._next_run}")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _loop(self) -> None:
        while not self._stop.is_set():
            if self.enabled() and self._next_run and datetime.now() >= self._next_run:
                label = "Scan planifié"
                try:
                    if self.config.get("schedule_type", "quick") == "full":
                        import string
                        from pathlib import Path
                        targets = [f"{d}:/" for d in string.ascii_uppercase if Path(f"{d}:/").exists()]
                    else:
                        targets = self.engine.quick_targets()
                    log.info(f"{label} démarré automatiquement sur {len(targets)} dossiers")
                    result = self.engine.scan(targets)
                    self.on_scan(label, result)
                except Exception as e:
                    log.warning(f"{label} échoué : {e}")
                self._next_run = self._compute_next_run()
            self._stop.wait(30)
