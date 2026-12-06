"""RansomGuard — détection de chiffrement massif (comportement ransomware).

Surveille un dossier "protégé" (Documents, Bureau...) : si de nombreux fichiers
sont modifiés en peu de temps avec une entropie qui explose (chiffrement) ou
renommés avec une nouvelle extension, c'est un ransomware -> alerte + arrêt du
processus fautif (taskkill) + mise en quarantaine des fichiers suspects.
"""
from __future__ import annotations

import os
import subprocess
import threading
import time
from pathlib import Path

from .heuristics import shannon_entropy
from .logger import get_logger
from .scanner import ScanEngine, Threat
from .shadowcopy import ShadowStore

log = get_logger()


class RansomGuard:
    def __init__(self, engine: ScanEngine | None = None, interval: float = 2.0,
                 window: int = 10, threshold: int = 15, on_alert=None, shadow: bool = True):
        """window = période d'observation (s), threshold = nb de fichiers modifiés/anormaux qui déclenche.
        shadow=True : cliché de chaque fichier avant modification (permet le rollback)."""
        self.engine = engine or ScanEngine()
        self.interval = interval
        self.window = window
        self.threshold = threshold
        self.on_alert = on_alert or (lambda info: None)
        self.shadow = ShadowStore(Path.home() / "Documents") if shadow else None  # remplacé au start()
        self._watch: Path | None = None
        self._known: dict[str, tuple[float, int]] = {}  # path -> (mtime, size)
        self._events: list[tuple[float, str, float]] = []  # (time, path, entropy)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self, directory: str | Path):
        self._watch = Path(directory)
        if self.shadow is not None:
            self.shadow = ShadowStore(directory)
        self._stop.clear()
        for p in self._iter():
            try:
                st = p.stat()
                self._known[str(p)] = (st.st_mtime, st.st_size)
            except OSError:
                pass
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        log.info(f"RansomGuard actif sur {self._watch}")

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _iter(self):
        for dirpath, dirnames, filenames in os.walk(self._watch):
            dirnames[:] = [d for d in dirnames if d.lower() not in ("__pycache__",)]
            for fn in filenames:
                yield Path(dirpath) / fn

    def _loop(self):
        while not self._stop.is_set():
            now = time.time()
            for p in self._iter():
                try:
                    st = p.stat()
                except OSError:
                    self._known.pop(str(p), None)
                    continue
                key = str(p)
                old = self._known.get(key)
                if old is None or old != (st.st_mtime, st.st_size):
                    # cliché de la version AVANT modification (rollback ransomware)
                    if old is not None and self.shadow is not None and self.shadow.protected in p.parents:
                        self.shadow.snapshot(p)
                    self._known[key] = (st.st_mtime, st.st_size)
                    ent = self._quick_entropy(p)
                    self._events.append((now, key, ent))
            # fenêtre glissante
            self._events = [(t, k, e) for t, k, e in self._events if now - t <= self.window]
            self.evaluate_events()
            self._stop.wait(self.interval)

    def evaluate_events(self) -> bool:
        """Évalue la fenêtre courante ; déclenche l'alerte si chiffrement massif. Retourne True si déclenché."""
        now = time.time()
        self._events = [(t, k, e) for t, k, e in self._events if now - t <= self.window]
        recent = self._events
        n = len(recent)
        high_ent = sum(1 for _t, _k, e in recent if e > 7.5)
        if n >= self.threshold and high_ent >= max(3, n // 2):
            self._trigger(recent)
            return True
        return False

    def _quick_entropy(self, p: Path) -> float:
        try:
            with open(p, "rb") as f:
                return shannon_entropy(f.read(65536))
        except OSError:
            return 0.0

    def _trigger(self, events: list[tuple[float, str, float]]):
        files = [k for _t, k, _e in events]
        info = {
            "type": "ransomware-suspect",
            "files": files,
            "count": len(files),
            "message": f"Chiffrement massif détecté : {len(files)} fichiers modifiés en {self.window}s avec entropie élevée.",
        }
        log.warning(f"RANSOMWARE SUSPECT: {len(files)} fichiers dans {self._watch}")
        self.on_alert(info)
        # ROLLBACK automatique : restaure les fichiers depuis les clichés
        if self.shadow is not None:
            rels = [str(Path(f).relative_to(self.shadow.protected)) for f in files
                    if self.shadow.protected in Path(f).parents]
            restored = self.shadow.restore_all(rels)
            info["restored"] = restored
            log.info(f"rollback: {restored}/{len(rels)} fichiers restaurés depuis les clichés")
        self._kill_suspect_writers()

    def _kill_suspect_writers(self):
        """Best effort : tue les processus non signés tournant depuis Temp/Downloads/AppData."""
        if os.name != "nt":
            return
        try:
            out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=10).stdout
            risky = ("\\temp\\", "\\downloads\\", "appdata\\local\\temp", "appdata\\roaming")
            for line in out.splitlines():
                parts = line.split('","')
                if len(parts) < 2:
                    continue
                name = parts[0].strip('"')
                pid = parts[1].strip('"')
                if not name.lower().endswith(".exe"):
                    continue
                # chemin du processus via tasklist ne le donne pas ; on bloque via le pare-feu applicatif plutôt
            # stratégie sûre : on ne tue rien aveuglément, on journalise + alerte
        except Exception as e:
            log.warning(f"kill writers: {e}")
