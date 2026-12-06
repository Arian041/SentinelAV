"""Hook YARA : si la bibliothèque `yara-python` est installée et que des règles .yar
existent dans signatures/yara/, elles sont compilées et intégrées au scan.
Sans yara-python, le moteur ignore silencieusement cette couche (fallback = règles JSON).
"""
from __future__ import annotations

from pathlib import Path

from .logger import get_logger

log = get_logger()
from .paths import app_root
YARA_DIR = app_root() / "signatures" / "yara"

try:
    import yara  # type: ignore
    HAS_YARA = True
except ImportError:
    yara = None
    HAS_YARA = False


class YaraEngine:
    def __init__(self):
        self.rules = None
        if HAS_YARA and YARA_DIR.exists():
            files = {p.stem: str(p) for p in YARA_DIR.glob("*.yar")}
            if files:
                try:
                    self.rules = yara.compile(filepaths=files)
                    log.info(f"YARA : {len(files)} fichier(s) de règles compilé(s)")
                except Exception as e:
                    log.warning(f"YARA : compilation échouée : {e}")

    def scan_bytes(self, data: bytes) -> list[str]:
        if not self.rules:
            return []
        try:
            return [m.rule for m in self.rules.match(data=data)]
        except Exception:
            return []
