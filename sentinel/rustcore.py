"""Binding ctypes vers le cœur natif Rust (core/sentinel-core).

Si la bibliothèque n'est pas compilée, `RustCore.available` vaut False et
le moteur retombe silencieusement sur l'implémentation Python (identique).

Build :  cd core && cargo build --release   (voir core/README.md)
"""
from __future__ import annotations

import ctypes
import sys
from pathlib import Path

from .logger import get_logger
from .paths import app_root

log = get_logger()

CORE_DIR = app_root() / "core" / "target" / "release"


def _lib_name() -> str:
    if sys.platform == "win32":
        return "sentinel_core.dll"
    if sys.platform == "darwin":
        return "libsentinel_core.dylib"
    return "libsentinel_core.so"


class RustCore:
    _instance: "RustCore | None" = None

    def __init__(self):
        self.lib = None
        path = CORE_DIR / _lib_name()
        if not path.exists():
            # aussi chercher à côté du projet (build local)
            path = app_root() / "core" / _lib_name()
        if path.exists():
            try:
                self.lib = ctypes.CDLL(str(path))
                self.lib.core_init.argtypes = [ctypes.c_char_p]
                self.lib.core_init.restype = ctypes.c_int
                self.lib.core_scan.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                self.lib.core_scan.restype = ctypes.c_void_p
                self.lib.core_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                self.lib.core_entropy.restype = ctypes.c_double
                self.lib.core_free_string.argtypes = [ctypes.c_void_p]
                log.info(f"cœur Rust chargé : {path}")
            except Exception as e:
                log.warning(f"cœur Rust illisible ({e}) — fallback Python")
                self.lib = None

    @classmethod
    def get(cls) -> "RustCore":
        if cls._instance is None:
            cls._instance = RustCore()
        return cls._instance

    @property
    def available(self) -> bool:
        return self.lib is not None

    def init_rules(self, rules: list[tuple[str, str, bool]]) -> bool:
        """rules = [(name, pattern, case_insensitive), ...] — motif littéral uniquement."""
        if not self.lib:
            return False
        blob = "\x1e".join(f"{n}\x1f{p}\x1f{'1' if ci else '0'}" for n, p, ci in rules)
        return self.lib.core_init(blob.encode("utf-8")) == 0

    def scan(self, data: bytes) -> list[str]:
        """Retourne les noms des règles littérales trouvées dans data."""
        if not self.lib or not data:
            return []
        ptr = self.lib.core_scan(data, len(data))
        if not ptr:
            return []
        try:
            raw = ctypes.string_at(ptr).decode("utf-8", "replace")
        finally:
            self.lib.core_free_string(ptr)
        return [x for x in raw.split("\x1f") if x]

    def entropy(self, data: bytes) -> float:
        if not self.lib or not data:
            return 0.0
        return float(self.lib.core_entropy(data, len(data)))
