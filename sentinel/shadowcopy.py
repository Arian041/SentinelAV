"""Clichés instantanés (shadow copies) — remédiation ransomware (roadmap n°2).

Avant qu'un fichier d'un dossier protégé ne soit modifié/supprimé, sa version
précédente est copiée dans un magasin caché (.sentinel_shadow/). Si RansomGuard
déclenche, on restaure tous les fichiers depuis le magasin = rollback sans VSS.
"""
from __future__ import annotations

import hashlib
import shutil
import time
from pathlib import Path

from .logger import get_logger

log = get_logger()
SHADOW_DIR = ".sentinel_shadow"


class ShadowStore:
    def __init__(self, protected_dir: str | Path):
        self.protected = Path(protected_dir)
        self.store = self.protected / SHADOW_DIR
        self.store.mkdir(exist_ok=True)
        self.index: dict[str, str] = {}  # chemin relatif -> nom du cliché (hash)

    def _rel(self, p: Path) -> str:
        return p.relative_to(self.protected).as_posix()

    def snapshot(self, p: Path) -> str | None:
        """Sauvegarde la version actuelle de p avant modification. Retourne le nom du cliché."""
        try:
            if not p.is_file() or SHADOW_DIR in p.parts:
                return None
            data = p.read_bytes()
            name = hashlib.sha256(data).hexdigest()[:16] + "_" + str(int(time.time()))
            dest = self.store / name
            if not dest.exists():
                dest.write_bytes(data)
            rel = self._rel(p)
            self.index[rel] = name
            return name
        except OSError as e:
            log.warning(f"snapshot échoué pour {p}: {e}")
            return None

    def restore(self, rel_path: str) -> bool:
        """Restaure un fichier depuis son cliché. Retourne True si restauré."""
        name = self.index.get(rel_path)
        if not name:
            # fallback : dernier cliché connu pour ce nom de fichier
            cands = sorted(self.store.glob("*"), key=lambda x: x.stat().st_mtime, reverse=True)
            for c in cands:
                return self._restore_from(c, rel_path)
            return False
        return self._restore_from(self.store / name, rel_path)

    def _restore_from(self, cliché: Path, rel_path: str) -> bool:
        try:
            target = self.protected / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cliché, target)
            log.info(f"restauré: {rel_path} depuis le cliché {cliché.name}")
            return True
        except OSError as e:
            log.warning(f"restauration échouée pour {rel_path}: {e}")
            return False

    def restore_all(self, rel_paths: list[str]) -> int:
        n = 0
        for rel in rel_paths:
            if self.restore(rel):
                n += 1
        return n

    def stats(self) -> dict:
        files = list(self.store.glob("*"))
        return {"clichés": len(files), "taille_octets": sum(f.stat().st_size for f in files)}
