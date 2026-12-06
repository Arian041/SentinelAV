"""Gestion de la quarantaine : isolement sécurisé des fichiers infectés."""
from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path

from .paths import app_root
DEFAULT_QUARANTINE_DIR = app_root() / "quarantine"


class QuarantineManager:
    def __init__(self, quarantine_dir: str | Path = DEFAULT_QUARANTINE_DIR):
        self.dir = Path(quarantine_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.meta_path = self.dir / "manifest.json"
        self._meta = self._load()

    def _load(self) -> dict:
        if self.meta_path.exists():
            try:
                return json.loads(self.meta_path.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save(self) -> None:
        self.meta_path.write_text(json.dumps(self._meta, indent=2, ensure_ascii=False), encoding="utf-8")

    def quarantine(self, path: str | Path, threat_name: str = "", severity: str = "high") -> Path | None:
        """Déplace un fichier infecté vers la quarantaine. Retourne le nouveau chemin."""
        src = Path(path)
        if not src.exists():
            return None
        data_hash = hashlib.sha256(src.read_bytes()).hexdigest()[:16]
        dest = self.dir / f"{data_hash}_{src.name}.quar"
        counter = 1
        while dest.exists():
            dest = self.dir / f"{data_hash}_{counter}_{src.name}.quar"
            counter += 1
        try:
            shutil.move(str(src), str(dest))
            # on retire les droits d'exécution au cas où (chmod lecture seule)
            try:
                dest.chmod(0o444)
            except OSError:
                pass
            # Windows : ACL durcie — seul le propriétaire/admin peut toucher au fichier
            try:
                import subprocess
                subprocess.run(["icacls", str(dest), "/inheritance:r", "/grant:r",
                                f"{__import__('os').environ.get('USERNAME','Administrateur')}:R"],
                               capture_output=True, timeout=10)
            except Exception:
                pass
        except OSError:
            return None
        self._meta[str(dest)] = {
            "original_path": str(src),
            "threat": threat_name,
            "severity": severity,
            "quarantined_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._save()
        return dest

    def list_quarantined(self) -> list[dict]:
        out = []
        for dest, info in self._meta.items():
            p = Path(dest)
            out.append({
                "quarantined_file": dest,
                "exists": p.exists(),
                **info,
            })
        return sorted(out, key=lambda e: e.get("quarantined_at", ""), reverse=True)

    def restore(self, quarantined_file: str | Path) -> Path | None:
        dest = Path(quarantined_file)
        info = self._meta.get(str(dest))
        if not info or not dest.exists():
            return None
        target = Path(info["original_path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            dest.chmod(0o644)
        except OSError:
            pass
        shutil.move(str(dest), str(target))
        del self._meta[str(dest)]
        self._save()
        return target

    def delete_permanently(self, quarantined_file: str | Path) -> bool:
        dest = Path(quarantined_file)
        try:
            if dest.exists():
                dest.chmod(0o666)
                dest.unlink()
        except OSError:
            return False
        self._meta.pop(str(dest), None)
        self._save()
        return True
