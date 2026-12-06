"""Anti-tampering : manifeste SHA-256 des fichiers de l'application.

Au démarrage, vérifie que les fichiers .py de SentinelAV n'ont pas été modifiés
(depuis la génération du manifeste à l'installation). Toute divergence = alerte
(integrity). Le manifeste est régénéré par `python -m sentinel.tamper --regen`.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .logger import get_logger
from .paths import app_root

log = get_logger()
MANIFEST = app_root() / "signatures" / "integrity_manifest.json"


def _hash(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def generate_manifest() -> int:
    files = {}
    for p in sorted(app_root().rglob("*.py")):
        if "__pycache__" in p.parts or ".git" in p.parts:
            continue
        files[p.relative_to(app_root()).as_posix()] = _hash(p)
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(files, indent=1), encoding="utf-8")
    log.info(f"manifeste d'intégrité généré : {len(files)} fichiers")
    return len(files)


def verify_manifest() -> list[str]:
    """Retourne la liste des fichiers modifiés/supprimés (vide si tout est conforme)."""
    if not MANIFEST.exists():
        return []
    try:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except Exception:
        return ["<manifeste illisible>"]
    bad = []
    for rel, h in manifest.items():
        p = app_root() / rel
        if not p.exists() or _hash(p) != h:
            bad.append(rel)
    if bad:
        log.warning(f"ALERTE INTÉGRITÉ : {len(bad)} fichier(s) modifié(s): {bad[:5]}")
    return bad


if __name__ == "__main__":
    import sys
    if "--regen" in sys.argv:
        n = generate_manifest()
        print(f"manifeste régénéré : {n} fichiers")
    else:
        bad = verify_manifest()
        if bad:
            print(f"INTÉGRITÉ rompue : {len(bad)} fichier(s) modifié(s) :")
            for b in bad:
                print("  -", b)
            sys.exit(1)
        print("intégrité OK")
