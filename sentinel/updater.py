"""Mise à jour de la base de signatures depuis une source distante (ou file://).

- télécharge un JSON au même schéma que signatures/signatures.json (hashes + strings)
- valide le schéma, fusionne avec la base locale (dédup par sha256 / par nom de règle)
- sauvegarde l'ancienne base en .bak avant d'écrire la nouvelle
- ne casse jamais la base locale si le téléchargement échoue
"""
from __future__ import annotations

import json
import shutil
import time
import urllib.request
from pathlib import Path

from .logger import get_logger
from .signatures import DEFAULT_DB_PATH

log = get_logger()

# vide par défaut : aucune mise à jour distante tant que l'utilisateur n'a pas
# configuré "signature_update_url" dans config.json (ex. export MISP/VirusTotal)
DEFAULT_UPDATE_URL = ""


def _validate(raw: dict) -> bool:
    if not isinstance(raw, dict):
        return False
    for h in raw.get("hashes", []):
        if not isinstance(h, dict) or not h.get("sha256") or not h.get("name"):
            return False
    for s in raw.get("strings", []):
        if not isinstance(s, dict) or not s.get("pattern") or not s.get("name"):
            return False
    return True


def update_signatures(url: str, db_path: str | Path = DEFAULT_DB_PATH,
                      timeout: int = 25, pin_sha256: str = "") -> dict:
    """Télécharge et fusionne la base distante. Retourne des statistiques."""
    db_path = Path(db_path)
    stats = {"ok": False, "hashes_added": 0, "strings_added": 0,
             "total_hashes": 0, "total_strings": 0, "error": ""}
    if not url:
        stats["error"] = "aucune URL configurée"
        log.info("mise à jour des signatures ignorée : aucune URL configurée (voir config.json)")
        return stats
    try:
        log.info(f"mise à jour des signatures depuis {url}")
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        # intégrité : si une empreinte est épinglée dans la config, on la vérifie (SHA-256)
        pin = pin_sha256 or _default_pin()
        if pin:
            import hashlib
            digest = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()
            if digest != pin:
                stats["error"] = "empreinte SHA-256 ne correspond pas à l'épingle configurée"
                log.warning("mise à jour rejetée : pin SHA-256 invalide")
                return stats
        if not _validate(raw):
            stats["error"] = "schéma invalide"
            log.warning("base distante invalide, ignorée")
            return stats

        local = {"hashes": [], "strings": []}
        if db_path.exists():
            local = json.loads(db_path.read_text(encoding="utf-8"))

        known_hashes = {h.get("sha256", "").lower() for h in local.get("hashes", [])}
        known_strings = {s.get("name") for s in local.get("strings", [])}
        merged_hashes = list(local.get("hashes", []))
        merged_strings = list(local.get("strings", []))
        for h in raw.get("hashes", []):
            if h.get("sha256", "").lower() not in known_hashes:
                merged_hashes.append(h)
                known_hashes.add(h["sha256"].lower())
                stats["hashes_added"] += 1
        for s in raw.get("strings", []):
            if s.get("name") not in known_strings:
                merged_strings.append(s)
                known_strings.add(s["name"])
                stats["strings_added"] += 1

        backup = db_path.with_suffix(db_path.suffix + ".bak")
        if db_path.exists():
            shutil.copy2(db_path, backup)
        db_path.write_text(json.dumps({"hashes": merged_hashes, "strings": merged_strings},
                                      indent=2, ensure_ascii=False), encoding="utf-8")
        stats.update(ok=True,
                     total_hashes=len(merged_hashes),
                     total_strings=len(merged_strings))
        log.info(f"signatures mises à jour : +{stats['hashes_added']} hash, "
                 f"+{stats['strings_added']} règles (total {stats['total_hashes']}/{stats['total_strings']})")
    except Exception as e:
        stats["error"] = str(e)
        log.warning(f"mise à jour des signatures échouée (base locale conservée) : {e}")
    return stats


def should_update(config, max_age_hours: int = 24) -> bool:
    last = config.get("last_signature_update", 0)
    return (time.time() - float(last)) > max_age_hours * 3600


def _default_pin() -> str:
    """Empreinte épinglée dans config.json ("signature_update_pin_sha256") si renseignée."""
    try:
        from .config import Config
        return Config().get("signature_update_pin_sha256", "") or ""
    except Exception:
        return ""
