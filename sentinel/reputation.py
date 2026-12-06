"""Lookup de réputation des hashes (VirusTotal API v3) — DÉSACTIVÉ PAR DÉFAUT (confidentialité).

Activez via config.json : "reputation_enabled": true + "virustotal_api_key": "..."
Les résultats sont mis en cache (logs/reputation_cache.json) et la consultation est
limitée (4 requêtes/min, limite gratuite). Aucun envoi de contenu de fichier : seul le hash.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.request
from pathlib import Path

from .logger import get_logger

log = get_logger()
CACHE_PATH = Path(__file__).resolve().parent.parent / "logs" / "reputation_cache.json"
VT_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
MIN_INTERVAL = 15.0  # secondes entre deux appels (limite gratuite VT)


class ReputationChecker:
    def __init__(self, config):
        self.enabled = bool(config.get("reputation_enabled", False))
        self.api_key = config.get("virustotal_api_key", "") or ""
        self._cache = self._load_cache()
        self._last_call = 0.0

    def _load_cache(self) -> dict:
        try:
            if CACHE_PATH.exists():
                return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
        return {}

    def _save_cache(self):
        try:
            CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            CACHE_PATH.write_text(json.dumps(self._cache), encoding="utf-8")
        except Exception:
            pass

    def check_sha256(self, sha256: str) -> dict | None:
        """Retourne {'malicious': int, 'suspicious': int, 'harmless': int, 'source': 'vt'|'cache'|None}."""
        if not self.enabled or not self.api_key:
            return None
        if sha256 in self._cache:
            return {**self._cache[sha256], "source": "cache"}
        elapsed = time.time() - self._last_call
        if elapsed < MIN_INTERVAL:
            time.sleep(MIN_INTERVAL - elapsed)
        self._last_call = time.time()
        try:
            req = urllib.request.Request(VT_URL.format(sha256=sha256),
                                         headers={"x-apikey": self.api_key})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            stats = data["data"]["attributes"]["last_analysis_stats"]
            result = {"malicious": stats.get("malicious", 0),
                      "suspicious": stats.get("suspicious", 0),
                      "harmless": stats.get("harmless", 0)}
            self._cache[sha256] = result
            self._save_cache()
            return {**result, "source": "vt"}
        except Exception as e:
            log.warning(f"réputation VT indisponible pour {sha256[:12]}… : {e}")
            return None

    @staticmethod
    def is_malicious(result: dict | None) -> bool:
        return bool(result) and result.get("malicious", 0) >= 5
