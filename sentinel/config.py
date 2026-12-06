"""Configuration persistante de SentinelAV (config.json à la racine du projet)."""
from __future__ import annotations

import json
from pathlib import Path

from .quarantine import DEFAULT_QUARANTINE_DIR

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.json"

DEFAULT_CONFIG = {
    "quarantine_dir": str(DEFAULT_QUARANTINE_DIR),
    "monitor_interval": 3.0,       # secondes entre deux balayages du dossier surveillé
    "exclusions": [],              # sous-chaînes de chemins à ignorer (ex. "C:\\Jeux\\")
    "max_file_size_mb": 512,       # au-delà, hash seul sans lecture complète
    "scan_workers": 8,             # threads parallèles pour le scan
    "history_max": 100,            # nombre de scans conservés dans l'historique
    "cache_file": "",              # vide = logs/scan_cache.json (reprise des scans interrompus)
    "schedule_enabled": False,     # scan planifié automatique
    "schedule_hour": 9,
    "schedule_minute": 0,
    "schedule_type": "quick",      # "quick" | "full"
    "signature_update_url": "",    # vide = URL par défaut de updater.DEFAULT_UPDATE_URL
    "signature_update_pin_sha256": "",  # empreinte épinglée : rejette toute base dont le hash diffère
    "last_signature_update": 0,    # timestamp de la dernière mise à jour des signatures
    # P1/P2
    "reputation_enabled": False,   # lookup VirusTotal des hashes (opt-in, envoie uniquement le SHA-256)
    "virustotal_api_key": "",
    "sandbox_url": "",             # sandbox distante (Cuckoo...) pour les fichiers très suspects
    "sandbox_api_key": "",
    "sandbox_threshold": 80,
    "ml_model_path": "",           # modèle ONNX optionnel pour le scorer ML
    # accessibilité / apparence
    "lang": "fr",                  # "fr" | "en"
    "theme": "dark",               # "dark" | "light" | "contrast"
    "font_scale": 1.0,             # échelle de taille de police (accessibilité)
}


class Config:
    def __init__(self, path: str | Path = CONFIG_PATH):
        self.path = Path(path)
        self.data = dict(DEFAULT_CONFIG)
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                self.data.update(loaded)
            except Exception:
                pass

    def get(self, key: str, default=None):
        return self.data.get(key, default)

    def set(self, key: str, value) -> None:
        self.data[key] = value
        self.save()

    def save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
