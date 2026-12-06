"""Hook sandbox EXTERNE (P2 léger).

Une sandbox locale complète (QEMU/Cuckoo) est un projet à part entière, hors scope ici.
À la place : interface pour soumettre les fichiers suspects à une sandbox distante
(Cuckoo/any.run privée) via config : "sandbox_url" + "sandbox_api_key".
Désactivé par défaut. Le fichier n'est soumis que si l'heuristique dépasse le seuil.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from .logger import get_logger

log = get_logger()


class SandboxSubmitter:
    def __init__(self, config):
        self.url = config.get("sandbox_url", "")
        self.api_key = config.get("sandbox_api_key", "")
        self.enabled = bool(self.url and self.api_key)
        self.threshold = int(config.get("sandbox_threshold", 80))

    def submit(self, path: str | Path, heuristic_score: int) -> dict | None:
        """Soumet un fichier à la sandbox distante si le score dépasse le seuil."""
        if not self.enabled or heuristic_score < self.threshold:
            return None
        try:
            import uuid
            boundary = uuid.uuid4().hex
            data = Path(path).read_bytes()
            body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                    f"filename=\"{Path(path).name}\"\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
            req = urllib.request.Request(
                self.url, data=body, method="POST",
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                         "Authorization": f"Bearer {self.api_key}"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            log.warning(f"soumission sandbox échouée pour {path} : {e}")
            return None
