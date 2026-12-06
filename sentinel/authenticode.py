"""Vérification des signatures numériques Authenticode (Windows).

Un exécutable signé par un éditeur reconnu (Microsoft, NVIDIA, éditeur de jeu…)
et dont la signature est VALIDE obtient une forte décote heuristique :
c'est le meilleur moyen d'éliminer les faux positifs (anti-cheat, overlays, pilotes).

Vérification via PowerShell Get-AuthenticodeSignature (fiable dans tous les contextes,
y compris Python empaqueté/MSIX où WinVerifyTrust peut être bloqué).
Appelé UNIQUEMENT pour les exécutables déjà signalés par l'heuristique (coût subprocess).

Retourne :
  - signed=True  : signature Authenticode valide (Status == "Valid")
  - signed=False : non signé ou signature invalide
  - signed=None  : vérification impossible -> on ne pénalise pas
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"

_cache: dict[str, bool | None] = {}
_signer_cache: dict[str, str | None] = {}


def _ps_quote(path: str) -> str:
    return "'" + path.replace("'", "''") + "'"


def _query(path: str, timeout: int = 15) -> tuple[bool | None, str | None]:
    """Retourne (signed, signer) via Get-AuthenticodeSignature."""
    if not IS_WINDOWS:
        return None, None
    ps = ("$s = Get-AuthenticodeSignature -FilePath " + _ps_quote(path) + "; "
          "Write-Output ($s.Status.ToString()); "
          "if ($s.SignerCertificate) { Write-Output $s.SignerCertificate.Subject }")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=timeout)
        lines = [l for l in out.stdout.splitlines() if l.strip()]
        status = lines[0].strip() if lines else ""
        signer = lines[1].strip() if len(lines) > 1 else None
        if status == "Valid":
            return True, signer
        if status in ("NotSigned", "Invalid", "UnknownError", "HashMismatch"):
            return False, signer
        return None, signer
    except Exception:
        return None, None


def is_signed(path: str | Path) -> bool | None:
    """True si signature Authenticode valide, False si non signé/invalide, None si indéterminé."""
    key = str(path)
    if key not in _cache:
        signed, _ = _query(key)
        _cache[key] = signed
    return _cache[key]


def get_signer(path: str | Path) -> str | None:
    """Nom de l'éditeur signataire, ou None."""
    key = str(path)
    if key not in _signer_cache:
        _, signer = _query(key)
        _signer_cache[key] = signer
    return _signer_cache[key]
