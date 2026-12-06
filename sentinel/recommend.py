"""Recommandations en langage clair pour l'utilisateur final.

Traduit chaque fichier signalé en UNE action simple :
  quarantaine | vérifier | garder
avec une explication compréhensible par un non-initié.
"""
from __future__ import annotations

from dataclasses import dataclass

from .scanner import Threat

# zones où un signal "suspect" est très probablement un faux positif
# (jeux, anti-cheat, overlays, pilotes, dossiers système)
SAFE_AREA_HINTS = ("program files", "\\windows\\", "games", "steamapps", "nvidia", "\\drivers\\", "intel", "amd")

ACTION_LABEL = {
    "quarantine": "🗃 ISOLER (quarantaine)",
    "review": "👀 À VÉRIFIER",
    "keep": "✔ GARDER (probablement sans danger)",
}
ACTION_ORDER = {"quarantine": 0, "review": 1, "keep": 2}


@dataclass
class Recommendation:
    path: str
    action: str            # quarantine | review | keep
    severity: str
    title: str
    advice: str            # explication en français clair
    score: int

    @property
    def action_label(self) -> str:
        return ACTION_LABEL[self.action]


def recommend_all(threats: list[Threat]) -> list[Recommendation]:
    """Regroupe les alertes par fichier et recommande une action par fichier."""
    by_file: dict[str, list[Threat]] = {}
    for t in threats:
        by_file.setdefault(t.path, []).append(t)

    recs: list[Recommendation] = []
    for path, ts in by_file.items():
        worst = max(ts, key=lambda t: t.severity_rank)
        score = max(t.score for t in ts)
        layers = {t.layer for t in ts}
        low = path.lower()
        in_safe_area = any(h in low for h in SAFE_AREA_HINTS)
        in_archive = "::" in path

        if "signature-hash" in layers:
            action = "quarantine"
            title = "Malware connu (empreinte exacte)"
            advice = ("Ce fichier correspond exactement à un virus connu. "
                      "Isolez-le immédiatement : une fois en quarantaine, il ne pourra plus s'exécuter.")
        elif worst.severity_rank >= 4 or score >= 100:
            action = "quarantine"
            title = "Menace grave détectée"
            advice = ("Comportement très dangereux (ransomware, vol de mots de passe ou injection de code). "
                      "Isolez ce fichier tout de suite, ne l'ouvrez pas.")
        elif worst.severity_rank == 3:  # high
            if in_safe_area:
                action = "review"
                title = "Signaux forts dans un dossier système/jeu"
                advice = ("Un comportement suspect a été trouvé, mais ce fichier vient d'un dossier de jeu ou système. "
                          "C'est souvent un anti-cheat ou un pilote. Vérifiez qu'il appartient bien à un logiciel que vous avez installé.")
            else:
                action = "quarantine"
                title = "Comportement dangereux"
                advice = ("Ce fichier présente un comportement typique des virus (injection de code, keylogger…). "
                          "Isolez-le par précaution.")
        elif worst.severity_rank == 2:  # medium / suspect
            if in_safe_area or in_archive:
                action = "keep"
                title = "Probablement un faux positif"
                advice = ("Signaux faibles dans un dossier de jeu/système ou une archive : "
                          "c'est très probablement un composant légitime (anti-cheat, middleware). Vous pouvez le garder.")
            else:
                action = "review"
                title = "Comportement inhabituel"
                advice = ("Quelques éléments suspects sans certitude. Si ce fichier vient d'un téléchargement récent, "
                          "isolez-le par précaution ; s'il fait partie d'un logiciel connu, vous pouvez le garder.")
        else:
            action = "keep"
            title = "Signal très faible"
            advice = "Rien de dangereux : simple détail technique repéré dans le fichier. Aucun risque."

        recs.append(Recommendation(path=path, action=action, severity=worst.severity,
                                   title=title, advice=advice, score=score))

    recs.sort(key=lambda r: (ACTION_ORDER[r.action], -r.score))
    return recs


def suggest_exclusion(threats: list[Threat], min_ratio: float = 0.8) -> str | None:
    """Si >= 80 % des fichiers signalés sont sous un même dossier "sûr" (jeux, Program Files…),
    retourne ce dossier : il faudrait l'exclure des prochains scans."""
    paths = {t.path.split("::")[0] for t in threats}
    if not paths:
        return None
    safe = [p for p in paths if any(h in p.lower() for h in SAFE_AREA_HINTS)]
    if not safe:
        return None
    if len(safe) / len(paths) < min_ratio:
        return None
    # racine commune des chemins sûrs (ex. D:\Games)
    import os
    common = os.path.commonpath([os.path.abspath(p) for p in safe])
    return common


def summary_line(recs: list[Recommendation]) -> str:
    q = sum(1 for r in recs if r.action == "quarantine")
    v = sum(1 for r in recs if r.action == "review")
    k = sum(1 for r in recs if r.action == "keep")
    parts = []
    if q:
        parts.append(f"🗃 {q} fichier(s) à ISOLER")
    if v:
        parts.append(f"👀 {v} à vérifier")
    if k:
        parts.append(f"✔ {k} sans danger")
    return " — ".join(parts) if parts else "Aucune action nécessaire."
