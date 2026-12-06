"""Internationalisation (i18n) — français par défaut, anglais disponible.

Utilisation : from .i18n import t, set_lang ; set_lang("en") ; t("scan_quick")
"""
from __future__ import annotations

_STRINGS = {
    "fr": {
        "app_title": "SentinelAV — Protection antivirus",
        "scan_quick": "⚡  Scan rapide (F5)",
        "scan_full": "💽  Scan complet",
        "scan_custom": "📁  Scanner un dossier…",
        "monitor": "👁  Temps réel",
        "stop_scan": "⏹  Arrêter le scan",
        "home": "🏠  Accueil",
        "history": "📜  Historique",
        "quarantine": "🗃  Quarantaine",
        "settings": "⚙  Paramètres",
        "home_title": "Votre PC est-il en sécurité ?",
        "scan_view_tree": "🗂  Arborescence du scan",
        "results_title": "Résultats du scan",
        "recommend_title": "💡 Que faire ?",
        "pause": "⏸  Pause",
        "resume": "▶  Reprendre",
        "stop": "⏹  Arrêter le scan",
        "protection_off": "● Protection inactive",
        "lang_name": "Français",
    },
    "en": {
        "app_title": "SentinelAV — Antivirus protection",
        "scan_quick": "⚡  Quick scan (F5)",
        "scan_full": "💽  Full scan",
        "scan_custom": "📁  Scan a folder…",
        "monitor": "👁  Real-time",
        "stop_scan": "⏹  Stop scan",
        "home": "🏠  Home",
        "history": "📜  History",
        "quarantine": "🗃  Quarantine",
        "settings": "⚙  Settings",
        "home_title": "Is your PC safe?",
        "scan_view_tree": "🗂  Scan tree",
        "results_title": "Scan results",
        "recommend_title": "💡 What to do?",
        "pause": "⏸  Pause",
        "resume": "▶  Resume",
        "stop": "⏹  Stop scan",
        "protection_off": "● Protection off",
        "lang_name": "English",
    },
}

_lang = "fr"


def set_lang(lang: str) -> None:
    global _lang
    if lang in _STRINGS:
        _lang = lang


def get_lang() -> str:
    return _lang


def t(key: str) -> str:
    return _STRINGS.get(_lang, _STRINGS["fr"]).get(key, _STRINGS["fr"].get(key, key))
