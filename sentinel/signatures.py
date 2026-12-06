"""Chargement et interrogation de la base de signatures (hashes + règles de chaînes)."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .paths import app_root
DEFAULT_DB_PATH = app_root() / "signatures" / "signatures.json"

# Taille maximale lue en mémoire pour la recherche de chaînes (évite de charger des ISO de 4 Go)
MAX_STRING_SCAN_SIZE = 64 * 1024 * 1024  # 64 Mo


@dataclass
class StringRule:
    pattern: str
    type: str  # "substring" | "regex"
    weight: int
    name: str
    category: str
    severity: str
    case_insensitive: bool = False
    _compiled: re.Pattern | None = field(default=None, repr=False)

    def compile(self) -> "StringRule":
        flags = re.IGNORECASE if self.case_insensitive else 0
        if self.type == "regex":
            self._compiled = re.compile(self.pattern, flags)
        else:
            self._compiled = re.compile(re.escape(self.pattern), flags)
        return self

    def find_text(self, text: str, text_lower: str | None = None) -> bool:
        """Cherche la règle dans un texte DÉJÀ décodé.

        Optimisation : les règles 'substring' utilisent l'opérateur `in` (niveau C,
        ~50x plus rapide qu'une regex Python qui prend le GIL). Seules les vraies
        règles 'regex' passent par le moteur re.
        """
        if self.type == "regex":
            if self._compiled is None:
                self.compile()
            return self._compiled.search(text) is not None
        if self.case_insensitive:
            if text_lower is None:
                text_lower = text.lower()
            return self.pattern.lower() in text_lower
        return self.pattern in text

    def find(self, data: bytes) -> bool:
        return self.find_text(data.decode("utf-8", errors="ignore"))


@dataclass
class HashRule:
    sha256: str
    md5: str
    name: str
    category: str
    severity: str
    description: str = ""


class SignatureDB:
    """Base de signatures : indexée par hash pour une détection O(1)."""

    def __init__(self, path: str | Path = DEFAULT_DB_PATH):
        self.path = Path(path)
        self.hash_rules: dict[str, HashRule] = {}   # sha256 -> rule
        self.md5_rules: dict[str, HashRule] = {}
        self.string_rules: list[StringRule] = []
        self._prefilter: "re.Pattern | None" = None
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(f"Base de signatures introuvable : {self.path}")
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        for h in raw.get("hashes", []):
            rule = HashRule(
                sha256=h["sha256"].lower(),
                md5=h.get("md5", "").lower(),
                name=h["name"],
                category=h.get("category", "malware"),
                severity=h.get("severity", "high"),
                description=h.get("description", ""),
            )
            self.hash_rules[rule.sha256] = rule
            if rule.md5:
                self.md5_rules[rule.md5] = rule
        for s in raw.get("strings", []):
            self.string_rules.append(
                StringRule(
                    pattern=s["pattern"],
                    type=s.get("type", "substring"),
                    weight=int(s.get("weight", 10)),
                    name=s["name"],
                    category=s.get("category", "suspect"),
                    severity=s.get("severity", "medium"),
                    case_insensitive=bool(s.get("case_insensitive", False)),
                ).compile()
            )

    # ------------------------------------------------------------------ hashes
    def check_hash(self, sha256: str, md5: str) -> HashRule | None:
        return self.hash_rules.get(sha256.lower()) or self.md5_rules.get(md5.lower())

    # ---------------------------------------------------------------- chaînes
    def scan_bytes(self, data: bytes) -> list[StringRule]:
        """Retourne toutes les règles de chaînes qui matchent dans data (décodage unique)."""
        return self.scan_text(data.decode("utf-8", errors="ignore"))

    def scan_text(self, text: str) -> list[StringRule]:
        """Scan optimisé : pré-filtre combiné (UN seul passage regex en C) puis règles individuelles."""
        # pré-filtre : une seule regex d'alternance pour toutes les sous-chaînes littérales
        if self._prefilter is None:
            subs = [re.escape(r.pattern) for r in self.string_rules if r.type == "substring"]
            # IGNORECASE : le pré-filtre n'est qu'une porte ; chaque règle décide ensuite
            # avec SA propre sensibilité à la casse (sinon les règles ci seraient manquées)
            self._prefilter = re.compile("|".join(subs), re.IGNORECASE) if subs else None
        if self._prefilter is not None and not self._prefilter.search(text):
            # aucune sous-chaîne littérale ne matche -> seules les vraies regex peuvent toucher
            return [r for r in self.string_rules if r.type == "regex" and r.find_text(text)]
        text_lower = None
        if any(r.type == "substring" and r.case_insensitive for r in self.string_rules):
            text_lower = text.lower()
        return [rule for rule in self.string_rules if rule.find_text(text, text_lower)]

    def compute_hashes(self, data: bytes) -> tuple[str, str]:
        return hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()
