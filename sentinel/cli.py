"""Interface en ligne de commande de SentinelAV."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .scanner import ScanEngine
from .quarantine import QuarantineManager

SEVERITY_COLORS = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[94m", "low": "\033[90m"}
RESET = "\033[0m"


def _print_threat(t, use_color=True):
    color = SEVERITY_COLORS.get(t.severity, "") if use_color else ""
    print(f"  {color}[{t.severity.upper():^8}]{RESET if use_color else ''} {t.name}")
    print(f"           fichier : {t.path}")
    print(f"           couche  : {t.layer} | catégorie : {t.category} | score : {t.score}")
    if t.details:
        print(f"           détails : {t.details[:160]}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinelav",
        description="SentinelAV — antivirus multi-couches (signatures + heuristiques PE).")
    parser.add_argument("paths", nargs="*", help="fichiers/dossiers à scanner")
    parser.add_argument("--quick", action="store_true", help="scan rapide des dossiers sensibles")
    parser.add_argument("--full", action="store_true", help="scan complet de tous les lecteurs")
    parser.add_argument("--no-color", action="store_true", help="désactive les couleurs")
    parser.add_argument("--quarantine", action="store_true", help="met en quarantaine les menaces trouvées")
    parser.add_argument("--list-quarantine", action="store_true", help="liste la quarantaine")
    parser.add_argument("--update-signatures", action="store_true", help="télécharge et fusionne la base de signatures distante")
    parser.add_argument("--gui", action="store_true", help="lance l'interface graphique (défaut sans argument)")
    args = parser.parse_args(argv)

    use_color = not args.no_color and sys.stdout.isatty()

    if args.update_signatures:
        from .updater import DEFAULT_UPDATE_URL, update_signatures
        from .config import Config
        cfg = Config()
        url = cfg.get("signature_update_url") or DEFAULT_UPDATE_URL
        stats = update_signatures(url)
        if stats.get("ok"):
            cfg.set("last_signature_update", __import__("time").time())
            print(f"[OK] base mise à jour : +{stats['hashes_added']} hash, +{stats['strings_added']} règles "
                  f"(total {stats['total_hashes']} hash / {stats['total_strings']} règles)")
            return 0
        print(f"[ECHEC] {stats.get('error', '?')} — base locale conservée")
        return 1

    if args.list_quarantine:
        qm = QuarantineManager()
        items = qm.list_quarantined()
        if not items:
            print("Quarantaine vide.")
        for it in items:
            print(f"- {it['threat']} ({it['severity']}) depuis {it['original_path']} — le {it['quarantined_at']}")
        return 0

    if not args.paths and not args.quick and not args.full:
        # aucun argument -> interface graphique
        from .gui import launch_gui
        return launch_gui()

    engine = ScanEngine()
    if args.quick:
        targets = engine.quick_targets()
        print(f"Scan rapide de {len(targets)} dossiers sensibles...")
    elif args.full:
        import string
        targets = [f"{d}:/" for d in string.ascii_uppercase if Path(f"{d}:/").exists()]
        print(f"Scan complet de {len(targets)} lecteur(s)...")
    else:
        targets = args.paths

    total = engine.count_files(targets)

    def progress(done, _total, current):
        if done % 200 == 0 or done == total:
            pct = (100.0 * done / total) if total else 100.0
            print(f"\r  ... {done}/{total} fichiers ({pct:.0f} %) — {current[:70]}", end="", flush=True)

    print(f"Analyse de {total} fichiers en cours...")
    result = engine.scan(targets, progress=progress)
    print(f"\r{' ' * 100}\r", end="")
    print(result.summary())
    if result.threats:
        print("Répartition par sévérité : " + ", ".join(f"{k}={v}" for k, v in sorted(result.severity_counts().items())))
        print(f"Fichiers distincts concernés : {result.distinct_files()}")
        print("Règles les plus déclenchées : " + ", ".join(f"{n} (×{c})" for n, c in result.top_rules(5)))

    if result.threats:
        print(f"\n{len(result.threats)} menace(s) :")
        seen = set()
        for t in result.threats:
            if t.path in seen:
                continue
            seen.add(t.path)
            _print_threat(t, use_color)

        # recommandations en langage clair (texte assaini pour la console Windows cp1252)
        from .recommend import recommend_all, summary_line
        def ascii_safe(s: str) -> str:
            return s.encode("cp1252", errors="replace").decode("cp1252")
        recs = recommend_all(result.threats)
        print(ascii_safe(f"\nQUE FAIRE ?  {summary_line(recs)}"))
        for r in recs:
            print(ascii_safe(f"  {r.action_label}  {r.path}"))
            print(ascii_safe(f"      {r.title} - {r.advice}"))
        from .recommend import suggest_exclusion
        sugg = suggest_exclusion(result.threats)
        if sugg:
            print(ascii_safe(f"\n💡 SUGGESTION : {sugg} concentre la majorité des alertes "
                             f"(faux positifs probables). Ajoutez-le aux exclusions dans config.json pour les ignorer."))
        if args.quarantine:
            qm = QuarantineManager()
            moved = 0
            unique: dict[str, object] = {}
            for t in result.threats:
                unique.setdefault(t.path, t)
            for path, t in unique.items():
                dest = qm.quarantine(path, threat_name=t.name, severity=t.severity)
                if dest:
                    moved += 1
                    print(f"  -> mis en quarantaine : {dest}")
            print(f"{moved} fichier(s) isolé(s) en quarantaine.")
        return 2
    print("Aucune menace détectée. [OK]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
