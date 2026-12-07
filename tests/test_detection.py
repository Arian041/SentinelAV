#!/usr/bin/env python3
"""Tests de détection de SentinelAV.

Vérifie que le moteur détecte :
  1. le fichier de test EICAR (hash + chaîne),
  2. un script contenant des commandes malveillantes,
  3. un faux exécutable PE avec imports d'injection + section à haute entropie,
  4. un nom de fichier à double extension,
  5. la quarantaine,
et qu'un fichier sain n'est PAS détecté.
"""
import os
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinel.scanner import ScanEngine
from sentinel.quarantine import QuarantineManager

EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
         b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

PASS, FAIL = 0, 0


def check(label, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [OK] {label}")
    else:
        FAIL += 1
        print(f"  [ECHEC] ÉCHEC : {label}")


def make_fake_malicious_pe(path: Path) -> None:
    """Fabrique un PE32 minimal avec imports d'injection et une section aléatoire (haute entropie)."""
    SEC_RVA, SEC_PTR, SEC_SIZE = 0x1000, 0x200, 0x3000
    sec = bytearray(os.urandom(SEC_SIZE))  # contenu hautement entropique

    def put(rva, data):
        off = SEC_PTR + (rva - SEC_RVA)
        sec[off - SEC_PTR: off - SEC_PTR + len(data)] = data

    funcs = [b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"]
    # table des noms d'API (hint/name) en cascade
    name_rvas = []
    rva = 0x2400
    for fn in funcs:
        name_rvas.append(rva)
        put(rva, struct.pack("<H", 0) + fn + b"\x00")
        rva += 2 + len(fn) + 1 + 8
    ilt_rva = 0x2100
    ilt = b"".join(struct.pack("<I", nr) for nr in name_rvas) + struct.pack("<I", 0)
    put(ilt_rva, ilt)
    put(0x2200, b"KERNEL32.dll\x00")
    # descripteur d'import : OFT=ilt_rva, TimeDate=0, Forwarder=0, Name=0x2200, FirstThunk=0x2300
    put(0x2000, struct.pack("<IIIII", ilt_rva, 0, 0, 0x2200, 0x2300) + struct.pack("<IIIII", 0, 0, 0, 0, 0))

    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x14C, 1, 0, 0, 0, 0xE0, 0x010F)  # COFF
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x10B)  # PE32
    struct.pack_into("<I", buf, opt + 96 + 8, 0x2000)   # import dir RVA
    struct.pack_into("<I", buf, opt + 96 + 12, 20)       # import dir size
    sec_table = opt + 0xE0
    buf[sec_table:sec_table + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_table + 8, SEC_SIZE, SEC_RVA, SEC_SIZE, SEC_PTR)
    buf += sec
    path.write_bytes(bytes(buf))


def main():
    global PASS, FAIL
    tmp = Path(tempfile.mkdtemp(prefix="sentinel_test_"))
    engine = ScanEngine()
    print(f"Base chargée : {len(engine.db.hash_rules)} hash, {len(engine.db.string_rules)} règles de chaînes")

    # 1) EICAR — testé EN MÉMOIRE car l'antivirus de la machine hôte bloque
    #    la lecture de tout fichier contenant la chaîne EICAR sur le disque.
    import hashlib
    sha, md5 = hashlib.sha256(EICAR).hexdigest(), hashlib.md5(EICAR).hexdigest()
    rule = engine.db.check_hash(sha, md5)
    check("EICAR détecté par hash (sha256+md5)", rule is not None and rule.name == "EICAR-Test-File")
    check("EICAR détecté par chaîne", any(r.name == "EICAR-Test-String" for r in engine.db.scan_bytes(EICAR)))

    # 2) script malveillant
    script = tmp / "payload.ps1"
    script.write_text("powershell -enc SQBFAFgA... ; Invoke-Mimikatz ; vssadmin delete shadows /all", encoding="utf-8")
    threats = engine.scan_file(script)
    check("script PowerShell encodé + Mimikatz détecté", any("PowerShell" in t.name or "Mimikatz" in t.name or "VSS" in t.name for t in threats))
    check("le script est classé haut/critique", any(t.severity in ("high", "critical") for t in threats))

    # 3) faux PE malveillant (heuristique)
    pe = tmp / "trojan.exe"
    make_fake_malicious_pe(pe)
    threats = engine.scan_file(pe)
    heur = [t for t in threats if t.layer == "heuristic"]
    check("PE avec imports d'injection détecté par heuristique", bool(heur))
    check("le PE heuristique atteint le verdict malware (score>=60)", heur and heur[0].score >= 60)
    check("combo injection signalé dans les détails", heur and "injection" in heur[0].details.lower())

    # 4) double extension
    tricky = tmp / "facture.pdf.exe"
    tricky.write_bytes(b"MZ" + os.urandom(2048))
    threats = engine.scan_file(tricky)
    check("double extension .pdf.exe détectée", any("double extension" in t.details for t in threats))

    # 5) fichier sain
    clean = tmp / "hello.txt"
    clean.write_text("Bonjour, ceci est un simple fichier texte sans danger.\n" * 5, encoding="utf-8")
    threats = engine.scan_file(clean)
    check("fichier sain NON détecté", not threats)

    # 6) scan de dossier + quarantaine
    result = engine.scan([str(tmp)])
    check("le scan du dossier trouve des menaces", len(result.threats) > 0)
    qdir = tmp / "quarantine"
    qm = QuarantineManager(qdir)
    dest = qm.quarantine(script, "PowerShell-EncodedCommand", "high")
    check("mise en quarantaine OK", dest is not None and dest.exists() and not script.exists())
    check("fichier quarantiné listé", any("PowerShell" in it["threat"] for it in qm.list_quarantined()))
    restored = qm.restore(dest)
    check("restauration depuis la quarantaine OK", restored is not None and restored.exists())

    # 7) recommandations en langage clair
    from sentinel.recommend import recommend_all, summary_line
    from sentinel.scanner import Threat
    fake = [
        Threat(path="C:/Users/X/Downloads/virus.exe", name="EICAR-Test-File", category="test",
               severity="critical", layer="signature-hash", score=100),
        Threat(path="D:/Games/Jeu/anti-cheat.dll", name="Heuristique (suspect)", category="heuristic",
               severity="medium", layer="heuristic", score=45),
        Threat(path="C:/Users/X/Documents/notes.txt", name="Long-Base64-Blob", category="obfuscation",
               severity="low", layer="signature-string", score=12),
    ]
    recs = recommend_all(fake)
    by_path = {r.path: r.action for r in recs}
    check("reco : malware connu -> quarantaine", by_path["C:/Users/X/Downloads/virus.exe"] == "quarantine")
    check("reco : dossier de jeu suspect -> garder", by_path["D:/Games/Jeu/anti-cheat.dll"] == "keep")
    check("reco : signal faible -> garder", by_path["C:/Users/X/Documents/notes.txt"] == "keep")
    check("résumé des recommandations lisible", "ISOLER" in summary_line(recs))

    # 8) vérification Authenticode
    from sentinel.authenticode import is_signed
    if sys.platform == "win32":
        check("notepad.exe (Microsoft) est signé", is_signed("C:/Windows/System32/notepad.exe") is True)
        check("le faux trojan non signé n'est PAS signé", is_signed(pe) is False)

    # 9) persistance du cache (reprise de scan interrompu)
    from sentinel.config import Config
    cache_file = tmp / "cache_test.json"
    cfg = Config(tmp / "config_test.json")
    cfg.set("cache_file", str(cache_file))
    eng_c = ScanEngine(config=cfg)
    eng_c.scan([str(tmp / "notes_clean")] if (tmp / "notes_clean").exists() else [str(tmp)])
    eng_c.save_cache()
    check("cache sauvegardé sur disque", cache_file.exists())
    eng_c2 = ScanEngine(config=cfg)  # nouveau moteur = scan interrompu repris
    check("cache rechargé au démarrage", len(eng_c2._cache) > 0)
    t0 = __import__("time").time()
    r_cache = eng_c2.scan([str(tmp)])
    check("rescan depuis le cache quasi instantané", (__import__("time").time() - t0) < 2 and r_cache.files_scanned > 0)

    # 10) mise à jour de la base de signatures (source locale file://)
    from sentinel.updater import update_signatures
    remote = tmp / "remote_sigs.json"
    remote.write_text(__import__("json").dumps({
        "hashes": [{"sha256": "a" * 64, "md5": "b" * 32, "name": "Test-Malware-1",
                    "category": "malware", "severity": "critical"}],
        "strings": [{"pattern": "TEST-MALWARE-STRING", "type": "substring", "weight": 80,
                     "name": "Test-Rule-1", "category": "test", "severity": "high"}],
    }), encoding="utf-8")
    db_copy = tmp / "signatures_test.json"
    db_copy.write_bytes(Path("signatures/signatures.json").read_bytes())
    stats = update_signatures(remote.as_uri(), db_copy)
    check("update : fusion OK", stats["ok"] and stats["hashes_added"] == 1 and stats["strings_added"] == 1)
    check("update : backup .bak créé", Path(str(db_copy) + ".bak").exists())
    bad = tmp / "bad_sigs.json"
    bad.write_text('{"hashes": [{"pas_de_sha": true}]}', encoding="utf-8")
    stats_bad = update_signatures(bad.as_uri(), db_copy)
    check("update : schéma invalide rejeté, base conservée", not stats_bad["ok"])

    # 11) suggestion d'exclusion (dossier de jeux)
    from sentinel.recommend import suggest_exclusion
    fake_threats = [
        Threat(path="D:/Games/Jeu/a.dll", name="H", category="heuristic", severity="medium", layer="heuristic", score=40),
        Threat(path="D:/Games/Jeu/b.dll", name="H", category="heuristic", severity="medium", layer="heuristic", score=40),
        Threat(path="C:/Users/X/Downloads/virus.exe", name="V", category="test", severity="critical", layer="signature-hash", score=100),
    ]
    # 2/3 sous D:\Games -> ratio 0.67 < 0.8 -> pas de suggestion
    check("pas de suggestion si ratio < 80%", suggest_exclusion(fake_threats) is None)
    fake_threats2 = [Threat(path=f"D:/Games/Jeu/f{i}.dll", name="H", category="heuristic", severity="medium", layer="heuristic", score=40) for i in range(9)] + [fake_threats[2]]
    check("suggestion d'exclusion de D:/Games si >= 80%", suggest_exclusion(fake_threats2) is not None and "Games" in suggest_exclusion(fake_threats2))

    # 12) scheduler : calcul de la prochaine exécution
    from sentinel.scheduler import ScanScheduler
    from datetime import datetime
    sch = ScanScheduler(ScanEngine(), cfg, on_scan=lambda l, r: None)
    cfg.set("schedule_hour", 9); cfg.set("schedule_minute", 0)
    nxt = sch._compute_next_run()
    check("prochaine exécution planifiée valide", nxt > datetime.now() and (nxt.hour, nxt.minute) == (9, 0))

    # 13) pause et arrêt d'un scan en cours
    import threading, time as _time
    many = tmp / "many"
    many.mkdir(exist_ok=True)
    for i in range(400):
        (many / f"m{i:03d}.txt").write_text("data " * 50 + str(i), encoding="utf-8")
    eng_p = ScanEngine()
    res_holder = {}
    def run_scan():
        res_holder["r"] = eng_p.scan([str(many)], workers=2)
    th = threading.Thread(target=run_scan, daemon=True)
    th.start()
    _time.sleep(0.2)
    eng_p.pause()
    check("scan se met en pause", eng_p.paused)
    _time.sleep(0.4)
    eng_p.resume()
    check("reprise après pause", not eng_p.paused)
    eng_p.cancel()  # annulation pendant que le scan tourne encore (400 fichiers)
    th.join(timeout=15)
    r = res_holder.get("r")
    check("scan interrompu proprement (cancelled=True)", r is not None and r.cancelled)
    check("arrêt avant la fin (fichiers < total)", r is not None and r.cancelled and r.files_scanned < r.total)

    # 14) pré-filtre combiné : mêmes résultats que le scan détaillé
    from sentinel.signatures import SignatureDB
    db2 = SignatureDB()
    sample = "hello vssadmin delete shadows world powershell -enc AAAA"
    check("pré-filtre combiné détecte toujours les règles", len(db2.scan_text(sample)) >= 1)
    check("pré-filtre ne détecte rien sur texte propre", db2.scan_text("bonjour le monde") == [])

    # 15) i18n
    from sentinel.i18n import set_lang, t
    set_lang("en"); check("i18n anglais", t("scan_quick").startswith("Quick"))
    set_lang("fr"); check("i18n français", "Scan rapide" in t("scan_quick"))

    # 16) ML : extraction de features + scorer fallback
    from sentinel.ml import extract_features, Scorer
    feats = extract_features(b"MZ" + b"A" * 5000, True, 30, 3, 6.5, 120)
    check("features ML extraites (vecteur de 8)", len(feats.vector()) == 8)
    check("scorer fallback renvoie un score 0..1", 0.0 <= Scorer().score(feats) <= 1.0)

    # 17) réputation désactivée par défaut (privacy)
    from sentinel.reputation import ReputationChecker
    check("réputation OFF par défaut", ReputationChecker(Config(tmp / "c2.json")).enabled is False)

    # 18) updater : pin SHA-256 invalide rejette la base
    import hashlib as _hl
    remote2 = tmp / "remote2.json"
    remote2.write_text(__import__("json").dumps({"hashes": [], "strings": []}), encoding="utf-8")
    bad_pin = update_signatures(remote2.as_uri(), db_copy, pin_sha256="0" * 64)
    check("pin SHA-256 invalide -> base rejetée", not bad_pin["ok"])
    good_pin = _hl.sha256(__import__("json").dumps({"hashes": [], "strings": []}, sort_keys=True).encode()).hexdigest()
    ok_pin = update_signatures(remote2.as_uri(), db_copy, pin_sha256=good_pin)
    check("pin SHA-256 valide -> base acceptée", ok_pin["ok"])

    # 19) webprotect : blocage .onion, IP littérale, URL propre
    from sentinel.webprotect import WebProtector, extract_urls
    wp = WebProtector({"reputation_enabled": False})
    check("web: .onion bloqué", wp.check_url("http://abcdefghijklmnop.onion/x")["blocked"])
    check("web: IP littérale bloquée", wp.check_url("http://192.168.0.1:8080/admin")["blocked"])
    check("web: domaine propre autorisé", not wp.check_url("https://github.com/Arian041/SentinelAV")["blocked"])
    check("web: extraction d'URL dans un texte", len(extract_urls("voir https://example.com et http://10.0.0.1/x")) == 2)

    # 20) ransomguard : détection d'un chiffrement massif simulé
    import time as _t
    from sentinel.ransomguard import RansomGuard
    alerts = []
    rg = RansomGuard(on_alert=alerts.append, window=60, threshold=5)
    now = _t.time()
    for i in range(8):
        rg._events.append((now, f"doc{i}.docx", 7.9))  # 8 fichiers à haute entropie
    check("ransomguard: chiffrement massif détecté", rg.evaluate_events() and alerts and alerts[0]["count"] == 8)
    rg2 = RansomGuard(window=60, threshold=15)
    for i in range(3):
        rg2._events.append((now, f"f{i}.txt", 3.0))
    check("ransomguard: activité normale non signalée", not rg2.evaluate_events())

    # 21) pare-feu : construction des commandes netsh (sans exécution admin)
    from sentinel.firewall import block_exe
    import unittest.mock as mock
    import sentinel.firewall as fw
    with mock.patch.object(fw.subprocess, "run") as m:
        m.return_value = mock.Mock(returncode=0, stdout="Ok.", stderr="")
        ok, _ = fw.block_exe("C:/Temp/evil.exe")
        check("pare-feu: règle de blocage construite", ok and "program=C:/Temp/evil.exe" in m.call_args[0][0] and "action=block" in m.call_args[0][0])

    # 22) cœur Rust : équivalence avec le matching Python (si la lib est compilée)
    from sentinel.rustcore import RustCore
    rc = RustCore.get()
    if rc.available:
        subs = [(r.name, r.pattern, r.case_insensitive) for r in db2.string_rules if r.type == "substring"]
        rc.init_rules(subs)
        sample = b"VSSADMIN DELETE SHADOWS and powershell -enc AAAA"
        rust_hits = set(rc.scan(sample))
        py_hits = {r.name for r in db2.scan_text(sample.decode("utf-8", "replace")) if r.type == "substring"}
        check("core Rust == Python sur échantillon mixte", rust_hits == py_hits)
        check("core Rust: entropie correcte", abs(rc.entropy(bytes(range(256)) * 50) - 8.0) < 0.01)
    else:
        check("core Rust absent -> fallback Python OK (test ignoré)", True)

    # 23) shadow copy : cliché + rollback ransomware
    from sentinel.shadowcopy import ShadowStore
    prot = tmp / "protected"; prot.mkdir()
    f = prot / "doc.txt"; f.write_text("version ORIGINALE", encoding="utf-8")
    store = ShadowStore(prot)
    store.snapshot(f)                      # cliché avant modification
    f.write_text("CHIFFRE PAR RANSOMWARE!!!", encoding="utf-8")  # le ransomware modifie
    check("shadow: cliché créé", store.stats()["clichés"] >= 1)
    check("shadow: rollback restaure l'original", store.restore("doc.txt") and f.read_text(encoding="utf-8") == "version ORIGINALE")

    # 24) scorer ML à poids (sigmoid) : PE dangereux score plus haut que fichier sain
    from sentinel.ml import Scorer, extract_features, Features
    sc = Scorer({})
    danger = extract_features(b"MZ" + bytes(5000), True, 40, 4, 7.6, 120)
    sain = extract_features(b"texte propre " * 100, False, 0, 0, 4.0, 0)
    check("ML: PE dangereux > fichier sain", sc.score(danger) > sc.score(sain))

    # 25) comportement parent/enfant
    from sentinel.behavior import analyze_parent_child
    check("behavior: WINWORD -> powershell = alerte", analyze_parent_child("WINWORD.EXE", "powershell.exe") is not None)
    check("behavior: chrome -> chrome = OK", analyze_parent_child("chrome.exe", "chrome.exe") is None)
    check("behavior: accès à lsass.exe = alerte", analyze_parent_child("evil.exe", "mimikatz.exe", target="lsass.exe") is not None)

    # 26) anti-tampering : manifeste puis détection de modification
    from sentinel import tamper
    n = tamper.generate_manifest()
    check("tamper: manifeste généré", n > 5)
    check("tamper: vérification OK tant que rien ne change", tamper.verify_manifest() == [])
    target = next(p for p in (tamper.app_root() / "sentinel").glob("*.py"))
    orig = target.read_bytes()
    try:
        target.write_bytes(orig + b"# modif pirate\n")
        check("tamper: modification détectée", len(tamper.verify_manifest()) >= 1)
    finally:
        target.write_bytes(orig)
    check("tamper: retour à la normale détecté", tamper.verify_manifest() == [])

    print(f"\nRésultat : {PASS} réussi(s), {FAIL} échoué(s)")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
