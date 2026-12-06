# 🛡 SentinelAV

Antivirus open-source en **Python pur (aucune dépendance externe)** avec détection
multi-couches et interface graphique native.

## 📥 Installation (release v1.0)

**Windows — exécutable tout-en-un** (aucune installation de Python requise) :
1. Téléchargez `releases/SentinelAV-v1.0.0-windows.exe` (ou la release GitHub)
2. Double-cliquez → l'interface se lance. Optionnel : `installer\install.ps1` (admin)
   pour installer dans `Program Files` + raccourcis Bureau/Menu Démarrer

**Depuis les sources** (Windows/Linux/macOS, Python 3.10+) :
```bash
git clone https://github.com/Arian041/SentinelAV.git
cd SentinelAV
python sentinelav.py                 # interface graphique (tkinter)
```
Sur Windows sans console : `SentinelAV.bat` (pythonw) ou `pythonw sentinelav.pyw`.

## Lancer

```bash
python sentinelav.py                 # interface graphique (tkinter)
python sentinelav.py --quick         # scan rapide des dossiers sensibles (CLI)
python sentinelav.py --full          # scan de tous les lecteurs (CLI)
python sentinelav.py <dossier>       # scan d'un chemin précis (CLI)
python sentinelav.py <dossier> --quarantine   # scanne + isole les menaces
python sentinelav.py --list-quarantine        # voir la quarantaine
python tests/test_detection.py       # suite de tests (41 vérifications)
```

## Architecture

```
sentinelav.py            point d'entrée
sentinel/
  config.py            configuration persistante (config.json)
  logger.py            journalisation (logs/sentinel.log)
  signatures.py        base de signatures (hash SHA-256/MD5 + règles de chaînes pondérées)
  heuristics.py        analyse heuristique : parser PE maison (imports, sections,
                       entropie de Shannon), chaînes embarquées, pièges de nommage
  scanner.py           moteur optimisé : lecture unique, cache LRU, scan parallèle (threads)
  quarantine.py        isolement sécurisé + restauration + suppression définitive
  monitor.py           surveillance temps réel d'un dossier (polling)
  gui.py               interface graphique tkinter (thème sombre)
  cli.py               interface ligne de commande
signatures/signatures.json   base de règles (extensible à volonté)
tests/test_detection.py     tests incl. EICAR + faux PE malveillant fabriqué à la main
```

## Couches de détection

| Couche | Ce que ça attrape |
|---|---|
| **Hash** (SHA-256/MD5) | malwares connus, correspondance exacte |
| **Chaînes pondérées** | `powershell -enc`, Mimikatz, `vssadmin delete shadows`, C2, Base64 caché… |
| **Heuristique PE** | imports d'injection (`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`), sections UPX, entropie > 7.2 (packé), APIs de keylogging, persistance registre |
| **Nom de fichier** | double extension (`facture.pdf.exe`), caractère RTL, espaces finales |
| **Macros Office** | `_VBA_PROJECT`, `AutoOpen`, `Document_Open`, `Workbook_Open` |
| **C2 / ransomware** | adresses `.onion`, notes de rançon, désactivation de Defender |
| **Authenticode** | signature numérique Windows : un PE signé par un éditeur valide est rétrogradé « malware » → « suspect » (élimine les faux positifs anti-cheat/overlays/pilotes) |

Un score heuristique ≥ 60 classe le fichier comme **malware**, ≥ 35 comme **suspect**.

## 💡 Recommandations de fin de scan

Chaque fichier signalé reçoit **une action en langage clair** : 🗃 ISOLER (quarantaine),
👀 À VÉRIFIER, ou ✔ GARDER (faux positif probable) — avec explication et bouton
« Appliquer les isolements recommandés » d'un clic (GUI + CLI).

## Interface graphique

- **Barre de progression déterministe** avec pourcentage, vitesse (fichiers/s) et ETA
- **Arborescence du scan** : le dossier en cours d'analyse est surligné en direct
- **Toasts non modaux** pour les alertes temps réel (l'UI ne bloque jamais)
- **Panneau de détails** au clic sur une alerte + quarantaine fichier par fichier
- **Historique des scans** persisté (`logs/history.json`), **paramètres** (intervalle
  du moniteur, threads de scan, exclusions), raccourcis **F5** (scan rapide) et **Ctrl+Q**

## 🚀 Fonctions avancées

- **Reprise de scan interrompu** — le cache d'analyse est persisté dans `logs/scan_cache.json`
  (clé = chemin + taille + mtime) : un scan relancé ne ré-analyse aucun fichier déjà vu
  (rescan du dossier `demo/` : 1,3 s → 0,003 s)
- **Scan planifié** — scan rapide automatique quotidien à l'heure choisie
  (Paramètres → « Scan automatique quotidien », ou `config.json` : `schedule_enabled/hour/minute`)
- **Mise à jour auto des signatures** — fusion avec une base distante (schéma identique,
  backup `.bak`, base locale jamais cassée si le téléchargement échoue) :
  `python sentinelav.py --update-signatures`, ou bouton 🔄 dans Paramètres ;
  auto-vérification une fois par jour au lancement
- **Suggestion d'exclusion automatique** — si ≥ 80 % des alertes d'un scan viennent d'un
  dossier de jeux/système (`D:\Games`, `Program Files`…), une bannière propose de l'exclure
  des prochains scans (1 clic)
- **Vérification Authenticode** — les PE signés par un éditeur valide sont rétrogradés
  « malware » → « suspect »

## Optimisations du moteur

- Lecture **unique** de chaque fichier (hash + chaînes sur le même buffer)
- Texte **décodé une seule fois** pour les 47 règles de chaînes
- **Cache LRU** (chemin + taille + mtime) : rescanner un disque ne rehash rien
- **Scan parallèle** par pool de threads (configurable, 8 par défaut)

## ✨ Fonctions récentes (v1.0)

- **Pause / arrêt** des scans sans fermer l'app (boutons ⏸ ⏹, statut « interrompu »)
- **Pré-filtre regex combiné** (un seul passage C pour toutes les règles littérales)
- **YARA** (si `yara-python` installé + règles dans `signatures/yara/`), **ML** (features type EMBER + scorer ONNX optionnel), **réputation VirusTotal** (opt-in, hash seul)
- **Mises à jour de signatures vérifiées** par empreinte SHA-256 épinglée (`signature_update_pin_sha256`)
- **Moniteur natif inotify** sous Linux (polling ailleurs)
- **i18n FR/EN**, **thèmes** sombre / clair / haut contraste, **taille de police réglable**
- **Recommandations actionnables** en fin de scan + bouton « appliquer les isolements »

## 🛡 Protection avancée (roadmap n°1–3)

- **🌐 Anti-phishing web** : `python sentinelav.py --check-url <url>` (blocklist domaines + réputation VirusTotal opt-in), serveur local `--serve-webprotect` (port 8765) + **extension Chrome** dans `extensions/chrome/`, et blocage DNS via `installer` hosts (script admin généré par `webprotect.install_hosts_blocklist_script()`)
- **🚨 RansomGuard** : surveille un dossier, détecte un chiffrement massif (N fichiers à haute entropie en quelques secondes) → alerte + journal ; CLI `--ransomguard <dossier>`, toggle dans la GUI
- **🔎 Moniteur de processus** : alerte sur tout exécutable **non signé** lancé depuis Temp/Downloads/AppData ; CLI `--process-monitor`, toggle GUI
- **🔥 Pare-feu applicatif léger** : bloque les connexions sortantes des exécutables signalés via `netsh` ; CLI `--firewall-block/--firewall-unblock <exe>` (admin)

## ⚙️ Cœur natif Rust (`core/`)

Matching multi-motifs **Aho-Corasick** + entropie en Rust (zéro dépendance), chargé via
ctypes : **~26× plus rapide** que le matching Python, résultats identiques (testés).
Build : `cd core && cargo build --release`. Sans la lib compilée, fallback Python automatique.

## 🏷️ Releases

- **v1.0.2** — release GitHub (assets exe + zip) : cœur natif **Rust embarqué** dans l'exe (Aho-Corasick, ~26× plus rapide) ; `releases/SentinelAV-v1.0.2-windows.exe`
- **v1.0.1** — release GitHub : protection web/anti-phishing (URL + extension Chrome), RansomGuard, moniteur de processus, pare-feu applicatif ; binaire `releases/SentinelAV-v1.0.1-windows.exe`, source `releases/SentinelAV-v1.0.1.zip`
- **v1.0.0** — tag `v1.0.0` sur `main` ; binaire Windows dans `releases/SentinelAV-v1.0.0-windows.exe`, archive source `releases/SentinelAV-v1.0.0.zip`, installeur `installer/install.ps1`.

## Limites (honnêteté) — aucun antivirus ne détecte 100 % des malwares

- La détection repose sur une base de signatures : un malware **zero-day** inconnu
  n'est repéré que par les heuristiques (comportement), jamais à coup sûr.
- Pour aller plus loin : brancher une vraie base de signatures (ex. hash DB de
  VirusTotal/MISP), du YARA, et de la sandboxing.

## Étendre la base de signatures

Édite `signatures/signatures.json` : ajoute un objet dans `hashes` (sha256/md5 d'un
échantillon connu) ou dans `strings` (pattern `substring` ou `regex`, avec un `weight`).
