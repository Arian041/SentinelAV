"""Moteur de scan multi-couches de SentinelAV (optimisé : lecture unique, cache, parallèle)."""
from __future__ import annotations

import hashlib
import os
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

import json

from .authenticode import get_signer, is_signed
from .config import Config
from .heuristics import analyze_content
from .logger import get_logger
from .ml import Scorer, extract_features
from .reputation import ReputationChecker
from .rustcore import RustCore
from .signatures import SignatureDB, MAX_STRING_SCAN_SIZE
from .yara_loader import YaraEngine

log = get_logger()
from .paths import app_root
CACHE_FILE = app_root() / "logs" / "scan_cache.json"

SKIP_DIRS = {"$recycle.bin", "system volume information", "quarantine", "__pycache__", "node_modules", ".git"}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CACHE_MAX = 100_000
# une règle de chaîne de poids < 20 est un signal faible (ex. long blob base64 dans
# n'importe quel PDF) : on ne la remonte pas comme alerte individuelle
MIN_RULE_WEIGHT = 20
# l'heuristique n'est remontée qu'à partir du verdict "suspect"
MIN_HEURISTIC_SCORE = 35


@dataclass
class Threat:
    path: str
    name: str
    category: str
    severity: str
    layer: str          # signature-hash | signature-string | heuristic | filename
    score: int = 0
    details: str = ""

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


@dataclass
class ScanResult:
    threats: list[Threat] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    duration: float = 0.0
    paths: list[str] = field(default_factory=list)
    cancelled: bool = False
    total: int = 0

    @property
    def clean(self) -> bool:
        return not self.threats

    def summary(self) -> str:
        return (f"{self.files_scanned} fichiers analysés en {self.duration:.1f}s — "
                f"{len(self.threats)} menace(s) détectée(s)")

    def severity_counts(self) -> dict[str, int]:
        from collections import Counter
        return dict(Counter(t.severity for t in self.threats))

    def top_rules(self, n: int = 5) -> list[tuple[str, int]]:
        from collections import Counter
        return Counter(t.name for t in self.threats).most_common(n)

    def distinct_files(self) -> int:
        return len({t.path for t in self.threats})


ProgressCallback = Callable[[int, int, str], None]  # (faits, total, fichier_courant)


class ScanEngine:
    def __init__(self, db: SignatureDB | None = None, config: Config | None = None):
        self.db = db or SignatureDB()
        self.config = config or Config()
        self._cache: dict[tuple, list[Threat]] = {}
        self._cache_lock = threading.Lock()
        self.max_file_size = int(self.config.get("max_file_size_mb", 512)) * 1024 * 1024
        self.workers = int(self.config.get("scan_workers", 8))
        self.exclusions: list[str] = [str(e).lower() for e in self.config.get("exclusions", [])]
        # couches optionnelles (P1/P2)
        self.yara = YaraEngine()
        self.reputation = ReputationChecker(self.config)
        self.scorer = Scorer(self.config)
        # cœur natif Rust (matching multi-motifs Aho-Corasick) avec fallback Python
        self.rust = RustCore.get()
        self._rust_ready = False
        self.cache_file = Path(self.config.get("cache_file") or CACHE_FILE)
        self.load_cache()
        # contrôle du scan en cours (pause / arrêt), thread-safe
        self._cancel = threading.Event()
        self._pause = threading.Event()

    def cancel(self) -> None:
        """Demande l'arrêt du scan en cours (le fichier courant termine, puis on s'arrête)."""
        self._cancel.set()

    def pause(self) -> None:
        self._pause.set()

    def resume(self) -> None:
        self._pause.clear()

    @property
    def paused(self) -> bool:
        return self._pause.is_set() and not self._cancel.is_set()

    def _wait_if_paused(self) -> bool:
        """Bloque tant que le scan est en pause. Retourne False si l'arrêt est demandé."""
        while self._pause.is_set() and not self._cancel.is_set():
            time.sleep(0.1)
        return not self._cancel.is_set()

    # ------------------------------------------------------------ interne
    def _excluded(self, path: Path) -> bool:
        p = str(path).lower()
        return any(e in p for e in self.exclusions)

    def _cache_key(self, path: Path, st) -> tuple:
        return (str(path), st.st_size, st.st_mtime)

    def scan_file(self, path: Path) -> list[Threat]:
        """Analyse un seul fichier (lecture unique, cache LRU). Retourne les menaces."""
        try:
            st = path.stat()
        except OSError:
            return []
        if st.st_size == 0 or self._excluded(path):
            return []

        key = self._cache_key(path, st)
        with self._cache_lock:
            cached = self._cache.get(key)
        if cached is not None:
            return cached

        threats = self._analyze(path, st.st_size)
        with self._cache_lock:
            if len(self._cache) >= CACHE_MAX:
                self._cache.clear()
            self._cache[key] = threats
        return threats

    def _analyze(self, path: Path, size: int) -> list[Threat]:
        """Lecture unique du fichier : hash + chaînes + heuristiques sur le même buffer."""
        threats: list[Threat] = []
        try:
            if size <= min(self.max_file_size, MAX_STRING_SCAN_SIZE):
                # un seul read : hash + contenu
                with open(path, "rb") as f:
                    data = f.read()
                sha = hashlib.sha256(data).hexdigest()
                md5 = hashlib.md5(data).hexdigest()
            else:
                # gros fichier : hash en streaming, tête seule pour les chaînes
                h_sha, h_md5 = hashlib.sha256(), hashlib.md5()
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        h_sha.update(chunk)
                        h_md5.update(chunk)
                        if f.tell() >= MAX_STRING_SCAN_SIZE:
                            break
                sha, md5 = h_sha.hexdigest(), h_md5.hexdigest()
                with open(path, "rb") as f:
                    data = f.read(MAX_STRING_SCAN_SIZE)
        except OSError:
            return threats

        # 1) couche hash
        rule = self.db.check_hash(sha, md5)
        if rule:
            threats.append(Threat(
                path=str(path), name=rule.name, category=rule.category,
                severity=rule.severity, layer="signature-hash", score=100,
                details=rule.description or f"Hash correspondant à {rule.name}"))

        # 2) couches chaînes + heuristiques (texte décodé une seule fois)
        if data:
            text = data.decode("utf-8", errors="ignore")
            heur = analyze_content(path, data, size=size)
            if heur.trusted:
                # outil reconnu (ex. unins000.exe Inno Setup) : on ne remonte que les
                # vraies correspondances de hash (malware connu), pas le bruit heuristique
                if rule:
                    threats.append(Threat(
                        path=str(path), name=rule.name, category=rule.category,
                        severity=rule.severity, layer="signature-hash", score=100,
                        details=rule.description or f"Hash correspondant à {rule.name}"))
                return threats
            # matching des règles de chaînes : cœur Rust si dispo, sinon Python
            if self.rust.available:
                if not self._rust_ready:
                    subs = [(r.name, r.pattern, r.case_insensitive)
                            for r in self.db.string_rules if r.type == "substring"]
                    self.rust.init_rules(subs)
                    self._rust_ready = True
                matched = set(self.rust.scan(data))
                for srule in self.db.string_rules:
                    if srule.type == "regex":
                        hit = srule.find_text(text)
                    else:
                        hit = srule.name in matched
                    if not hit or srule.weight < MIN_RULE_WEIGHT:
                        continue
                    threats.append(Threat(
                        path=str(path), name=srule.name, category=srule.category,
                        severity=srule.severity, layer="signature-string",
                        score=srule.weight, details=f"règle « {srule.name} » (poids {srule.weight})"))
            else:
                for srule in self.db.scan_text(text):
                    if srule.weight < MIN_RULE_WEIGHT:
                        continue  # signal trop faible pour être une alerte à lui seul
                    threats.append(Threat(
                        path=str(path), name=srule.name, category=srule.category,
                        severity=srule.severity, layer="signature-string",
                        score=srule.weight, details=f"règle « {srule.name} » (poids {srule.weight})"))
            # décote Authenticode : un PE signé par un éditeur valide n'est quasiment
            # jamais un malware -> on rétrograde "malware" à "suspect"
            signature_note = ""
            if (heur.verdict == "malware" and data[:2] == b"MZ"
                    and path.suffix.lower() in {".exe", ".dll", ".scr", ".sys", ".cpl"}
                    and size <= 300 * 1024 * 1024):
                signed = is_signed(path)
                if signed:
                    signer = get_signer(path)
                    heur.score = min(heur.score, 50)
                    signature_note = f" | SIGNÉ (Authenticode valide" + (f" par {signer}" if signer else "") + ")"
                    log.info(f"décote Authenticode appliquée à {path}" + (f" (éditeur: {signer})" if signer else ""))
            if heur.score >= MIN_HEURISTIC_SCORE:
                sev = "high" if heur.verdict == "malware" else ("medium" if heur.verdict == "suspect" else "low")
                top = "; ".join(str(h) for h in sorted(heur.hits, key=lambda h: -h.weight)[:5])
                threats.append(Threat(
                    path=str(path), name=f"Heuristique ({heur.verdict})",
                    category="heuristic", severity=sev, layer="heuristic",
                    score=heur.score, details=top + signature_note))

            # couche YARA (si yara-python + règles .yar présents)
            yara_hits = self.yara.scan_bytes(data)
            for rule_name in yara_hits:
                threats.append(Threat(path=str(path), name=f"YARA:{rule_name}", category="yara",
                                     severity="high", layer="yara", score=80,
                                     details=f"règle YARA « {rule_name} » déclenchée"))

            # couche réputation (hash uniquement, opt-in) + couche ML (score local)
            rep = self.reputation.check_sha256(sha) if self.reputation.enabled else None
            if rep and self.reputation.is_malicious(rep):
                threats.append(Threat(path=str(path), name="Réputation: malveillant (VirusTotal)",
                                     category="reputation", severity="critical", layer="reputation",
                                     score=95,
                                     details=f"{rep['malicious']} moteurs VT signalent ce hash"))
            if data[:2] == b"MZ" or path.suffix.lower() in {".exe", ".dll", ".scr"}:
                feats = extract_features(data, heur.is_pe, len(heur.imports), len(heur.sections),
                                         heur.max_entropy, heur.score)
                ml_score = self.scorer.score(feats)
                if ml_score >= 0.85 and heur.score >= MIN_HEURISTIC_SCORE:
                    threats.append(Threat(path=str(path), name=f"Score ML élevé ({ml_score:.2f})",
                                         category="ml", severity="high", layer="ml",
                                         score=int(ml_score * 100),
                                         details="features PE (entropie, sections, imports) proches des malwares connus"))

        # 3) archives ZIP (membres scannés sur le même principe)
        if path.suffix.lower() in {".zip", ".jar"}:
            threats.extend(self._scan_zip(path))
        return threats

    # ------------------------------------------- persistance du cache (reprise de scan)
    def load_cache(self) -> None:
        """Recharge le cache disque : un scan interrompu reprend sans re-analyser les fichiers déjà vus."""
        try:
            if self.cache_file.exists():
                entries = json.loads(self.cache_file.read_text(encoding="utf-8"))
                with self._cache_lock:
                    for key, tdicts in entries:
                        self._cache[tuple(key)] = [Threat(**td) for td in tdicts]
                log.info(f"cache rechargé : {len(self._cache)} fichiers déjà analysés repris")
        except Exception as e:
            log.warning(f"cache illisible, ignoré: {e}")

    def save_cache(self) -> None:
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            with self._cache_lock:
                entries = [[list(k), [t.__dict__ for t in v]] for k, v in self._cache.items()]
            tmp = self.cache_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(entries), encoding="utf-8")
            tmp.replace(self.cache_file)
        except Exception as e:
            log.warning(f"cache non sauvegardé: {e}")

    # ------------------------------------------------------------ public
    def iter_files(self, roots: Iterable[str | Path]) -> Iterable[Path]:
        for root in roots:
            root_path = Path(root)
            if root_path.is_file():
                yield root_path
                continue
            if not root_path.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root_path):
                dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
                for fn in filenames:
                    yield Path(dirpath) / fn

    def count_files(self, paths: Iterable[str | Path]) -> int:
        n = 0
        for _ in self.iter_files(paths):
            n += 1
        return n

    def collect_dirs(self, paths: Iterable[str | Path], cap: int = 1000) -> list[str]:
        dirs: list[str] = []
        for root in paths:
            root_path = Path(root)
            if root_path.is_file():
                dirs.append(str(root_path.parent))
                continue
            if not root_path.is_dir():
                continue
            dirs.append(str(root_path))
            for dirpath, dirnames, _filenames in os.walk(root_path):
                dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
                for d in dirnames:
                    dirs.append(os.path.join(dirpath, d))
                    if len(dirs) >= cap:
                        return dirs
        return dirs

    def scan(self, paths: Iterable[str | Path],
             progress: ProgressCallback | None = None,
             include_archives: bool = True,
             workers: int | None = None) -> ScanResult:
        start = time.perf_counter()
        self._cancel.clear()
        self._pause.clear()
        targets = list(paths)
        result = ScanResult(paths=[str(p) for p in targets])
        files = list(self.iter_files(targets))
        total = len(files)
        result.total = total
        done = 0
        lock = threading.Lock()

        def handle(p: Path):
            """Retourne les menaces du fichier, ou None si le scan a été annulé/ignoré."""
            nonlocal done
            if not self._wait_if_paused():
                return None
            threats = self.scan_file(p)
            with lock:
                done += 1
                if progress and (done % 10 == 0 or done == total or self._cancel.is_set()):
                    progress(done, total, str(p))
            return threats

        n_workers = workers or self.workers
        if n_workers <= 1 or total < 32:
            for p in files:
                out = handle(p)
                if out is None:
                    continue
                result.threats.extend(out)
                result.files_scanned += 1
        else:
            # scan parallèle : le hash SHA-256 libère le GIL sur les gros buffers
            log.info(f"scan parallèle de {total} fichiers avec {n_workers} threads")
            with ThreadPoolExecutor(max_workers=n_workers) as ex:
                for out in ex.map(handle, files, chunksize=8):
                    if out is None:
                        continue
                    result.threats.extend(out)
                    result.files_scanned += 1

        result.cancelled = self._cancel.is_set()
        result.threats.sort(key=lambda t: (-t.severity_rank, -t.score))
        result.duration = time.perf_counter() - start
        log.info(f"scan terminé : {result.summary()}" + (" [INTERROMPU]" if result.cancelled else ""))
        self.save_cache()  # pour reprendre un scan interrompu sans rien refaire
        return result

    def _scan_zip(self, zpath: Path) -> list[Threat]:
        threats: list[Threat] = []
        try:
            with zipfile.ZipFile(zpath) as zf:
                for info in zf.infolist():
                    if info.is_dir() or info.file_size > MAX_STRING_SCAN_SIZE:
                        continue
                    try:
                        data = zf.read(info)
                    except Exception:
                        continue
                    sha = hashlib.sha256(data).hexdigest()
                    md5 = hashlib.md5(data).hexdigest()
                    rule = self.db.check_hash(sha, md5)
                    if rule:
                        threats.append(Threat(
                            path=f"{zpath}::{info.filename}", name=rule.name,
                            category=rule.category, severity=rule.severity,
                            layer="signature-hash", score=100,
                            details="menace à l'intérieur d'une archive ZIP"))
                        continue
                    text = data.decode("utf-8", errors="ignore")
                    for srule in self.db.scan_text(text):
                        threats.append(Threat(
                            path=f"{zpath}::{info.filename}", name=srule.name,
                            category=srule.category, severity=srule.severity,
                            layer="signature-string", score=srule.weight,
                            details="règle de chaîne dans une archive ZIP"))
                    heur = analyze_content(Path(info.filename), data)
                    if heur.score >= 35:
                        sev = "high" if heur.verdict == "malware" else "medium"
                        threats.append(Threat(
                            path=f"{zpath}::{info.filename}",
                            name=f"Heuristique ({heur.verdict})", category="heuristic",
                            severity=sev, layer="heuristic", score=heur.score,
                            details="; ".join(str(h) for h in sorted(heur.hits, key=lambda h: -h.weight)[:4])))
        except (zipfile.BadZipFile, OSError):
            pass
        return threats

    def quick_targets(self) -> list[str]:
        home = Path.home()
        candidates = [
            home / "Downloads", home / "Desktop", home / "Documents",
            home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            home / "AppData" / "Local" / "Temp",
            Path(os.environ.get("TEMP", "")) if os.environ.get("TEMP") else None,
            Path("C:/ProgramData"),
        ]
        return [str(p) for p in candidates if p and p.exists()]
