"""Analyse heuristique des fichiers exécutables (PE Windows) en pur stdlib.

Détecte sans aucune signature connue :
  - les exécutables packés (entropie élevée, sections UPX)
  - les imports typiques des malwares (injection, téléchargement, keylogging...)
  - les chaînes embarquées dangereuses (PowerShell encodé, ransomware, C2...)
  - les pièges de nommage (double extension, caractère RTL, etc.)
"""
from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------- constantes
SUSPICIOUS_IMPORTS: dict[str, tuple[int, str]] = {
    "VirtualAllocEx": (25, "allocation mémoire dans un processus distant"),
    "WriteProcessMemory": (25, "écriture mémoire dans un processus distant (injection)"),
    "CreateRemoteThread": (25, "création de thread distant (injection de code)"),
    "SetWindowsHookExA": (20, "hook clavier/souris (keylogger)"),
    "SetWindowsHookExW": (20, "hook clavier/souris (keylogger)"),
    "GetAsyncKeyState": (18, "lecture de l'état du clavier (keylogger)"),
    "GetKeyState": (12, "lecture de l'état du clavier"),
    "URLDownloadToFileA": (22, "téléchargement de fichier distant"),
    "URLDownloadToFileW": (22, "téléchargement de fichier distant"),
    "WinExec": (18, "exécution de commande externe"),
    "ShellExecuteA": (12, "exécution de fichier externe"),
    "ShellExecuteW": (12, "exécution de fichier externe"),
    "LoadLibraryA": (8, "chargement dynamique de DLL"),
    "LoadLibraryW": (8, "chargement dynamique de DLL"),
    "GetProcAddress": (8, "résolution dynamique d'API (évasion)"),
    "CryptEncrypt": (10, "chiffrement de données (ransomware)"),
    "CryptDecrypt": (8, "déchiffrement de données"),
    "InternetOpenA": (10, "accès réseau direct"),
    "InternetOpenW": (10, "accès réseau direct"),
    "socket": (6, "socket réseau brut"),
    "connect": (6, "connexion réseau (C2)"),
    "WSAStartup": (5, "démarrage pile réseau"),
    "AdjustTokenPrivileges": (15, "élévation de privilèges"),
    "OpenProcessToken": (12, "ouverture de token de processus"),
    "RegSetValueExA": (12, "modification du registre (persistance)"),
    "RegSetValueExW": (12, "modification du registre (persistance)"),
    "CreateServiceA": (18, "création de service (persistance)"),
    "CreateServiceW": (18, "création de service (persistance)"),
    "StartServiceA": (12, "démarrage de service"),
    "StartServiceW": (12, "démarrage de service"),
}

PACKER_SECTION_NAMES = {b"UPX0", b"UPX1", b"UPX2", b".packed", b"PETS", b"nsp0", b"nsp1", b"nsp2", b".enigma1", b".enigma2", b"MPRESS1", b"MPRESS2", b".themida", b".vmp0", b".vmp1"}

# (kind, motif, poids, raison) — kind "sub" = recherche rapide `in` (niveau C),
# kind "regex" = vraie expression régulière (plus lente, réservée aux motifs complexes)
SUSPICIOUS_STRINGS: list[tuple[str, str, int, str]] = [
    ("regex", r"powershell[^\n]{0,40}(-enc|-e |encodedcommand)", 35, "commande PowerShell encodée"),
    ("regex", r"cmd\.exe\s*/c", 15, "invite de commandes en ligne"),
    ("regex", r"vssadmin\s+delete\s+shadows", 40, "suppression des snapshots (ransomware)"),
    ("regex", r"wbadmin\s+delete", 35, "suppression des sauvegardes"),
    ("regex", r"bcdedit[^\n]{0,60}recoveryenabled\s+no", 30, "désactivation de la récupération"),
    ("regex", r"cipher\s+/w", 25, "effacement sécurisé de disque"),
    ("sub", "mimikatz", 45, "outil de vol d'identifiants Mimikatz"),
    ("sub", "sekurlsa::", 45, "extraction de mots de passe en mémoire"),
    ("sub", "kerberos::", 30, "attaque Kerberos"),
    ("regex", r"certutil[^\n]{0,40}-urlcache", 30, "téléchargement via certutil"),
    ("regex", r"mshta\s+https?://", 35, "exécution distante via mshta"),
    ("regex", r"regsvr32[^\n]{0,60}/i:", 30, "exécution distante via regsvr32"),
    ("regex", r"rundll32[^\n]{0,60}javascript:", 35, "exécution JS via rundll32"),
    ("sub", "wscript.shell", 15, "moteur de script Windows"),
    ("sub", "eval(", 10, "évaluation dynamique de code"),
    ("sub", "FromBase64String", 20, "décodage Base64 (payload)"),
    ("sub", "DownloadFile(", 15, "téléchargement de fichier"),
    ("sub", "DownloadString(", 15, "téléchargement de script"),
    ("regex", r"http://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", 15, "communication avec une IP brute (C2)"),
    ("sub", "/c whoami", 10, "reconnaissance système"),
    ("regex", r"taskkill\s+/f\s+/im", 15, "arrêt forcé de processus (anti-antivirus)"),
    ("regex", r"net\s+stop\s+", 15, "arrêt de services (anti-antivirus)"),
    ("regex", r"sc\s+delete\s+", 15, "suppression de services (anti-antivirus)"),
    ("sub", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 15, "clé de persistance registre"),
    ("regex", r"schtasks\s+/create", 20, "création de tâche planifiée (persistance)"),
    ("regex", r"Add-MpPreference\s+-ExclusionPath", 35, "exclusion ajoutée à Windows Defender (évasion)"),
    ("regex", r"Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$true", 40, "désactivation de la protection temps réel (évasion)"),
    ("regex", r"(A[a-zA-Z0-9+/]{150,}={0,2})", 12, "long blob Base64 (payload caché)"),
]

# cache compilé : (kind, motif_littéral_ou_regex_compilée, poids, raison)
_SUSPICIOUS_COMPILED: list[tuple[str, "str | re.Pattern", int, str]] | None = None


def _compiled_suspicious() -> list[tuple[str, "str | re.Pattern", int, str]]:
    """Compile les regex une seule fois (lazy)."""
    global _SUSPICIOUS_COMPILED
    if _SUSPICIOUS_COMPILED is None:
        _SUSPICIOUS_COMPILED = [
            (kind, re.compile(pat, re.IGNORECASE) if kind == "regex" else pat, w, reason)
            for kind, pat, w, reason in SUSPICIOUS_STRINGS
        ]
    return _SUSPICIOUS_COMPILED

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".pif", ".com", ".cpl", ".ocx", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".msi", ".lnk", ".jar"}
SCRIPT_EXTENSIONS = {".ps1", ".vbs", ".js", ".jse", ".hta", ".bat", ".cmd", ".wsf"}

# Extensions qui ne doivent JAMAIS apparaître seules à la fin d'un nom "document"
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar", ".csv", ".odt"}


@dataclass
class HeuristicHit:
    weight: int
    reason: str
    layer: str = "heuristic"

    def __str__(self) -> str:
        return f"[{self.weight}] {self.reason}"


@dataclass
class HeuristicResult:
    is_pe: bool = False
    hits: list[HeuristicHit] = field(default_factory=list)
    score: int = 0
    imports: list[str] = field(default_factory=list)
    sections: list[str] = field(default_factory=list)
    max_entropy: float = 0.0
    trusted: bool = False   # éditeur/outil reconnu (ex. désinstalleur Inno Setup)

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "malware"
        if self.score >= 35:
            return "suspect"
        return "clean"


# ------------------------------------------------------------------ entropie
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


# --------------------------------------------------------------- parser PE
class PEInfo:
    """Parseur minimal de PE (PE32 et PE32+)."""

    def __init__(self, data: bytes):
        self.data = data
        self.ok = False
        self.sections: list[dict] = []
        self.imports: list[str] = []
        self.machine: int = 0
        self.timestamp: int = 0
        self._parse()

    def _u16(self, off: int) -> int:
        return struct.unpack_from("<H", self.data, off)[0]

    def _u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.data, off)[0]

    def _parse(self) -> None:
        d = self.data
        if len(d) < 0x40 or d[:2] != b"MZ":
            return
        e_lfanew = self._u32(0x3C)
        if e_lfanew + 24 > len(d) or d[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return
        coff = e_lfanew + 4
        self.machine = self._u16(coff)
        num_sections = self._u16(coff + 2)
        self.timestamp = self._u32(coff + 4)
        opt_size = self._u16(coff + 16)
        opt = coff + 20
        if opt + 2 > len(d):
            return
        magic = self._u16(opt)
        if magic == 0x10B:      # PE32
            dd_base = opt + 96
        elif magic == 0x20B:    # PE32+
            dd_base = opt + 112
        else:
            return
        # répertoires de données : import = index 1
        import_rva = import_size = 0
        if dd_base + 16 <= len(d):
            import_rva = self._u32(dd_base + 8)
            import_size = self._u32(dd_base + 12)
        # table des sections
        sec_table = opt + opt_size
        for i in range(min(num_sections, 96)):
            off = sec_table + i * 40
            if off + 40 > len(d):
                break
            name = d[off:off + 8].rstrip(b"\x00")
            vsize = self._u32(off + 8)
            vaddr = self._u32(off + 12)
            raw_size = self._u32(off + 16)
            raw_ptr = self._u32(off + 20)
            self.sections.append({
                "name": name, "vsize": vsize, "vaddr": vaddr,
                "raw_size": raw_size, "raw_ptr": raw_ptr,
            })
        self._parse_imports(import_rva, import_size)
        self.ok = True

    def _rva_to_offset(self, rva: int) -> int | None:
        for s in self.sections:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["raw_size"]):
                return s["raw_ptr"] + (rva - s["vaddr"])
        # header
        if rva < 0x1000:
            return rva
        return None

    def _cstr(self, off: int) -> str:
        end = self.data.find(b"\x00", off)
        if end == -1:
            end = min(off + 256, len(self.data))
        return self.data[off:end].decode("ascii", errors="replace")

    def _parse_imports(self, import_rva: int, import_size: int) -> None:
        if not import_rva:
            return
        table = self._rva_to_offset(import_rva)
        if table is None:
            return
        d = self.data
        for i in range(1024):
            off = table + i * 20
            if off + 20 > len(d):
                break
            name_rva = self._u32(off + 12)
            thunk_rva = self._u32(off) or self._u32(off + 16)
            if name_rva == 0 and thunk_rva == 0:
                break
            dll_off = self._rva_to_offset(name_rva)
            if dll_off is None:
                continue
            dll_name = self._cstr(dll_off)
            thunk = self._rva_to_offset(thunk_rva)
            if thunk is None:
                continue
            step = 8 if (self.machine == 0x8664) else 4
            for j in range(512):
                t_off = thunk + j * step
                if t_off + step > len(d):
                    break
                val = self._u64(t_off) if step == 8 else self._u32(t_off)
                if val == 0:
                    break
                if val & (1 << (step * 8 - 1)):  # import par ordinal
                    continue
                func_off = self._rva_to_offset(val & 0x7FFFFFFF)
                if func_off is None or func_off + 2 > len(d):
                    continue
                fname = self._cstr(func_off + 2)
                if fname:
                    self.imports.append(fname)

    def _u64(self, off: int) -> int:
        return struct.unpack_from("<Q", self.data, off)[0]


# ------------------------------------------------------------- heuristiques
def analyze_filename(path: Path) -> list[HeuristicHit]:
    hits: list[HeuristicHit] = []
    name = path.name
    lower = name.lower()
    stem_parts = lower.split(".")
    # double extension : un exécutable déguisé en document
    if len(stem_parts) >= 3:
        doc_ext = "." + stem_parts[-2]
        exec_ext = "." + stem_parts[-1]
        if doc_ext in DOCUMENT_EXTENSIONS and exec_ext in EXECUTABLE_EXTENSIONS:
            hits.append(HeuristicHit(60, f"double extension trompeuse ({doc_ext}{exec_ext})", "filename"))
    # caractère Right-to-Left Override (inversion d'affichage du nom)
    if "‮" in name or "antine" in name:
        hits.append(HeuristicHit(70, "caractère RTL caché dans le nom (usurpation d'extension)", "filename"))
    # espaces/points finaux qui masquent la vraie extension sous Windows
    if name != name.rstrip(" ."):
        hits.append(HeuristicHit(30, "espaces ou points finaux masquant l'extension réelle", "filename"))
    if lower.endswith(tuple(e for e in EXECUTABLE_EXTENSIONS)) and path.suffix.lower() not in EXECUTABLE_EXTENSIONS:
        hits.append(HeuristicHit(25, "extension exécutable incohérente", "filename"))
    return hits


def analyze_content(path: Path, data: bytes, size: int = 0) -> HeuristicResult:
    """Analyse heuristique complète d'un fichier."""
    result = HeuristicResult()
    result.hits.extend(analyze_filename(path))

    is_pe = len(data) >= 2 and data[:2] == b"MZ"
    result.is_pe = is_pe

    if is_pe:
        pe = PEInfo(data)
        if pe.ok:
            result.imports = pe.imports
            imported = set(pe.imports)
            for imp, (weight, reason) in SUSPICIOUS_IMPORTS.items():
                if imp in imported:
                    result.hits.append(HeuristicHit(weight, f"import suspect : {imp} ({reason})"))
            # combinaison injection classique
            if {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"} <= imported:
                result.hits.append(HeuristicHit(40, "combo injection mémoire distante complet (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)"))
            if {"LoadLibraryA", "GetProcAddress"} <= imported or {"LoadLibraryW", "GetProcAddress"} <= imported:
                result.hits.append(HeuristicHit(15, "résolution dynamique d'API (LoadLibrary + GetProcAddress, typique des malwares)"))
            for s in pe.sections:
                result.sections.append(s["name"].decode("ascii", errors="replace"))
                if s["name"] in PACKER_SECTION_NAMES:
                    result.hits.append(HeuristicHit(35, f"section de packer détectée : {s['name'].decode('ascii', errors='replace')}"))
                raw = data[s["raw_ptr"]:s["raw_ptr"] + min(s["raw_size"], 4 * 1024 * 1024)]
                ent = shannon_entropy(raw)
                result.max_entropy = max(result.max_entropy, ent)
                if ent > 7.2 and s["raw_size"] > 4096:
                    result.hits.append(HeuristicHit(25, f"entropie très élevée ({ent:.2f}/8) dans la section {s['name'].decode('ascii', errors='replace')} : contenu chiffré/packé"))
            if result.max_entropy > 7.5:
                result.hits.append(HeuristicHit(10, "entropie globale异常 (fichier probablement packé)"))
            if not pe.imports and pe.sections:
                result.hits.append(HeuristicHit(15, "aucune importation détectée (API résolues dynamiquement)"))

    # chaînes embarquées (fonctionne pour PE, scripts, documents)
    # optimisation : décodage + minuscules calculés UNE fois, motifs littéraux en `in`
    text = data.decode("utf-8", errors="ignore")
    text_lower = text.lower()
    for kind, motif, weight, reason in _compiled_suspicious():
        if kind == "regex":
            if motif.search(text):
                result.hits.append(HeuristicHit(weight, f"chaîne suspecte : {reason}"))
        elif motif.lower() in text_lower:
            result.hits.append(HeuristicHit(weight, f"chaîne suspecte : {reason}"))

    # éditeurs/outils reconnus : leur empreinte textuelle est un signal de confiance fort
    TRUSTED_MARKERS = ("inno setup",)  # désinstalleur Inno Setup (unins000.exe)
    if path.name.lower() == "unins000.exe" and any(m in text_lower for m in TRUSTED_MARKERS):
        result.trusted = True
        result.hits.append(HeuristicHit(-80, "désinstalleur Inno Setup reconnu (outil d'installation standard)"))

    # les scripts exécutables sont intrinsèquement plus à risque
    if path.suffix.lower() in SCRIPT_EXTENSIONS:
        result.hits.append(HeuristicHit(10, f"script exécutable ({path.suffix})"))

    result.score = sum(h.weight for h in result.hits)

    # décote "installeur légitime" : un gros PE signé-like avec de nombreuses API
    # importées, une faible entropie (non packé) et beaucoup d'imports est très
    # probablement un vrai installateur (ils utilisent VirtualAllocEx/WinExec etc.)
    if (result.is_pe and size > 2 * 1024 * 1024 and len(result.imports) > 25
            and result.max_entropy < 7.2 and result.score >= 60):
        result.score = min(result.score, 50)  # rétrogradé à "suspect", plus "malware"
        result.hits.append(HeuristicHit(0, "décote installeur probable : nombreuses API, faible entropie, fichier volumineux"))
    return result
