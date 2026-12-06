"""Surveillance comportementale parent/enfant (user-mode, sans pilote).

Règles d'alerte (comportements typiques des malwares) :
- Office (WINWORD/EXCEL/POWERPNT) ou navigateur (chrome/msedge/firefox) qui lance
  powershell/cmd/wscript/rundll32/regsvr32/mshta  -> macro/phishing probable
- processus lancé depuis Temp/Downloads qui spawne un autre processus
- lsass.exe touché par un processus non-système
"""
from __future__ import annotations

import subprocess

SUSPICIOUS_CHILDREN = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                       "rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe"}
OFFICE_BROWSER_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
                          "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe"}
PROTECTED_TARGETS = {"lsass.exe", "csrss.exe", "winlogon.exe", "services.exe"}


def analyze_parent_child(parent: str, child: str, target: str = "") -> str | None:
    """Retourne une raison d'alerte si le couple (parent -> child) est suspect, sinon None."""
    p = parent.lower()
    c = child.lower()
    t = target.lower()
    if p in OFFICE_BROWSER_PARENTS and c in SUSPICIOUS_CHILDREN:
        return f"{parent} lance {child} (macro/phishing probable)"
    if t in PROTECTED_TARGETS and p not in ("system", "smss.exe", "csrss.exe"):
        return f"{parent} tente d'accéder à {target} (processeur de credentials)"
    return None


def list_processes_with_parents() -> list[tuple[str, str, int]]:
    """Liste (nom, parent, pid) des processus via PowerShell CIM. [(name, parent, pid)]"""
    ps = ("Get-CimInstance Win32_Process | ForEach-Object { "
          "$p = (Get-CimInstance Win32_Process -Filter \"ProcessId=$($_.ParentProcessId)\" -ErrorAction SilentlyContinue).Name; "
          "\"$($_.Name)|$p|$($_.ProcessId)\" }")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=15).stdout
        res = []
        for line in out.splitlines():
            parts = line.strip().split("|")
            if len(parts) == 3 and parts[2].isdigit():
                res.append((parts[0], parts[1] or "?", int(parts[2])))
        return res
    except Exception:
        return []
