"""Pare-feu applicatif léger (roadmap n°3) : bloque les exécutables signalés
au niveau Windows via netsh advfirewall (règles sortantes). Nécessite admin.

Usage CLI :  python sentinelav.py firewall-block <chemin.exe>
            python sentinelav.py firewall-unblock <chemin.exe>
"""
from __future__ import annotations

import subprocess

from .logger import get_logger

log = get_logger()
RULE_PREFIX = "SentinelAV-Block-"


def _run_netsh(args: list[str]) -> tuple[int, str]:
    r = subprocess.run(["netsh", "advfirewall", "firewall"] + args,
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def block_exe(path: str) -> tuple[bool, str]:
    """Bloque les connexions SORTANTES d'un exécutable (règle netsh)."""
    name = RULE_PREFIX + path.replace("\\", "_").replace(":", "").replace(" ", "_")
    rc, out = _run_netsh(["add", "rule", f"name={name}", "dir=out",
                          f"program={path}", "action=block", "enable=yes"])
    ok = rc == 0 and "ok" in out.lower()
    log.info(f"pare-feu: blocage de {path} -> {'OK' if ok else out}")
    return ok, out


def unblock_exe(path: str) -> tuple[bool, str]:
    name = RULE_PREFIX + path.replace("\\", "_").replace(":", "").replace(" ", "_")
    rc, out = _run_netsh(["delete", "rule", f"name={name}"])
    return rc == 0, out


def list_blocks() -> list[str]:
    rc, out = _run_netsh(["show", "rule", "name=all"])
    return [l for l in out.splitlines() if RULE_PREFIX in l]


def block_threats(threats: list) -> int:
    """Bloque au pare-feu tous les exécutables des menaces fournies. Retourne le nb de règles posées."""
    n = 0
    for t in threats:
        p = t.path.split("::")[0]
        if p.lower().endswith((".exe", ".dll", ".scr")) and ":" in p:
            ok, _ = block_exe(p)
            n += 1 if ok else 0
    return n
