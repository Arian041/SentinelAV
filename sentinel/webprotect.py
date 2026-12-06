"""Protection web / anti-phishing (P0 roadmap n°1 — le vecteur d'attaque n°1).

- liste de blocage de domaines locaux (signatures/blocked_domains.json, extensible)
- réputation de domaine via VirusTotal (opt-in, même clé API que les hashs)
- petit serveur HTTP local (127.0.0.1:8765) pour l'extension navigateur
- installateur de blocage DNS via le fichier hosts (script admin, comme pour Defender)
"""
from __future__ import annotations

import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from .logger import get_logger

log = get_logger()

from .paths import app_root
BLOCKLIST_PATH = app_root() / "signatures" / "blocked_domains.json"
DEFAULT_BLOCKLIST = [
    "onion",  # domaines .onion = C2/ransomware (bloqués au niveau domaine)
]

_URL_RE = re.compile(r"(https?://[^\s\"'<>]+|www\.[^\s\"'<>]+|[a-z0-9.-]+\.(?:com|net|org|io|ru|cn|top|xyz|onion|bit|su|info|biz|shop|click|link|me|cc|tk|pw|ga|cf|gq|ml)(?:[/:?]|\s|$))", re.IGNORECASE)


def extract_urls(text: str) -> list[str]:
    return _URL_RE.findall(text)


def domain_of(url: str) -> str:
    u = url if "://" in url else "http://" + url
    return urllib.parse.urlparse(u).netloc.split("@")[-1].split(":")[0].lower()


class WebProtector:
    def __init__(self, config=None):
        config = config or {}
        self.blocklist: set[str] = set()
        self.load_blocklist()
        self.reputation = None
        if config.get("reputation_enabled") and config.get("virustotal_api_key"):
            from .reputation import ReputationChecker
            self.reputation = ReputationChecker(config)
        self.api_key = config.get("virustotal_api_key", "")
        self.reputation_enabled = bool(config.get("reputation_enabled", False))

    def load_blocklist(self):
        try:
            if BLOCKLIST_PATH.exists():
                data = json.loads(BLOCKLIST_PATH.read_text(encoding="utf-8"))
                self.blocklist = {d.lower() for d in data.get("domains", [])}
        except Exception as e:
            log.warning(f"blocklist illisible: {e}")
        for d in DEFAULT_BLOCKLIST:
            self.blocklist.add(d)

    def is_blocked(self, url: str) -> tuple[bool, str]:
        """Retourne (bloqué, raison)."""
        domain = domain_of(url)
        if not domain:
            return False, ""
        # TLD .onion ou domaine listé, ou sous-domaine d'un domaine listé
        for bad in self.blocklist:
            if domain == bad or domain.endswith("." + bad) or (bad == "onion" and domain.endswith(".onion")):
                return True, f"domaine bloqué (liste locale): {domain}"
        # IP littérale = suspect
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", domain):
            return True, f"adresse IP littérale: {domain}"
        # réputation VT du domaine (opt-in)
        if self.reputation_enabled and self.api_key:
            rep = self._vt_domain_check(domain)
            if rep and rep.get("malicious", 0) >= 3:
                return True, f"VirusTotal: {rep['malicious']} moteurs signalent {domain}"
        return False, ""

    def _vt_domain_check(self, domain: str) -> dict | None:
        import time, urllib.request
        try:
            req = urllib.request.Request(f"https://www.virustotal.com/api/v3/domains/{domain}",
                                         headers={"x-apikey": self.api_key})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())
            return data["data"]["attributes"]["last_analysis_stats"]
        except Exception as e:
            log.warning(f"VT domain {domain}: {e}")
            return None

    def check_text(self, text: str) -> list[tuple[str, str]]:
        """Toutes les URL trouvées dans un texte avec leur statut."""
        out = []
        for u in extract_urls(text):
            blocked, why = self.is_blocked(u)
            if blocked:
                out.append((u, why))
        return out

    def check_url(self, url: str) -> dict:
        blocked, why = self.is_blocked(url)
        return {"url": url, "domain": domain_of(url), "blocked": blocked, "reason": why}


# ---------------------------------------------------------------- serveur local
class _Handler(BaseHTTPRequestHandler):
    protector: WebProtector = None  # injecté par serve()

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/check":
            url = urllib.parse.parse_qs(parsed.query).get("url", [""])[0]
            if url:
                self._json(200, WebProtector and _Handler.protector.check_url(url))
            else:
                self._json(400, {"error": "paramètre url manquant"})
        elif parsed.path == "/health":
            self._json(200, {"status": "ok", "service": "SentinelAV webprotect"})
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, *a):
        pass


def serve_webprotect(port: int = 8765, protector: WebProtector | None = None) -> HTTPServer:
    """Démarre le serveur local de vérification d'URL (pour l'extension navigateur)."""
    _Handler.protector = protector or WebProtector()
    srv = HTTPServer(("127.0.0.1", port), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    log.info(f"webprotect: serveur local sur http://127.0.0.1:{port}/check?url=...")
    return srv


# ---------------------------------------------------------------- hosts (admin)
HOSTS_BLOCK_SNIPPET = "# --- SentinelAV blocklist ---"


def build_hosts_blocklist() -> list[str]:
    """Lignes à ajouter au fichier hosts pour bloquer les domaines listés."""
    wp = WebProtector()
    lines = [HOSTS_BLOCK_SNIPPET]
    for d in sorted(wp.blocklist):
        if d != "onion":
            lines.append(f"127.0.0.1 {d}")
            lines.append(f"127.0.0.1 www.{d}")
    return lines


def install_hosts_blocklist_script() -> str:
    """Retourne un script PowerShell (admin) qui ajoute le blocage hosts."""
    lines = build_hosts_blocklist()
    entries = "\n".join(lines)
    return f"""#Requires -RunAsAdministrator
$hosts = "$env:SystemRoot\\System32\\drivers\\etc\\hosts"
$block = @"
{entries}
"@
if (-not (Select-String -Path $hosts -Pattern 'SentinelAV blocklist' -Quiet)) {{
    Add-Content -Path $hosts -Value $block
    Write-Host "[OK] Blocage DNS hosts installé (SentinelAV)"
}} else {{
    Write-Host "[INFO] Blocage hosts déjà présent"
}}
"""
