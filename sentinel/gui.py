"""Interface graphique de SentinelAV (tkinter, thème sombre épuré).

RÈGLE D'OR : aucun appel tkinter depuis un thread secondaire.
Les threads de scan/moniteur communiquent UNIQUEMENT via self.ui_queue ;
le thread principal dépile la file périodiquement avec after().
"""
from __future__ import annotations

import json
import queue
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .config import Config
from .i18n import get_lang, set_lang, t
from .logger import get_logger
from .monitor import FileMonitor
from .quarantine import QuarantineManager
from .recommend import recommend_all, suggest_exclusion, summary_line
from .scheduler import ScanScheduler
from .scanner import ScanEngine, ScanResult, Threat
from .updater import DEFAULT_UPDATE_URL, should_update, update_signatures
from .widgets import Card, RoundButton

log = get_logger()

# ------------------------------------------------------------------ thèmes (palettes chaudes et douces, 2026)
THEMES = {
    "dark": {"BG": "#1c1917", "PANEL": "#292524", "PANEL2": "#3f3a35", "ACCENT": "#fb923c",
             "ACCENT_HOVER": "#f97316", "TEXT": "#f5f5f4", "TEXT_DIM": "#a8a29e", "CLEAN": "#4ade80"},
    "light": {"BG": "#fafaf9", "PANEL": "#ffffff", "PANEL2": "#f0eeec", "ACCENT": "#ea580c",
              "ACCENT_HOVER": "#c2410c", "TEXT": "#292524", "TEXT_DIM": "#78716c", "CLEAN": "#16a34a"},
    "contrast": {"BG": "#000000", "PANEL": "#000000", "PANEL2": "#161616", "ACCENT": "#ffff00",
                 "ACCENT_HOVER": "#ffd000", "TEXT": "#ffffff", "TEXT_DIM": "#cccccc", "CLEAN": "#00ff00"},
}
SEV_COLORS = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#64748b", "info": "#3b82f6"}

# palette active (remplacée par _apply_theme)
BG = THEMES["dark"]["BG"]
PANEL = THEMES["dark"]["PANEL"]
PANEL2 = THEMES["dark"]["PANEL2"]
ACCENT = THEMES["dark"]["ACCENT"]
ACCENT_HOVER = THEMES["dark"]["ACCENT_HOVER"]
TEXT = THEMES["dark"]["TEXT"]
TEXT_DIM = THEMES["dark"]["TEXT_DIM"]
CLEAN = THEMES["dark"]["CLEAN"]

FONT = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_TITLE = ("Segoe UI", 20, "bold")
FONT_BIG = ("Segoe UI", 12, "bold")
FONT_HERO = ("Segoe UI", 26, "bold")


def draw_shield_image(size: int = 64, color: str = "#22c55e", check: bool = True) -> tk.PhotoImage:
    """Dessine un bouclier + coche dans une PhotoImage (icône fenêtre / hero), pixel par pixel."""
    img = tk.PhotoImage(width=size, height=size)
    s = size
    # polygone du bouclier (mêmes coordonnées que le canvas)
    poly = [(0.5, 0.06), (0.88, 0.2), (0.88, 0.55), (0.5, 0.94), (0.12, 0.55), (0.12, 0.2)]

    def in_poly(x: float, y: float) -> bool:
        inside = False
        j = len(poly) - 1
        for i in range(len(poly)):
            xi, yi = poly[i]
            xj, yj = poly[j]
            if ((yi > y) != (yj > y)) and (x < (xj - xi) * (y - yi) / (yj - yi + 1e-12) + xi):
                inside = not inside
            j = i
        return inside

    # segment de la coche : (0.32,0.50)-(0.45,0.64)-(0.70,0.34), épaisseur w
    w = max(2, s // 14) / s
    segs = [((0.32, 0.50), (0.45, 0.64)), ((0.45, 0.64), (0.70, 0.34))]

    def near_seg(x: float, y: float) -> bool:
        for (x1, y1), (x2, y2) in segs:
            dx, dy = x2 - x1, y2 - y1
            l2 = dx * dx + dy * dy
            t = max(0.0, min(1.0, ((x - x1) * dx + (y - y1) * dy) / l2)) if l2 else 0.0
            px, py = x1 + t * dx, y1 + t * dy
            if (x - px) ** 2 + (y - py) ** 2 <= (w / 2) ** 2:
                return True
        return False

    for yy in range(s):
        row = []
        for xx in range(s):
            x, y = xx / s, yy / s
            if in_poly(x, y):
                row.append("{" + (color if not (check and near_seg(x, y)) else "#ffffff") + "}")
            else:
                row.append(" ")
        img.put(" ".join(row), (0, yy))
    return img


def protection_state(app) -> tuple[str, str]:
    """(état, couleur) : vert = protégé, rouge = menaces en quarantaine, orange = jamais scanné."""
    if app.qm.list_quarantined():
        return "MENACES EN QUARANTAINE", SEV_COLORS["critical"]
    if not app._history:
        return "NON PROTÉGÉ — AUCUN SCAN", SEV_COLORS["medium"]
    if app._history[0]["threats"]:
        return "MENACES DÉTECTÉES AU DERNIER SCAN", SEV_COLORS["high"]
    return "PROTÉGÉ", CLEAN

from .paths import app_root
HISTORY_PATH = app_root() / "logs" / "history.json"

# types de messages déposés dans la file UI par les threads de fond
MSG_TOTAL = "total"           # (label, total, targets, dirs)
MSG_PROGRESS = "progress"     # (label, done, total, current_path)
MSG_DONE = "done"             # (ScanResult, label)
MSG_THREAT = "threat"         # (Threat,)
MSG_MONITOR = "monitor"       # (Path, clean)


class SentinelApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SentinelAV — Protection antivirus")
        self.geometry("1020x660")
        self.minsize(900, 580)
        self.configure(bg=BG)

        self.config = Config()
        set_lang(self.config.get("lang", "fr"))
        self._set_theme_globals()
        # anti-tampering : vérifie l'intégrité des fichiers de l'app au démarrage
        try:
            from .tamper import verify_manifest
            bad = verify_manifest()
            if bad:
                self._integrity_alert = bad
                log.warning(f"intégrité: {len(bad)} fichier(s) modifié(s)")
        except Exception:
            pass
        self.engine = ScanEngine(config=self.config)
        self.qm = QuarantineManager(self.config.get("quarantine_dir"))
        self.monitor = FileMonitor(self.engine, interval=float(self.config.get("monitor_interval", 3.0)))
        self.monitor.on_threat = lambda t: self.ui_queue.put((MSG_THREAT, t))
        self.monitor.on_scan = lambda p, clean: self.ui_queue.put((MSG_MONITOR, (p, clean)))

        # scan planifié : le résultat arrive dans la file UI comme un scan normal
        self.scheduler = ScanScheduler(
            self.engine, self.config,
            on_scan=lambda label, res: self.ui_queue.put((MSG_DONE, (res, label))))
        self.scheduler.start()
        self._auto_update_signatures()

        self.ui_queue: queue.Queue = queue.Queue()
        self._scan_thread: threading.Thread | None = None
        self.last_result: ScanResult | None = None
        self._closing = False
        self._scan_start = 0.0
        self._scan_view_active = False   # True tant que la vue de scan est affichée
        self._scan_label = ""
        self._last_total_msg = None      # dernier MSG_TOTAL (pour reprendre la vue)
        self._last_progress_msg = None   # dernier MSG_PROGRESS
        self._last_dir = None            # dernier dossier surligné (évite les repaint inutiles)
        self.scan_tree: ttk.Treeview | None = None
        self._tree_items: dict[str, str] = {}
        self.cur_path_label: ttk.Label | None = None
        self.alert_count = 0
        self._last_monitor_dir: str | None = None
        self._history = self._load_history()

        self._build_style()
        self._build_layout()
        self._show_home()
        # icône de la fenêtre : bouclier dessiné
        try:
            self._shield_icon = draw_shield_image(64, "#22c55e")
            self.iconphoto(True, self._shield_icon)
        except Exception:
            pass

        self.after(80, self._poll_ui_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        # raccourcis clavier
        self.bind("<F5>", lambda e: self.start_quick())
        self.bind("<Control-m>", lambda e: self.toggle_monitor())
        self.bind("<Control-q>", lambda e: self._on_close())

    # ------------------------------------------------- mise à jour des signatures
    def _auto_update_signatures(self):
        """Vérifie une fois par jour si une mise à jour de la base est disponible (en arrière-plan)."""
        if not should_update(self.config):
            return
        def work():
            url = self.config.get("signature_update_url") or DEFAULT_UPDATE_URL
            stats = update_signatures(url)
            if stats.get("ok"):
                self.config.set("last_signature_update", time.time())
                self.ui_queue.put((MSG_MONITOR, (Path("base de signatures"), True)))
                self.after(0, lambda: self._toast("🔄 Signatures mises à jour",
                                                  f"+{stats['hashes_added']} hash, +{stats['strings_added']} règles "
                                                  f"({stats['total_hashes']} hash / {stats['total_strings']} règles au total)", CLEAN))
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------- fermeture
    def _on_close(self):
        self._closing = True
        try:
            self.monitor.stop()
            self.scheduler.stop()
        except Exception:
            pass
        self.destroy()

    # ------------------------------------------------------- pompe à messages
    def _poll_ui_queue(self):
        # coalescing : on ne garde QUE le plus récent message de progression,
        # pour ne pas repeindre l'UI des dizaines de fois par seconde pendant un scan
        latest_progress = None
        try:
            while True:
                kind, payload = self.ui_queue.get_nowait()
                if kind == MSG_PROGRESS:
                    latest_progress = (kind, payload)
                else:
                    try:
                        self._dispatch_ui(kind, payload)
                    except Exception as e:
                        log.warning(f"message UI ignoré: {e}")
        except queue.Empty:
            pass
        if latest_progress is not None:
            try:
                self._dispatch_ui(*latest_progress)
            except Exception as e:
                log.warning(f"message UI ignoré: {e}")
        if not self._closing:
            self.after(80, self._poll_ui_queue)

    def _dispatch_ui(self, kind: str, payload):
        if kind == MSG_TOTAL:
            self._last_total_msg = (kind, payload)
            if not self._scan_view_active:
                return
            label, total, targets, dirs = payload
            self._populate_tree(targets, dirs)
            if self.progress.winfo_exists():
                self.progress.config(mode="determinate", maximum=max(total, 1), value=0)
            self._set_scan_status(label, 0, total, "")
        elif kind == MSG_PROGRESS:
            self._last_progress_msg = (kind, payload)
            if not self._scan_view_active:
                return  # l'utilisateur a quitté la vue de scan : aucun travail UI
            label, done, total, cur = payload
            self._set_scan_status(label, done, total, cur)
            if self.progress.winfo_exists():
                self.progress.config(value=done)
            if getattr(self, "pct_label", None) and self.pct_label.winfo_exists():
                self.pct_label.config(text=f"{(100.0 * done / total) if total else 100:.0f} %")
            if self.cur_path_label is not None and self.cur_path_label.winfo_exists():
                self.cur_path_label.config(text=f"📄 {cur}")
            self._highlight_tree(cur)
        elif kind == MSG_DONE:
            result, label = payload
            self._finish_scan(result, label)
        elif kind == MSG_THREAT:
            t = payload
            self.alert_count += 1
            self._toast(f"🚨 Menace interceptée : {t.name}", f"{t.severity.upper()} — {t.path}", SEV_COLORS.get(t.severity, "#ef4444"))
            if self.status_dot.winfo_exists():
                self.status_dot.config(text=f"● {self.alert_count} alerte(s) temps réel — dernière : {t.name}",
                                       foreground=SEV_COLORS["critical"])
            if self.alert_label.winfo_exists():
                self.alert_label.config(text=f"🔔 {self.alert_count} alerte(s)")
        elif kind == MSG_MONITOR:
            p, clean = payload
            if self.status_dot.winfo_exists() and clean:
                self.status_dot.config(text=f"● Surveillance active — {p.name} analysé, propre", foreground=CLEAN)

    def _set_scan_status(self, label: str, done: int, total: int, cur: str):
        if not self.scan_status.winfo_exists():
            return
        if self.engine.paused:
            self.scan_status.config(text=f"⏸  {label} EN PAUSE — {done} / {total} fichiers analysés")
            return
        pct = (100.0 * done / total) if total else 100.0
        if done == 0:
            self.scan_status.config(text=f"{label} — analyse de {total} fichiers en cours…")
            return
        elapsed = max(time.time() - self._scan_start, 0.01)
        rate = done / elapsed
        eta = (total - done) / rate if rate > 0 else 0
        self.scan_status.config(
            text=f"{label} — {done} / {total} fichiers ({pct:.0f} %) — {rate:.1f} f/s — fin estimée dans {eta:.0f}s")

    # ------------------------------------------------- pause / arrêt du scan
    def toggle_pause(self):
        if not (self._scan_thread and self._scan_thread.is_alive()):
            return
        if self.engine.paused:
            self.engine.resume()
            self.btn_pause.config(text="⏸  Pause")
            self._toast("▶  Scan repris", "L'analyse continue.", CLEAN)
        else:
            self.engine.pause()
            self.btn_pause.config(text="▶  Reprendre")
            if self.scan_status.winfo_exists():
                self.scan_status.config(text="⏸  Scan EN PAUSE — cliquez sur ▶ Reprendre pour continuer")

    def stop_scan(self):
        if self._scan_thread and self._scan_thread.is_alive():
            self.engine.cancel()
            if self.scan_status.winfo_exists():
                self.scan_status.config(text="⏹  Arrêt demandé — le fichier en cours termine puis le scan s'arrête…")
            self._toast("⏹  Arrêt demandé", "Le scan s'arrêtera après le fichier en cours.", SEV_COLORS["high"])

    # ------------------------------------------------------------- toasts
    def _toast(self, title: str, msg: str, color: str = ACCENT):
        """Notification non modale en bas à droite (ne bloque jamais l'UI)."""
        toast = tk.Toplevel(self)
        toast.overrideredirect(True)
        toast.configure(bg=PANEL2)
        w, h = 340, 74
        x = self.winfo_screenwidth() - w - 24
        y = self.winfo_screenheight() - h - 60
        toast.geometry(f"{w}x{h}+{x}+{y}")
        bar = tk.Frame(toast, bg=color, width=5)
        bar.pack(side="left", fill="y")
        tk.Label(toast, text=title, bg=PANEL2, fg=TEXT, font=FONT_BOLD, wraplength=w - 24).pack(anchor="w", padx=(10, 8), pady=(8, 2))
        tk.Label(toast, text=msg, bg=PANEL2, fg=TEXT_DIM, font=FONT, wraplength=w - 24).pack(anchor="w", padx=(10, 8), pady=(0, 6))
        toast.after(4500, toast.destroy)

    # ------------------------------------------------------------- historique
    def _load_history(self) -> list[dict]:
        if HISTORY_PATH.exists():
            try:
                return json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
            except Exception:
                return []
        return []

    def _save_history(self):
        try:
            HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
            HISTORY_PATH.write_text(json.dumps(self._history, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception as e:
            log.warning(f"historique non sauvegardé: {e}")

    def _add_history(self, label: str, result: ScanResult):
        self._history.insert(0, {
            "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "label": label,
            "files": result.files_scanned,
            "threats": len(result.threats),
            "duration": round(result.duration, 2),
            "paths": result.paths,
            "distinct_files": result.distinct_files(),
            "severity": result.severity_counts(),
            "top_rules": [[name, n] for name, n in result.top_rules(5)],
        })
        del self._history[int(self.config.get("history_max", 100)):]
        self._save_history()

    # ------------------------------------------------------------- thèmes
    def _set_theme_globals(self):
        pal = THEMES.get(self.config.get("theme", "dark"), THEMES["dark"])
        g = globals()
        for k, v in pal.items():
            g[k] = v
        scale = max(0.7, min(2.0, float(self.config.get("font_scale", 1.0))))
        g["FONT"] = ("Segoe UI", max(8, int(10 * scale)))
        g["FONT_BOLD"] = ("Segoe UI", max(8, int(10 * scale)), "bold")
        g["FONT_TITLE"] = ("Segoe UI", max(12, int(20 * scale)), "bold")
        g["FONT_BIG"] = ("Segoe UI", max(9, int(12 * scale)), "bold")

    def _apply_theme(self):
        self._set_theme_globals()
        self.configure(bg=BG)
        # détruit l'ancienne mise en page AVANT d'en recréer une (sinon doublons)
        for attr in ("sidebar", "main", "statusbar"):
            w = getattr(self, attr, None)
            if w is not None:
                try:
                    w.destroy()
                except Exception:
                    pass
                setattr(self, attr, None)
        self._build_style()
        self._build_layout()
        self._show_home()
        self._toast("🎨  Thème appliqué", f"Thème : {self.config.get('theme', 'dark')}", CLEAN)

    # ------------------------------------------------------------- style
    def _build_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        for name, bg in [("TFrame", BG), ("Panel.TFrame", PANEL)]:
            style.configure(name, background=bg)
        style.configure("TLabel", background=BG, foreground=TEXT, font=FONT)
        style.configure("Panel.TLabel", background=PANEL, foreground=TEXT, font=FONT)
        style.configure("Dim.TLabel", background=BG, foreground=TEXT_DIM, font=FONT)
        style.configure("PanelDim.TLabel", background=PANEL, foreground=TEXT_DIM, font=FONT)
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=FONT_TITLE)
        style.configure("Big.TLabel", background=PANEL, foreground=TEXT, font=FONT_BIG)
        style.configure("TButton", font=FONT_BOLD, padding=8)
        style.configure("Accent.TButton", background=ACCENT, foreground="white")
        style.map("Accent.TButton", background=[("active", ACCENT_HOVER), ("pressed", ACCENT_HOVER)])
        style.configure("Ghost.TButton", background=PANEL2, foreground=TEXT)
        style.map("Ghost.TButton", background=[("active", PANEL), ("pressed", PANEL)])
        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=PANEL2)
        style.configure("Treeview", background=PANEL2, fieldbackground=PANEL2, foreground=TEXT,
                        font=FONT, rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background=PANEL, foreground=TEXT_DIM, font=FONT_BOLD)
        style.map("Treeview", background=[("selected", ACCENT)])

    def _btn(self, parent, text, command, accent=False, width=22):
        """Bouton arrondi moderne (plus aucun bouton carré dans l'app)."""
        w = max(60, width * 9)
        return RoundButton(parent, text=text, command=command, accent=accent,
                           accent_bg=ACCENT, accent_fg="#1c1917" if self.config.get("theme") != "contrast" else "#000000",
                           bg=PANEL2, fg=TEXT, hover_bg=PANEL, radius=12, height=36, width=w)

    # ----------------------------------------------------------- layout
    def _build_layout(self):
        self._page = "home"
        self._page_btns: dict[str, ttk.Button] = {}
        self.sidebar = ttk.Frame(self, style="Panel.TFrame", width=240)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        # logo + version
        logo_row = ttk.Frame(self.sidebar, style="Panel.TFrame")
        logo_row.pack(pady=(22, 2), padx=16, anchor="w", fill="x")
        try:
            self._logo_img = draw_shield_image(30, ACCENT, check=False)
            ttk.Label(logo_row, image=self._logo_img, background=PANEL).pack(side="left")
        except Exception:
            pass
        ttk.Label(logo_row, text="  SentinelAV", style="Panel.TLabel",
                  font=("Segoe UI", 16, "bold"), background=PANEL).pack(side="left")
        from . import __version__
        ttk.Label(self.sidebar, text=f"Protection multi-couches · v{__version__}", style="PanelDim.TLabel",
                  background=PANEL).pack(pady=(0, 14), padx=16, anchor="w")

        ttk.Label(self.sidebar, text="ACTIONS", style="PanelDim.TLabel", background=PANEL).pack(anchor="w", padx=16)
        self.btn_quick = self._btn(self.sidebar, t("scan_quick"), self.start_quick, accent=True)
        self.btn_quick.pack(pady=4, padx=16, fill="x")
        self.btn_full = self._btn(self.sidebar, t("scan_full"), self.start_full)
        self.btn_full.pack(pady=4, padx=16, fill="x")
        self.btn_custom = self._btn(self.sidebar, t("scan_custom"), self.start_custom)
        self.btn_custom.pack(pady=4, padx=16, fill="x")
        self.btn_monitor = self._btn(self.sidebar, f'{t("monitor")} : OFF', self.toggle_monitor)
        self.btn_monitor.pack(pady=4, padx=16, fill="x")
        self.btn_stop = self._btn(self.sidebar, t("stop_scan"), self.stop_scan)
        self.btn_stop.pack(pady=4, padx=16, fill="x")
        self.btn_stop.set_state("disabled")

        ttk.Label(self.sidebar, text="NAVIGATION", style="PanelDim.TLabel", background=PANEL).pack(anchor="w", padx=16, pady=(14, 0))
        for key, label, cmd in [
            ("home", t("home"), self._show_home),
            ("advanced", "🛡  Protection avancée", self._show_advanced),
            ("history", t("history"), self._show_history),
            ("quarantine", t("quarantine"), self.show_quarantine),
            ("settings", t("settings"), self._show_settings),
        ]:
            b = RoundButton(self.sidebar, text=label, command=cmd, bg=PANEL2, fg=TEXT,
                            hover_bg=PANEL, radius=12)
            b.pack(pady=3, padx=16, fill="x")
            b.configure(height=36)
            self._page_btns[key] = b

        ttk.Label(self.sidebar, text="", style="Panel.TLabel", background=PANEL).pack(fill="both", expand=True)
        self.alert_label = ttk.Label(self.sidebar, text="🔔 0 alerte(s)", style="PanelDim.TLabel",
                                     background=PANEL, foreground=TEXT_DIM)
        self.alert_label.pack(pady=(0, 4), padx=16, anchor="w")
        self.status_dot = ttk.Label(self.sidebar, text="● Protection inactive", style="PanelDim.TLabel",
                                    background=PANEL, foreground=TEXT_DIM)
        self.status_dot.pack(pady=(0, 16), padx=16, anchor="w")
        self._set_active_page("home")

        # zone principale + barre de statut en bas
        self.main = ttk.Frame(self)
        self.main.pack(side="right", fill="both", expand=True, padx=14, pady=(14, 0))
        self.content = ttk.Frame(self.main)
        self.content.pack(fill="both", expand=True)
        self.statusbar = ttk.Frame(self, style="Panel.TFrame")
        self.statusbar.pack(side="bottom", fill="x")
        self.statusbar_dot = tk.Label(self.statusbar, text="●", bg=PANEL, fg=TEXT_DIM, font=("Segoe UI", 10))
        self.statusbar_dot.pack(side="left", padx=(14, 6), pady=6)
        self.statusbar_text = ttk.Label(self.statusbar, text="Prêt", style="PanelDim.TLabel", background=PANEL)
        self.statusbar_text.pack(side="left", pady=6)

    def _set_active_page(self, key: str):
        self._page = key
        for k, b in self._page_btns.items():
            try:
                if isinstance(b, RoundButton):
                    b.set_active(k == key, accent_bg=ACCENT, fg=TEXT)
                else:
                    b.configure(style="Accent.TButton" if k == key else "Ghost.TButton")
            except Exception:
                pass

    def _clear_content(self):
        self._scan_view_active = False
        for w in self.content.winfo_children():
            w.destroy()

    # ------------------------------------------------------- pages
    def _show_home(self):
        self._clear_content()
        # alerte d'intégrité (anti-tampering)
        if getattr(self, "_integrity_alert", None):
            n = len(self._integrity_alert)
            ttk.Label(self.content, text=f"⚠  ALERTE INTÉGRITÉ : {n} fichier(s) de SentinelAV ont été modifiés — réinstallez depuis GitHub.",
                      foreground=SEV_COLORS["critical"], font=FONT_BOLD).pack(anchor="w", pady=(6, 0))
        self._set_active_page("home")
        # ---- HERO : grand bouclier + état de protection (style dashboard marché) ----
        state, color = protection_state(self)
        hero = Card(self.content, bg=PANEL, radius=20)
        hero.pack(fill="x", anchor="w", pady=(10, 18))
        hero.configure(height=170)
        hero = hero.inner  # contenu dans le cadre arrondi
        try:
            self._hero_img = draw_shield_image(96, color)
            ttk.Label(hero, image=self._hero_img, background=PANEL).pack(side="left", padx=(24, 18), pady=20)
        except Exception:
            ttk.Label(hero, text="🛡", font=("Segoe UI", 40), background=PANEL).pack(side="left", padx=(24, 18), pady=20)
        hero_right = ttk.Frame(hero, style="Panel.TFrame")
        hero_right.pack(side="left", fill="x", expand=True, pady=18)
        ttk.Label(hero_right, text=state, font=FONT_HERO, foreground=color, background=PANEL).pack(anchor="w")
        last = self._history[0] if self._history else None
        sub = "Dernier scan : " + (f"{last['date']} — {last['threats']} menace(s) sur {last['files']} fichiers" if last else "aucun scan effectué pour le moment")
        ttk.Label(hero_right, text=sub, style="PanelDim.TLabel", background=PANEL).pack(anchor="w", pady=(4, 12))
        big = RoundButton(hero_right, text="⚡  SCANNER MAINTENANT", command=self.start_quick,
                          accent=True, accent_bg=ACCENT, accent_fg="#1c1917", radius=14, height=44)
        big.pack(anchor="w")
        big.configure(width=240)

        # bannière si un scan tourne en arrière-plan pendant qu'on est ailleurs
        if self._scan_thread and self._scan_thread.is_alive():
            banner = ttk.Frame(self.content, style="Panel.TFrame")
            banner.pack(anchor="w", fill="x", pady=(0, 16))
            ttk.Label(banner, text=f"🔎  {self._scan_label} en cours en arrière-plan…",
                      style="Panel.TLabel", background=PANEL).pack(side="left", padx=10, pady=8)
            self._btn(banner, "👁  Voir la progression", self._resume_scan_view, accent=True, width=20).pack(side="right", padx=10, pady=6)

        cards = ttk.Frame(self.content)
        cards.pack(anchor="w", fill="x")
        stats = [
            ("🧬", f"{len(self.engine.db.hash_rules)}", "signatures de hash"),
            ("🔎", f"{len(self.engine.db.string_rules)}", "règles de détection"),
            ("🧠", "PE", "analyse heuristique"),
            ("🗃", f"{len(self.qm.list_quarantined())}", "en quarantaine"),
        ]
        for i, (icon, value, label) in enumerate(stats):
            card = Card(cards, bg=PANEL, radius=16)
            card.grid(row=0, column=i, padx=(0 if i == 0 else 10), pady=4, sticky="n")
            card.configure(width=150, height=110)
            ttk.Label(card.inner, text=icon, style="Panel.TLabel", font=("Segoe UI", 22), background=PANEL).pack(pady=(12, 2))
            ttk.Label(card.inner, text=value, style="Big.TLabel", background=PANEL).pack()
            ttk.Label(card.inner, text=label, style="PanelDim.TLabel", background=PANEL).pack(pady=(2, 12), padx=14)

        self.progress = ttk.Progressbar(self.content, mode="determinate", maximum=100, value=0)
        self.scan_status = ttk.Label(self.content, text="", style="Dim.TLabel")
        self.results_frame = ttk.Frame(self.content)
        self.results_frame.pack(fill="both", expand=True, pady=(16, 0))
        self.scan_tree = None
        self.cur_path_label = None

    def _build_scan_view(self, label: str):
        self._scan_view_active = True
        self._last_dir = None
        self._clear_content()
        self._scan_view_active = True
        ttk.Label(self.content, text=f"🔎  {label}", style="Title.TLabel").pack(anchor="w", pady=(10, 10))

        ctrl = ttk.Frame(self.content)
        ctrl.pack(fill="x", pady=(0, 6))
        self.btn_pause = self._btn(ctrl, "⏸  Pause", self.toggle_pause, width=12)
        self.btn_pause.pack(side="left", padx=(0, 6))
        self._btn(ctrl, "⏹  Arrêter le scan", self.stop_scan, width=18).pack(side="left")

        bar_row = ttk.Frame(self.content)
        bar_row.pack(fill="x", pady=(0, 4))
        self.progress = ttk.Progressbar(bar_row, mode="determinate", maximum=100, value=0,
                                        style="Horizontal.TProgressbar", length=600)
        self.progress.pack(side="left", fill="x", expand=True)
        self.pct_label = ttk.Label(bar_row, text="0 %", font=FONT_HERO, width=5)
        self.pct_label.pack(side="left", padx=(12, 0))
        self.scan_status = ttk.Label(self.content, text="Préparation de l'analyse…", style="Dim.TLabel")
        self.scan_status.pack(anchor="w", pady=(0, 2))
        self.cur_path_label = ttk.Label(self.content, text="", style="Dim.TLabel", wraplength=640)
        self.cur_path_label.pack(anchor="w", pady=(0, 10))

        paned = ttk.PanedWindow(self.content, orient="horizontal")
        paned.pack(fill="both", expand=True)
        self.results_frame = ttk.Frame(paned)
        paned.add(self.results_frame, weight=3)
        right = ttk.Frame(paned, style="Panel.TFrame")
        paned.add(right, weight=1)
        ttk.Label(right, text="🗂  Arborescence du scan", style="Panel.TLabel",
                  background=PANEL, font=FONT_BOLD).pack(anchor="w", padx=8, pady=(8, 4))
        self.scan_tree = ttk.Treeview(right, show="tree", height=18)
        vsb = ttk.Scrollbar(right, orient="vertical", command=self.scan_tree.yview)
        self.scan_tree.configure(yscrollcommand=vsb.set)
        self.scan_tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=(0, 8))
        vsb.pack(side="right", fill="y", pady=(0, 8))
        self.scan_tree.tag_configure("current", foreground=ACCENT)

    def _populate_tree(self, targets: list[str], dirs: list[str]):
        self._tree_items = {}
        if not (self.scan_tree and self.scan_tree.winfo_exists()):
            return
        tree = self.scan_tree
        for w in tree.get_children():
            tree.delete(w)
        for t in targets:
            root = str(Path(t)) if Path(t).is_dir() else str(Path(t).parent)
            if root not in self._tree_items:
                self._tree_items[root] = tree.insert("", "end", text=root, open=True)
        for d in sorted(set(dirs), key=lambda p: (p.count("\\"), p.count("/"), p)):
            norm = str(Path(d))
            if norm in self._tree_items:
                continue
            parent = str(Path(norm).parent)
            cur = parent
            while cur and cur not in self._tree_items:
                cur = str(Path(cur).parent)
            parent = cur if cur else norm
            self._tree_items[norm] = tree.insert(self._tree_items.get(parent, ""), "end",
                                                  text=Path(norm).name or norm)

    def _highlight_tree(self, current_path: str):
        if not (self.scan_tree and self.scan_tree.winfo_exists()) or not current_path:
            return
        parent = str(Path(current_path).parent)
        if parent == self._last_dir:
            return  # même dossier : aucun repaint nécessaire
        self._last_dir = parent
        item = self._tree_items.get(parent)
        if item is None:
            return
        tree = self.scan_tree
        for old in tree.selection():
            tree.item(old, tags=())
        tree.item(item, tags=("current",))
        tree.selection_set(item)
        tree.focus(item)
        tree.see(item)

    def _resume_scan_view(self):
        """Recrée la vue de scan pendant qu'un scan tourne (depuis une autre page)."""
        label = self._scan_label or "Scan en cours"
        self._build_scan_view(label)
        if self._last_total_msg:
            kind, payload = self._last_total_msg
            label2, total, targets, dirs = payload
            self._populate_tree(targets, dirs)
            self.progress.config(mode="determinate", maximum=max(total, 1), value=0)
        if self._last_progress_msg:
            _, (label2, done, total, cur) = self._last_progress_msg
            self.progress.config(value=done)
            self._set_scan_status(label2, done, total, cur)
            if self.cur_path_label is not None:
                self.cur_path_label.config(text=f"📄 {cur}")
            self._highlight_tree(cur)

    # ------------------------------------------------- résultats
    def _show_results(self, result: ScanResult):
        if not self.results_frame.winfo_exists():
            self._show_home()
        for w in self.results_frame.winfo_children():
            w.destroy()
        head = ttk.Frame(self.results_frame)
        head.pack(fill="x")
        if result.clean:
            ttk.Label(head, text=f"✔ Aucun fichier infecté — {result.summary()}",
                      foreground=CLEAN, font=FONT_BIG, background=BG).pack(side="left")
        else:
            ttk.Label(head, text=f"⚠ {len(result.threats)} alerte(s) — {result.summary()}",
                      foreground=SEV_COLORS["critical"], font=FONT_BIG, background=BG).pack(side="left")
            self._btn(head, "🗃 Tout mettre en quarantaine", lambda: self.quarantine_all(result), accent=True, width=30).pack(side="right", padx=(0, 6))
            self._btn(head, "🗃 Quarantiner la sélection", lambda: self._quarantine_selection(tree), width=26).pack(side="right")

        # ------------------------------------------------- bannière exclusion suggérée
        if result.threats:
            suggested = suggest_exclusion(result.threats)
            if suggested and suggested.lower() not in [e.lower() for e in self.config.get("exclusions", [])]:
                ex_box = ttk.Frame(self.results_frame, style="Panel.TFrame")
                ex_box.pack(fill="x", pady=(6, 8))
                ttk.Label(ex_box, background=PANEL, style="Panel.TLabel",
                          text=f"💡 {suggested} concentre la majorité des alertes (faux positifs de jeux/logiciels). "
                               f"L'exclure des prochains scans ?").pack(side="left", padx=8, pady=8)
                def add_excl(_s=suggested):
                    self.config.set("exclusions", list(self.config.get("exclusions", [])) + [_s])
                    self.engine.exclusions = [str(x).lower() for x in self.config.get("exclusions", [])]
                    self._toast("✔  Exclusion ajoutée", f"{ _s } ne sera plus scanné.", CLEAN)
                    self._show_results(self.last_result)
                self._btn(ex_box, "✔  Exclure ce dossier", add_excl, accent=True, width=20).pack(side="right", padx=8, pady=6)

        # ------------------------------------------------- panneau recommandations
        if result.threats:
            recs = recommend_all(result.threats)
            rec_box = ttk.Frame(self.results_frame, style="Panel.TFrame")
            rec_box.pack(fill="x", pady=(6, 10))
            head_rec = ttk.Frame(rec_box)
            head_rec.pack(fill="x")
            ttk.Label(head_rec, text=f"💡 Que faire ?  {summary_line(recs)}",
                      style="Panel.TLabel", background=PANEL, font=FONT_BIG).pack(side="left", padx=8, pady=(8, 4))
            self._btn(head_rec, "🗃 Appliquer les isolements recommandés", lambda: self._apply_recommendations(recs), accent=True, width=36).pack(side="right", padx=8, pady=(8, 4))
            rec_tree = ttk.Treeview(rec_box, columns=("action", "title", "path"), show="headings", height=5)
            for c, label, w in [("action", "Action recommandée", 210), ("title", "Pourquoi", 260), ("path", "Fichier", 380)]:
                rec_tree.heading(c, text=label)
                rec_tree.column(c, width=w, anchor="w")
            for r in recs[:30]:
                rec_tree.insert("", "end", values=(r.action_label, r.title, r.path), tags=(r.action,))
                rec_tree.tag_configure("quarantine", foreground=SEV_COLORS["critical"])
                rec_tree.tag_configure("review", foreground=SEV_COLORS["medium"])
                rec_tree.tag_configure("keep", foreground=CLEAN)
            rec_tree.pack(fill="x", padx=8, pady=(0, 8))

        cols = ("severity", "name", "category", "layer", "score", "path")
        tree = ttk.Treeview(self.results_frame, columns=cols, show="headings", height=12)
        for c, label, w in [("severity", "Sévérité", 80), ("name", "Menace", 200), ("category", "Catégorie", 120),
                            ("layer", "Détection", 120), ("score", "Score", 55), ("path", "Fichier", 340)]:
            tree.heading(c, text=label)
            tree.column(c, width=w, anchor="w")
        for t in result.threats:
            tree.insert("", "end", values=(t.severity.upper(), t.name, t.category, t.layer, t.score, t.path),
                        tags=(t.severity,))
            tree.tag_configure(t.severity, foreground=SEV_COLORS.get(t.severity, TEXT))
        vsb = ttk.Scrollbar(self.results_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="top", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        # panneau de détails de la menace sélectionnée (carte arrondie + action)
        detail_card = Card(self.results_frame, bg=PANEL2, radius=14)
        detail_card.pack(fill="x", pady=(10, 0))
        detail_card.configure(height=110)
        df = detail_card.inner
        detail = ttk.Label(df, text="👆  Cliquez sur une alerte dans la liste pour voir le détail du fichier.",
                           style="PanelDim.TLabel", background=PANEL2, wraplength=620, justify="left")
        detail.pack(anchor="w", padx=12, pady=(10, 4))
        quar_btn = self._btn(df, "🗃  ISOLER CE FICHIER", lambda: None, accent=True, width=22)
        quar_btn.pack(anchor="w", padx=12, pady=(0, 10))
        quar_btn.set_state("disabled")

        def on_select(_e):
            sel = tree.selection()
            if not sel:
                return
            vals = tree.item(sel[0], "values")
            t = next((x for x in result.threats if x.path == vals[5] and x.name == vals[1]), None)
            if not t:
                return
            detail.config(text=f"{t.name} — {t.severity.upper()} (score {t.score})\n"
                              f"Fichier : {t.path}\nCouche : {t.layer} | Catégorie : {t.category}\n{t.details}",
                          foreground=SEV_COLORS.get(t.severity, TEXT))
            if "::" not in t.path:
                quar_btn.set_command(lambda tt=t: self._quarantine_one(tt))
                quar_btn.set_state("normal")
            else:
                quar_btn.set_command(None)
                quar_btn.set_state("disabled")
        tree.bind("<<TreeviewSelect>>", on_select)

    # --------------------------------------------------- historique
    def _show_history(self):
        self._set_active_page('history')
        self._clear_content()
        ttk.Label(self.content, text="📜  Historique des scans", style="Title.TLabel").pack(anchor="w", pady=(10, 12))
        if not self._history:
            ttk.Label(self.content, text="Aucun scan dans l'historique.", style="Dim.TLabel").pack(anchor="w")
        else:
            cols = ("date", "label", "files", "threats", "duration", "paths")
            tree = ttk.Treeview(self.content, columns=cols, show="headings", height=16)
            for c, label, w in [("date", "Date", 150), ("label", "Type", 140), ("files", "Fichiers", 80),
                                ("threats", "Menaces", 80), ("duration", "Durée (s)", 80), ("paths", "Cibles", 380)]:
                tree.heading(c, text=label)
                tree.column(c, width=w, anchor="w")
            for h in self._history:
                tag = "danger" if h["threats"] else "clean"
                tree.insert("", "end", values=(h["date"], h["label"], h["files"], h["threats"], h["duration"],
                                               "; ".join(h["paths"])[:80]), tags=(tag,))
                tree.tag_configure("danger", foreground=SEV_COLORS["high"])
                tree.tag_configure("clean", foreground=CLEAN)
            tree.pack(fill="both", expand=True)
            detail = ttk.Label(self.content, text="Cliquez sur un scan pour voir le détail des alertes.",
                               style="Dim.TLabel", wraplength=680, justify="left")
            detail.pack(anchor="w", pady=(8, 0))

            def on_hist_select(_e):
                sel = tree.selection()
                if not sel:
                    return
                h = self._history[tree.index(sel[0])]
                sev = ", ".join(f"{k}: {v}" for k, v in sorted(h.get("severity", {}).items())) or "aucune"
                rules = ", ".join(f"{n}×{c}" for n, c in h.get("top_rules", [])) or "aucune"
                detail.config(text=f"{h['date']} — {h['label']}\n"
                                  f"{h['files']} fichiers analysés, {h['threats']} alerte(s) sur "
                                  f"{h.get('distinct_files', '?')} fichier(s) distinct(s)\n"
                                  f"Sévérités : {sev}\nRègles principales : {rules}")
            tree.bind("<<TreeviewSelect>>", on_hist_select)
        bar = ttk.Frame(self.content)
        bar.pack(anchor="w", pady=12)
        self._btn(bar, "🗑  Vider l'historique", self._clear_history).pack(side="left", padx=(0, 8))
        self._btn(bar, "← Retour", self._show_home).pack(side="left")

    def _clear_history(self):
        if messagebox.askyesno("Confirmation", "Vider tout l'historique des scans ?"):
            self._history = []
            self._save_history()
            self._show_history()

    # ------------------------------------------------- protection avancée
    def _show_advanced(self):
        from .webprotect import WebProtector
        from .ransomguard import RansomGuard
        from .process_monitor import ProcessMonitor
        self._set_active_page('advanced')
        self._clear_content()
        ttk.Label(self.content, text="🛡  Protection avancée", style="Title.TLabel").pack(anchor="w", pady=(10, 12))

        # vérification de lien
        box = ttk.Frame(self.content, style="Panel.TFrame")
        box.pack(fill="x", anchor="w", pady=(0, 14))
        ttk.Label(box, text="🌐  Vérifier un lien (anti-phishing) :", style="Panel.TLabel", background=PANEL).pack(anchor="w", padx=10, pady=(8, 4))
        row = ttk.Frame(box); row.pack(fill="x", padx=10, pady=(0, 8))
        url_var = tk.StringVar()
        ttk.Entry(row, textvariable=url_var, width=60).pack(side="left", padx=(0, 8))
        res_label = ttk.Label(box, text="", style="PanelDim.TLabel", background=PANEL)
        res_label.pack(anchor="w", padx=10, pady=(0, 8))
        def check_url():
            r = WebProtector(self.config).check_url(url_var.get())
            res_label.config(text=f"{'🚫 BLOQUÉ' if r['blocked'] else '✔ autorisé'} — {r['url']}" + (f" ({r['reason']})" if r["reason"] else ""),
                             foreground=SEV_COLORS["critical"] if r["blocked"] else CLEAN)
        self._btn(row, "Vérifier", check_url, accent=True, width=10).pack(side="left")

        # ransomguard + moniteur de processus
        self._ransomguard: RansomGuard | None = None
        self._procmon: ProcessMonitor | None = None
        rg_var = tk.BooleanVar(value=False)
        pm_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.content, text="🚨  RansomGuard sur le dossier Documents (détecte le chiffrement massif)",
                        variable=rg_var, command=lambda: self._toggle_ransomguard(rg_var.get())).pack(anchor="w", pady=4)
        ttk.Checkbutton(self.content, text="🔎  Moniteur de processus (processus non signés depuis Temp/Downloads)",
                        variable=pm_var, command=lambda: self._toggle_procmon(pm_var.get())).pack(anchor="w", pady=4)
        ttk.Label(self.content, text="💡  Extension navigateur : extensions/chrome/ + serveur local "
                                     "(python sentinelav.py --serve-webprotect)", style="Dim.TLabel",
                  wraplength=640).pack(anchor="w", pady=(10, 4))
        self._btn(self.content, "← Retour", self._show_home).pack(anchor="w", pady=12)

    def _toggle_ransomguard(self, on: bool):
        from .ransomguard import RansomGuard
        if on:
            self._ransomguard = RansomGuard(
                self.engine,
                on_alert=lambda info: self.ui_queue.put((MSG_THREAT, Threat(
                    path="; ".join(info["files"][:5]), name="Ransomware suspect !",
                    category="ransomware", severity="critical", layer="ransomguard",
                    score=100, details=info["message"]))))
            self._ransomguard.start(Path.home() / "Documents")
            self._toast("🚨  RansomGuard actif", "Surveillance du dossier Documents contre le chiffrement massif.", SEV_COLORS["critical"])
        else:
            if self._ransomguard:
                self._ransomguard.stop()
            self._toast("🚨  RansomGuard arrêté", "", TEXT_DIM)

    def _toggle_procmon(self, on: bool):
        from .process_monitor import ProcessMonitor
        if on:
            self._procmon = ProcessMonitor(
                self.engine,
                on_alert=lambda i: self.ui_queue.put((MSG_THREAT, Threat(
                    path=i["path"], name=f"Processus suspect : {i['process']}",
                    category="process", severity="high", layer="process-monitor",
                    score=70, details=f"non signé, lancé depuis un dossier à risque. Signé={i['signed']}"))))
            self._procmon.start()
            self._toast("🔎  Moniteur de processus actif", "", CLEAN)
        else:
            if self._procmon:
                self._procmon.stop()

    # --------------------------------------------------- paramètres
    def _show_settings(self):
        self._set_active_page('settings')
        self._clear_content()
        ttk.Label(self.content, text="⚙  Paramètres", style="Title.TLabel").pack(anchor="w", pady=(10, 16))

        box = ttk.Frame(self.content, style="Panel.TFrame")
        box.pack(anchor="w", fill="x", pady=(0, 12))

        ttk.Label(box, text="Dossier de quarantaine :", style="Panel.TLabel", background=PANEL).grid(row=0, column=0, sticky="w", padx=10, pady=8)
        ttk.Label(box, text=str(self.config.get("quarantine_dir")), style="PanelDim.TLabel", background=PANEL).grid(row=0, column=1, sticky="w", padx=10, pady=8)

        ttk.Label(box, text="Intervalle du moniteur (s) :", style="Panel.TLabel", background=PANEL).grid(row=1, column=0, sticky="w", padx=10, pady=8)
        interval_var = tk.DoubleVar(value=float(self.config.get("monitor_interval", 3.0)))
        ttk.Spinbox(box, from_=1, to=60, increment=0.5, textvariable=interval_var, width=8).grid(row=1, column=1, sticky="w", padx=10, pady=8)

        ttk.Label(box, text="Threads de scan :", style="Panel.TLabel", background=PANEL).grid(row=2, column=0, sticky="w", padx=10, pady=8)
        workers_var = tk.IntVar(value=int(self.config.get("scan_workers", 8)))
        ttk.Spinbox(box, from_=1, to=32, increment=1, textvariable=workers_var, width=8).grid(row=2, column=1, sticky="w", padx=10, pady=8)

        def apply_settings():
            self.config.set("monitor_interval", float(interval_var.get()))
            self.config.set("scan_workers", int(workers_var.get()))
            self.monitor.interval = float(interval_var.get())
            self.engine.workers = int(workers_var.get())
            self._toast("⚙  Paramètres enregistrés", "Intervalle du moniteur et threads de scan mis à jour.", CLEAN)
        self._btn(box, "💾  Appliquer", apply_settings, accent=True, width=12).grid(row=3, column=0, padx=10, pady=10)

        # ---- scan planifié ----
        ttk.Label(box, text="Scan automatique quotidien :", style="Panel.TLabel", background=PANEL).grid(row=4, column=0, sticky="w", padx=10, pady=8)
        sched_var = tk.BooleanVar(value=bool(self.config.get("schedule_enabled", False)))
        hour_var = tk.IntVar(value=int(self.config.get("schedule_hour", 9)))
        min_var = tk.IntVar(value=int(self.config.get("schedule_minute", 0)))
        sched_frame = ttk.Frame(box)
        sched_frame.grid(row=4, column=1, sticky="w", padx=10, pady=8)
        ttk.Checkbutton(sched_frame, text="activé à", variable=sched_var).pack(side="left")
        ttk.Spinbox(sched_frame, from_=0, to=23, width=3, textvariable=hour_var).pack(side="left", padx=(4, 2))
        ttk.Label(sched_frame, text="h", background=PANEL, style="Panel.TLabel").pack(side="left")
        ttk.Spinbox(sched_frame, from_=0, to=59, width=3, textvariable=min_var).pack(side="left", padx=(4, 2))
        ttk.Label(sched_frame, text="min (scan rapide)", background=PANEL, style="Panel.TLabel").pack(side="left", padx=(4, 0))

        def apply_schedule():
            self.config.set("schedule_enabled", bool(sched_var.get()))
            self.config.set("schedule_hour", int(hour_var.get()))
            self.config.set("schedule_minute", int(min_var.get()))
            self.config.set("schedule_type", "quick")
            if sched_var.get():
                self.scheduler.start()
            else:
                self.scheduler.stop()
            self._toast("🕘  Scan planifié", "Programmation enregistrée." if sched_var.get() else "Scan planifié désactivé.", CLEAN)
        self._btn(box, "💾  Programmer", apply_schedule, width=12).grid(row=5, column=0, padx=10, pady=10)

        # ---- mise à jour des signatures ----
        ttk.Label(box, text="Base de signatures :", style="Panel.TLabel", background=PANEL).grid(row=6, column=0, sticky="w", padx=10, pady=8)
        ttk.Label(box, text=f"{len(self.engine.db.hash_rules)} hash / {len(self.engine.db.string_rules)} règles",
                  style="PanelDim.TLabel", background=PANEL).grid(row=6, column=1, sticky="w", padx=10, pady=8)

        def do_update():
            def work():
                url = self.config.get("signature_update_url") or DEFAULT_UPDATE_URL
                stats = update_signatures(url)
                if stats.get("ok"):
                    self.config.set("last_signature_update", time.time())
                    self.engine.db = __import__("sentinel.signatures", fromlist=["SignatureDB"]).SignatureDB()
                    self.after(0, lambda: self._toast("🔄 Signatures mises à jour",
                                                      f"+{stats['hashes_added']} hash, +{stats['strings_added']} règles", CLEAN))
                else:
                    self.after(0, lambda: self._toast("🔄 Mise à jour échouée",
                                                      f"Base locale conservée. ({stats.get('error', '?')})", SEV_COLORS["high"]))
            threading.Thread(target=work, daemon=True).start()
        self._btn(box, "🔄  Mettre à jour maintenant", do_update, width=24).grid(row=7, column=0, padx=10, pady=10)

        # ---- accessibilité & apparence (P0) ----
        ttk.Label(box, text="Thème :", style="Panel.TLabel", background=PANEL).grid(row=8, column=0, sticky="w", padx=10, pady=8)
        theme_var = tk.StringVar(value=self.config.get("theme", "dark"))
        ttk.Combobox(box, textvariable=theme_var, values=["dark", "light", "contrast"], state="readonly", width=10).grid(row=8, column=1, sticky="w", padx=10, pady=8)

        ttk.Label(box, text="Langue :", style="Panel.TLabel", background=PANEL).grid(row=9, column=0, sticky="w", padx=10, pady=8)
        lang_var = tk.StringVar(value=self.config.get("lang", "fr"))
        ttk.Combobox(box, textvariable=lang_var, values=["fr", "en"], state="readonly", width=10).grid(row=9, column=1, sticky="w", padx=10, pady=8)

        ttk.Label(box, text="Taille du texte :", style="Panel.TLabel", background=PANEL).grid(row=10, column=0, sticky="w", padx=10, pady=8)
        scale_var = tk.DoubleVar(value=float(self.config.get("font_scale", 1.0)))
        ttk.Spinbox(box, from_=0.8, to=2.0, increment=0.1, textvariable=scale_var, width=6).grid(row=10, column=1, sticky="w", padx=10, pady=8)

        ttk.Label(box, text="Réputation VirusTotal :", style="Panel.TLabel", background=PANEL).grid(row=11, column=0, sticky="w", padx=10, pady=8)
        rep_var = tk.BooleanVar(value=bool(self.config.get("reputation_enabled", False)))
        ttk.Checkbutton(box, text="activée (envoie uniquement le hash SHA-256)", variable=rep_var).grid(row=11, column=1, sticky="w", padx=10, pady=8)

        def apply_a11y():
            self.config.set("theme", theme_var.get())
            self.config.set("lang", lang_var.get())
            self.config.set("font_scale", float(scale_var.get()))
            self.config.set("reputation_enabled", bool(rep_var.get()))
            set_lang(lang_var.get())
            self.engine.reputation.enabled = bool(rep_var.get())
            self._apply_theme()
        self._btn(box, "🎨  Appliquer thème/langue", apply_a11y, accent=True, width=22).grid(row=12, column=0, padx=10, pady=10)

        # exclusions
        ttk.Label(self.content, text="Exclusions de scan (sous-chaînes de chemins) :", style="Panel.TLabel",
                  background=PANEL).pack(anchor="w", pady=(8, 4))
        excl_frame = ttk.Frame(self.content)
        excl_frame.pack(anchor="w", fill="x")
        excl_list = tk.Listbox(excl_frame, height=5, bg=PANEL2, fg=TEXT, font=FONT, relief="flat",
                               highlightthickness=0, selectbackground=ACCENT)
        excl_list.pack(side="left", fill="x", expand=True)
        for e in self.config.get("exclusions", []):
            excl_list.insert("end", e)
        entry = ttk.Entry(excl_frame, width=30)
        entry.pack(side="left", padx=(8, 4))

        def add_excl():
            v = entry.get().strip()
            if v and v not in excl_list.get(0, "end"):
                excl_list.insert("end", v)
                self.config.set("exclusions", list(excl_list.get(0, "end")))
                self.engine.exclusions = [str(x).lower() for x in self.config.get("exclusions", [])]
                entry.delete(0, "end")

        def del_excl():
            for i in reversed(excl_list.curselection()):
                excl_list.delete(i)
            self.config.set("exclusions", list(excl_list.get(0, "end")))
            self.engine.exclusions = [str(x).lower() for x in self.config.get("exclusions", [])]

        btns = ttk.Frame(excl_frame)
        btns.pack(side="left", padx=(4, 0))
        self._btn(btns, "+", add_excl, width=3).pack(pady=2)
        self._btn(btns, "−", del_excl, width=3).pack(pady=2)

        self._btn(self.content, "← Retour", self._show_home).pack(anchor="w", pady=16)

    # --------------------------------------------------- quarantaine
    def show_quarantine(self):
        self._set_active_page('quarantine')
        self._clear_content()
        ttk.Label(self.content, text="🗃  Quarantaine", style="Title.TLabel").pack(anchor="w", pady=(10, 12))
        items = self.qm.list_quarantined()
        if not items:
            ttk.Label(self.content, text="Aucun fichier en quarantaine.", style="Dim.TLabel").pack(anchor="w")
            self._btn(self.content, "← Retour", self._show_home).pack(anchor="w", pady=20)
            return
        cols = ("threat", "severity", "original_path", "quarantined_at")
        tree = ttk.Treeview(self.content, columns=cols, show="headings", height=16)
        for c, label, w in [("threat", "Menace", 200), ("severity", "Sévérité", 90),
                            ("original_path", "Chemin d'origine", 420), ("quarantined_at", "Date", 160)]:
            tree.heading(c, text=label)
            tree.column(c, width=w, anchor="w")
        for it in items:
            tree.insert("", "end", values=(it["threat"], it["severity"].upper(), it["original_path"], it["quarantined_at"]),
                        tags=(it["severity"],))
            tree.tag_configure(it["severity"], foreground=SEV_COLORS.get(it["severity"], TEXT))
        tree.pack(fill="both", expand=True)
        btns = ttk.Frame(self.content)
        btns.pack(anchor="w", pady=12)
        self._btn(btns, "↩  Restaurer la sélection", lambda: self._quarantine_action(tree, "restore")).pack(side="left", padx=(0, 8))
        self._btn(btns, "🗑  Supprimer définitivement", lambda: self._quarantine_action(tree, "delete")).pack(side="left", padx=(0, 8))
        self._btn(btns, "← Retour", self._show_home).pack(side="left")

    def _quarantine_action(self, tree, action):
        sel = tree.selection()
        if not sel:
            messagebox.showinfo("Quarantaine", "Sélectionnez d'abord un fichier.")
            return
        for item in sel:
            qfile = self.qm.list_quarantined()[tree.index(item)]["quarantined_file"]
            if action == "restore":
                self.qm.restore(qfile)
            else:
                if messagebox.askyesno("Confirmation", "Suppression définitive et irréversible ?"):
                    self.qm.delete_permanently(qfile)
        self.show_quarantine()

    # ------------------------------------------------------- actions scan
    def _run_scan(self, targets: list[str], label: str):
        if self._scan_thread and self._scan_thread.is_alive():
            return
        self._set_buttons_state(False)
        self._scan_label = label
        self._build_scan_view(label)
        self._scan_start = time.time()

        def work():
            total = self.engine.count_files(targets)
            dirs = self.engine.collect_dirs(targets)
            self.ui_queue.put((MSG_TOTAL, (label, total, targets, dirs)))

            def cb(done, _tot, cur):
                if done % 10 == 0 or done == total or total <= 100:
                    self.ui_queue.put((MSG_PROGRESS, (label, done, total, cur)))
            # moins de threads en mode GUI : le regex pur Python des règles
            # prend le GIL, trop de threads rendraient l'interface saccadée
            res = self.engine.scan(targets, progress=cb, workers=min(4, self.engine.workers))
            self.ui_queue.put((MSG_PROGRESS, (label, total, total, "")))
            self.ui_queue.put((MSG_DONE, (res, label)))

        self._scan_thread = threading.Thread(target=work, daemon=True)
        self._scan_thread.start()
        self.btn_stop.set_state("normal")

    def _finish_scan(self, result: ScanResult, label: str):
        self.last_result = result
        self._set_buttons_state(True)
        self._add_history(label, result)
        if result.cancelled:
            self._toast("⏹  Scan interrompu",
                        f"{result.files_scanned} / {result.total} fichiers analysés avant l'arrêt. "
                        f"Le cache permet de reprendre sans rien refaire.", SEV_COLORS["medium"])
        if self._scan_view_active:
            # l'utilisateur est toujours sur la vue de scan : on affiche les résultats
            self._scan_view_active = False
            if self.progress.winfo_exists():
                self.progress.config(value=self.progress.cget("maximum"))
                if getattr(self, "pct_label", None) and self.pct_label.winfo_exists():
                    self.pct_label.config(text="100 %")
            if self.scan_status.winfo_exists():
                if result.cancelled:
                    self.scan_status.config(text=f"⏹  {label} interrompu — {result.files_scanned} / {result.total} fichiers "
                                                 f"({len(result.threats)} alerte(s) trouvée(s) avant l'arrêt)")
                else:
                    self.scan_status.config(text=f"{label} terminé — {result.summary()}")
            if self.cur_path_label is not None and self.cur_path_label.winfo_exists():
                self.cur_path_label.config(text="Analyse terminée.")
            self._show_results(result)
        # sinon : on ne touche à AUCUNE page affichée, simple notification
        if not result.cancelled:
            if result.threats:
                self._toast("⚠  Scan terminé", f"{len(result.threats)} alerte(s) détectée(s) — voir l'historique.",
                            SEV_COLORS["high"])
            else:
                self._toast("✔  Scan terminé", "Aucune menace détectée.", CLEAN)

    def _set_buttons_state(self, enabled: bool):
        for b in (self.btn_quick, self.btn_full, self.btn_custom):
            b.set_state("normal" if enabled else "disabled")
        running = self._scan_thread is not None and self._scan_thread.is_alive()
        self.btn_stop.set_state("normal" if running else "disabled")

    def start_quick(self):
        targets = self.engine.quick_targets()
        if not targets:
            messagebox.showinfo("Scan rapide", "Aucun dossier sensible trouvé.")
            return
        self._run_scan(targets, "Scan rapide")

    def start_full(self):
        import string
        targets = [f"{d}:/" for d in string.ascii_uppercase if Path(f"{d}:/").exists()]
        if not targets:
            messagebox.showinfo("Scan complet", "Aucun lecteur détecté.")
            return
        if not messagebox.askyesno("Scan complet", f"Analyser {len(targets)} lecteur(s) entier(s) ? Cela peut prendre longtemps."):
            return
        self._run_scan(targets, "Scan complet")

    def start_custom(self):
        folder = filedialog.askdirectory(title="Choisir un dossier à scanner")
        if folder:
            self._run_scan([folder], "Scan personnalisé")

    def toggle_monitor(self):
        if self.monitor.running:
            self.monitor.stop()
            self.btn_monitor.set_text("👁  Temps réel : OFF")
            self.status_dot.config(text="● Protection inactive", foreground=TEXT_DIM)
        else:
            folder = self._last_monitor_dir or filedialog.askdirectory(title="Dossier à surveiller en temps réel")
            if not folder:
                return
            self._last_monitor_dir = folder
            self.monitor.start(folder)
            self.btn_monitor.set_text("👁  Temps réel : ON")
            self.status_dot.config(text=f"● Surveillance active sur {Path(folder).name}", foreground=CLEAN)

    def _apply_recommendations(self, recs):
        """Isole d'un clic tous les fichiers pour lesquels la recommandation est 'quarantine'."""
        targets = [r for r in recs if r.action == "quarantine" and "::" not in r.path]
        moved = 0
        for r in targets:
            if self.qm.quarantine(r.path, r.title, r.severity):
                moved += 1
        self._toast("🗃 Recommandations appliquées",
                    f"{moved} fichier(s) isolé(s) en quarantaine. Les autres alertes sont à vérifier ou sans danger.",
                    SEV_COLORS["critical"] if moved else CLEAN)
        if self.last_result:
            self._show_results(self.last_result)

    def quarantine_all(self, result: ScanResult):
        paths = sorted({t.path for t in result.threats})
        moved = 0
        for p in paths:
            t = next(x for x in result.threats if x.path == p)
            if "::" not in p and self.qm.quarantine(p, t.name, t.severity):
                moved += 1
        messagebox.showinfo("Quarantaine", f"{moved} fichier(s) isolé(s).")
        self._show_home()

    def _quarantine_one(self, threat):
        """Isole un seul fichier depuis le panneau de détails."""
        if self.qm.quarantine(threat.path, threat.name, threat.severity):
            self._toast("🗃  Fichier isolé", threat.path, SEV_COLORS.get(threat.severity, ACCENT))
        else:
            messagebox.showerror("Erreur", "Impossible de déplacer le fichier.")

    def _quarantine_selection(self, tree):
        sel = tree.selection()
        if not sel:
            messagebox.showinfo("Quarantaine", "Sélectionnez d'abord une alerte.")
            return
        vals = tree.item(sel[0], "values")
        path, name, sev = vals[5], vals[1], vals[0].lower()
        if "::" in path:
            messagebox.showinfo("Quarantaine", "Impossible de quartainer un membre d'archive individuellement.")
            return
        dest = self.qm.quarantine(path, name, sev)
        if dest:
            self._toast("🗃  Fichier en quarantaine", path, SEV_COLORS.get(sev, ACCENT))
        else:
            messagebox.showerror("Erreur", "Impossible de déplacer le fichier.")


def _hide_console_window():
    """Cache la fenêtre console Windows si l'app a été lancée avec python.exe."""
    if sys.platform == "win32":
        try:
            import ctypes
            hwnd = ctypes.windll.kernel32.GetConsoleWindow()
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE
        except Exception:
            pass


def launch_gui() -> int:
    _hide_console_window()
    app = SentinelApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(launch_gui())
