"""Widgets modernes à coins arrondis pour tkinter (Canvas), zéro dépendance.

- rounded_rect()  : rectangle arrondi sur un Canvas
- Card            : panneau arrondi (fond uni) avec un Frame interne
- RoundButton     : bouton arrondi avec effet hover, cliquable
"""
from __future__ import annotations

import tkinter as tk


def rounded_rect(c: tk.Canvas, x1, y1, x2, y2, r=14, **kw) -> int:
    """Dessine un rectangle à coins arrondis, retourne l'id de la forme."""
    r = min(r, (x2 - x1) / 2, (y2 - y1) / 2)
    points = [
        x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
        x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1,
    ]
    return c.create_polygon(points, smooth=True, **kw)


class Card(tk.Canvas):
    """Panneau à coins arrondis contenant un Frame (`card.inner`)."""

    def __init__(self, master, bg: str, radius: int = 16, **kw):
        super().__init__(master, bg=bg, highlightthickness=0, bd=0, **kw)
        self._bg = bg
        self._radius = radius
        self._rect = None
        self.bind("<Configure>", self._redraw)
        self.inner = tk.Frame(self, bg=bg, highlightthickness=0, bd=0)
        self._win = self.create_window(0, 0, anchor="nw", window=self.inner)

    def _redraw(self, event=None):
        w, h = self.winfo_width(), self.winfo_height()
        if w < 4 or h < 4:
            return
        if self._rect:
            self.delete(self._rect)
        self._rect = rounded_rect(self, 0, 0, w - 1, h - 1, self._radius, fill=self._bg, outline="")
        self.tag_lower(self._rect)
        m = self._radius // 2 + 2
        self.itemconfigure(self._win, width=max(0, w - 2 * m), height=max(0, h - 2 * m))
        self.coords(self._win, m, m)


class RoundButton(tk.Canvas):
    """Bouton à coins arrondis avec hover. Usage : btn = RoundButton(parent, text=..., command=...) ; btn.pack(...)"""

    def __init__(self, master, text: str, command=None, bg: str = "#44403c", fg: str = "#f5f5f4",
                 hover_bg: str = "#57534e", accent: bool = False, accent_bg: str = "#fb923c",
                 accent_fg: str = "#1c1917", radius: int = 12, height: int = 38, width: int = 0, **kw):
        super().__init__(master, highlightthickness=0, bd=0, **kw)
        if width:
            self.configure(width=width)
        self._text = text
        self._command = command
        self._radius = radius
        self._h = height
        self._accent = accent
        self._bg = accent_bg if accent else bg
        self._hover = accent_bg if accent else hover_bg
        self._fg = accent_fg if accent else fg
        self._rect = None
        self._label = None
        self.bind("<Configure>", self._redraw)
        self.bind("<Enter>", lambda e: self._set_color(self._hover))
        self.bind("<Leave>", lambda e: self._set_color(self._bg))
        self.bind("<Button-1>", lambda e: self._command() if self._command else None)

    def _redraw(self, event=None):
        w = self.winfo_width()
        if w < 4:
            return
        if self._rect:
            self.delete(self._rect)
            self.delete(self._label)
        self._rect = rounded_rect(self, 0, 0, w - 1, self._h - 1, self._radius, fill=self._bg, outline="")
        self._label = self.create_text(w / 2, self._h / 2, text=self._text, fill=self._fg,
                                       font=("Segoe UI", 10, "bold"))
        self.configure(height=self._h, width=w)

    def _set_color(self, color: str):
        if self._rect:
            self.itemconfigure(self._rect, fill=color)

    def set_text(self, text: str):
        self._text = text
        if self._label:
            self.itemconfigure(self._label, text=text)

    def set_command(self, command):
        self._command = command

    def set_active(self, active: bool, accent_bg: str = "#fb923c", fg: str = "#f5f5f4"):
        """Met en évidence le bouton actif (navigation)."""
        if active:
            self._bg = accent_bg
            self._fg = fg
        else:
            self._bg = self.master.cget("bg") if hasattr(self.master, "cget") else "#3f3a35"
        self._set_color(self._bg)
        if self._label:
            self.itemconfigure(self._label, fill=self._fg)

    def set_state(self, state: str):
        # "disabled" grise le bouton
        if state == "disabled":
            self.unbind("<Button-1>")
            self._set_color(self._bg)
            if self._label:
                self.itemconfigure(self._label, fill="#78716c")
        else:
            self.bind("<Button-1>", lambda e: self._command() if self._command else None)
            if self._label:
                self.itemconfigure(self._label, fill=self._fg)
