"""Moniteur natif multi-OS :
- Linux  : inotify via ctypes (événements noyau, zéro polling)
- autres OS : repli sur le polling (monitor.py)
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct
import sys
import threading
import time
from pathlib import Path

IS_LINUX = sys.platform.startswith("linux")

if IS_LINUX:
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    IN_ACCESS = 0x00000001
    IN_MODIFY = 0x00000002
    IN_CREATE = 0x00000100
    IN_DELETE = 0x00000200
    IN_MOVED_TO = 0x00000080
    IN_MOVED_FROM = 0x00000040
    WATCH_MASK = IN_MODIFY | IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM


class InotifyMonitor:
    """Surveille un dossier via inotify (Linux). Bloque dans wait_event()."""

    def __init__(self, directory: str | Path):
        self.dir = str(directory)
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 a échoué")
        self.wd = {}
        self._add_watch(self.dir)

    def _add_watch(self, path: str):
        wd = libc.inotify_add_watch(self.fd, path.encode(), WATCH_MASK)
        if wd >= 0:
            self.wd[wd] = path

    def events(self, timeout: float = 1.0):
        """Générateur d'événements (path, kind)."""
        import select
        while True:
            r, _, _ = select.select([self.fd], [], [], timeout)
            if not r:
                yield None, "timeout"
                continue
            buf = os.read(self.fd, 65536)
            i = 0
            while i < len(buf):
                wd, mask, _cookie, length = struct.unpack_from("iIII", buf, i)
                name = buf[i + 16:i + 16 + length].rstrip(b"\x00").decode("utf-8", "replace")
                i += 16 + length
                base = self.wd.get(wd, self.dir)
                full = os.path.join(base, name) if name else base
                if mask & IN_CREATE and os.path.isdir(full):
                    self._add_watch(full)
                kind = ("create" if mask & (IN_CREATE | IN_MOVED_TO)
                        else "delete" if mask & (IN_DELETE | IN_MOVED_FROM)
                        else "modify")
                yield full, kind

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1
