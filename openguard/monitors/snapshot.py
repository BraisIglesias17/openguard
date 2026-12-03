"""Monitores basados en instantáneas: comparan el estado actual con una línea base guardada."""
from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path

from ..events import Severity
from .base import Monitor

log = logging.getLogger(__name__)


def fingerprint_file(path: str | Path) -> str:
    """Huella del contenido de un fichero; si no es legible, se usan metadatos."""
    path = Path(path)
    try:
        if path.is_symlink():
            return "link:" + os.readlink(path)
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while chunk := fh.read(1024 * 1024):
                h.update(chunk)
        return "sha256:" + h.hexdigest()
    except PermissionError:
        try:
            st = path.stat()
            return f"meta:{st.st_size}:{int(st.st_mtime)}:{st.st_mode:o}"
        except OSError:
            return "unreadable"
    except OSError:
        return "unreadable"


def fingerprint_paths(paths: list[str], max_depth: int = 2) -> dict[str, str]:
    """Huellas de ficheros y del contenido de directorios (hasta max_depth niveles)."""
    out: dict[str, str] = {}
    for raw in paths:
        root = Path(os.path.expanduser(raw))
        if root.is_file() or root.is_symlink():
            out[str(root)] = fingerprint_file(root)
        elif root.is_dir():
            base_depth = len(root.parts)
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                if len(Path(dirpath).parts) - base_depth >= max_depth:
                    dirnames[:] = []
                for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
                    full = os.path.join(dirpath, name)
                    out[full] = fingerprint_file(full)
    return out


class SnapshotMonitor(Monitor):
    baseline_key = ""

    def collect(self) -> dict[str, str]:
        raise NotImplementedError

    def severity_for(self, key: str, change: str) -> Severity:
        return Severity.MEDIUM

    def describe(self, key: str, change: str, old: str | None, new: str | None) -> tuple[str, str, dict]:
        raise NotImplementedError

    def setup(self) -> None:
        if self.engine.db.kv_get(self.baseline_key) is None:
            self.rebaseline()

    def rebaseline(self) -> None:
        self.engine.db.kv_set(self.baseline_key, self.collect())

    def tick(self) -> None:
        baseline: dict[str, str] = self.engine.db.kv_get(self.baseline_key, {}) or {}
        current = self.collect()
        changes = []
        for key, value in current.items():
            if key not in baseline:
                changes.append((key, "added", None, value))
            elif baseline[key] != value:
                changes.append((key, "changed", baseline[key], value))
        for key in baseline.keys() - current.keys():
            changes.append((key, "removed", baseline[key], None))
        for key, change, old, new in changes:
            severity = self.severity_for(key, change)
            if severity <= Severity.INFO:
                continue
            title, detail, target = self.describe(key, change, old, new)
            severity = max(severity, target.pop("_severity", severity))
            self.alert(severity, title, detail, target, target.pop("_actions", []),
                       dedup=f"{self.baseline_key}|{key}|{new}")
        if changes:
            self.engine.db.kv_set(self.baseline_key, current)
