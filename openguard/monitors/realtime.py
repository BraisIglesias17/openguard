"""Protección en tiempo real: escanea cada fichero nuevo o modificado en las carpetas vigiladas."""
from __future__ import annotations

import logging
import os
import threading
import time
import warnings
from pathlib import Path
from typing import TYPE_CHECKING

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..scanner.file_scanner import INCOMPLETE_DOWNLOAD_EXT

if TYPE_CHECKING:
    from ..engine import Engine

log = logging.getLogger(__name__)
# watchdog avisa (inofensivamente) cuando un subdirectorio ya está vigilado por otra ruta
warnings.filterwarnings("ignore", message="Callback with id", category=RuntimeWarning)
SETTLE_SECONDS = 1.5  # espera a que el fichero deje de escribirse


class _Handler(FileSystemEventHandler):
    def __init__(self, owner: "RealtimeProtection"):
        self.owner = owner

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner.enqueue(event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner.enqueue(event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner.enqueue(event.dest_path)


class RealtimeProtection:
    def __init__(self, engine: "Engine"):
        self.engine = engine
        self._observer: Observer | None = None
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self.watched: list[str] = []
        self.status = "detenido"
        self.files_scanned = 0

    def enqueue(self, path: str | bytes) -> None:
        path = os.fsdecode(path)
        if Path(path).suffix.lower() in INCOMPLETE_DOWNLOAD_EXT:
            return  # descarga incompleta: se escaneará al renombrarse
        with self._lock:
            self._pending[path] = time.time()

    def start(self) -> None:
        cfg = self.engine.config
        self._observer = Observer()
        self.watched = []
        entries = [(p, True) for p in cfg.get("realtime.paths", [])]
        entries += [(p, False) for p in cfg.get("realtime.shallow_paths", [])]
        for raw, recursive in entries:
            path = os.path.expanduser(raw)
            if os.path.isdir(path):
                try:
                    self._observer.schedule(_Handler(self), path, recursive=recursive)
                    self.watched.append(path)
                except OSError as exc:  # p. ej. límite de inotify
                    log.warning("No se puede vigilar %s: %s", path, exc)
        self._observer.start()
        self._stop.clear()
        self._worker = threading.Thread(target=self._loop, name="openguard-realtime", daemon=True)
        self._worker.start()
        self.status = f"activo ({len(self.watched)} carpetas)"

    def stop(self) -> None:
        self._stop.set()
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=5)
        self.status = "detenido"

    def _loop(self) -> None:
        while not self._stop.is_set():
            now = time.time()
            with self._lock:
                ready = [p for p, t in self._pending.items() if now - t >= SETTLE_SECONDS]
                for p in ready:
                    del self._pending[p]
            for path in ready:
                self._scan(path)
            self._stop.wait(0.5)

    def _scan(self, path: str) -> None:
        if not os.path.isfile(path):
            return
        result = self.engine.scanner.scan_file(path)
        self.files_scanned += 1
        if result.is_threat:
            self.engine.alert_from_scan(result, source="Protección en tiempo real")
