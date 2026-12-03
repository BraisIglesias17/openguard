"""Clase base de los monitores periódicos (cada uno en su propio hilo)."""
from __future__ import annotations

import logging
import threading
from typing import TYPE_CHECKING

from ..events import Alert, Severity

if TYPE_CHECKING:
    from ..engine import Engine

log = logging.getLogger(__name__)


class Monitor(threading.Thread):
    category = "system"
    config_key = ""
    default_interval = 10.0

    def __init__(self, engine: "Engine"):
        super().__init__(name=f"openguard-{self.config_key or self.category}", daemon=True)
        self.engine = engine
        self.config = engine.config
        self._stop_event = threading.Event()
        self.status = "detenido"

    @property
    def interval(self) -> float:
        return float(self.config.get(f"{self.config_key}.interval", self.default_interval))

    def setup(self) -> None:
        """Inicialización (línea base); se ejecuta una vez en el hilo del monitor."""

    def tick(self) -> None:
        raise NotImplementedError

    def run(self) -> None:
        self.status = "activo"
        try:
            self.setup()
        except Exception as exc:
            log.exception("Error inicializando %s", self.name)
            self.status = f"error: {exc}"
            return
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:
                log.exception("Error en %s", self.name)
                self.status = f"error: {exc}"
            self._stop_event.wait(self.interval)
        self.status = "detenido"

    def stop(self) -> None:
        self._stop_event.set()

    def alert(self, severity: Severity, title: str, detail: str = "", target: dict | None = None,
              actions: list[str] | None = None, dedup: str | None = None, category: str | None = None) -> None:
        self.engine.publish(Alert(category=category or self.category, severity=severity, title=title, detail=detail,
                                  target=target or {}, actions=actions or [], dedup=dedup))
