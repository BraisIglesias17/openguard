"""Alertas y bus de eventos entre módulos."""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Callable

log = logging.getLogger(__name__)


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {0: "Info", 1: "Baja", 2: "Media", 3: "Alta", 4: "Crítica"}[int(self)]

    @classmethod
    def parse(cls, value: "str | int | Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[str(value).upper()]


# Acciones de respuesta conocidas
ACTION_QUARANTINE = "quarantine"
ACTION_KILL = "kill"
ACTION_BLOCK_IP = "block_ip"
ACTION_LABELS = {
    ACTION_QUARANTINE: "Poner en cuarentena",
    ACTION_KILL: "Terminar proceso",
    ACTION_BLOCK_IP: "Bloquear IP",
}


@dataclass
class Alert:
    category: str  # file | process | network | intrusion | persistence | integrity | url
    severity: Severity
    title: str
    detail: str = ""
    target: dict = field(default_factory=dict)
    actions: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: float = field(default_factory=time.time)
    status: str = "open"  # open | resolved | ignored
    dedup: str | None = None  # clave de deduplicación personalizada

    def dedup_key(self) -> str:
        if self.dedup:
            return self.dedup
        return f"{self.category}|{self.title}|{json.dumps(self.target, sort_keys=True, default=str)}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = int(self.severity)
        return data

    def __str__(self) -> str:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))
        return f"[{when}] [{self.severity.label}] ({self.category}) {self.title}" + (
            f" — {self.detail}" if self.detail else "")


class EventBus:
    """Publica alertas a los suscriptores, suprimiendo duplicados en una ventana de tiempo."""

    def __init__(self, dedup_seconds: float = 600):
        self.dedup_seconds = dedup_seconds
        self._subscribers: list[Callable[[Alert], None]] = []
        self._recent: dict[str, float] = {}
        self._lock = threading.Lock()

    def subscribe(self, callback: Callable[[Alert], None]) -> None:
        with self._lock:
            self._subscribers.append(callback)

    def unsubscribe(self, callback: Callable[[Alert], None]) -> None:
        with self._lock:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

    def publish(self, alert: Alert) -> bool:
        key = alert.dedup_key()
        now = time.time()
        with self._lock:
            last = self._recent.get(key)
            if last is not None and now - last < self.dedup_seconds:
                return False
            self._recent[key] = now
            if len(self._recent) > 10_000:
                cutoff = now - self.dedup_seconds
                self._recent = {k: t for k, t in self._recent.items() if t >= cutoff}
            subscribers = list(self._subscribers)
        for callback in subscribers:
            try:
                callback(alert)
            except Exception:
                log.exception("Error en suscriptor de alertas")
        return True
