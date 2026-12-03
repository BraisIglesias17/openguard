"""Orquestador: crea todos los componentes, arranca/detiene los monitores y enruta las alertas."""
from __future__ import annotations

import logging
import logging.handlers
import threading
import time

from . import webshield
from .config import Config
from .events import ACTION_QUARANTINE, Alert, EventBus, Severity
from .firewall import Firewall
from .intel import ThreatIntel
from .monitors import (IntegrityMonitor, IntrusionMonitor, NetworkMonitor, PersistenceMonitor, ProcessMonitor,
                       RealtimeProtection)
from .notify import desktop_notify
from .paths import logs_dir
from .quarantine import Quarantine
from .response import Responder
from .scanner import FileScanner, ScanResult
from .storage import Database
from .url_checker import UrlChecker

log = logging.getLogger(__name__)


def setup_logging(verbose: bool = False, console: bool = True) -> None:
    root = logging.getLogger()
    if getattr(root, "_openguard_configured", False):
        return
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    fh = logging.handlers.RotatingFileHandler(logs_dir() / "openguard.log", maxBytes=5_000_000, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(fh)
    if console:
        ch = logging.StreamHandler()
        ch.setLevel(logging.DEBUG if verbose else logging.WARNING)
        ch.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        root.addHandler(ch)
    root._openguard_configured = True  # type: ignore[attr-defined]


class Engine:
    MONITOR_CLASSES = {
        "process_monitor": ProcessMonitor,
        "network_monitor": NetworkMonitor,
        "intrusion": IntrusionMonitor,
        "persistence": PersistenceMonitor,
        "integrity": IntegrityMonitor,
    }

    def __init__(self, config: Config | None = None):
        self.config = config or Config()
        self.db = Database()
        self.intel = ThreatIntel()
        self.bus = EventBus()
        self.scanner = FileScanner(self.config, self.intel)
        self.quarantine = Quarantine(self.db)
        self.firewall = Firewall(self.db)
        self.responder = Responder(self.config, self.db, self.quarantine, self.firewall)
        self.url_checker = UrlChecker(self.intel, self.config)
        self.realtime: RealtimeProtection | None = None
        self.monitors: dict[str, object] = {}
        self.desktop_notifications = True  # la GUI lo desactiva (usa su propio icono de bandeja)
        self._lock = threading.Lock()
        self.bus.subscribe(self._on_alert)

    # ---- alertas -------------------------------------------------------
    def publish(self, alert: Alert) -> bool:
        return self.bus.publish(alert)

    def _on_alert(self, alert: Alert) -> None:
        self.db.add_alert(alert)
        log.warning("ALERTA %s", alert)
        if self.desktop_notifications and self.config.get("notifications", True) and alert.severity >= Severity.MEDIUM:
            desktop_notify(f"OpenGuard: amenaza {alert.severity.label.lower()}", alert.title,
                           critical=alert.severity >= Severity.HIGH)
        self.responder.handle(alert)

    def alert_from_scan(self, result: ScanResult, source: str) -> None:
        verdict = "Malware detectado" if result.verdict == "malicious" else "Fichero sospechoso"
        self.publish(Alert(category="file", severity=result.severity, title=f"{verdict}: {result.path}",
                           detail=f"{source}. {result.summary}",
                           target={"path": result.path, "sha256": result.sha256, "verdict": result.verdict,
                                   "score": result.score},
                           actions=[ACTION_QUARANTINE], dedup=f"file|{result.path}|{result.sha256}"))

    # ---- ciclo de vida -------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self.config.get("realtime.enabled", True) and self.realtime is None:
                self.realtime = RealtimeProtection(self)
                try:
                    self.realtime.start()
                except Exception as exc:
                    log.error("No se pudo iniciar la protección en tiempo real: %s", exc)
                    self.realtime = None
            for key, cls in self.MONITOR_CLASSES.items():
                if self.config.get(f"{key}.enabled", True) and key not in self.monitors:
                    monitor = cls(self)
                    monitor.start()
                    self.monitors[key] = monitor
        log.info("OpenGuard iniciado")

    def stop(self) -> None:
        with self._lock:
            if self.realtime:
                self.realtime.stop()
                self.realtime = None
            for monitor in self.monitors.values():
                monitor.stop()
            self.monitors.clear()
        log.info("OpenGuard detenido")

    def restart(self) -> None:
        self.stop()
        time.sleep(0.2)
        self.start()

    def status(self) -> dict:
        modules = {"realtime": self.realtime.status if self.realtime else "detenido"}
        for key in self.MONITOR_CLASSES:
            monitor = self.monitors.get(key)
            modules[key] = getattr(monitor, "status", "detenido") if monitor else "detenido"
        intrusion = self.monitors.get("intrusion")
        if intrusion is not None and getattr(intrusion, "source", None):
            modules["intrusion"] += f" — fuente: {intrusion.source}"
        stats = self.intel.stats()
        return {
            "modules": modules,
            "intel": stats["totals"],
            "intel_sources": stats["sources"],
            "last_update": self.intel.last_update(),
            "quarantine": len(self.db.list_quarantine()),
            "open_alerts": self.db.alert_counts().get("open", 0),
            "webshield": webshield.status(),
            "yara": "activo" if self.scanner.yara.available else f"no disponible ({self.scanner.yara.error})",
            "clamav": "activo (clamd)" if self.scanner.clamav.available else "no disponible",
            "response_mode": self.config.get("response_mode"),
        }

    # ---- utilidades ----------------------------------------------------
    def reset_baselines(self) -> None:
        for key in ("fim_baseline", "persistence_baseline"):
            self.db.kv_delete(key)
        for key in ("integrity", "persistence"):
            monitor = self.monitors.get(key)
            if monitor is not None:
                monitor.rebaseline()

    def webshield_changed(self) -> None:
        """Tras modificar el fichero hosts, se actualiza la línea base para no generar una falsa alerta."""
        integrity = self.monitors.get("integrity")
        path = str(webshield.hosts_path())
        if integrity is not None:
            integrity.rebaseline_path(path)
        else:
            from .monitors.snapshot import fingerprint_paths
            baseline = self.db.kv_get("fim_baseline")
            if baseline is not None:
                baseline.update(fingerprint_paths([path], max_depth=0))
                self.db.kv_set("fim_baseline", baseline)
