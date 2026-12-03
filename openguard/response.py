"""Respuesta a amenazas: cuarentena, terminar procesos y bloquear IPs, según el modo configurado."""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Callable

import psutil

from .config import Config
from .events import ACTION_BLOCK_IP, ACTION_KILL, ACTION_QUARANTINE, Alert, Severity
from .firewall import Firewall, FirewallError
from .paths import is_within, system_dirs
from .quarantine import Quarantine, QuarantineError
from .storage import Database

log = logging.getLogger(__name__)

CRITICAL_PROCESS_NAMES = {
    "systemd", "init", "kthreadd", "sshd", "xorg", "gnome-shell", "kwin_x11", "kwin_wayland", "dbus-daemon",
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe", "registry", "memory compression",
}


class Responder:
    def __init__(self, config: Config, db: Database, quarantine: Quarantine, firewall: Firewall):
        self.config = config
        self.db = db
        self.quarantine = quarantine
        self.firewall = firewall
        # La GUI registra aquí su diálogo para el modo "preguntar"
        self.ask_callback: Callable[[Alert], None] | None = None

    # ---- política ------------------------------------------------------
    def handle(self, alert: Alert) -> None:
        if not alert.actions:
            return
        mode = self.config.get("response_mode", "ask")
        if mode == "auto":
            min_sev = Severity.parse(self.config.get("auto_min_severity", "HIGH"))
            if alert.severity >= min_sev:
                for action in alert.actions:
                    if self._safe_for_auto(alert, action):
                        ok, msg = self.execute(alert, action)
                        log.warning("Respuesta automática %s: %s", action, msg)
                        if ok:
                            break
        elif mode == "ask" and self.ask_callback and alert.severity >= Severity.MEDIUM:
            self.ask_callback(alert)
        # modo "alert": solo se registra y notifica

    def _safe_for_auto(self, alert: Alert, action: str) -> bool:
        """En modo automático se es conservador para evitar dañar el sistema por falsos positivos."""
        if action == ACTION_QUARANTINE:
            path = alert.target.get("path")
            if not path:
                return False
            confirmed = alert.target.get("verdict") == "malicious"
            return confirmed and not is_within(path, system_dirs())
        if action == ACTION_KILL:
            return alert.severity >= Severity.HIGH
        if action == ACTION_BLOCK_IP:
            return alert.severity >= Severity.HIGH
        return False

    # ---- acciones ------------------------------------------------------
    def execute(self, alert: Alert, action: str) -> tuple[bool, str]:
        try:
            if action == ACTION_QUARANTINE:
                msg = self._quarantine(alert)
            elif action == ACTION_KILL:
                msg = self._kill(alert)
            elif action == ACTION_BLOCK_IP:
                msg = self._block(alert)
            else:
                return False, f"Acción desconocida: {action}"
        except (QuarantineError, FirewallError, psutil.Error, OSError, ValueError) as exc:
            return False, str(exc)
        self.db.set_alert_status(alert.id, "resolved", msg)
        alert.status = "resolved"
        return True, msg

    def ignore(self, alert: Alert) -> None:
        self.db.set_alert_status(alert.id, "ignored", "ignorada por el usuario")
        alert.status = "ignored"

    def _quarantine(self, alert: Alert) -> str:
        path = alert.target.get("path")
        if not path:
            raise ValueError("La alerta no indica ningún fichero")
        pid = alert.target.get("pid")
        if pid:  # un ejecutable en uso: primero se termina el proceso
            try:
                self._kill(alert)
            except (ValueError, psutil.Error):
                pass
        qid = self.quarantine.add(path, alert.title)
        return f"Fichero {Path(path).name} en cuarentena (id {qid})"

    @staticmethod
    def _is_protected(proc: psutil.Process) -> bool:
        if proc.pid in (0, 1, 4) or proc.pid == os.getpid() or proc.pid == os.getppid():
            return True
        try:
            name = proc.name().lower()
            exe = proc.exe()
        except (psutil.AccessDenied, psutil.ZombieProcess):
            return False
        if name in CRITICAL_PROCESS_NAMES:
            # un "svchost.exe" fuera de System32 NO está protegido (suplantación)
            return is_within(exe, system_dirs()) if exe else True
        return False

    def _kill(self, alert: Alert) -> str:
        pid = alert.target.get("pid")
        if not pid:
            raise ValueError("La alerta no indica ningún proceso")
        proc = psutil.Process(int(pid))
        created = alert.target.get("create_time")
        if created and abs(proc.create_time() - float(created)) > 1:
            raise ValueError("El proceso ya terminó (el PID pertenece ahora a otro programa)")
        if self._is_protected(proc):
            raise ValueError(f"{proc.name()} es un proceso crítico del sistema; no se termina")
        name = proc.name()
        children = proc.children(recursive=True)
        for p in [proc] + children:
            try:
                p.terminate()
            except psutil.NoSuchProcess:
                pass
        _, alive = psutil.wait_procs([proc] + children, timeout=3)
        for p in alive:
            p.kill()
        return f"Proceso {name} (PID {pid}) terminado"

    def _block(self, alert: Alert) -> str:
        ip = alert.target.get("ip") or alert.target.get("remote_ip")
        if not ip:
            raise ValueError("La alerta no indica ninguna IP")
        backend = self.firewall.block(ip, alert.title)
        return f"IP {ip} bloqueada ({backend})"
