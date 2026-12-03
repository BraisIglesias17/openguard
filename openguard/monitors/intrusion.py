"""Detección de intrusiones (HIDS): fuerza bruta, accesos tras ataques, nuevas cuentas y sesiones remotas.

Linux: lee /var/log/auth.log o /var/log/secure, o journalctl si no son legibles (puede requerir root o
pertenecer al grupo adm/systemd-journal).
Windows: consulta el registro de Seguridad/Sistema con wevtutil (requiere administrador).
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from collections import defaultdict, deque

import psutil

from ..events import ACTION_BLOCK_IP, Severity
from ..paths import IS_WINDOWS
from .base import Monitor

log = logging.getLogger(__name__)
IP = r"([0-9a-fA-F:.]{3,45})"

LINUX_RULES = [
    ("fail", re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from " + IP)),
    # Fallos PAM de servicios distintos de sshd (sshd ya registra "Failed password"; evita contar doble)
    ("fail", re.compile(r"^(?!.*sshd).*authentication failure;.*?(?:user=(\S*))?.*?rhost=" + IP)),
    ("success", re.compile(r"Accepted (?:\S+) for (\S+) from " + IP)),
    ("sudo_fail", re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*(?:incorrect password attempts|authentication failure)")),
    ("new_user", re.compile(r"new user: name=(\S+?),")),
    ("admin_group", re.compile(r"add '(\S+)' to (?:shadow )?group '(sudo|wheel|adm|admin|root)'")),
    ("admin_group", re.compile(r"user (\S+) added by \S+ to group (sudo|wheel|adm|admin|root)")),
]

WINDOWS_EVENTS = {
    "Security": {4625: "fail", 4624: "success", 4720: "new_user", 4732: "admin_group", 4728: "admin_group",
                 1102: "log_cleared", 4740: "lockout"},
    "System": {7045: "new_service", 104: "log_cleared"},
}
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


class IntrusionMonitor(Monitor):
    category = "intrusion"
    config_key = "intrusion"
    default_interval = 10

    def setup(self) -> None:
        self._failures: dict[str, deque] = defaultdict(deque)
        self._reported_bruteforce: set[str] = set()
        self._sessions = {(u.name, u.host, u.started) for u in psutil.users()}
        self._log_path: str | None = None
        self._offset = 0
        self._journal_cursor: str | None = None
        self._win_last: dict[str, int] = {}
        self.source = "ninguna"
        if IS_WINDOWS:
            self._setup_windows()
        else:
            self._setup_linux()

    # ---- fuentes Linux -------------------------------------------------
    def _setup_linux(self) -> None:
        for candidate in ("/var/log/auth.log", "/var/log/secure"):
            if os.path.exists(candidate) and os.access(candidate, os.R_OK):
                self._log_path = candidate
                self._offset = os.path.getsize(candidate)  # solo eventos nuevos
                self.source = candidate
                return
        if shutil.which("journalctl"):
            out = self._journal(["-n", "0", "--show-cursor"])
            if out is not None:
                self._journal_cursor = self._extract_cursor(out)
                self.source = "journalctl"
                return
        self.status = "activo (sin acceso a registros de autenticación; ejecuta como root o añade el usuario al grupo adm)"
        log.warning("Sin acceso a los registros de autenticación: la detección de fuerza bruta queda limitada")

    @staticmethod
    def _journal(extra: list[str]) -> str | None:
        cmd = ["journalctl", "-q", "--no-pager", "-o", "short", "-t", "sshd", "-t", "sshd-session", "-t", "sudo",
               "-t", "useradd", "-t", "usermod", "-t", "gpasswd", "-t", "su", "-t", "login"] + extra
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0 or "No journal files were opened" in proc.stderr:
            return None
        return proc.stdout

    @staticmethod
    def _extract_cursor(output: str) -> str | None:
        for line in reversed(output.splitlines()):
            if line.startswith("-- cursor: "):
                return line[len("-- cursor: "):].strip()
        return None

    def _read_linux_lines(self) -> list[str]:
        if self._log_path:
            try:
                size = os.path.getsize(self._log_path)
                if size < self._offset:  # rotación del log
                    self._offset = 0
                with open(self._log_path, "r", errors="ignore") as fh:
                    fh.seek(self._offset)
                    data = fh.read()
                    self._offset = fh.tell()
                return data.splitlines()
            except OSError:
                return []
        if self._journal_cursor:
            out = self._journal(["--after-cursor", self._journal_cursor, "--show-cursor"])
            if out:
                self._journal_cursor = self._extract_cursor(out) or self._journal_cursor
                return [line for line in out.splitlines() if not line.startswith("-- cursor:")]
        return []

    # ---- fuentes Windows -----------------------------------------------
    def _setup_windows(self) -> None:
        for logname in WINDOWS_EVENTS:
            events = self._query_windows(logname, None, count=1)
            if events is None:
                self.status = "activo (sin acceso al registro de seguridad; ejecuta como administrador)"
                continue
            self._win_last[logname] = max((e["record"] for e in events), default=0)
        self.source = "Registro de eventos de Windows"

    def _query_windows(self, logname: str, after: int | None, count: int = 200) -> list[dict] | None:
        ids = " or ".join(f"EventID={i}" for i in WINDOWS_EVENTS[logname])
        query = f"*[System[({ids})" + (f" and EventRecordID>{after}" if after else "") + "]]"
        try:
            proc = subprocess.run(["wevtutil", "qe", logname, f"/q:{query}", "/f:xml", f"/c:{count}", "/rd:true"],
                                  capture_output=True, text=True, timeout=30,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        events = []
        for chunk in re.findall(r"<Event .*?</Event>", proc.stdout, re.S):
            try:
                root = ET.fromstring(chunk)
            except ET.ParseError:
                continue
            system = root.find("e:System", NS)
            data = {d.get("Name"): (d.text or "") for d in root.iterfind("e:EventData/e:Data", NS)}
            events.append({"id": int(system.findtext("e:EventID", "0", NS)),
                           "record": int(system.findtext("e:EventRecordID", "0", NS)), "data": data})
        return events

    def _windows_events(self) -> list[tuple[str, dict]]:
        out = []
        for logname, mapping in WINDOWS_EVENTS.items():
            if logname not in self._win_last:
                continue
            events = self._query_windows(logname, self._win_last[logname]) or []
            for ev in sorted(events, key=lambda e: e["record"]):
                self._win_last[logname] = max(self._win_last[logname], ev["record"])
                kind = mapping.get(ev["id"])
                d = ev["data"]
                if kind == "success" and d.get("LogonType") not in ("3", "10"):
                    continue  # solo inicios de sesión de red / escritorio remoto
                out.append((kind, {"user": d.get("TargetUserName") or d.get("MemberName") or d.get("SubjectUserName", ""),
                                   "ip": d.get("IpAddress", "") if d.get("IpAddress") not in ("-", "::1", "127.0.0.1") else "",
                                   "group": d.get("TargetUserName", ""), "service": d.get("ServiceName", ""),
                                   "image": d.get("ImagePath", ""), "event": ev["id"]}))
        return out

    # ---- ciclo ---------------------------------------------------------
    def tick(self) -> None:
        if IS_WINDOWS:
            for kind, info in self._windows_events():
                self._handle(kind, info)
        else:
            for line in self._read_linux_lines():
                for kind, pattern in LINUX_RULES:
                    m = pattern.search(line)
                    if m:
                        groups = m.groups()
                        info = {"line": line.strip()[:300]}
                        if kind in ("fail", "success"):
                            info.update(user=groups[0] or "?", ip=groups[-1])
                        elif kind == "admin_group":
                            info.update(user=groups[0], group=groups[1])
                        else:
                            info.update(user=groups[0])
                        self._handle(kind, info)
                        break
        self._check_sessions()

    def _handle(self, kind: str | None, info: dict) -> None:
        now = time.time()
        ip = info.get("ip") or ""
        user = info.get("user", "?")
        if kind == "fail" and ip:
            window = float(self.config.get("intrusion.bruteforce_window", 300))
            threshold = int(self.config.get("intrusion.bruteforce_threshold", 5))
            q = self._failures[ip]
            q.append(now)
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= threshold and ip not in self._reported_bruteforce:
                self._reported_bruteforce.add(ip)
                self.alert(Severity.HIGH, f"Ataque de fuerza bruta desde {ip}",
                           f"{len(q)} intentos de inicio de sesión fallidos en {int(window)} s (último usuario: {user})",
                           {"ip": ip, "user": user}, [ACTION_BLOCK_IP])
        elif kind == "success" and ip:
            if ip in self._reported_bruteforce or len(self._failures.get(ip, ())) >= 3:
                self.alert(Severity.CRITICAL, f"Acceso correcto de {user} desde {ip} tras intentos fallidos",
                           "Posible cuenta comprometida por fuerza bruta. Cambia la contraseña y revisa la sesión.",
                           {"ip": ip, "user": user}, [ACTION_BLOCK_IP])
            else:
                self.alert(Severity.INFO, f"Inicio de sesión remoto de {user} desde {ip}", "", {"ip": ip, "user": user})
        elif kind == "sudo_fail":
            self.alert(Severity.MEDIUM, f"Intentos fallidos de sudo por {user}",
                       "Alguien intentó obtener privilegios de administrador sin la contraseña correcta.",
                       {"user": user})
        elif kind == "new_user":
            self.alert(Severity.HIGH, f"Se ha creado una cuenta de usuario nueva: {user}",
                       "Si no la has creado tú, puede ser una puerta trasera.", {"user": user})
        elif kind == "admin_group":
            self.alert(Severity.HIGH, f"Usuario {user} añadido al grupo de administradores {info.get('group', '')}",
                       "Escalada de privilegios: verifica que sea un cambio legítimo.", {"user": user})
        elif kind == "log_cleared":
            self.alert(Severity.HIGH, "Se ha borrado un registro de eventos del sistema",
                       "Los atacantes borran los registros para ocultar su actividad.", {"event": info.get("event")})
        elif kind == "new_service":
            self.alert(Severity.MEDIUM, f"Servicio nuevo instalado: {info.get('service')}",
                       info.get("image", ""), {"path": info.get("image", "")}, category="persistence")
        elif kind == "lockout":
            self.alert(Severity.MEDIUM, f"Cuenta {user} bloqueada por demasiados intentos fallidos", "", {"user": user})

    def _check_sessions(self) -> None:
        current = {(u.name, u.host, u.started) for u in psutil.users()}
        for name, host, _ in current - self._sessions:
            if host and not host.startswith(":") and host not in ("localhost", "127.0.0.1", "::1") \
                    and "tmux" not in host:
                self.alert(Severity.LOW, f"Nueva sesión remota: {name} desde {host}", "", {"user": name, "ip": host})
        self._sessions = current
