"""Bloqueo de IPs en el cortafuegos del sistema (requiere privilegios de administrador)."""
from __future__ import annotations

import ipaddress
import logging
import shutil
import subprocess

from .paths import IS_WINDOWS, is_admin
from .storage import Database

log = logging.getLogger(__name__)
RULE_PREFIX = "OpenGuard-block-"


class FirewallError(Exception):
    pass


def _run(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise FirewallError((proc.stderr or proc.stdout).strip() or f"falló: {' '.join(cmd)}")


class Firewall:
    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def _validate(ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise FirewallError(f"IP no válida: {ip}") from exc
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            raise FirewallError(f"No se bloquea la dirección especial {ip}")
        return str(addr)

    def backend(self) -> str:
        if IS_WINDOWS:
            return "netsh"
        if shutil.which("ufw") and self._ufw_active():
            return "ufw"
        if shutil.which("iptables"):
            return "iptables"
        return "none"

    @staticmethod
    def _ufw_active() -> bool:
        try:
            out = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=10).stdout
            return "active" in out.lower() and "inactive" not in out.lower()
        except (OSError, subprocess.TimeoutExpired):
            return False

    def block(self, ip: str, reason: str = "") -> str:
        ip = self._validate(ip)
        if not is_admin():
            raise FirewallError("Se necesitan privilegios de administrador/root para modificar el cortafuegos")
        backend = self.backend()
        if backend == "netsh":
            for direction in ("in", "out"):
                _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_PREFIX}{ip}",
                      f"dir={direction}", "action=block", f"remoteip={ip}"])
        elif backend == "ufw":
            _run(["ufw", "insert", "1", "deny", "from", ip])
            _run(["ufw", "insert", "1", "deny", "out", "to", ip])
        elif backend == "iptables":
            tool = "ip6tables" if ":" in ip else "iptables"
            _run([tool, "-I", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "OpenGuard"])
            _run([tool, "-I", "OUTPUT", "-d", ip, "-j", "DROP", "-m", "comment", "--comment", "OpenGuard"])
        else:
            raise FirewallError("No se encontró ningún cortafuegos compatible (netsh, ufw o iptables)")
        self.db.add_blocked_ip(ip, reason, backend)
        log.info("IP %s bloqueada con %s", ip, backend)
        return backend

    def unblock(self, ip: str) -> None:
        ip = self._validate(ip)
        if not is_admin():
            raise FirewallError("Se necesitan privilegios de administrador/root para modificar el cortafuegos")
        record = next((r for r in self.db.list_blocked_ips() if r["ip"] == ip), None)
        backend = record["backend"] if record else self.backend()
        if backend == "netsh":
            _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_PREFIX}{ip}"])
        elif backend == "ufw":
            _run(["ufw", "delete", "deny", "from", ip])
            _run(["ufw", "delete", "deny", "out", "to", ip])
        elif backend == "iptables":
            tool = "ip6tables" if ":" in ip else "iptables"
            _run([tool, "-D", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "OpenGuard"])
            _run([tool, "-D", "OUTPUT", "-d", ip, "-j", "DROP", "-m", "comment", "--comment", "OpenGuard"])
        self.db.remove_blocked_ip(ip)
