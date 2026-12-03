"""Protección web: bloquea dominios maliciosos a nivel de sistema mediante el fichero hosts.

Equivale (de forma simplificada) al "escudo web" de los antivirus comerciales: cualquier programa
(navegador, cliente de correo, malware) que intente resolver un dominio de phishing/malware
obtiene 0.0.0.0. Requiere permisos de administrador. Es totalmente reversible.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from .domains import is_popular
from .intel import ThreatIntel
from .paths import IS_WINDOWS, is_admin

log = logging.getLogger(__name__)
BEGIN = "# >>> OpenGuard WebShield >>>"
END = "# <<< OpenGuard WebShield <<<"
# El cliente DNS de Windows se ralentiza con ficheros hosts muy grandes
MAX_DOMAINS = 100_000 if IS_WINDOWS else 300_000


class WebShieldError(Exception):
    pass


def hosts_path() -> Path:
    if IS_WINDOWS:
        return Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def _strip_block(text: str) -> str:
    if BEGIN not in text:
        return text
    before, _, rest = text.partition(BEGIN)
    _, _, after = rest.partition(END)
    return before.rstrip("\n") + "\n" + after.lstrip("\n")


def status() -> dict:
    try:
        text = hosts_path().read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return {"enabled": False, "domains": 0, "error": str(exc)}
    if BEGIN not in text:
        return {"enabled": False, "domains": 0}
    block = text.split(BEGIN, 1)[1].split(END, 1)[0]
    return {"enabled": True, "domains": sum(1 for line in block.splitlines() if line.startswith("0.0.0.0"))}


def enable(intel: ThreatIntel, extra_domains: list[str] | None = None) -> int:
    if not is_admin():
        raise WebShieldError("Activar la protección web requiere ejecutar como administrador/root")
    domains = sorted({d for d in intel.iter_domains() + (extra_domains or []) if not is_popular(d)})[:MAX_DOMAINS]
    path = hosts_path()
    original = path.read_text(encoding="utf-8", errors="ignore")
    backup = path.with_name(path.name + ".openguard.bak")
    if not backup.exists():
        backup.write_text(original, encoding="utf-8")
    body = "\n".join(f"0.0.0.0 {d}" for d in domains)
    new_text = _strip_block(original).rstrip("\n") + f"\n\n{BEGIN}\n{body}\n{END}\n"
    tmp = path.with_name(path.name + ".openguard.tmp")
    tmp.write_text(new_text, encoding="utf-8")
    os.replace(tmp, path)
    log.info("WebShield activado con %d dominios", len(domains))
    return len(domains)


def disable() -> None:
    if not is_admin():
        raise WebShieldError("Desactivar la protección web requiere ejecutar como administrador/root")
    path = hosts_path()
    text = path.read_text(encoding="utf-8", errors="ignore")
    if BEGIN in text:
        path.write_text(_strip_block(text), encoding="utf-8")
    log.info("WebShield desactivado")
