"""Motores de detección externos opcionales: YARA y ClamAV (si están instalados)."""
from __future__ import annotations

import logging
import shutil
import subprocess
import threading
from pathlib import Path

from ..paths import builtin_rules_dir, rules_dir

log = logging.getLogger(__name__)

try:
    import yara  # type: ignore
except ImportError:  # yara-python es opcional
    yara = None


class YaraEngine:
    def __init__(self) -> None:
        self.rules = None
        self.error: str | None = None
        self.reload()

    @property
    def available(self) -> bool:
        return self.rules is not None

    def reload(self) -> None:
        if yara is None:
            self.error = "yara-python no instalado"
            return
        files = {}
        for folder in (builtin_rules_dir(), rules_dir()):
            for path in sorted(folder.glob("*.yar")) + sorted(folder.glob("*.yara")):
                files[f"{folder.name}_{path.stem}"] = str(path)
        if not files:
            self.error = "sin reglas"
            return
        try:
            self.rules = yara.compile(filepaths=files)
            self.error = None
        except yara.Error as exc:  # regla de usuario rota: se compilan solo las incluidas
            log.warning("Error compilando reglas YARA (%s); se usan solo las incluidas", exc)
            self.error = str(exc)
            builtin = {k: v for k, v in files.items() if v.startswith(str(builtin_rules_dir()))}
            try:
                self.rules = yara.compile(filepaths=builtin) if builtin else None
            except yara.Error as exc2:
                log.error("Las reglas YARA incluidas no compilan: %s", exc2)
                self.rules = None

    def match(self, data: bytes) -> list[tuple[str, int, str]]:
        """Devuelve [(regla, puntuación, descripción)]."""
        if not self.rules:
            return []
        try:
            matches = self.rules.match(data=data, timeout=30)
        except Exception as exc:
            log.debug("YARA falló: %s", exc)
            return []
        out = []
        for m in matches:
            score = int(m.meta.get("score", 70))
            out.append((f"YARA.{m.rule}", score, str(m.meta.get("description", m.rule))))
        return out


class ClamAVEngine:
    """Usa clamdscan (demonio clamd, rápido). clamscan por fichero es demasiado lento para tiempo real."""

    def __init__(self) -> None:
        self.binary = shutil.which("clamdscan")
        self._lock = threading.Lock()
        self._working = self.binary is not None

    @property
    def available(self) -> bool:
        return self._working

    def scan(self, path: Path) -> str | None:
        if not self._working:
            return None
        try:
            proc = subprocess.run([self.binary, "--no-summary", "--fdpass", str(path)],
                                  capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            log.debug("clamdscan falló: %s", exc)
            return None
        if proc.returncode == 1:
            # formato: /ruta: Firma FOUND
            for line in proc.stdout.splitlines():
                if line.endswith(" FOUND"):
                    return line.rsplit(":", 1)[-1].replace(" FOUND", "").strip()
            return "ClamAV.Detection"
        if proc.returncode == 2 and "connect" in (proc.stderr + proc.stdout).lower():
            with self._lock:
                self._working = False  # clamd no está en marcha: no reintentar con cada fichero
            log.info("clamd no disponible; se desactiva el motor ClamAV")
        return None
