"""Monitor de integridad de ficheros críticos (FIM): usuarios, sudoers, hosts, SSH, PAM, precarga de librerías."""
from __future__ import annotations

from ..events import Severity
from .snapshot import SnapshotMonitor, fingerprint_paths

CRITICAL_MARKERS = ("passwd", "shadow", "sudoers", "ld.so.preload", "authorized_keys", "pam.d", "hosts")
LABELS = {"added": "creado", "changed": "modificado", "removed": "eliminado"}


class IntegrityMonitor(SnapshotMonitor):
    category = "integrity"
    config_key = "integrity"
    default_interval = 300
    baseline_key = "fim_baseline"

    def collect(self) -> dict[str, str]:
        return fingerprint_paths(self.config.get("integrity.paths", []), max_depth=1)

    def severity_for(self, key: str, change: str) -> Severity:
        if "ld.so.preload" in key and change != "removed":
            return Severity.CRITICAL  # técnica clásica de rootkits en Linux
        if any(m in key for m in CRITICAL_MARKERS):
            return Severity.HIGH
        return Severity.MEDIUM

    def describe(self, key: str, change: str, old: str | None, new: str | None) -> tuple[str, str, dict]:
        detail = "Si no has hecho tú este cambio (o una actualización del sistema), investígalo."
        if "hosts" in key:
            detail = "Un malware puede redirigir webs legítimas (bancos, actualizaciones) a servidores falsos. " + detail
        if "authorized_keys" in key:
            detail = "Una clave SSH añadida permite entrar al equipo sin contraseña. " + detail
        return f"Fichero crítico {LABELS[change]}: {key}", detail, {"path": key}

    def rebaseline_path(self, path: str) -> None:
        """Actualiza la línea base tras un cambio legítimo hecho por la propia aplicación (p. ej. WebShield)."""
        baseline = self.engine.db.kv_get(self.baseline_key, {}) or {}
        baseline.update(fingerprint_paths([path], max_depth=0))
        self.engine.db.kv_set(self.baseline_key, baseline)
