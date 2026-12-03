"""Configuración persistente en JSON con valores por defecto."""
from __future__ import annotations

import copy
import json
import logging
import threading
from pathlib import Path
from typing import Any

from .paths import IS_WINDOWS, data_dir, download_dirs, temp_dirs

log = logging.getLogger(__name__)

RESPONSE_MODES = ("ask", "auto", "alert")


def _defaults() -> dict:
    desktop_names = ("desktop", "escritorio")
    realtime_paths = [str(p) for p in download_dirs() if p.name.lower() not in desktop_names]
    realtime_paths += [str(p) for p in temp_dirs()]
    realtime_shallow = [str(p) for p in download_dirs() if p.name.lower() in desktop_names]
    if IS_WINDOWS:
        integrity_paths = [r"C:\Windows\System32\drivers\etc\hosts"]
        full_scan_roots = ["C:\\"]
        skip_dirs = [r"C:\Windows\WinSxS", r"C:\Windows\SoftwareDistribution", r"C:\$Recycle.Bin",
                     r"C:\System Volume Information"]
    else:
        integrity_paths = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d",
                           "/etc/hosts", "/etc/ssh/sshd_config", "/etc/ld.so.preload", "/etc/pam.d",
                           "~/.ssh/authorized_keys"]
        full_scan_roots = ["/"]
        skip_dirs = ["/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/containerd",
                     "/var/cache", "/lost+found", "/mnt", "/media"]
    return {
        # ask: preguntar al usuario | auto: actuar solo | alert: solo avisar
        "response_mode": "ask",
        "auto_min_severity": "HIGH",
        "notifications": True,
        # paths: vigilancia recursiva; shallow_paths: solo el primer nivel (carpetas enormes como el escritorio)
        "realtime": {"enabled": True, "paths": realtime_paths, "shallow_paths": realtime_shallow},
        "process_monitor": {"enabled": True, "interval": 5, "cpu_percent_of_machine": 60,
                            "cpu_sustained_checks": 12},
        "network_monitor": {"enabled": True, "interval": 5, "anomaly_zscore": 5.0,
                            "min_outbound_bytes_per_sec": 2_000_000, "portscan_ports": 15,
                            "portscan_window": 60, "syn_flood_threshold": 200},
        "intrusion": {"enabled": True, "interval": 10, "bruteforce_threshold": 5, "bruteforce_window": 300},
        "persistence": {"enabled": True, "interval": 60},
        "integrity": {"enabled": True, "interval": 300, "paths": integrity_paths},
        "scan": {
            "max_file_mb": 200,
            "heuristic_bytes_mb": 16,
            "scan_archives": True,
            "archive_max_members": 500,
            "use_clamav": True,
            "full_scan_roots": full_scan_roots,
            "skip_dirs": skip_dirs,
        },
        "updates": {
            "virusshare_lists": 4,
            "enable_large_domain_lists": False,
            # Fuentes adicionales: [{"source", "url", "table": hashes|urls|domains|ips, "kind", "headers"}]
            "extra_feeds": [],
        },
        "whitelist": {"paths": [], "hashes": [], "processes": [], "ips": [], "domains": []},
    }


def _deep_merge(base: dict, override: dict) -> None:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value


class Config:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else data_dir() / "config.json"
        self._lock = threading.RLock()
        self.data = _defaults()
        if self.path.exists():
            try:
                _deep_merge(self.data, json.loads(self.path.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                log.warning("No se pudo leer %s (%s); se usan valores por defecto", self.path, exc)
        else:
            self.save()
        if self.data.get("response_mode") not in RESPONSE_MODES:
            self.data["response_mode"] = "ask"

    def get(self, dotted: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self.data
            for part in dotted.split("."):
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return copy.deepcopy(node)

    def set(self, dotted: str, value: Any, save: bool = True) -> None:
        with self._lock:
            parts = dotted.split(".")
            node = self.data
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value
            if save:
                self.save()

    def save(self) -> None:
        with self._lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.path)
