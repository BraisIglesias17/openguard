"""Monitor de persistencia: detecta programas que se añaden al arranque automático del sistema."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

from ..events import ACTION_QUARANTINE, Severity
from ..paths import IS_WINDOWS
from .snapshot import SnapshotMonitor, fingerprint_paths

log = logging.getLogger(__name__)
LABELS = {"added": "Nueva entrada", "changed": "Entrada modificada", "removed": "Entrada eliminada"}
EXE_IN_TEXT = re.compile(r'"?([a-zA-Z]:\\[^"<>|*?\n]+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta|scr))"?', re.I)


def _linux_entries() -> dict[str, str]:
    home = Path.home()
    paths = [
        str(home / ".config" / "autostart"), "/etc/xdg/autostart", "/etc/systemd/system",
        str(home / ".config" / "systemd" / "user"), "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
        "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/etc/init.d", "/etc/rc.local", "/etc/crontab",
        "/etc/profile", "/etc/profile.d", "/etc/environment", "/etc/ld.so.preload", "/etc/udev/rules.d",
        str(home / ".bashrc"), str(home / ".profile"), str(home / ".bash_profile"), str(home / ".zshrc"),
        str(home / ".bash_logout"), str(home / ".ssh" / "authorized_keys"), str(home / ".ssh" / "rc"),
    ]
    entries = {f"file:{k}": v for k, v in fingerprint_paths(paths, max_depth=2).items()}
    if shutil.which("crontab"):
        try:
            out = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10)
            if out.returncode == 0:
                for line in out.stdout.splitlines():
                    if line.strip() and not line.lstrip().startswith("#"):
                        entries[f"crontab:{line.strip()}"] = "present"
        except (OSError, subprocess.TimeoutExpired):
            pass
    return entries


def _windows_entries() -> dict[str, str]:
    import winreg  # type: ignore

    entries: dict[str, str] = {}
    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"),
    ]
    hive_names = {winreg.HKEY_CURRENT_USER: "HKCU", winreg.HKEY_LOCAL_MACHINE: "HKLM"}
    for hive, subkey in run_keys:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                if subkey.endswith("Image File Execution Options"):
                    # "Debugger" en IFEO permite secuestrar la ejecución de cualquier programa
                    i = 0
                    while True:
                        try:
                            name = winreg.EnumKey(key, i)
                        except OSError:
                            break
                        i += 1
                        try:
                            with winreg.OpenKey(key, name) as sub:
                                value, _ = winreg.QueryValueEx(sub, "Debugger")
                                entries[f"reg:IFEO\\{name}\\Debugger"] = str(value)
                        except OSError:
                            continue
                    continue
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    i += 1
                    if subkey.endswith("Winlogon") and name not in ("Shell", "Userinit"):
                        continue
                    entries[f"reg:{hive_names[hive]}\\{subkey}\\{name}"] = str(value)
        except OSError:
            continue
    for env in ("APPDATA", "PROGRAMDATA"):
        base = os.environ.get(env)
        if base:
            folder = Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            entries.update({f"file:{k}": v for k, v in fingerprint_paths([str(folder)], max_depth=1).items()})
    try:
        script = ("Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | ForEach-Object {"
                  "[pscustomobject]@{n=$_.TaskPath+$_.TaskName;"
                  "e=(($_.Actions | ForEach-Object {$_.Execute + ' ' + $_.Arguments}) -join '; ')}} | ConvertTo-Json -Compress")
        out = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True,
                             timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        tasks = json.loads(out.stdout or "[]")
        for task in tasks if isinstance(tasks, list) else [tasks]:
            entries[f"task:{task.get('n')}"] = str(task.get("e") or "")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    try:
        import psutil
        for svc in psutil.win_service_iter():
            try:
                entries[f"service:{svc.name()}"] = svc.binpath()
            except Exception:
                continue
    except Exception:
        pass
    return entries


class PersistenceMonitor(SnapshotMonitor):
    category = "persistence"
    config_key = "persistence"
    default_interval = 60
    baseline_key = "persistence_baseline"

    def collect(self) -> dict[str, str]:
        return _windows_entries() if IS_WINDOWS else _linux_entries()

    def severity_for(self, key: str, change: str) -> Severity:
        if change == "removed":
            return Severity.INFO
        if any(k in key for k in ("ld.so.preload", "IFEO", "Winlogon", "authorized_keys")):
            return Severity.HIGH
        return Severity.MEDIUM

    def describe(self, key: str, change: str, old: str | None, new: str | None) -> tuple[str, str, dict]:
        kind, _, name = key.partition(":")
        target: dict = {"entry": name}
        detail = f"Valor: {new}" if kind in ("reg", "task", "service") else ""
        candidate = None
        if kind == "file" and os.path.isfile(name):
            candidate = name
        elif new:
            m = EXE_IN_TEXT.search(new)
            if m and os.path.isfile(m.group(1)):
                candidate = m.group(1)
        if candidate:  # se analiza el programa que se ha añadido al arranque
            result = self.engine.scanner.scan_file(candidate)
            target.update(path=candidate, verdict=result.verdict)
            if result.is_threat:
                detail += f" | Programa detectado como {result.verdict}: {result.summary}"
                target["_actions"] = [ACTION_QUARANTINE]
                target["_severity"] = result.severity
        detail = (detail + " | Si no has instalado nada recientemente, revisa esta entrada.").strip(" |")
        return f"{LABELS[change]} de arranque automático: {name}", detail, target
