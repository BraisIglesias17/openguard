"""Rutas de datos y utilidades dependientes de la plataforma."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

APP_NAME = "OpenGuard"
IS_WINDOWS = sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")
PACKAGE_DIR = Path(__file__).resolve().parent


def data_dir() -> Path:
    """Directorio de datos del usuario (configuración, BD, cuarentena, feeds)."""
    env = os.environ.get("OPENGUARD_HOME")
    if env:
        path = Path(env)
    elif IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        path = Path(base) / APP_NAME
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        path = Path(base) / "openguard"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _subdir(name: str) -> Path:
    path = data_dir() / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def feeds_dir() -> Path:
    return _subdir("feeds")


def quarantine_dir() -> Path:
    path = _subdir("quarantine")
    if not IS_WINDOWS:
        os.chmod(path, 0o700)
    return path


def rules_dir() -> Path:
    """Reglas YARA del usuario (además de las incluidas en el paquete)."""
    return _subdir("rules")


def logs_dir() -> Path:
    return _subdir("logs")


def builtin_rules_dir() -> Path:
    return PACKAGE_DIR / "rules"


def is_admin() -> bool:
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def user_dirs() -> list[Path]:
    """Carpetas del usuario donde suele aterrizar el malware."""
    home = Path.home()
    candidates = [home / "Downloads", home / "Descargas", home / "Desktop",
                  home / "Escritorio", home / "Documents", home / "Documentos"]
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    return [p for p in candidates if p.is_dir()]


def download_dirs() -> list[Path]:
    home = Path.home()
    return [p for p in (home / "Downloads", home / "Descargas", home / "Desktop", home / "Escritorio") if p.is_dir()]


def temp_dirs() -> list[Path]:
    dirs = {Path(tempfile.gettempdir())}
    if IS_LINUX:
        dirs.update(Path(p) for p in ("/tmp", "/var/tmp", "/dev/shm"))
    else:
        local = os.environ.get("LOCALAPPDATA")
        if local:
            dirs.add(Path(local) / "Temp")
    return [p for p in dirs if p.is_dir()]


def system_dirs() -> list[Path]:
    """Directorios del sistema donde no se cuarentena automáticamente (riesgo de romper el SO)."""
    if IS_WINDOWS:
        windir = os.environ.get("WINDIR", r"C:\Windows")
        return [Path(windir), Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
                Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))]
    return [Path(p) for p in ("/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/boot", "/opt")]


def is_within(path: Path | str, parents: list[Path]) -> bool:
    try:
        resolved = Path(path).resolve()
    except OSError:
        return False
    for parent in parents:
        try:
            resolved.relative_to(parent.resolve())
            return True
        except (ValueError, OSError):
            continue
    return False
