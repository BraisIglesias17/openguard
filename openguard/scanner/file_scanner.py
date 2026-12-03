"""Escáner de ficheros: firmas (hash), YARA, ClamAV, heurísticas y contenido de archivos comprimidos."""
from __future__ import annotations

import hashlib
import io
import logging
import os
import stat
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from ..config import Config
from ..events import Severity
from ..intel import ThreatIntel
from ..paths import IS_WINDOWS, PACKAGE_DIR, data_dir, download_dirs, temp_dirs
from . import heuristics
from .engines import ClamAVEngine, YaraEngine

log = logging.getLogger(__name__)

MALICIOUS_SCORE = 70
SUSPICIOUS_SCORE = 40
RISKY_EXT = (heuristics.EXECUTABLE_EXT | heuristics.SCRIPT_EXT | heuristics.MACRO_OFFICE_EXT |
             {".pdf", ".zip", ".rar", ".7z", ".gz", ".tar", ".docx", ".xlsx", ".pptx", ".eml", ".svg", ".html",
              ".htm", ".so", ".deb", ".rpm", ".dmg", ".pkg"})
INCOMPLETE_DOWNLOAD_EXT = {".crdownload", ".part", ".partial", ".download", ".tmp", ".opdownload"}


@dataclass
class ScanResult:
    path: str
    verdict: str = "clean"  # clean | suspicious | malicious | skipped | error
    score: int = 0
    detections: list[str] = field(default_factory=list)
    sha256: str | None = None
    md5: str | None = None
    size: int = 0
    error: str | None = None

    @property
    def is_threat(self) -> bool:
        return self.verdict in ("suspicious", "malicious")

    @property
    def severity(self) -> Severity:
        if self.verdict == "malicious":
            return Severity.CRITICAL if self.score >= 100 else Severity.HIGH
        if self.verdict == "suspicious":
            return Severity.MEDIUM
        return Severity.INFO

    @property
    def summary(self) -> str:
        return "; ".join(self.detections[:5]) + (" …" if len(self.detections) > 5 else "")


@dataclass
class ScanSummary:
    scanned: int = 0
    skipped: int = 0
    errors: int = 0
    threats: list[ScanResult] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    finished: float = 0.0
    cancelled: bool = False

    @property
    def duration(self) -> float:
        return (self.finished or time.time()) - self.started


class FileScanner:
    def __init__(self, config: Config, intel: ThreatIntel):
        self.config = config
        self.intel = intel
        self.yara = YaraEngine()
        self.clamav = ClamAVEngine()
        self._own_dirs = [PACKAGE_DIR.resolve(), data_dir().resolve()]

    # ---- utilidades ----------------------------------------------------
    def _excluded(self, path: Path) -> bool:
        try:
            resolved = path.resolve()
        except OSError:
            return True
        whitelist = [Path(os.path.expanduser(p)).resolve() for p in self.config.get("whitelist.paths", [])]
        for parent in self._own_dirs + whitelist:
            if resolved == parent or parent in resolved.parents:
                return True
        return False

    @staticmethod
    def _hash_file(path: Path, limit: int) -> tuple[str, str, bytes, int]:
        """Calcula SHA-256 y MD5 leyendo en bloques; devuelve también el inicio del fichero para heurísticas."""
        sha, md5 = hashlib.sha256(), hashlib.md5()
        head = bytearray()
        size = 0
        with open(path, "rb") as fh:
            while chunk := fh.read(1024 * 1024):
                sha.update(chunk)
                md5.update(chunk)
                if len(head) < limit:
                    head.extend(chunk[: limit - len(head)])
                size += len(chunk)
        return sha.hexdigest(), md5.hexdigest(), bytes(head), size

    @staticmethod
    def _verdict(result: ScanResult) -> None:
        if result.score >= MALICIOUS_SCORE:
            result.verdict = "malicious"
        elif result.score >= SUSPICIOUS_SCORE:
            result.verdict = "suspicious"
        else:
            result.verdict = "clean"

    # ---- análisis de contenido -----------------------------------------
    def _analyze_bytes(self, name_path: Path, data: bytes, sha256: str | None, md5: str | None,
                       use_heuristics: bool = True) -> tuple[int, list[str]]:
        score = 0
        detections: list[str] = []
        known = self.intel.lookup_hash(sha256, md5)
        if known:
            score += 100
            detections.append(f"Firma: {known}")
        for rule, rule_score, desc in self.yara.match(data):
            score += rule_score
            detections.append(f"{rule}: {desc}")
        if use_heuristics:
            for finding in heuristics.analyze_name(name_path) + heuristics.analyze_content(name_path, data):
                score += finding.score
                detections.append(str(finding))
        return score, detections

    def _scan_archive(self, path: Path, data_reader: Callable[[], bytes], depth: int = 0) -> tuple[int, list[str]]:
        """Inspecciona el contenido de ZIP (y formatos basados en ZIP: jar, apk, docx...)."""
        score, detections = 0, []
        max_members = int(self.config.get("scan.archive_max_members", 500))
        try:
            with zipfile.ZipFile(io.BytesIO(data_reader())) as zf:
                members = [m for m in zf.infolist() if not m.is_dir()][:max_members]
                total = 0
                for member in members:
                    if member.file_size > 50 * 1024 * 1024 or total > 300 * 1024 * 1024:
                        continue  # evita bombas de descompresión
                    member_path = Path(member.filename)
                    encrypted = member.flag_bits & 0x1
                    if encrypted:
                        if member_path.suffix.lower() in heuristics.EXECUTABLE_EXT:
                            score += 35
                            detections.append(f"{member.filename}: ejecutable dentro de un ZIP con contraseña "
                                              "(técnica para evadir antivirus)")
                        continue
                    try:
                        content = zf.read(member)
                    except Exception:
                        continue
                    total += len(content)
                    m_score, m_det = self._analyze_bytes(member_path, content, hashlib.sha256(content).hexdigest(),
                                                         hashlib.md5(content).hexdigest())
                    if depth < 2 and content[:4] == b"PK\x03\x04" and \
                            member_path.suffix.lower() in (".zip", ".jar", ".apk"):
                        sub_score, sub_det = self._scan_archive(member_path, lambda c=content: c, depth + 1)
                        m_score += sub_score
                        m_det += sub_det
                    if m_score:
                        score = max(score, m_score)
                        detections += [f"{member.filename} › {d}" for d in m_det]
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError) as exc:
            log.debug("No se pudo abrir el archivo %s: %s", path, exc)
        return score, detections

    # ---- API pública ---------------------------------------------------
    def scan_file(self, path: str | Path, force: bool = False) -> ScanResult:
        path = Path(path)
        result = ScanResult(path=str(path))
        try:
            st = path.stat()
            if not stat.S_ISREG(st.st_mode):
                result.verdict = "skipped"
                return result
            if not force and self._excluded(path):
                result.verdict = "skipped"
                return result
            result.size = st.st_size
            max_bytes = int(self.config.get("scan.max_file_mb", 200)) * 1024 * 1024
            if st.st_size > max_bytes:
                result.verdict = "skipped"
                result.error = "demasiado grande"
                return result
            heur_limit = int(self.config.get("scan.heuristic_bytes_mb", 16)) * 1024 * 1024
            sha256, md5, data, _ = self._hash_file(path, heur_limit)
            result.sha256, result.md5 = sha256, md5
            whitelist = {h.lower() for h in self.config.get("whitelist.hashes", [])}
            if sha256 in whitelist or md5 in whitelist:
                return result
            score, detections = self._analyze_bytes(path, data, sha256, md5)
            if self.config.get("scan.scan_archives", True) and data[:4] == b"PK\x03\x04" and st.st_size <= max_bytes:
                a_score, a_det = self._scan_archive(path, lambda: path.read_bytes())
                score += a_score
                detections += a_det
            if self.config.get("scan.use_clamav", True) and self.clamav.available:
                signature = self.clamav.scan(path)
                if signature:
                    score += 100
                    detections.append(f"ClamAV: {signature}")
            result.score, result.detections = score, detections
            self._verdict(result)
        except PermissionError:
            result.verdict, result.error = "error", "permiso denegado"
        except FileNotFoundError:
            result.verdict, result.error = "skipped", "el fichero ya no existe"
        except OSError as exc:
            result.verdict, result.error = "error", str(exc)
        return result

    @staticmethod
    def is_risky_type(path: Path) -> bool:
        """Tipos de fichero capaces de contener código ejecutable (usado en el escaneo rápido)."""
        ext = path.suffix.lower()
        if ext in RISKY_EXT:
            return True
        if not IS_WINDOWS and not ext:
            try:
                return os.access(path, os.X_OK)
            except OSError:
                return False
        return False

    def iter_files(self, roots: Iterable[str | Path | tuple[str | Path, int]],
                   risky_only: bool = False) -> Iterator[Path]:
        """Recorre las raíces. Cada raíz puede ser una ruta o (ruta, profundidad máxima)."""
        skip = {os.path.normcase(os.path.abspath(os.path.expanduser(p))) for p in self.config.get("scan.skip_dirs", [])}
        skip |= {os.path.normcase(str(d)) for d in self._own_dirs}
        seen: set[str] = set()
        for entry in roots:
            root, max_depth = entry if isinstance(entry, tuple) else (entry, None)
            root = Path(os.path.expanduser(str(root)))
            if root.is_file():
                if str(root) not in seen:
                    seen.add(str(root))
                    yield root
                continue
            base_depth = len(root.parts)
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                # max_depth=1: solo la propia carpeta; 2: carpeta + un nivel de subcarpetas…
                if max_depth is not None and len(Path(dirpath).parts) - base_depth + 1 >= max_depth:
                    dirnames[:] = []
                dirnames[:] = [d for d in dirnames
                               if os.path.normcase(os.path.join(dirpath, d)) not in skip]
                for name in filenames:
                    path = Path(dirpath) / name
                    if risky_only and not self.is_risky_type(path):
                        continue
                    if str(path) not in seen:
                        seen.add(str(path))
                        yield path

    def scan_paths(self, roots: Iterable[str | Path | tuple[str | Path, int]],
                   progress: Callable[[int, str], None] | None = None,
                   on_threat: Callable[[ScanResult], None] | None = None,
                   cancel: threading.Event | None = None, risky_only: bool = False) -> ScanSummary:
        summary = ScanSummary()
        for path in self.iter_files(roots, risky_only=risky_only):
            if cancel is not None and cancel.is_set():
                summary.cancelled = True
                break
            if path.is_symlink():
                continue
            result = self.scan_file(path)
            if result.verdict == "skipped":
                summary.skipped += 1
                continue
            summary.scanned += 1
            if result.verdict == "error":
                summary.errors += 1
            elif result.is_threat:
                summary.threats.append(result)
                if on_threat:
                    on_threat(result)
            if progress and summary.scanned % 25 == 0:
                progress(summary.scanned, str(path))
        summary.finished = time.time()
        if progress:
            progress(summary.scanned, "")
        return summary

    def quick_scan(self, progress=None, on_threat=None, cancel=None) -> ScanSummary:
        """Escaneo rápido al estilo de los antivirus comerciales: memoria (procesos en ejecución), arranque
        automático, descargas, escritorio y temporales, solo tipos de fichero potencialmente ejecutables."""
        return self.scan_paths(self.quick_scan_targets(), progress, on_threat, cancel, risky_only=True)

    # ---- objetivos de escaneo ------------------------------------------
    def quick_scan_targets(self) -> list[Path | tuple[Path, int]]:
        targets: list[Path | tuple[Path, int]] = []
        # 1) ejecutables de los procesos en ejecución ("escaneo de memoria")
        try:
            import psutil
            exes = set()
            for proc in psutil.process_iter(["exe"]):
                exe = proc.info.get("exe")
                if exe and os.path.isfile(exe):
                    exes.add(exe)
            targets += [Path(e) for e in sorted(exes)]
        except Exception:
            pass
        # 2) descargas y temporales (3 niveles), escritorio (solo primer nivel)
        targets += [(p, 3) for p in download_dirs() if p.name.lower() not in ("desktop", "escritorio")]
        targets += [(p, 1) for p in download_dirs() if p.name.lower() in ("desktop", "escritorio")]
        targets += [(p, 3) for p in temp_dirs()]
        # 3) ubicaciones de arranque automático
        home = Path.home()
        if IS_WINDOWS:
            for env in ("APPDATA", "PROGRAMDATA"):
                value = os.environ.get(env)
                if value:
                    startup = Path(value) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
                    if startup.is_dir():
                        targets.append(startup)
            local = os.environ.get("LOCALAPPDATA")
            if local:
                targets.append((Path(local), 2))  # malware común se instala en %LOCALAPPDATA%\<nombre>
        else:
            targets += [p for p in (home / ".config" / "autostart", home / ".local" / "bin", Path("/etc/cron.d"),
                                    Path("/etc/cron.daily"), Path("/etc/cron.hourly"), Path("/etc/init.d"),
                                    Path("/etc/systemd/system")) if p.is_dir()]
        return targets

    def full_scan_targets(self) -> list[Path]:
        return [Path(p) for p in self.config.get("scan.full_scan_roots", []) if Path(p).exists()]
