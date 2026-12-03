"""Monitor de comportamiento de procesos (análisis de comportamiento / "behavior shield")."""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path

import psutil

from ..events import ACTION_KILL, ACTION_QUARANTINE, Severity
from ..paths import IS_LINUX, IS_WINDOWS, download_dirs, is_within, temp_dirs
from .base import Monitor

log = logging.getLogger(__name__)

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd.exe", "powershell.exe", "pwsh.exe", "pwsh",
          "wscript.exe", "cscript.exe", "mshta.exe", "python", "python3", "perl", "ruby", "php"}
DOCUMENT_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe",
                 "msaccess.exe", "mspub.exe", "onenote.exe", "soffice.bin", "evince", "okular", "foxitreader.exe",
                 "thunderbird", "thunderbird.exe"}
HACKTOOLS = {"mimikatz", "xmrig", "xmr-stak", "minerd", "cpuminer", "nbminer", "t-rex", "lolminer", "phoenixminer",
             "lazagne", "rubeus", "sharphound", "cobaltstrike", "beacon", "meterpreter", "pupy", "chisel",
             "kerbrute", "hashcat", "hydra", "crackmapexec", "netexec", "psexesvc", "ligolo", "frpc"}
WINDOWS_SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
                        "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "rundll32.exe", "conhost.exe",
                        "explorer.exe", "lsm.exe", "dwm.exe"}
MINING_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14444, 14433, 45700, 3032}


def _rx(p: str) -> re.Pattern[str]:
    return re.compile(p, re.IGNORECASE)


CMDLINE_RULES = [
    (_rx(r"powershell.*\s-(e|en|enc|encodedcommand)\s+[a-z0-9+/=]{40,}"), Severity.HIGH,
     "PowerShell con comando codificado (ofuscación)"),
    (_rx(r"powershell.*(-w(indowstyle)?\s+hidden).*(iex|downloadstring|invoke-webrequest|net\.webclient)"),
     Severity.HIGH, "PowerShell oculto descargando código"),
    (_rx(r"(iex|invoke-expression).{0,80}(downloadstring|net\.webclient|iwr\s)"), Severity.HIGH,
     "PowerShell descarga y ejecuta código"),
    (_rx(r"(bash|sh)\s+-i\s*[>&]+\s*/dev/(tcp|udp)/"), Severity.CRITICAL, "shell inversa (/dev/tcp)"),
    (_rx(r"\b(nc|ncat|netcat)\b.*\s-[ec]\s*\S*(sh|cmd)"), Severity.CRITICAL, "netcat ejecutando una shell"),
    (_rx(r"(curl|wget)\s.+\|\s*(sudo\s+)?(ba|da|z)?sh\b"), Severity.MEDIUM, "descarga ejecutada directamente en shell"),
    (_rx(r"base64\s+(-d|--decode).*\|\s*(ba)?sh"), Severity.HIGH, "código Base64 ejecutado en shell"),
    (_rx(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog"),
     Severity.CRITICAL, "borrado de copias de seguridad (comportamiento de ransomware)"),
    (_rx(r"bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)"), Severity.CRITICAL,
     "desactiva la recuperación de Windows (ransomware)"),
    (_rx(r"certutil(\.exe)?.*-(urlcache|decode)"), Severity.HIGH, "certutil usado para descargar/decodificar"),
    (_rx(r"mshta(\.exe)?\s+(https?:|vbscript:|javascript:)"), Severity.HIGH, "mshta ejecutando código remoto"),
    (_rx(r"regsvr32.*/i:https?:"), Severity.HIGH, "regsvr32 cargando scriptlet remoto (Squiblydoo)"),
    (_rx(r"rundll32(\.exe)?.*(javascript:|comsvcs\.dll.*minidump)"), Severity.CRITICAL,
     "rundll32 abusado (volcado de credenciales o script)"),
    (_rx(r"wevtutil(\.exe)?\s+cl\s|clear-eventlog"), Severity.HIGH, "borrado de registros de eventos"),
    (_rx(r"set-mppreference.*-disable|add-mppreference.*-exclusion"), Severity.HIGH,
     "intento de desactivar Microsoft Defender"),
    (_rx(r"stratum\+(tcp|ssl)://|--donate-level|\bxmrig\b"), Severity.HIGH, "criptominero"),
    (_rx(r"procdump.*lsass|sekurlsa::"), Severity.CRITICAL, "robo de credenciales del sistema"),
    (_rx(r"schtasks(\.exe)?\s+/create.*(\\temp\\|\\appdata\\|powershell|mshta)"), Severity.MEDIUM,
     "tarea programada sospechosa"),
    (_rx(r"chmod\s+\+x\s+/(tmp|dev/shm|var/tmp)/.*&&"), Severity.MEDIUM, "ejecuta binario desde carpeta temporal"),
]


class ProcessMonitor(Monitor):
    category = "process"
    config_key = "process_monitor"
    default_interval = 5

    def setup(self) -> None:
        self._seen: set[tuple[int, float]] = set()
        self._procs: dict[int, psutil.Process] = {}
        self._high_cpu: dict[int, int] = {}
        self._hash_cache: dict[tuple[str, float, int], object] = {}
        self._ncpu = psutil.cpu_count() or 1
        self._risky_dirs = temp_dirs() + download_dirs()

    def _whitelisted(self, name: str) -> bool:
        return name.lower() in {p.lower() for p in self.config.get("whitelist.processes", [])}

    def tick(self) -> None:
        current: set[int] = set()
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "ppid", "create_time", "username"]):
            info = proc.info
            pid = info["pid"]
            current.add(pid)
            key = (pid, info.get("create_time") or 0.0)
            if key not in self._seen:
                self._seen.add(key)
                self._procs[pid] = proc
                try:
                    proc.cpu_percent(None)  # primera llamada inicializa el contador
                    if not self._whitelisted(info.get("name") or ""):
                        self._analyze_new(proc, info)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        self._seen = {k for k in self._seen if k[0] in current}
        self._procs = {pid: p for pid, p in self._procs.items() if pid in current}
        self._check_cpu()

    # ---- análisis de un proceso nuevo ----------------------------------
    def _analyze_new(self, proc: psutil.Process, info: dict) -> None:
        name = (info.get("name") or "").lower()
        exe = info.get("exe") or ""
        cmdline = " ".join(info.get("cmdline") or [])
        target = {"pid": info["pid"], "name": info.get("name"), "exe": exe, "cmdline": cmdline[:500],
                  "create_time": info.get("create_time")}
        reasons: list[tuple[Severity, str]] = []

        # 1) Firma del ejecutable
        if exe and os.path.isfile(exe):
            verdict = self._scan_exe(exe)
            if verdict is not None and verdict.is_threat:
                target.update(path=exe, verdict=verdict.verdict, sha256=verdict.sha256)
                reasons.append((verdict.severity, f"ejecutable detectado: {verdict.summary}"))

        # 2) Ejecución desde carpetas temporales/descargas o sin fichero
        if exe and is_within(exe, self._risky_dirs):
            reasons.append((Severity.LOW, f"se ejecuta desde una carpeta temporal o de descargas ({exe})"))
        if IS_LINUX:
            try:
                link = os.readlink(f"/proc/{info['pid']}/exe")
                if link.startswith("/memfd:"):
                    reasons.append((Severity.HIGH, "proceso sin fichero en disco (memfd): técnica fileless"))
                elif link.endswith(" (deleted)") and is_within(link[:-10], self._risky_dirs):
                    reasons.append((Severity.HIGH, "ejecutable temporal borrado tras lanzarse (oculta rastro)"))
            except OSError:
                pass

        # 3) Herramientas de ataque y suplantación de procesos del sistema
        base = Path(name).stem.lower()
        if base in HACKTOOLS or any(tool in name for tool in ("mimikatz", "xmrig")):
            reasons.append((Severity.HIGH, f"herramienta de ataque/minería conocida: {info.get('name')}"))
        if IS_WINDOWS and name in WINDOWS_SYSTEM_NAMES and exe:
            windir = os.environ.get("WINDIR", r"C:\Windows").lower()
            if not exe.lower().startswith(windir):
                reasons.append((Severity.CRITICAL, f"suplanta un proceso del sistema ({name} fuera de {windir})"))

        # 4) Línea de comandos maliciosa
        for pattern, severity, desc in CMDLINE_RULES:
            if pattern.search(cmdline):
                reasons.append((severity, desc))

        # 5) Cadena padre-hijo anómala: documento/lector que lanza una shell (macro maliciosa, exploit)
        if name in SHELLS:
            try:
                parent = proc.parent()
                pname = parent.name().lower() if parent else ""
                if pname in DOCUMENT_APPS:
                    reasons.append((Severity.HIGH, f"{pname} ha lanzado {name} (posible macro o exploit)"))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            self._check_reverse_shell(proc, name, reasons)

        if reasons:
            severity = max(r[0] for r in reasons)
            actions = [ACTION_KILL] + ([ACTION_QUARANTINE] if target.get("path") else [])
            self.alert(severity, f"Proceso sospechoso: {info.get('name')} (PID {info['pid']})",
                       "; ".join(r[1] for r in reasons), target, actions,
                       dedup=f"proc|{exe or name}|{'|'.join(sorted(r[1] for r in reasons))}")

    def _scan_exe(self, exe: str):
        try:
            st = os.stat(exe)
        except OSError:
            return None
        key = (exe, st.st_mtime, st.st_size)
        if key not in self._hash_cache:
            if len(self._hash_cache) > 5000:
                self._hash_cache.clear()
            self._hash_cache[key] = self.engine.scanner.scan_file(exe)
        return self._hash_cache[key]

    @staticmethod
    def _connections(proc: psutil.Process):
        getter = getattr(proc, "net_connections", None) or proc.connections
        return getter(kind="inet")

    def _check_reverse_shell(self, proc: psutil.Process, name: str, reasons: list) -> None:
        """Una shell interactiva con una conexión de red saliente establecida es típica de una shell inversa."""
        if name in ("python", "python3", "perl", "ruby", "php"):
            return  # intérpretes con red legítima: se cubren por línea de comandos
        try:
            for conn in self._connections(proc):
                if conn.status == psutil.CONN_ESTABLISHED and conn.raddr and conn.raddr.ip not in ("127.0.0.1", "::1"):
                    reasons.append((Severity.CRITICAL,
                                    f"shell {name} conectada directamente a {conn.raddr.ip}:{conn.raddr.port} "
                                    "(posible shell inversa)"))
                    return
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # ---- consumo de CPU (criptominería) --------------------------------
    def _check_cpu(self) -> None:
        threshold = float(self.config.get("process_monitor.cpu_percent_of_machine", 60))
        sustained = int(self.config.get("process_monitor.cpu_sustained_checks", 12))
        for pid, proc in list(self._procs.items()):
            try:
                usage = proc.cpu_percent(None) / self._ncpu
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            if usage >= threshold:
                self._high_cpu[pid] = self._high_cpu.get(pid, 0) + 1
            else:
                self._high_cpu.pop(pid, None)
            if self._high_cpu.get(pid) == sustained:
                self._report_cpu(proc, usage)
        self._high_cpu = {p: c for p, c in self._high_cpu.items() if p in self._procs}

    def _report_cpu(self, proc: psutil.Process, usage: float) -> None:
        try:
            name = proc.name()
            if self._whitelisted(name):
                return
            mining = any(c.raddr and c.raddr.port in MINING_PORTS for c in self._connections(proc))
            target = {"pid": proc.pid, "name": name, "exe": proc.exe(), "create_time": proc.create_time()}
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return
        if mining:
            self.alert(Severity.HIGH, f"Posible criptominero: {name} (PID {proc.pid})",
                       f"usa el {usage:.0f}% de la CPU de forma sostenida y se conecta a puertos de pools de minería",
                       target, [ACTION_KILL])
        else:
            self.alert(Severity.LOW, f"Consumo de CPU elevado y sostenido: {name} (PID {proc.pid})",
                       f"{usage:.0f}% de la CPU total. Si no lo reconoces, podría ser un criptominero.",
                       target, [ACTION_KILL])
