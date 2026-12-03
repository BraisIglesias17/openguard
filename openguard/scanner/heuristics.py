"""Análisis heurístico de ficheros (detección de amenazas desconocidas sin firma).

Cada hallazgo suma puntos; el escáner traduce la puntuación total en un veredicto.
"""
from __future__ import annotations

import math
from collections import Counter
import re
from dataclasses import dataclass
from pathlib import Path

EXECUTABLE_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
                  ".wsh", ".hta", ".ps1", ".psm1", ".msi", ".jar", ".lnk", ".cpl", ".dll", ".apk", ".sh",
                  ".run", ".appimage", ".elf", ".bin", ".reg", ".iso", ".img", ".vhd", ".xll"}
DOCUMENT_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".odt", ".jpg",
                ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".avi", ".mov", ".zip", ".rar", ".7z", ".csv", ".html"}
SCRIPT_EXT = {".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".sh", ".py",
              ".pl", ".rb", ".php", ".asp", ".aspx", ".jsp", ".html", ".htm", ".svg"}
MACRO_OFFICE_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".doc", ".xls", ".ppt"}


@dataclass
class Finding:
    name: str
    score: int
    description: str

    def __str__(self) -> str:
        return f"{self.name}: {self.description}"


def _p(pattern: str) -> re.Pattern[bytes]:
    return re.compile(pattern.encode(), re.IGNORECASE)


# (nombre, puntuación, descripción, patrón) — buscados en scripts y documentos de texto
SCRIPT_PATTERNS = [
    ("Heur.ReverseShell", 70, "shell inversa vía /dev/tcp", _p(r"(bash|sh)\s+-i\s*[>&]+\s*/dev/(tcp|udp)/")),
    ("Heur.ReverseShell", 60, "netcat con ejecución de shell", _p(r"\b(nc|ncat|netcat)\b[^\n]{0,40}\s-[ec]\s*/bin/(ba)?sh")),
    ("Heur.ReverseShell", 55, "socket conectado a shell en Python/Perl",
     _p(r"socket[^\n]{0,200}(subprocess|pty\.spawn|exec\(|/bin/(ba)?sh)")),
    ("Heur.Downloader", 20, "descarga y ejecución directa (curl/wget | sh)",
     _p(r"(curl|wget)\s[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b")),
    ("Heur.Downloader", 45, "PowerShell descarga y ejecuta código",
     _p(r"(downloadstring|downloadfile|invoke-webrequest|iwr\s|net\.webclient)[^\n]{0,200}(iex|invoke-expression)"
        r"|(iex|invoke-expression)[^\n]{0,80}(downloadstring|net\.webclient|iwr\s)")),
    ("Heur.Obfuscation", 35, "PowerShell con comando codificado en Base64",
     _p(r"powershell(\.exe)?[^\n]{0,100}\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}")),
    ("Heur.Obfuscation", 25, "decodificación Base64 ejecutada", _p(r"(base64\s+(-d|--decode)[^\n]{0,40}\|\s*(ba)?sh)"
                                                                   r"|frombase64string[^\n]{0,120}(iex|invoke|load)")),
    ("Heur.Obfuscation", 20, "ejecución de código ofuscado (eval de cadenas largas)",
     _p(r"eval\s*\(\s*(atob|unescape|base64_decode|gzinflate|str_rot13)\s*\(")),
    ("Heur.LOLBin", 35, "abuso de herramientas del sistema (certutil/mshta/regsvr32/bitsadmin)",
     _p(r"certutil(\.exe)?\s[^\n]{0,60}-(urlcache|decode)|mshta(\.exe)?\s+(https?:|vbscript:|javascript:)"
        r"|regsvr32[^\n]{0,60}/i:https?:|bitsadmin[^\n]{0,60}/transfer")),
    ("Heur.Ransomware", 70, "borrado de copias de seguridad (típico de ransomware)",
     _p(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog"
        r"|bcdedit[^\n]{0,40}recoveryenabled\s+no")),
    ("Heur.Ransomware", 40, "nota de rescate",
     _p(r"(your|all)\s+(important\s+)?files\s+(have\s+been|are|were)\s+encrypted"
        r"|tus\s+archivos\s+(han\s+sido|est[aá]n)\s+cifrados|decrypt(ion)?\s+key[^\n]{0,80}bitcoin")),
    ("Heur.Miner", 50, "criptominero (protocolo stratum / xmrig)", _p(r"stratum\+(tcp|ssl)://|\bxmrig\b|--donate-level")),
    ("Heur.Persistence", 20, "crea persistencia (crontab/servicio/registro Run)",
     _p(r"crontab\s+-[^\n]{0,60}(curl|wget|/tmp/)|currentversion\\run[^\n]{0,120}(\.exe|\.vbs|\.ps1|powershell)"
        r"|schtasks(\.exe)?\s+/create[^\n]{0,200}(\\temp\\|appdata|powershell)")),
    ("Heur.DefenseEvasion", 35, "desactiva el antivirus o borra registros",
     _p(r"set-mppreference\s+-disable|add-mppreference\s+-exclusionpath|wevtutil(\.exe)?\s+cl\s"
        r"|history\s+-c\s*;?\s*rm[^\n]{0,30}\.bash_history|setenforce\s+0|ufw\s+disable")),
    ("Heur.Credential", 35, "robo de credenciales (lsass/mimikatz/navegadores)",
     _p(r"sekurlsa::|mimikatz|procdump[^\n]{0,40}lsass|comsvcs\.dll[^\n]{0,40}minidump"
        r"|login\s+data[^\n]{0,80}(chrome|edge)|\\local\s+state[^\n]{0,80}encrypted_key")),
    ("Heur.Webshell", 50, "webshell (ejecución de comandos desde parámetros HTTP)",
     _p(r"(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(get|post|request|cookie)"
        r"|eval\s*\(\s*\$_(get|post|request)|runtime\.getruntime\(\)\.exec\(\s*request\.getparameter")),
    ("Heur.Phishing", 25, "formulario que envía credenciales a otro dominio",
     _p(r"<form[^>]{0,200}action\s*=\s*[\"']https?://[^>]{0,200}>[\s\S]{0,2000}type\s*=\s*[\"']password")),
]

# Palabras clave en minúsculas: el patrón solo se evalúa si alguna aparece (búsqueda en C, muy rápida)
PATTERN_KEYWORDS: dict[str, tuple[bytes, ...]] = {
    'shell inversa vía /dev/tcp': (b'/dev/tcp', b'/dev/udp'),
    'netcat con ejecución de shell': (b'/bin/sh', b'/bin/bash'),
    'socket conectado a shell en Python/Perl': (b'socket',),
    'descarga y ejecución directa (curl/wget | sh)': (b'curl', b'wget'),
    'PowerShell descarga y ejecuta código': (b'iex', b'invoke-expression'),
    'PowerShell con comando codificado en Base64': (b'powershell',),
    'decodificación Base64 ejecutada': (b'base64',),
    'ejecución de código ofuscado (eval de cadenas largas)': (b'eval',),
    'abuso de herramientas del sistema (certutil/mshta/regsvr32/bitsadmin)': (b'certutil', b'mshta', b'regsvr32', b'bitsadmin'),
    'borrado de copias de seguridad (típico de ransomware)': (b'shadow', b'wbadmin', b'bcdedit'),
    'nota de rescate': (b'encrypted', b'cifrados', b'bitcoin'),
    'criptominero (protocolo stratum / xmrig)': (b'stratum', b'xmrig', b'donate-level'),
    'crea persistencia (crontab/servicio/registro Run)': (b'crontab', b'currentversion\\run', b'schtasks'),
    'desactiva el antivirus o borra registros': (b'mppreference', b'wevtutil', b'history', b'setenforce', b'ufw'),
    'robo de credenciales (lsass/mimikatz/navegadores)': (b'sekurlsa', b'mimikatz', b'lsass', b'minidump', b'login data', b'local state'),
    'webshell (ejecución de comandos desde parámetros HTTP)': (b'$_', b'getparameter'),
    'formulario que envía credenciales a otro dominio': (b'<form',),
}
TEXT_SCAN_LIMIT = 4 * 1024 * 1024

# APIs de Windows típicas de inyección de código, keyloggers, etc. (solo para PE)
PE_SUSPICIOUS_APIS = {
    b"VirtualAllocEx": 8, b"WriteProcessMemory": 10, b"CreateRemoteThread": 12, b"NtUnmapViewOfSection": 12,
    b"QueueUserAPC": 6, b"SetWindowsHookExA": 8, b"SetWindowsHookExW": 8, b"GetAsyncKeyState": 8,
    b"IsDebuggerPresent": 3, b"CheckRemoteDebuggerPresent": 4, b"AdjustTokenPrivileges": 4,
    b"CryptEncrypt": 4, b"InternetOpenUrlA": 3, b"URLDownloadToFileA": 8, b"URLDownloadToFileW": 8,
    b"ShellExecuteA": 2, b"WinExec": 5, b"OpenProcess": 2, b"ReadProcessMemory": 4,
}
PACKER_MARKERS = {b"UPX0": "UPX", b"UPX1": "UPX", b".aspack": "ASPack", b".MPRESS1": "MPRESS",
                  b".themida": "Themida", b".vmp0": "VMProtect", b".petite": "Petite"}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    data = data[:1_000_000]
    counts = [data.count(b) for b in range(256)] if len(data) < 4096 else list(Counter(data).values())
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in counts if c)


def analyze_name(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    name = path.name
    lower = name.lower()
    if "‮" in name:
        findings.append(Finding("Heur.RTLO", 60, "nombre con carácter de inversión (RTLO) para ocultar la extensión"))
    suffixes = [s.lower() for s in path.suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXT and suffixes[-2] in DOCUMENT_EXT:
        findings.append(Finding("Heur.DoubleExtension", 45,
                                f"doble extensión engañosa ('{suffixes[-2]}{suffixes[-1]}')"))
    if re.search(r"\s{5,}\.\w{2,4}$", lower):
        findings.append(Finding("Heur.HiddenExtension", 35, "espacios para ocultar la extensión real"))
    return findings


def analyze_pe(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    api_score = sum(score for api, score in PE_SUSPICIOUS_APIS.items() if api in data)
    injection = all(api in data for api in (b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"))
    if injection:
        findings.append(Finding("Heur.PE.Injection", 30, "importa APIs de inyección en otros procesos"))
    elif api_score >= 25:
        findings.append(Finding("Heur.PE.SuspiciousAPIs", 15, "combinación sospechosa de APIs de Windows"))
    packers = {label for marker, label in PACKER_MARKERS.items() if marker in data[:4096]}
    if packers:
        findings.append(Finding("Heur.PE.Packed", 10, f"ejecutable empaquetado ({', '.join(sorted(packers))})"))
    sample = data[:2_000_000]
    entropy = shannon_entropy(sample)
    if entropy > 7.3 and len(sample) > 50_000:
        findings.append(Finding("Heur.PE.HighEntropy", 15, f"contenido cifrado/empaquetado (entropía {entropy:.2f})"))
    return findings


def analyze_office(path: Path, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    # OOXML: vbaProject.bin dentro del ZIP; OLE antiguo: flujo _VBA_PROJECT (puede estar en UTF-16)
    has_vba = (b"vbaProject.bin" in data or b"_VBA_PROJECT" in data
               or "_VBA_PROJECT".encode("utf-16-le") in data)
    if not has_vba:
        return findings
    lower = data.lower()
    auto = any(k in lower for k in (b"autoopen", b"document_open", b"workbook_open", b"auto_open", b"autoexec"))
    dangerous = any(k in lower for k in (b"wscript.shell", b"shell(", b"createobject", b"powershell",
                                         b"urldownloadtofile", b"msxml2.xmlhttp", b"adodb.stream"))
    if auto and dangerous:
        findings.append(Finding("Heur.Office.MaliciousMacro", 60, "macro que se ejecuta al abrir y lanza comandos"))
    elif auto:
        findings.append(Finding("Heur.Office.AutoMacro", 25, "macro de ejecución automática"))
    else:
        findings.append(Finding("Heur.Office.Macro", 5, "documento con macros"))
    return findings


# Nombres PDF exactos: "/AA" no debe coincidir con "/AABWoq" ni "/JS" con "/JSVPL"
PDF_JS = re.compile(rb"/JS\s*[(<]|/JS\s+\d+\s+\d+\s+R")
PDF_JAVASCRIPT = re.compile(rb"/JavaScript(?![A-Za-z0-9])")
PDF_AUTO = re.compile(rb"/(?:OpenAction|AA)(?![A-Za-z0-9])")
PDF_FORM_JS = re.compile(rb"\s*(?:AF(?:Number|Date|Time|Percent|Special|Simple|Range)_\w+\\?\([^)]{0,120}\)\s*;?\s*)+\)")
PDF_LAUNCH = re.compile(rb"/Launch(?![A-Za-z0-9])")


def analyze_pdf(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    # Se ignoran las funciones estándar de formularios de Acrobat (formato de números/fechas en campos)
    js_code = list(PDF_JS.finditer(data))
    if js_code:
        has_js = any(not PDF_FORM_JS.match(data, m.end()) for m in js_code)
    else:
        has_js = PDF_JAVASCRIPT.search(data) is not None
    auto = PDF_AUTO.search(data) is not None
    launch = PDF_LAUNCH.search(data) is not None
    embedded = b"/EmbeddedFile" in data
    if launch:
        findings.append(Finding("Heur.PDF.Launch", 45, "PDF que intenta ejecutar programas (/Launch)"))
    if has_js and auto:
        findings.append(Finding("Heur.PDF.AutoJS", 40, "PDF con JavaScript de ejecución automática"))
    elif has_js:
        findings.append(Finding("Heur.PDF.JavaScript", 10, "PDF con JavaScript"))
    if embedded and has_js:
        findings.append(Finding("Heur.PDF.Dropper", 25, "PDF con fichero incrustado y acciones automáticas"))
    return findings


def analyze_lnk(data: bytes) -> list[Finding]:
    lower = data.lower().replace(b"\x00", b"")
    if any(k in lower for k in (b"powershell", b"cmd.exe /c", b"mshta", b"wscript", b"rundll32", b"certutil")):
        return [Finding("Heur.LNK.Dropper", 45, "acceso directo que ejecuta comandos del sistema")]
    return []


def analyze_content(path: Path, data: bytes) -> list[Finding]:
    """Heurísticas según el tipo real del fichero (por cabecera) y su extensión."""
    findings: list[Finding] = []
    ext = path.suffix.lower()
    head = data[:8]
    is_pe = head[:2] == b"MZ"
    is_elf = head[:4] == b"\x7fELF"

    if is_pe:
        findings += analyze_pe(data)
        if ext in DOCUMENT_EXT:
            findings.append(Finding("Heur.Masquerade", 50, f"ejecutable de Windows disfrazado de '{ext}'"))
    elif is_elf:
        if ext in DOCUMENT_EXT:
            findings.append(Finding("Heur.Masquerade", 50, f"ejecutable de Linux disfrazado de '{ext}'"))
        if b"UPX!" in data[:4096]:
            findings.append(Finding("Heur.ELF.Packed", 10, "binario ELF empaquetado con UPX"))
    elif head[:4] == b"%PDF":
        findings += analyze_pdf(data)
    elif head[:4] in (b"PK\x03\x04", b"\xd0\xcf\x11\xe0") and ext in MACRO_OFFICE_EXT | {".docx", ".xlsx", ".pptx"}:
        findings += analyze_office(path, data)
    elif ext == ".lnk" and head[:4] == b"L\x00\x00\x00":
        findings += analyze_lnk(data)

    # Patrones de texto: solo en contenido textual (o el inicio de binarios pequeños). Los contenedores
    # comprimidos (docx, zip, apk…) se analizan miembro a miembro en el escáner de archivos.
    is_text = b"\x00" not in data[:8192] and head[:4] not in (b"PK\x03\x04", b"%PDF")
    if is_text or ext in SCRIPT_EXT:
        sample = data[:TEXT_SCAN_LIMIT]
    else:  # binarios: solo YARA y heurísticas de ejecutable (evita falsos positivos por cadenas internas)
        return findings
    lower = sample.lower()
    seen: set[str] = set()
    for name, score, desc, pattern in SCRIPT_PATTERNS:
        if name in seen and name != "Heur.Obfuscation":
            continue
        keywords = PATTERN_KEYWORDS.get(desc)
        if keywords and not any(k in lower for k in keywords):
            continue
        if pattern.search(sample):
            seen.add(name)
            findings.append(Finding(name, score, desc))
    return findings
