"""Monitor de red: conexiones a IPs maliciosas, puertos sospechosos, escaneos de puertos y anomalías de tráfico."""
from __future__ import annotations

import ipaddress
import logging
import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass

import psutil

from ..events import ACTION_BLOCK_IP, ACTION_KILL, Severity
from ..intel import IP_KINDS
from .base import Monitor

log = logging.getLogger(__name__)

SUSPICIOUS_REMOTE_PORTS = {
    4444: "puerto por defecto de Metasploit", 1337: "puerto típico de backdoors", 31337: "puerto típico de backdoors",
    6667: "IRC (usado por botnets)", 6666: "IRC (usado por botnets)", 6697: "IRC (usado por botnets)",
    3333: "pool de minería", 14444: "pool de minería", 45700: "pool de minería", 5555: "pool de minería / ADB",
    9050: "proxy Tor", 9001: "relé Tor",
}


@dataclass
class ConnectionInfo:
    pid: int | None
    process: str
    laddr: str
    raddr: str
    rip: str | None
    rport: int | None
    status: str
    threat: str = ""


class Ewma:
    """Media y varianza móviles exponenciales para detectar anomalías (z-score)."""

    def __init__(self, alpha: float = 0.05):
        self.alpha = alpha
        self.mean = 0.0
        self.var = 0.0
        self.n = 0

    def zscore(self, x: float) -> float:
        std = math.sqrt(self.var)
        return (x - self.mean) / std if std > 1e-9 else 0.0

    def update(self, x: float) -> None:
        if self.n == 0:
            self.mean = x
        else:
            diff = x - self.mean
            incr = self.alpha * diff
            self.mean += incr
            self.var = (1 - self.alpha) * (self.var + diff * incr)
        self.n += 1


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                or addr.is_reserved or addr.is_unspecified)


def list_connections(intel=None) -> list[ConnectionInfo]:
    """Conexiones actuales (usado también por la GUI y la CLI)."""
    names: dict[int, str] = {}
    out = []
    pairs: list[tuple[object, int | None]] = []
    try:
        pairs = [(c, c.pid) for c in psutil.net_connections(kind="inet")]
    except psutil.AccessDenied:  # macOS / permisos restringidos: se recorre proceso a proceso
        for proc in psutil.process_iter():
            try:
                getter = getattr(proc, "net_connections", None) or proc.connections
                pairs.extend((c, proc.pid) for c in getter(kind="inet"))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    for c, pid in pairs:
        if pid and pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                names[pid] = "?"
        rip = c.raddr.ip if c.raddr else None
        rport = c.raddr.port if c.raddr else None
        info = ConnectionInfo(pid, names.get(pid, "?") if pid else "?",
                              f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                              f"{rip}:{rport}" if rip else "", rip, rport, c.status)
        if intel is not None and rip and is_public_ip(rip):
            hit = intel.lookup_ip(rip)
            if hit:
                info.threat = f"{IP_KINDS.get(hit[1], hit[1])} [{hit[0]}]"
            elif rport in SUSPICIOUS_REMOTE_PORTS:
                info.threat = SUSPICIOUS_REMOTE_PORTS[rport]
        out.append(info)
    return out


class NetworkMonitor(Monitor):
    category = "network"
    config_key = "network_monitor"
    default_interval = 5

    def setup(self) -> None:
        self._listening: set[tuple[str, int]] | None = None
        self._inbound: dict[str, deque] = defaultdict(deque)  # ip -> (ts, puerto local)
        self._prev_io = psutil.net_io_counters()
        self._prev_time = time.time()
        self._out_rate = Ewma()
        self._conn_count = Ewma()

    def tick(self) -> None:
        conns = list_connections(self.engine.intel)
        self._check_threat_ips(conns)
        self._check_listening(conns)
        self._check_inbound_scans(conns)
        self._check_traffic(len(conns))

    def _check_threat_ips(self, conns: list[ConnectionInfo]) -> None:
        whitelist = set(self.config.get("whitelist.ips", []))
        for c in conns:
            if not c.rip or c.rip in whitelist or not is_public_ip(c.rip):
                continue
            hit = self.engine.intel.lookup_ip(c.rip)
            target = {"ip": c.rip, "port": c.rport, "pid": c.pid, "name": c.process}
            if c.pid:
                try:
                    target["create_time"] = psutil.Process(c.pid).create_time()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            actions = [ACTION_BLOCK_IP] + ([ACTION_KILL] if c.pid else [])
            if hit:
                source, kind = hit
                if kind == "attacker" and c.status == psutil.CONN_LISTEN:
                    continue
                severity = {"c2": Severity.CRITICAL, "compromised": Severity.HIGH, "drop": Severity.HIGH,
                            "attacker": Severity.MEDIUM}.get(kind, Severity.HIGH)
                self.alert(severity, f"Conexión con IP maliciosa {c.rip}",
                           f"{c.process} (PID {c.pid}) ↔ {c.raddr}: {IP_KINDS.get(kind, kind)} [{source}]",
                           target, actions, dedup=f"badip|{c.rip}|{c.pid}")
            elif c.rport in SUSPICIOUS_REMOTE_PORTS and c.status == psutil.CONN_ESTABLISHED:
                self.alert(Severity.MEDIUM, f"Conexión a puerto sospechoso {c.rport}",
                           f"{c.process} (PID {c.pid}) → {c.raddr} ({SUSPICIOUS_REMOTE_PORTS[c.rport]})",
                           target, actions, dedup=f"port|{c.rip}:{c.rport}|{c.process}")

    def _check_listening(self, conns: list[ConnectionInfo]) -> None:
        """Puertos nuevos a la escucha: una backdoor suele abrir un puerto para recibir conexiones."""
        listening = {(c.process, int(c.laddr.rsplit(":", 1)[1])) for c in conns
                     if c.status == psutil.CONN_LISTEN and c.laddr}
        if self._listening is None:
            self._listening = listening
            return
        for process, port in listening - self._listening:
            exposed = any(c.status == psutil.CONN_LISTEN and c.laddr.endswith(f":{port}")
                          and not c.laddr.startswith(("127.", "[::1]", "::1")) for c in conns)
            self.alert(Severity.MEDIUM if exposed else Severity.LOW,
                       f"Nuevo puerto a la escucha: {port} ({process})",
                       "accesible desde la red" if exposed else "solo local",
                       {"port": port, "name": process})
        self._listening |= listening

    def _check_inbound_scans(self, conns: list[ConnectionInfo]) -> None:
        now = time.time()
        window = float(self.config.get("network_monitor.portscan_window", 60))
        max_ports = int(self.config.get("network_monitor.portscan_ports", 15))
        listen_ports = {c.laddr.rsplit(":", 1)[1] for c in conns if c.status == psutil.CONN_LISTEN}
        syn_recv = 0
        for c in conns:
            if not c.rip or not c.laddr:
                continue
            lport = c.laddr.rsplit(":", 1)[1]
            if c.status == psutil.CONN_SYN_RECV:
                syn_recv += 1
            if lport in listen_ports and c.status in (psutil.CONN_SYN_RECV, psutil.CONN_ESTABLISHED):
                self._inbound[c.rip].append((now, lport))
        for ip, events in list(self._inbound.items()):
            while events and now - events[0][0] > window:
                events.popleft()
            if not events:
                del self._inbound[ip]
                continue
            ports = {p for _, p in events}
            if len(ports) >= max_ports:
                self.alert(Severity.HIGH, f"Escaneo de puertos desde {ip}",
                           f"{len(ports)} puertos distintos en {int(window)} s", {"ip": ip}, [ACTION_BLOCK_IP],
                           dedup=f"scan|{ip}", category="intrusion")
        if syn_recv >= int(self.config.get("network_monitor.syn_flood_threshold", 200)):
            self.alert(Severity.HIGH, "Posible ataque SYN flood (denegación de servicio)",
                       f"{syn_recv} conexiones a medio abrir", {}, dedup="synflood", category="intrusion")

    def _check_traffic(self, n_conns: int) -> None:
        io = psutil.net_io_counters()
        now = time.time()
        elapsed = max(now - self._prev_time, 0.001)
        rate = max(io.bytes_sent - self._prev_io.bytes_sent, 0) / elapsed
        self._prev_io, self._prev_time = io, now
        z_threshold = float(self.config.get("network_monitor.anomaly_zscore", 5.0))
        min_rate = float(self.config.get("network_monitor.min_outbound_bytes_per_sec", 2_000_000))
        if self._out_rate.n > 24:  # ~2 min de aprendizaje
            z = self._out_rate.zscore(rate)
            if z > z_threshold and rate > min_rate:
                top = self._top_uploaders()
                self.alert(Severity.MEDIUM, "Tráfico de subida anómalo (posible exfiltración de datos)",
                           f"{rate / 1e6:.1f} MB/s, {z:.1f}σ por encima de lo habitual. {top}",
                           {}, dedup=f"exfil|{int(now // 600)}")
            zc = self._conn_count.zscore(n_conns)
            if zc > z_threshold * 1.5 and n_conns > 300:
                self.alert(Severity.MEDIUM, "Número de conexiones anómalo",
                           f"{n_conns} conexiones ({zc:.1f}σ): posible bot, escáner o gusano",
                           {}, dedup=f"conns|{int(now // 600)}")
        self._out_rate.update(rate)
        self._conn_count.update(n_conns)

    @staticmethod
    def _top_uploaders() -> str:
        counts: dict[str, int] = defaultdict(int)
        for c in list_connections():
            if c.status == psutil.CONN_ESTABLISHED and c.rip and is_public_ip(c.rip):
                counts[f"{c.process} (PID {c.pid})"] += 1
        top = sorted(counts.items(), key=lambda kv: -kv[1])[:3]
        return "Procesos con más conexiones externas: " + ", ".join(f"{k}: {v}" for k, v in top) if top else ""
