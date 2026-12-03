"""Inteligencia de amenazas local (offline): hashes, URLs, dominios e IPs maliciosas.

Los datos se guardan en SQLite (intel.db) para no cargar cientos de miles de entradas en memoria.
Se actualizan con `openguard update` (ver updater.py) y se consultan sin conexión.
"""
from __future__ import annotations

import ipaddress
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Iterable

from .domains import is_popular, parent_domains
from .paths import data_dir, feeds_dir

log = logging.getLogger(__name__)

# Fichero de prueba estándar EICAR (inofensivo); se detecta por hash, sin incluir su contenido
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"

SCHEMA = """
CREATE TABLE IF NOT EXISTS hashes (hash TEXT PRIMARY KEY, source TEXT, name TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domains (domain TEXT PRIMARY KEY, source TEXT, kind TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS urls (url TEXT PRIMARY KEY, source TEXT, kind TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ips (entry TEXT PRIMARY KEY, source TEXT, kind TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sources (source TEXT PRIMARY KEY, updated REAL, count INTEGER, status TEXT);
"""

# Tipos de IP y gravedad asociada
IP_KINDS = {
    "c2": "servidor de mando y control (botnet)",
    "compromised": "host comprometido conocido",
    "drop": "red secuestrada / de cibercriminales (Spamhaus DROP)",
    "attacker": "IP atacante (escaneos / fuerza bruta)",
    "custom": "lista personalizada",
}

CUSTOM_FILES = {
    "hashes": "custom_hashes.txt",
    "domains": "custom_domains.txt",
    "urls": "custom_urls.txt",
    "ips": "custom_ips.txt",
}


def normalize_url_for_match(url: str) -> str:
    """Normaliza una URL para compararla con las listas (sin esquema, host en minúsculas, sin / final)."""
    url = url.strip()
    if "://" in url:
        url = url.split("://", 1)[1]
    if "#" in url:
        url = url.split("#", 1)[0]
    host, sep, rest = url.partition("/")
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    host = host.lower()
    if host.endswith(":80") or host.endswith(":443"):
        host = host.rsplit(":", 1)[0]
    return (host + sep + rest).rstrip("/")


class ThreatIntel:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else data_dir() / "intel.db"
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=60)
        self._lock = threading.RLock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        self._ips: dict[str, tuple[str, str]] = {}
        self._networks: list[tuple[ipaddress._BaseNetwork, str, str]] = []
        self._ip_cache: dict[str, tuple[str, str] | None] = {}
        self.reload()

    # ---- carga ---------------------------------------------------------
    def reload(self) -> None:
        self._load_custom_files()
        ips: dict[str, tuple[str, str]] = {}
        nets = []
        with self._lock:
            rows = self._conn.execute("SELECT entry, source, kind FROM ips").fetchall()
        for entry, source, kind in rows:
            if "/" in entry:
                try:
                    nets.append((ipaddress.ip_network(entry, strict=False), source, kind))
                except ValueError:
                    continue
            else:
                ips[entry] = (source, kind)
        self._ips, self._networks, self._ip_cache = ips, nets, {}

    def _load_custom_files(self) -> None:
        """Las listas personalizadas son ficheros de texto editables por el usuario en la carpeta feeds/."""
        folder = feeds_dir()
        for table, filename in CUSTOM_FILES.items():
            path = folder / filename
            if not path.exists():
                path.write_text("# Una entrada por línea. Las líneas con # se ignoran.\n", encoding="utf-8")
                continue
            entries = []
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                value = line.split()[0]
                if table == "urls":
                    value = normalize_url_for_match(value)
                entries.append(value.lower() if table != "urls" else value)
            self.replace_source(table, "custom", ((e, "custom") for e in entries))

    def replace_source(self, table: str, source: str, rows: Iterable[tuple[str, str]]) -> int:
        """Sustituye todas las entradas de una fuente en una tabla. rows = (valor, kind/nombre)."""
        assert table in ("hashes", "domains", "urls", "ips")
        column = {"hashes": "hash", "domains": "domain", "urls": "url", "ips": "entry"}[table]
        extra = "name" if table == "hashes" else "kind"
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(f"DELETE FROM {table} WHERE source=?", (source,))
            cur.executemany(f"INSERT OR IGNORE INTO {table} ({column}, source, {extra}) VALUES (?,?,?)",
                            ((value, source, kind) for value, kind in rows))
            count = cur.execute(f"SELECT COUNT(*) FROM {table} WHERE source=?", (source,)).fetchone()[0]
            cur.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?,?)", (source, time.time(), count, "ok"))
            self._conn.commit()
        return count

    def mark_source_error(self, source: str, message: str) -> None:
        with self._lock:
            row = self._conn.execute("SELECT updated, count FROM sources WHERE source=?", (source,)).fetchone()
            updated, count = row if row else (0, 0)
            self._conn.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?,?)",
                               (source, updated, count, f"error: {message}"[:200]))
            self._conn.commit()

    # ---- consultas -----------------------------------------------------
    def lookup_hash(self, *hashes: str | None) -> str | None:
        for h in hashes:
            if not h:
                continue
            h = h.lower()
            if h in (EICAR_SHA256, EICAR_MD5):
                return "EICAR-Test-File (fichero de prueba, inofensivo)"
            with self._lock:
                row = self._conn.execute("SELECT source, name FROM hashes WHERE hash=?", (h,)).fetchone()
            if row:
                source, name = row
                return f"{name or 'Malware conocido'} [{source}]"
        return None

    def lookup_url(self, url: str) -> tuple[str, str] | None:
        key = normalize_url_for_match(url)
        with self._lock:
            row = self._conn.execute("SELECT source, kind FROM urls WHERE url=?", (key,)).fetchone()
        return (row[0], row[1]) if row else None

    def lookup_domain(self, host: str) -> tuple[str, str, str] | None:
        """Devuelve (dominio_coincidente, fuente, tipo) si el host o un dominio padre está listado."""
        host = host.lower().strip(".")
        if is_popular(host):
            # Solo coincidencia exacta en dominios populares (p. ej. sites.google.com/xxx no se bloquea entero)
            candidates = [host] if host.count(".") >= 2 else []
        else:
            candidates = parent_domains(host)
        with self._lock:
            for candidate in candidates:
                row = self._conn.execute("SELECT source, kind FROM domains WHERE domain=?", (candidate,)).fetchone()
                if row:
                    return candidate, row[0], row[1]
        return None

    def lookup_ip(self, ip: str) -> tuple[str, str] | None:
        """Devuelve (fuente, tipo) si la IP está en alguna lista."""
        if ip in self._ip_cache:
            return self._ip_cache[ip]
        result = self._ips.get(ip)
        if result is None and self._networks:
            try:
                addr = ipaddress.ip_address(ip)
                for net, source, kind in self._networks:
                    if addr.version == net.version and addr in net:
                        result = (source, kind)
                        break
            except ValueError:
                pass
        if len(self._ip_cache) > 50_000:
            self._ip_cache.clear()
        self._ip_cache[ip] = result
        return result

    def iter_domains(self, sources: Iterable[str] | None = None) -> list[str]:
        sources = tuple(sources) if sources else ()
        with self._lock:
            if sources:
                marks = ",".join("?" * len(sources))
                rows = self._conn.execute(f"SELECT domain FROM domains WHERE source IN ({marks})", sources)
            else:
                rows = self._conn.execute("SELECT domain FROM domains")
            return [r[0] for r in rows.fetchall()]

    def stats(self) -> dict:
        with self._lock:
            sources = self._conn.execute("SELECT source, updated, count, status FROM sources ORDER BY source").fetchall()
            totals = {t: self._conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                      for t in ("hashes", "domains", "urls", "ips")}
        return {"totals": totals,
                "sources": [{"source": s, "updated": u, "count": c, "status": st} for s, u, c, st in sources]}

    def last_update(self) -> float:
        with self._lock:
            row = self._conn.execute("SELECT MAX(updated) FROM sources WHERE source!='custom'").fetchone()
        return row[0] or 0.0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
