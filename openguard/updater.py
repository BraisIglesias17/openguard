"""Descarga de listas públicas de amenazas (sin claves de API) para uso offline.

Fuentes por defecto (verificadas sin clave):
  - VirusShare: listas MD5 de malware (las N más recientes)
  - OpenPhish feed público: URLs de phishing activas
  - Phishing.Database: dominios de phishing activos
  - The Block List Project: dominios de phishing (y malware, opcional por tamaño)
  - abuse.ch Feodo Tracker: IPs de servidores C2 de botnets
  - Emerging Threats: IPs comprometidas
  - Spamhaus DROP: redes secuestradas
  - CINS Army: IPs atacantes

Se pueden añadir más fuentes en config.json -> updates.extra_feeds, por ejemplo las exportaciones
de abuse.ch (MalwareBazaar/URLhaus) que desde octubre de 2026 requieren una Auth-Key gratuita:
  {"source": "urlhaus", "url": "https://...", "table": "urls", "kind": "malware",
   "headers": {"Auth-Key": "..."}}
"""
from __future__ import annotations

import io
import ipaddress
import logging
import re
import urllib.request
import zipfile
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

from .config import Config
from .intel import ThreatIntel, normalize_url_for_match

log = logging.getLogger(__name__)
USER_AGENT = "OpenGuard-Updater/1.0"
HEX_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}$")


@dataclass
class Feed:
    source: str
    url: str
    table: str  # hashes | urls | domains | ips
    kind: str
    headers: dict | None = None
    description: str = ""


def default_feeds(config: Config) -> list[Feed]:
    feeds = [
        Feed("openphish", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
             "urls", "phishing", description="OpenPhish: URLs de phishing activas"),
        Feed("phishing_database",
             "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
             "domains", "phishing", description="Phishing.Database: dominios de phishing activos"),
        Feed("blocklistproject_phishing", "https://blocklistproject.github.io/Lists/alt-version/phishing-nl.txt",
             "domains", "phishing", description="Block List Project: dominios de phishing"),
        Feed("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
             "ips", "c2", description="Feodo Tracker: servidores C2 de botnets"),
        Feed("et_compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
             "ips", "compromised", description="Emerging Threats: IPs comprometidas"),
        Feed("spamhaus_drop", "https://www.spamhaus.org/drop/drop.txt",
             "ips", "drop", description="Spamhaus DROP: redes secuestradas"),
        Feed("cins_army", "https://cinsscore.com/list/ci-badguys.txt",
             "ips", "attacker", description="CINS Army: IPs atacantes"),
    ]
    if config.get("updates.enable_large_domain_lists"):
        feeds.append(Feed("blocklistproject_malware", "https://blocklistproject.github.io/Lists/alt-version/malware-nl.txt",
                          "domains", "malware", description="Block List Project: dominios de malware (~50 MB)"))
    for extra in config.get("updates.extra_feeds", []) or []:
        try:
            feeds.append(Feed(extra["source"], extra["url"], extra["table"], extra.get("kind", "malware"),
                              extra.get("headers"), extra.get("description", "Fuente personalizada")))
        except KeyError as exc:
            log.warning("Feed extra mal configurado (%s): %s", exc, extra)
    return feeds


def _download(url: str, headers: dict | None = None, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    if data[:2] == b"PK":  # algunas fuentes publican ZIP
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            data = b"\n".join(zf.read(name) for name in zf.namelist())
    return data


def _lines(data: bytes) -> Iterator[str]:
    for raw in data.decode("utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line[0] in "#;!":
            continue
        yield line


def parse_feed(feed: Feed, data: bytes) -> Iterable[tuple[str, str]]:
    for line in _lines(data):
        if feed.table == "hashes":
            value = line.split(",")[0].strip().strip('"')
            if HEX_RE.match(value):
                yield value.lower(), feed.kind
        elif feed.table == "urls":
            value = line.split(",")[0].strip().strip('"') if "," in line and "://" not in line.split(",")[0] else line
            if "://" in value or "/" in value:
                yield normalize_url_for_match(value), feed.kind
        elif feed.table == "domains":
            value = line.split()[-1].lower() if line.startswith(("0.0.0.0", "127.0.0.1")) else line.split()[0].lower()
            if DOMAIN_RE.match(value):
                yield value, feed.kind
        elif feed.table == "ips":
            value = line.split(";")[0].split()[0].strip()
            try:
                if "/" in value:
                    ipaddress.ip_network(value, strict=False)
                else:
                    ipaddress.ip_address(value)
            except ValueError:
                continue
            yield value, feed.kind


def _virusshare_latest_index() -> int:
    html = _download("https://virusshare.com/hashes", timeout=60).decode("utf-8", errors="ignore")
    indices = [int(m) for m in re.findall(r"VirusShare_(\d{5})\.md5", html)]
    if not indices:
        raise RuntimeError("no se encontró el índice de listas de VirusShare")
    return max(indices)


def update_virusshare(intel: ThreatIntel, count: int) -> int:
    latest = _virusshare_latest_index()
    hashes: set[str] = set()
    for idx in range(max(0, latest - count + 1), latest + 1):
        data = _download(f"https://virusshare.com/hashfiles/VirusShare_{idx:05d}.md5")
        hashes.update(h.lower() for h in _lines(data) if HEX_RE.match(h))
    return intel.replace_source("hashes", "virusshare", ((h, "Malware conocido (VirusShare)") for h in hashes))


def update_all(config: Config, intel: ThreatIntel,
               progress: Callable[[str], None] | None = None) -> dict[str, str]:
    """Actualiza todas las fuentes. Devuelve {fuente: resultado}. Un fallo no aborta el resto."""
    say = progress or (lambda msg: None)
    results: dict[str, str] = {}
    for feed in default_feeds(config):
        say(f"Descargando {feed.description or feed.source}…")
        try:
            data = _download(feed.url, feed.headers)
            count = intel.replace_source(feed.table, feed.source, parse_feed(feed, data))
            if count == 0:
                raise RuntimeError("la fuente no devolvió entradas válidas")
            results[feed.source] = f"{count} entradas"
        except Exception as exc:  # red, HTTP, formato
            log.warning("Fallo actualizando %s: %s", feed.source, exc)
            intel.mark_source_error(feed.source, str(exc))
            results[feed.source] = f"ERROR: {exc}"
        say(f"  {feed.source}: {results[feed.source]}")
    n_lists = int(config.get("updates.virusshare_lists", 4) or 0)
    if n_lists > 0:
        say(f"Descargando las {n_lists} listas de hashes más recientes de VirusShare…")
        try:
            results["virusshare"] = f"{update_virusshare(intel, n_lists)} hashes"
        except Exception as exc:
            log.warning("Fallo actualizando VirusShare: %s", exc)
            intel.mark_source_error("virusshare", str(exc))
            results["virusshare"] = f"ERROR: {exc}"
        say(f"  virusshare: {results['virusshare']}")
    intel.reload()
    return results
