"""Análisis de URLs sin conexión: listas de amenazas locales + heurísticas anti-phishing.

No se hace ninguna petición a la URL ni a servicios externos (privacidad total).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

from .config import Config
from .domains import BRANDS, TYPO_EXEMPT, is_ip, is_popular, registered_domain
from .intel import ThreatIntel

SUSPICIOUS_TLDS = {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "country", "kim", "work",
                   "rest", "cam", "icu", "buzz", "monster", "cyou", "sbs", "lol", "quest", "support", "live",
                   "fit", "loan", "men", "date", "racing", "review", "stream", "download", "bid", "win", "su"}
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly",
              "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "bit.do", "s.id", "v.gd", "shorte.st", "adf.ly",
              "bl.ink", "short.io", "lnkd.in", "qrco.de", "tinu.be"}
LOGIN_WORDS = {"login", "signin", "sign-in", "logon", "verify", "verification", "account", "update", "secure",
               "security", "banking", "password", "wallet", "confirm", "unlock", "suspended", "billing", "invoice",
               "webscr", "acceso", "cuenta", "verificar", "actualizar", "seguridad", "contrasena", "factura",
               "desbloquear", "suspendida", "pago", "reembolso", "premio", "paquete", "aduana"}
RISKY_DOWNLOAD_EXT = (".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".hta", ".apk",
                      ".iso", ".img", ".lnk", ".dll", ".cpl", ".wsf")
# Caracteres que se confunden visualmente con letras latinas (homógrafos)
CONFUSABLES = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
                             "ӏ": "l", "ԁ": "d", "ɡ": "g", "ѕ": "s", "ј": "j", "һ": "h", "ո": "n", "ս": "u",
                             "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "κ": "k", "ı": "i", "ɑ": "a",
                             "ꮪ": "s", "ᴠ": "v", "ŀ": "l", "ɩ": "i"})
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


@dataclass
class UrlReport:
    url: str
    host: str = ""
    verdict: str = "safe"  # safe | suspicious | malicious | invalid
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def add(self, points: int, reason: str) -> None:
        self.score += points
        self.reasons.append(reason)

    @property
    def verdict_label(self) -> str:
        return {"safe": "Sin riesgos detectados", "suspicious": "SOSPECHOSA", "malicious": "PELIGROSA",
                "invalid": "URL no válida"}[self.verdict]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _scripts(text: str) -> set[str]:
    out = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "UNKNOWN")
    return out


def _decode_idna(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def _official(brand: str, reg: str) -> bool:
    return reg in BRANDS[brand] or any(reg.endswith("." + d) for d in BRANDS[brand])


class UrlChecker:
    def __init__(self, intel: ThreatIntel, config: Config | None = None):
        self.intel = intel
        self.config = config

    def check(self, raw_url: str, display_text: str | None = None) -> UrlReport:
        url = raw_url.strip().strip("<>\"'")
        report = UrlReport(url=url)
        lower = url.lower()
        if lower.startswith(("javascript:", "vbscript:")):
            report.add(80, "enlace que ejecuta código (javascript:/vbscript:)")
            return self._finish(report)
        if lower.startswith("data:"):
            report.add(60 if "text/html" in lower or "base64" in lower else 30,
                       "enlace data: que incrusta contenido (usado para páginas de phishing sin servidor)")
            return self._finish(report)
        if "://" not in url:
            url = "http://" + url
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").rstrip(".")
            port = parts.port
        except ValueError:
            report.verdict = "invalid"
            return report
        if not host:
            report.verdict = "invalid"
            return report
        report.host = host
        whitelist = {d.lower() for d in (self.config.get("whitelist.domains", []) if self.config else [])}
        reg = registered_domain(host)
        if host in whitelist or reg in whitelist:
            report.reasons.append("dominio en tu lista blanca")
            return self._finish(report)

        # ---- 1. Inteligencia de amenazas local --------------------------
        hit = self.intel.lookup_url(url)
        if hit:
            report.add(100, f"URL incluida en lista de {hit[1]} [{hit[0]}]")
        dom = self.intel.lookup_domain(host)
        if dom:
            report.add(90, f"dominio '{dom[0]}' incluido en lista de {dom[2]} [{dom[1]}]")
        if is_ip(host):
            ip_hit = self.intel.lookup_ip(host.strip("[]"))
            if ip_hit:
                report.add(80, f"IP incluida en lista de amenazas [{ip_hit[0]}]")

        # ---- 2. Heurísticas ---------------------------------------------
        decoded = _decode_idna(host)
        labels = decoded.split(".")
        tld = labels[-1] if labels else ""
        reg_label = registered_domain(decoded).split(".")[0]
        path_query = unquote(parts.path + "?" + parts.query).lower()

        if parts.scheme not in ("http", "https", "ftp"):
            report.add(15, f"esquema poco habitual: {parts.scheme}")
        if is_ip(host):
            report.add(25, "usa una dirección IP en lugar de un dominio")
        if parts.username or "@" in parts.netloc:
            report.add(35, "contiene '@' en la dirección: lo que hay antes se ignora (técnica de engaño)")
        if decoded != host:
            report.add(15, f"dominio internacionalizado (punycode): se muestra como '{decoded}'")
            scripts = _scripts(decoded.replace(".", ""))
            if len(scripts) > 1:
                report.add(40, f"mezcla alfabetos {sorted(scripts)} (ataque homógrafo)")
        skeleton = reg_label.translate(CONFUSABLES)
        if skeleton != reg_label and skeleton in BRANDS and not _official(skeleton, reg):
            report.add(60, f"imita visualmente a '{skeleton}' con caracteres de otro alfabeto")

        # Suplantación de marcas
        tokens_host = {t for t in re.split(r"[.\-_]", decoded) if t}
        reg_tokens = {t for t in re.split(r"[\-_]", reg_label) if t} | {reg_label}
        for brand in ([] if is_popular(reg) else BRANDS):
            if _official(brand, reg):
                continue
            if reg_label == brand:
                report.add(40, f"usa el nombre '{brand}' con un dominio que no es el oficial ({reg})")
                break
            if brand in tokens_host or (len(brand) >= 5 and brand in reg_label):
                report.add(35, f"incluye la marca '{brand}' pero el dominio real es {reg}")
                break
            leet = next((t for t in tokens_host
                         if t != brand and t.translate(LEET).replace("rn", "m").replace("vv", "w") == brand), None)
            if leet:
                report.add(50, f"suplanta '{brand}' sustituyendo letras por números/símbolos ('{leet}')")
                break
            max_dist = 2 if len(brand) >= 8 else 1
            typo = None if brand in TYPO_EXEMPT or len(brand) < 5 else next(
                (t for t in reg_tokens if t[0] == brand[0] and 0 < levenshtein(t, brand) <= max_dist), None)
            if typo:
                report.add(45, f"typosquatting: '{typo}' se parece a '{brand}'")
                break
            if len(brand) >= 5 and re.search(rf"(^|[^a-z]){re.escape(brand)}([^a-z]|$)", path_query) and \
                    any(w in path_query for w in LOGIN_WORDS):
                report.add(25, f"menciona '{brand}' en la ruta junto a palabras de inicio de sesión")
                break

        if tld in SUSPICIOUS_TLDS:
            report.add(10, f"dominio de primer nivel muy usado en fraudes (.{tld})")
        if len(labels) > 4 and not is_ip(host):
            report.add(10, f"demasiados subdominios ({len(labels)} niveles)")
        if reg_label.count("-") >= 3:
            report.add(10, "dominio con muchos guiones")
        if reg in SHORTENERS:
            report.add(15, "acortador de URL: oculta el destino real")
        if port and port not in (80, 443, 8080, 8443):
            report.add(10, f"puerto no estándar ({port})")
        if len(url) > 150:
            report.add(5, "URL excesivamente larga")
        found_words = sorted({w for w in LOGIN_WORDS if w in path_query or w in decoded})
        if found_words:
            report.add(min(5 * len(found_words), 20), f"palabras típicas de phishing: {', '.join(found_words[:5])}")
            if parts.scheme == "http":
                report.add(15, "pide datos sensibles sin conexión cifrada (http)")
        if parts.path.lower().endswith(RISKY_DOWNLOAD_EXT):
            report.add(25, f"descarga directa de un ejecutable ({parts.path.rsplit('.', 1)[-1]})")
        query = parse_qs(parts.query)
        if any(v.startswith(("http://", "https://", "//")) for vals in query.values() for v in vals):
            report.add(10, "redirige a otra URL a través de un parámetro (redirección abierta)")
        if re.search(r"%[0-9a-f]{2}", host, re.I) or host.count("%") > 0:
            report.add(20, "dominio con caracteres codificados")
        if re.fullmatch(r"[a-z0-9]{20,}", reg_label) and re.search(r"\d", reg_label):
            report.add(15, "dominio aleatorio (posible generado por algoritmo, DGA)")

        # ---- 3. Texto visible distinto del destino (correos de phishing) -----
        if display_text:
            shown = re.search(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})", display_text.strip().lower())
            if shown and "." in shown.group(1):
                shown_reg = registered_domain(shown.group(1))
                if shown_reg != reg and not shown.group(1).endswith(("." + reg)):
                    report.add(45, f"el texto del enlace muestra '{shown.group(1)}' pero lleva a '{host}'")
        return self._finish(report)

    @staticmethod
    def _finish(report: UrlReport) -> UrlReport:
        if report.verdict == "invalid":
            return report
        report.verdict = "malicious" if report.score >= 70 else "suspicious" if report.score >= 35 else "safe"
        return report
