"""Extracción de enlaces de correos (.eml), HTML, PDF, documentos Office y texto plano."""
from __future__ import annotations

import email
import email.policy
import re
import zipfile
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

URL_RE = re.compile(r"""(?:(?:https?|ftp)://|www\.)[^\s<>"'(){}\[\]\\^`|]+""", re.IGNORECASE)


@dataclass
class Link:
    url: str
    text: str | None = None  # texto visible del enlace (HTML)
    source: str = ""


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._current: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self._current = attrs["href"]
            self._text = []
        for attr in ("src", "action", "formaction", "data"):
            if attrs.get(attr) and re.match(r"(https?:|//|data:|javascript:)", attrs[attr], re.I):
                self.links.append(Link(attrs[attr], None, f"<{tag} {attr}>"))
        if tag == "meta" and (attrs.get("http-equiv") or "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", attrs.get("content") or "", re.I)
            if m:
                self.links.append(Link(m.group(1), None, "redirección meta refresh"))

    def handle_data(self, data):
        if self._current is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._current is not None:
            if not self._current.lower().startswith(("mailto:", "tel:", "#")):
                self.links.append(Link(self._current, " ".join("".join(self._text).split()) or None, "<a href>"))
            self._current = None


def _clean(url: str) -> str:
    return url.rstrip(".,;:!?)'\"»")


def links_from_text(text: str, source: str = "texto") -> list[Link]:
    return [Link(_clean(m.group(0)), None, source) for m in URL_RE.finditer(text)]


def links_from_html(html: str, source: str = "HTML") -> list[Link]:
    parser = _AnchorParser()
    try:
        parser.feed(html)
    except Exception:
        pass
    links = parser.links
    known = {link.url for link in links}
    # URLs en texto plano o scripts dentro del HTML
    links += [link for link in links_from_text(html, source) if link.url not in known]
    for link in links:
        link.source = f"{source} {link.source}".strip()
    return links


def links_from_eml(data: bytes) -> list[Link]:
    msg = email.message_from_bytes(data, policy=email.policy.default)
    links: list[Link] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        filename = part.get_filename()
        try:
            if filename:
                payload = part.get_payload(decode=True) or b""
                if filename.lower().endswith((".htm", ".html", ".svg")):
                    links += links_from_html(payload.decode("utf-8", "ignore"), f"adjunto {filename}")
                continue
            if ctype == "text/html":
                links += links_from_html(part.get_content(), "correo HTML")
            elif ctype == "text/plain":
                links += links_from_text(part.get_content(), "correo texto")
        except (LookupError, ValueError):
            continue
    return links


def links_from_pdf(data: bytes) -> list[Link]:
    links = [Link(_clean(m.group(1).decode("latin-1")), None, "PDF /URI")
             for m in re.finditer(rb"/URI\s*\(([^)]+)\)", data)]
    known = {link.url for link in links}
    links += [link for link in links_from_text(data.decode("latin-1", "ignore"), "PDF")
              if link.url not in known]
    return links


def links_from_office(path: Path) -> list[Link]:
    links: list[Link] = []
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if name.endswith((".rels", ".xml")):
                text = zf.read(name).decode("utf-8", "ignore")
                for m in re.finditer(r'Target="([^"]+)"[^>]*TargetMode="External"', text):
                    links.append(Link(m.group(1), None, f"Office {name}"))
                if not name.endswith(".rels"):
                    links += links_from_text(re.sub(r"<[^>]+>", " ", text), f"Office {name}")
    return links


def extract_links(path: str | Path) -> list[Link]:
    path = Path(path)
    data = path.read_bytes()
    ext = path.suffix.lower()
    if ext in (".eml", ".msg") or (data[:200].lower().find(b"received:") >= 0 and ext not in (".html", ".htm")):
        links = links_from_eml(data)
    elif ext in (".html", ".htm", ".svg", ".xhtml") or b"<html" in data[:2000].lower():
        links = links_from_html(data.decode("utf-8", "ignore"), "HTML")
    elif data[:4] == b"%PDF":
        links = links_from_pdf(data)
    elif data[:4] == b"PK\x03\x04" and ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".odt", ".ods"):
        links = links_from_office(path)
    else:
        links = links_from_text(data.decode("utf-8", "ignore"), "texto")
    # elimina duplicados conservando el primero (el que tenga texto visible)
    seen: dict[str, Link] = {}
    for link in links:
        if link.url not in seen or (link.text and not seen[link.url].text):
            seen[link.url] = link
    return list(seen.values())
