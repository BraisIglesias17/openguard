"""Utilidades de dominios: dominio registrado, dominios populares y marcas suplantadas."""
from __future__ import annotations

import ipaddress

# Sufijos públicos de dos niveles más habituales (lista reducida, sin dependencias externas)
MULTI_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.es", "org.es", "nom.es", "gob.es", "edu.es", "com.mx", "gob.mx",
    "com.ar", "gob.ar", "com.br", "gov.br", "com.co", "gov.co", "com.pe", "gob.pe", "cl.cl", "com.ve",
    "com.au", "net.au", "gov.au", "co.nz", "co.jp", "ne.jp", "co.kr", "com.cn", "com.hk", "com.tw",
    "co.in", "gov.in", "co.za", "com.tr", "com.sg", "com.my", "com.ph", "co.id", "com.ua", "com.pl",
    "com.pt", "com.uy", "com.ec", "com.bo", "com.py", "com.do", "com.gt",
    # plataformas de alojamiento donde cada subdominio es de un usuario distinto
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "web.app",
    "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "blogspot.com", "wordpress.com",
    "000webhostapp.com", "weebly.com", "wixsite.com", "framer.app", "glitch.me", "repl.co", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "s3.amazonaws.com", "r2.dev", "onrender.com", "fly.dev",
}

# Dominios muy populares: nunca se marcan solo por aparecer en una lista (contienen contenido de usuarios)
POPULAR_DOMAINS = {
    "google.com", "googleusercontent.com", "gstatic.com", "googleapis.com", "youtube.com", "gmail.com",
    "microsoft.com", "live.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com", "1drv.ms",
    "windows.net", "azure.com", "apple.com", "icloud.com", "amazon.com", "amazonaws.com", "cloudfront.net",
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "dropbox.com", "dropboxusercontent.com",
    "discord.com", "discordapp.com", "discordapp.net", "facebook.com", "fbcdn.net", "instagram.com",
    "whatsapp.com", "whatsapp.net", "twitter.com", "x.com", "t.co", "linkedin.com", "wikipedia.org",
    "cloudflare.com", "akamaihd.net", "mozilla.org", "telegram.org", "t.me", "yahoo.com", "bing.com",
    "duckduckgo.com", "reddit.com", "netflix.com", "paypal.com", "mediafire.com", "mega.nz", "box.com",
    "wetransfer.com", "notion.so", "canva.com", "adobe.com", "zoom.us", "slack.com",
}

# Marcas habitualmente suplantadas -> dominios oficiales
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com", "microsoftstore.com",
                  "microsoftedge.com", "microsoft365.com"},
    "office365": {"office.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com", "office.com"},
    "google": {"google.com", "google.es", "google-analytics.com", "googletagmanager.com", "googlesyndication.com",
               "googleadservices.com", "googleusercontent.com", "googleapis.com", "googlevideo.com"},
    "gmail": {"gmail.com", "google.com"},
    "amazon": {"amazon.com", "amazon.es", "amazon.de", "amazon.co.uk", "amazon.fr", "amazon.it", "amazonaws.com",
               "amazon-adsystem.com", "amazontrust.com", "amazonvideo.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "santander": {"santander.com", "bancosantander.es", "santander.es"},
    "bbva": {"bbva.com", "bbva.es"},
    "caixabank": {"caixabank.com", "caixabank.es"},
    "bankinter": {"bankinter.com"},
    "sabadell": {"bancsabadell.com", "bancosabadell.com"},
    "ingdirect": {"ing.es", "ing.com"},
    "correos": {"correos.es", "correos.com"},
    "dhl": {"dhl.com", "dhl.es", "dhl.de"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "seur": {"seur.com"},
    "agenciatributaria": {"agenciatributaria.gob.es", "agenciatributaria.es"},
    "seg-social": {"seg-social.es"},
    "movistar": {"movistar.es", "movistar.com"},
    "vodafone": {"vodafone.es", "vodafone.com"},
    "orange": {"orange.es", "orange.com", "orange.fr"},
    "bizum": {"bizum.es"},
    "mercadolibre": {"mercadolibre.com", "mercadolibre.com.ar", "mercadolibre.com.mx"},
}

# Marcas que son palabras comunes: no se aplica la detección de typosquatting por distancia de edición
TYPO_EXEMPT = {"orange", "steam", "apple", "outlook", "ups", "dhl", "seur", "bizum", "correos"}


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """Devuelve el dominio registrable aproximado (p. ej. a.b.ejemplo.co.uk -> ejemplo.co.uk)."""
    host = host.lower().strip(".")
    if is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    for take in (4, 3):  # sufijos de 3 y 2 niveles (s3.amazonaws.com, co.uk)
        suffix = ".".join(labels[-(take - 1):])
        if suffix in MULTI_LEVEL_SUFFIXES and len(labels) >= take:
            return ".".join(labels[-take:])
    return ".".join(labels[-2:])


def parent_domains(host: str) -> list[str]:
    """a.b.c.com -> [a.b.c.com, b.c.com, c.com] (sin bajar del dominio registrado)."""
    host = host.lower().strip(".")
    reg = registered_domain(host)
    labels = host.split(".")
    out = []
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        out.append(candidate)
        if candidate == reg:
            break
    return out


def is_popular(host: str) -> bool:
    return registered_domain(host) in POPULAR_DOMAINS
