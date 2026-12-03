"""Notificaciones de escritorio para el modo sin interfaz gráfica."""
from __future__ import annotations

import logging
import shutil
import subprocess

from .paths import IS_WINDOWS

log = logging.getLogger(__name__)


def desktop_notify(title: str, message: str, critical: bool = False) -> None:
    try:
        if not IS_WINDOWS and shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "-a", "OpenGuard", "-u", "critical" if critical else "normal",
                              title, message[:300]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif IS_WINDOWS:
            # Notificación nativa vía PowerShell (sin dependencias); el texto se pasa por variables de entorno
            script = ("[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];"
                      "$t=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent(1);"
                      "$x=$t.GetElementsByTagName('text');$x.Item(0).AppendChild($t.CreateTextNode($env:OG_T))|Out-Null;"
                      "$x.Item(1).AppendChild($t.CreateTextNode($env:OG_M))|Out-Null;"
                      "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('OpenGuard')"
                      ".Show([Windows.UI.Notifications.ToastNotification]::new($t))")
            import os
            env = dict(os.environ, OG_T=title, OG_M=message[:300])
            subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as exc:
        log.debug("No se pudo mostrar la notificación: %s", exc)
