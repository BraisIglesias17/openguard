"""Interfaz de línea de comandos de OpenGuard."""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from pathlib import Path

from . import __version__, webshield
from .config import RESPONSE_MODES, Config
from .events import ACTION_LABELS, Severity

COLORS = {"red": "\033[91m", "yellow": "\033[93m", "green": "\033[92m", "cyan": "\033[96m", "bold": "\033[1m",
          "end": "\033[0m"}


def c(text: str, color: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{COLORS[color]}{text}{COLORS['end']}"


def sev_color(sev: Severity) -> str:
    return "red" if sev >= Severity.HIGH else "yellow" if sev >= Severity.MEDIUM else "cyan"


def _engine(args):
    from .engine import Engine, setup_logging
    setup_logging(verbose=getattr(args, "verbose", False))
    return Engine(Config())


# ---- comandos ----------------------------------------------------------
def cmd_scan(args) -> int:
    engine = _engine(args)
    scanner = engine.scanner
    risky_only = False
    if args.quick or not args.paths and not args.full:
        roots = scanner.quick_scan_targets()
        risky_only = True
    elif args.full:
        roots = scanner.full_scan_targets()
    else:
        roots = [Path(p) for p in args.paths]
    shown = [str(r[0] if isinstance(r, tuple) else r) for r in roots if not (isinstance(r, Path) and r.is_file())]
    print(c("Escaneando: " + (", ".join(shown[:8]) or "ficheros indicados") +
            (" + ejecutables en memoria y solo tipos de riesgo" if risky_only else ""), "bold"))
    yara_state = "activo" if scanner.yara.available else "no disponible"
    clam_state = "activo" if scanner.clamav.available else "no disponible"
    print(f"Motores: firmas ({engine.intel.stats()['totals']['hashes']} hashes), heurística, YARA {yara_state}, "
          f"ClamAV {clam_state}")
    if engine.intel.last_update() == 0:
        print(c("Aviso: la base de firmas no se ha descargado nunca. Ejecuta 'openguard update'.", "yellow"))
    cancel = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: cancel.set())

    def progress(n: int, path: str) -> None:
        if sys.stdout.isatty() and path:
            sys.stdout.write(f"\r  {n} ficheros… {path[-70:]:<70}")
            sys.stdout.flush()

    def on_threat(result) -> None:
        if sys.stdout.isatty():
            sys.stdout.write("\r" + " " * 90 + "\r")
        color = "red" if result.verdict == "malicious" else "yellow"
        print(c(f"  [{result.verdict.upper()}] {result.path}", color))
        for det in result.detections[:6]:
            print(f"      - {det}")
        if args.quarantine and result.verdict == "malicious":
            try:
                qid = engine.quarantine.add(result.path, result.summary)
                print(c(f"      → en cuarentena (id {qid})", "green"))
            except Exception as exc:
                print(c(f"      → no se pudo poner en cuarentena: {exc}", "red"))

    summary = scanner.scan_paths(roots, progress=progress, on_threat=on_threat, cancel=cancel,
                                 risky_only=risky_only)
    if sys.stdout.isatty():
        sys.stdout.write("\r" + " " * 90 + "\r")
    print(c("\nResumen del escaneo", "bold") + (" (cancelado)" if summary.cancelled else ""))
    print(f"  Ficheros analizados: {summary.scanned}   omitidos: {summary.skipped}   errores: {summary.errors}")
    print(f"  Duración: {summary.duration:.1f} s")
    n = len(summary.threats)
    print(c(f"  Amenazas encontradas: {n}", "red" if n else "green"))
    for result in summary.threats:
        engine.alert_from_scan(result, "Escaneo manual")
    return 1 if n else 0


def _print_url_report(report) -> None:
    color = {"malicious": "red", "suspicious": "yellow", "safe": "green", "invalid": "cyan"}[report.verdict]
    print(c(f"[{report.verdict_label}] (riesgo {report.score}) {report.url}", color))
    for reason in report.reasons:
        print(f"    - {reason}")


def cmd_url(args) -> int:
    engine = _engine(args)
    worst = 0
    for url in args.urls:
        report = engine.url_checker.check(url)
        _print_url_report(report)
        worst = max(worst, {"safe": 0, "invalid": 0, "suspicious": 1, "malicious": 2}[report.verdict])
    return worst


def cmd_links(args) -> int:
    from .links import extract_links
    engine = _engine(args)
    worst = 0
    for file in args.files:
        links = extract_links(file)
        print(c(f"{file}: {len(links)} enlaces", "bold"))
        for link in links:
            report = engine.url_checker.check(link.url, display_text=link.text)
            if report.verdict == "safe" and not args.all:
                continue
            _print_url_report(report)
            if link.text:
                print(f"    texto visible: {link.text[:80]!r}  ({link.source})")
            worst = max(worst, {"safe": 0, "invalid": 0, "suspicious": 1, "malicious": 2}[report.verdict])
        if worst == 0:
            print(c("  No se han encontrado enlaces peligrosos.", "green"))
    return worst


def cmd_update(args) -> int:
    from .updater import update_all
    engine = _engine(args)
    results = update_all(engine.config, engine.intel, progress=print)
    totals = engine.intel.stats()["totals"]
    print(c(f"\nBase local: {totals['hashes']} hashes, {totals['urls']} URLs, {totals['domains']} dominios, "
            f"{totals['ips']} IPs/redes", "bold"))
    if webshield.status().get("enabled"):
        print("La protección web está activa: ejecuta 'openguard webshield enable' (como admin) para aplicar los "
              "nuevos dominios.")
    return 1 if all(r.startswith("ERROR") for r in results.values()) else 0


def cmd_monitor(args) -> int:
    engine = _engine(args)
    if args.mode:
        engine.config.set("response_mode", args.mode)
    mode = engine.config.get("response_mode")
    if mode == "ask":
        print(c("Modo 'preguntar' sin interfaz gráfica: las alertas se muestran aquí y se pueden resolver con "
                "'openguard alerts --act ID'.", "yellow"))
    engine.bus.subscribe(lambda a: print(c(str(a), sev_color(a.severity)) +
                                         (f"\n    id={a.id} acciones: {', '.join(a.actions)}" if a.actions else ""),
                                         flush=True))
    engine.start()
    print(c(f"OpenGuard {__version__} vigilando el sistema (modo respuesta: {mode}). Ctrl+C para salir.", "bold"))
    for name, state in engine.status()["modules"].items():
        print(f"  {name:<16} {state}")
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    while not stop.is_set():
        stop.wait(1)
    engine.stop()
    return 0


def cmd_alerts(args) -> int:
    engine = _engine(args)
    if args.clear:
        engine.db.clear_alerts()
        print("Historial de alertas borrado.")
        return 0
    if args.act or args.ignore:
        alert = engine.db.get_alert(args.act or args.ignore)
        if not alert:
            print(c("Alerta no encontrada", "red"))
            return 2
        if args.ignore:
            engine.responder.ignore(alert)
            print("Alerta ignorada.")
            return 0
        action = args.action or (alert.actions[0] if alert.actions else None)
        if not action:
            print("Esta alerta no tiene acciones disponibles.")
            return 2
        ok, msg = engine.responder.execute(alert, action)
        print(c(msg, "green" if ok else "red"))
        return 0 if ok else 1
    alerts = engine.db.list_alerts(limit=args.limit, status=None if args.all else "open")
    if not alerts:
        print(c("No hay alertas pendientes.", "green"))
    for alert in alerts:
        print(c(str(alert), sev_color(alert.severity)))
        extra = f"    id={alert.id} estado={alert.status}"
        if alert.actions:
            extra += " acciones: " + ", ".join(f"{a} ({ACTION_LABELS.get(a, a)})" for a in alert.actions)
        print(extra)
    return 0


def cmd_quarantine(args) -> int:
    engine = _engine(args)
    q = engine.quarantine
    try:
        if args.qcmd == "list" or args.qcmd is None:
            items = q.list()
            if not items:
                print("La cuarentena está vacía.")
            for item in items:
                when = time.strftime("%Y-%m-%d %H:%M", time.localtime(item["ts"]))
                print(f"{item['id']}  {when}  {item['original_path']}\n    {item['detection']}")
        elif args.qcmd == "add":
            print(f"En cuarentena con id {q.add(args.target, 'añadido manualmente')}")
        elif args.qcmd == "restore":
            print(f"Restaurado en {q.restore(args.target, args.to)}")
        elif args.qcmd == "delete":
            q.delete(args.target)
            print("Eliminado definitivamente.")
    except Exception as exc:
        print(c(str(exc), "red"))
        return 1
    return 0


def cmd_status(args) -> int:
    engine = _engine(args)
    st = engine.status()
    print(c(f"OpenGuard {__version__}", "bold"))
    last = st["last_update"]
    print(f"  Última actualización de firmas: {time.strftime('%Y-%m-%d %H:%M', time.localtime(last)) if last else 'nunca'}")
    print(f"  Base local: {st['intel']}")
    for src in st["intel_sources"]:
        print(f"    - {src['source']:<26} {src['count']:>9}  {src['status']}")
    print(f"  YARA: {st['yara']}   ClamAV: {st['clamav']}")
    ws = st["webshield"]
    print(f"  Protección web (hosts): {'activa, ' + str(ws['domains']) + ' dominios' if ws.get('enabled') else 'inactiva'}")
    print(f"  Cuarentena: {st['quarantine']} elementos   Alertas abiertas: {st['open_alerts']}")
    print(f"  Modo de respuesta: {st['response_mode']}")
    return 0


def cmd_netstat(args) -> int:
    from .monitors.network import list_connections
    engine = _engine(args)
    conns = list_connections(engine.intel)
    for conn in sorted(conns, key=lambda x: (not x.threat, x.process)):
        if args.established and conn.status != "ESTABLISHED":
            continue
        line = f"{conn.process[:20]:<20} {str(conn.pid or ''):>7} {conn.laddr:<28} {conn.raddr:<28} {conn.status}"
        print(c(line + f"  ⚠ {conn.threat}", "red") if conn.threat else line)
    return 0


def cmd_webshield(args) -> int:
    engine = _engine(args)
    try:
        if args.wcmd == "enable":
            n = webshield.enable(engine.intel)
            engine.webshield_changed()
            print(c(f"Protección web activada: {n} dominios maliciosos bloqueados en {webshield.hosts_path()}", "green"))
        elif args.wcmd == "disable":
            webshield.disable()
            engine.webshield_changed()
            print("Protección web desactivada.")
        else:
            print(webshield.status())
    except Exception as exc:
        print(c(str(exc), "red"))
        return 1
    return 0


def cmd_block(args) -> int:
    engine = _engine(args)
    try:
        if args.unblock:
            engine.firewall.unblock(args.ip)
            print(f"IP {args.ip} desbloqueada.")
        else:
            print(f"IP {args.ip} bloqueada con {engine.firewall.block(args.ip, 'bloqueo manual')}.")
    except Exception as exc:
        print(c(str(exc), "red"))
        return 1
    return 0


def cmd_baseline(args) -> int:
    engine = _engine(args)
    engine.reset_baselines()
    from .monitors.integrity import IntegrityMonitor
    from .monitors.persistence import PersistenceMonitor
    for cls in (IntegrityMonitor, PersistenceMonitor):
        cls(engine).rebaseline()
    print("Líneas base de integridad y arranque automático regeneradas con el estado actual del sistema.")
    return 0


def cmd_config(args) -> int:
    config = Config()
    if args.key and args.value is not None:
        try:
            value = json.loads(args.value)
        except ValueError:
            value = args.value
        if args.key == "response_mode" and value not in RESPONSE_MODES:
            print(f"Valores válidos: {', '.join(RESPONSE_MODES)}")
            return 2
        config.set(args.key, value)
        print(f"{args.key} = {json.dumps(value, ensure_ascii=False)}")
    elif args.key:
        print(json.dumps(config.get(args.key), indent=2, ensure_ascii=False))
    else:
        print(f"Fichero: {config.path}")
        print(json.dumps(config.data, indent=2, ensure_ascii=False))
    return 0


def cmd_gui(args) -> int:
    try:
        from .gui.app import run_gui
    except ImportError as exc:
        print(c(f"La interfaz gráfica necesita PySide6 (pip install PySide6): {exc}", "red"))
        return 1
    return run_gui()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="openguard", description="OpenGuard — antivirus y monitor de seguridad libre")
    p.add_argument("--version", action="version", version=f"OpenGuard {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="mostrar registro detallado")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="escanear ficheros o carpetas")
    s.add_argument("paths", nargs="*")
    s.add_argument("--quick", action="store_true", help="escaneo rápido (descargas, temporales, arranque)")
    s.add_argument("--full", action="store_true", help="escaneo completo del sistema")
    s.add_argument("--quarantine", action="store_true", help="poner en cuarentena lo malicioso automáticamente")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("url", help="comprobar si una o varias URLs son peligrosas")
    s.add_argument("urls", nargs="+")
    s.set_defaults(func=cmd_url)

    s = sub.add_parser("links", help="extraer y comprobar enlaces de correos (.eml), HTML, PDF, Office o texto")
    s.add_argument("files", nargs="+")
    s.add_argument("--all", action="store_true", help="mostrar también los enlaces seguros")
    s.set_defaults(func=cmd_links)

    s = sub.add_parser("update", help="descargar las últimas listas de amenazas")
    s.set_defaults(func=cmd_update)

    s = sub.add_parser("monitor", help="protección en tiempo real sin interfaz gráfica")
    s.add_argument("--mode", choices=RESPONSE_MODES, help="modo de respuesta (por defecto el de la configuración)")
    s.set_defaults(func=cmd_monitor)

    s = sub.add_parser("alerts", help="ver y gestionar alertas")
    s.add_argument("--all", action="store_true", help="incluir resueltas/ignoradas")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--act", metavar="ID", help="ejecutar la acción recomendada de una alerta")
    s.add_argument("--action", choices=list(ACTION_LABELS), help="acción concreta para --act")
    s.add_argument("--ignore", metavar="ID", help="marcar una alerta como ignorada")
    s.add_argument("--clear", action="store_true", help="borrar el historial")
    s.set_defaults(func=cmd_alerts)

    s = sub.add_parser("quarantine", help="gestionar la cuarentena")
    s.add_argument("qcmd", nargs="?", choices=["list", "add", "restore", "delete"], default="list")
    s.add_argument("target", nargs="?", help="ruta (add) o id (restore/delete)")
    s.add_argument("--to", help="ruta de destino al restaurar")
    s.set_defaults(func=cmd_quarantine)

    s = sub.add_parser("status", help="estado de la protección y de la base de firmas")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("netstat", help="conexiones de red con indicadores de amenaza")
    s.add_argument("--established", action="store_true")
    s.set_defaults(func=cmd_netstat)

    s = sub.add_parser("webshield", help="bloqueo de dominios maliciosos en el sistema (requiere admin)")
    s.add_argument("wcmd", nargs="?", choices=["enable", "disable", "status"], default="status")
    s.set_defaults(func=cmd_webshield)

    s = sub.add_parser("block-ip", help="bloquear (o desbloquear) una IP en el cortafuegos (requiere admin)")
    s.add_argument("ip")
    s.add_argument("--unblock", action="store_true")
    s.set_defaults(func=cmd_block)

    s = sub.add_parser("baseline", help="regenerar las líneas base de integridad y arranque automático")
    s.set_defaults(func=cmd_baseline)

    s = sub.add_parser("config", help="ver o cambiar la configuración (p. ej. config response_mode auto)")
    s.add_argument("key", nargs="?")
    s.add_argument("value", nargs="?")
    s.set_defaults(func=cmd_config)

    s = sub.add_parser("gui", help="abrir la interfaz gráfica")
    s.set_defaults(func=cmd_gui)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        try:
            import PySide6  # noqa: F401
            return cmd_gui(args)
        except ImportError:
            parser.print_help()
            return 0
    return args.func(args) or 0
