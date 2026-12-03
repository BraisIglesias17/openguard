"""Interfaz gráfica de OpenGuard (PySide6): panel, escáner, URLs, red, alertas, cuarentena y ajustes."""
from __future__ import annotations

import os
import sys
import threading
import time
from collections import deque
from pathlib import Path

import PySide6

# Evita que Qt cargue plugins de otra instalación (p. ej. Anaconda/Qt5) en lugar de los de PySide6
_PLUGINS = Path(list(PySide6.__path__)[0]).resolve() / "Qt" / "plugins"
if _PLUGINS.is_dir():
    os.environ["QT_PLUGIN_PATH"] = str(_PLUGINS)
    os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = str(_PLUGINS / "platforms")

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QBrush, QColor, QIcon, QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QFileDialog,
                               QFormLayout, QFrame, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel,
                               QLineEdit, QListWidget, QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QPushButton,
                               QStackedWidget, QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTextBrowser,
                               QVBoxLayout, QWidget)

from .. import __version__, webshield
from ..config import Config
from ..engine import Engine, setup_logging
from ..events import ACTION_BLOCK_IP, ACTION_KILL, ACTION_LABELS, Alert, Severity
from ..links import extract_links
from ..monitors.network import list_connections
from ..paths import is_admin

SEV_COLORS = {Severity.INFO: "#8aa4c8", Severity.LOW: "#7fb3ff", Severity.MEDIUM: "#ffb347",
              Severity.HIGH: "#ff6b6b", Severity.CRITICAL: "#ff2d55"}
VERDICT_COLORS = {"malicious": "#ff4d6d", "suspicious": "#ffb347", "safe": "#3ddc97", "clean": "#3ddc97",
                  "invalid": "#8aa4c8"}

STYLE = """
QWidget { background: #10151f; color: #e6ebf5; font-size: 13px; }
QListWidget#nav { background: #0b0f16; border: none; padding-top: 12px; font-size: 14px; }
QListWidget#nav::item { padding: 12px 18px; border-left: 3px solid transparent; }
QListWidget#nav::item:selected { background: #18202e; border-left: 3px solid #3ddc97; color: #ffffff; }
QPushButton { background: #1f2a3c; border: 1px solid #2c3a52; border-radius: 6px; padding: 7px 14px; }
QPushButton:hover { background: #283650; }
QPushButton#primary { background: #2563eb; border-color: #2563eb; font-weight: bold; }
QPushButton#primary:hover { background: #1d4ed8; }
QPushButton#danger { background: #7f1d1d; border-color: #991b1b; }
QLineEdit, QPlainTextEdit, QComboBox, QTextBrowser { background: #0b0f16; border: 1px solid #2c3a52;
    border-radius: 6px; padding: 6px; }
QTableWidget { background: #0b0f16; gridline-color: #1f2a3c; border: 1px solid #1f2a3c; }
QHeaderView::section { background: #18202e; padding: 6px; border: none; font-weight: bold; }
QGroupBox { border: 1px solid #1f2a3c; border-radius: 8px; margin-top: 14px; padding: 10px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #9fb0cc; }
QLabel#title { font-size: 22px; font-weight: bold; }
QLabel#muted { color: #8aa4c8; }
QFrame#card { background: #161d2a; border-radius: 10px; }
"""


def shield_icon(color: str = "#3ddc97") -> QIcon:
    pix = QPixmap(64, 64)
    pix.fill(Qt.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.Antialiasing)
    path = QPainterPath()
    path.moveTo(32, 4)
    path.lineTo(56, 14)
    path.cubicTo(56, 38, 46, 52, 32, 60)
    path.cubicTo(18, 52, 8, 38, 8, 14)
    path.closeSubpath()
    p.fillPath(path, QBrush(QColor(color)))
    p.setPen(QColor("#10151f"))
    font = p.font()
    font.setBold(True)
    font.setPointSize(20)
    p.setFont(font)
    p.drawText(pix.rect(), Qt.AlignCenter, "OG")
    p.end()
    return QIcon(pix)


def item(text: str, color: str | None = None, data=None) -> QTableWidgetItem:
    it = QTableWidgetItem(str(text))
    it.setFlags(it.flags() & ~Qt.ItemIsEditable)
    if color:
        it.setForeground(QBrush(QColor(color)))
    if data is not None:
        it.setData(Qt.UserRole, data)
    return it


def make_table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
    table.horizontalHeader().setStretchLastSection(True)
    table.setAlternatingRowColors(False)
    return table


class Bridge(QObject):
    """Señales para pasar eventos de los hilos de trabajo al hilo de la interfaz."""
    alert = Signal(object)
    ask = Signal(object)
    scan_progress = Signal(int, str)
    scan_threat = Signal(object)
    scan_done = Signal(object)
    update_msg = Signal(str)
    update_done = Signal(object)


class ThreatDialog(QDialog):
    """Diálogo del modo 'preguntar': el usuario decide qué hacer con la amenaza."""

    def __init__(self, alert: Alert, parent=None):
        super().__init__(parent)
        self.choice: str | None = None
        self.setWindowTitle("OpenGuard — Amenaza detectada")
        self.setWindowIcon(shield_icon("#ff4d6d"))
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        header = QLabel(f"<span style='color:{SEV_COLORS[alert.severity]}; font-size:18px; font-weight:bold'>"
                        f"Amenaza de gravedad {alert.severity.label.lower()}</span>")
        layout.addWidget(header)
        title = QLabel(f"<b>{alert.title}</b>")
        title.setWordWrap(True)
        layout.addWidget(title)
        detail = QLabel(alert.detail)
        detail.setWordWrap(True)
        layout.addWidget(detail)
        info = "<br>".join(f"<span style='color:#8aa4c8'>{k}:</span> {v}" for k, v in alert.target.items()
                           if v not in (None, "") and k not in ("create_time",))
        extra = QLabel(info)
        extra.setWordWrap(True)
        extra.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(extra)
        buttons = QHBoxLayout()
        for action in alert.actions:
            btn = QPushButton(ACTION_LABELS.get(action, action))
            btn.setObjectName("danger" if action == ACTION_KILL else "primary")
            btn.clicked.connect(lambda _=False, a=action: self._choose(a))
            buttons.addWidget(btn)
        ignore = QPushButton("Ignorar (es seguro)")
        ignore.clicked.connect(lambda: self._choose("ignore"))
        later = QPushButton("Decidir más tarde")
        later.clicked.connect(self.reject)
        buttons.addWidget(ignore)
        buttons.addWidget(later)
        layout.addLayout(buttons)

    def _choose(self, action: str) -> None:
        self.choice = action
        self.accept()


class MainWindow(QMainWindow):
    def __init__(self, engine: Engine):
        super().__init__()
        self.engine = engine
        self.bridge = Bridge()
        self._ask_queue: deque[Alert] = deque()
        self._asking = False
        self._scan_cancel: threading.Event | None = None
        self._last_clipboard = ""
        self._really_quit = False

        self.setWindowTitle(f"OpenGuard {__version__}")
        self.setWindowIcon(shield_icon())
        self.resize(1150, 740)

        root = QWidget()
        hl = QHBoxLayout(root)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.setSpacing(0)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(200)
        self.pages = QStackedWidget()
        for name, builder in (("Panel", self._page_dashboard), ("Escáner", self._page_scan),
                              ("URLs y enlaces", self._page_urls), ("Red", self._page_network),
                              ("Alertas", self._page_alerts), ("Cuarentena", self._page_quarantine),
                              ("Ajustes", self._page_settings)):
            self.nav.addItem(name)
            page = QWidget()
            page.setContentsMargins(18, 14, 18, 14)
            builder(page)
            self.pages.addWidget(page)
        self.nav.currentRowChanged.connect(self._on_page)
        hl.addWidget(self.nav)
        hl.addWidget(self.pages, 1)
        self.setCentralWidget(root)

        self._setup_tray()
        self.bridge.alert.connect(self._on_alert)
        self.bridge.ask.connect(self._enqueue_ask)
        self.bridge.scan_progress.connect(self._on_scan_progress)
        self.bridge.scan_threat.connect(self._on_scan_threat)
        self.bridge.scan_done.connect(self._on_scan_done)
        self.bridge.update_msg.connect(lambda m: self.update_label.setText(m))
        self.bridge.update_done.connect(self._on_update_done)
        engine.bus.subscribe(self.bridge.alert.emit)
        engine.responder.ask_callback = self.bridge.ask.emit

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self._periodic)
        self.refresh_timer.start(3000)
        self.clipboard_timer = QTimer(self)
        self.clipboard_timer.timeout.connect(self._check_clipboard)
        self.clipboard_timer.start(1500)
        self.nav.setCurrentRow(0)
        self.refresh_dashboard()

    # ================================================================== bandeja
    def _setup_tray(self) -> None:
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(shield_icon(), self)
        menu = QMenu()
        for text, slot in (("Abrir OpenGuard", self._show), ("Escaneo rápido", self.quick_scan),
                           ("Salir", self._quit)):
            act = QAction(text, menu)
            act.triggered.connect(slot)
            menu.addAction(act)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda reason: self._show() if reason == QSystemTrayIcon.Trigger else None)
        self.tray.setToolTip("OpenGuard: protegido")
        self.tray.show()

    def _show(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _quit(self) -> None:
        self._really_quit = True
        self.close()

    def closeEvent(self, event) -> None:
        if self.tray and not self._really_quit:
            event.ignore()
            self.hide()
            self.tray.showMessage("OpenGuard", "Sigue protegiendo en segundo plano.", QSystemTrayIcon.Information,
                                  3000)
            return
        if self._scan_cancel:
            self._scan_cancel.set()
        self.engine.stop()
        event.accept()
        QApplication.quit()

    # ================================================================== panel
    def _page_dashboard(self, page: QWidget) -> None:
        v = QVBoxLayout(page)
        self.status_title = QLabel()
        self.status_title.setObjectName("title")
        v.addWidget(self.status_title)
        self.status_sub = QLabel()
        self.status_sub.setObjectName("muted")
        v.addWidget(self.status_sub)

        cards = QGridLayout()
        self.card_labels: dict[str, QLabel] = {}
        for i, (key, title) in enumerate((("alerts", "Alertas abiertas"), ("quarantine", "En cuarentena"),
                                          ("signatures", "Firmas de malware"), ("phishing", "Dominios/URLs maliciosos"))):
            frame = QFrame()
            frame.setObjectName("card")
            fl = QVBoxLayout(frame)
            value = QLabel("—")
            value.setStyleSheet("font-size: 26px; font-weight: bold; background: transparent;")
            label = QLabel(title)
            label.setStyleSheet("color: #8aa4c8; background: transparent;")
            fl.addWidget(value)
            fl.addWidget(label)
            self.card_labels[key] = value
            cards.addWidget(frame, 0, i)
        v.addLayout(cards)

        buttons = QHBoxLayout()
        b = QPushButton("Escaneo rápido")
        b.setObjectName("primary")
        b.clicked.connect(self.quick_scan)
        buttons.addWidget(b)
        self.update_btn = QPushButton("Actualizar firmas")
        self.update_btn.clicked.connect(self.update_signatures)
        buttons.addWidget(self.update_btn)
        buttons.addStretch()
        v.addLayout(buttons)
        self.update_label = QLabel()
        self.update_label.setObjectName("muted")
        v.addWidget(self.update_label)

        box = QGroupBox("Módulos de protección")
        self.modules_label = QLabel()
        self.modules_label.setTextFormat(Qt.RichText)
        self.modules_label.setWordWrap(True)
        QVBoxLayout(box).addWidget(self.modules_label)
        v.addWidget(box)

        box2 = QGroupBox("Últimas alertas")
        self.recent_alerts = QTextBrowser()
        QVBoxLayout(box2).addWidget(self.recent_alerts)
        v.addWidget(box2, 1)

    def refresh_dashboard(self) -> None:
        st = self.engine.status()
        open_alerts = st["open_alerts"]
        severe = [a for a in self.engine.db.list_alerts(50, "open") if a.severity >= Severity.HIGH]
        never_updated = st["last_update"] == 0
        if severe:
            self.status_title.setText("<span style='color:#ff4d6d'>⚠ Hay amenazas que requieren tu atención</span>")
            if self.tray:
                self.tray.setIcon(shield_icon("#ff4d6d"))
        elif never_updated:
            self.status_title.setText("<span style='color:#ffb347'>Protección activa · firmas sin descargar</span>")
        else:
            self.status_title.setText("<span style='color:#3ddc97'>✔ Tu equipo está protegido</span>")
            if self.tray:
                self.tray.setIcon(shield_icon())
        last = st["last_update"]
        self.status_sub.setText(
            f"Última actualización de firmas: {time.strftime('%d/%m/%Y %H:%M', time.localtime(last)) if last else 'nunca'}"
            f"   ·   Modo de respuesta: {({'ask': 'preguntar', 'auto': 'automático', 'alert': 'solo avisar'})[st['response_mode']]}"
            f"   ·   {'Administrador' if is_admin() else 'Usuario sin privilegios (algunas funciones limitadas)'}")
        self.card_labels["alerts"].setText(str(open_alerts))
        self.card_labels["alerts"].setStyleSheet(
            f"font-size: 26px; font-weight: bold; background: transparent; color: {'#ff4d6d' if open_alerts else '#3ddc97'};")
        self.card_labels["quarantine"].setText(str(st["quarantine"]))
        self.card_labels["signatures"].setText(f"{st['intel']['hashes']:,}".replace(",", "."))
        self.card_labels["phishing"].setText(f"{st['intel']['domains'] + st['intel']['urls']:,}".replace(",", "."))
        names = {"realtime": "Protección en tiempo real", "process_monitor": "Comportamiento de procesos",
                 "network_monitor": "Monitor de red", "intrusion": "Detección de intrusiones",
                 "persistence": "Arranque automático", "integrity": "Integridad de ficheros críticos"}
        rows = []
        for key, state in st["modules"].items():
            color = "#3ddc97" if state.startswith("activo") else "#ff6b6b" if state.startswith("error") else "#8aa4c8"
            rows.append(f"<span style='color:{color}'>●</span> <b>{names.get(key, key)}</b>: {state}")
        ws = st["webshield"]
        rows.append(f"<span style='color:{'#3ddc97' if ws.get('enabled') else '#8aa4c8'}'>●</span> <b>Protección web</b>: "
                    + (f"activa ({ws['domains']} dominios bloqueados)" if ws.get("enabled") else "inactiva"))
        rows.append(f"<span style='color:#8aa4c8'>●</span> <b>Motores</b>: firmas, heurística, YARA {st['yara']}, "
                    f"ClamAV {st['clamav']}")
        self.modules_label.setText("<br>".join(rows))
        recent = self.engine.db.list_alerts(8)
        self.recent_alerts.setHtml("<br>".join(
            f"<span style='color:{SEV_COLORS[a.severity]}'>[{a.severity.label}]</span> "
            f"{time.strftime('%d/%m %H:%M', time.localtime(a.timestamp))} — {a.title}"
            f"{' <i>(' + a.status + ')</i>' if a.status != 'open' else ''}" for a in recent)
            or "<span style='color:#8aa4c8'>Sin alertas.</span>")

    def update_signatures(self) -> None:
        self.update_btn.setEnabled(False)

        def work():
            from ..updater import update_all
            try:
                results = update_all(self.engine.config, self.engine.intel, progress=self.bridge.update_msg.emit)
            except Exception as exc:
                results = {"error": str(exc)}
            self.bridge.update_done.emit(results)

        threading.Thread(target=work, daemon=True).start()

    def _on_update_done(self, results: dict) -> None:
        self.update_btn.setEnabled(True)
        errors = [k for k, v in results.items() if str(v).startswith("ERROR") or k == "error"]
        self.update_label.setText("Actualización completada" + (f" (fallaron: {', '.join(errors)})" if errors else "."))
        self.refresh_dashboard()

    # ================================================================== escáner
    def _page_scan(self, page: QWidget) -> None:
        v = QVBoxLayout(page)
        t = QLabel("Escáner de malware")
        t.setObjectName("title")
        v.addWidget(t)
        row = QHBoxLayout()
        for text, slot, primary in (("Escaneo rápido", self.quick_scan, True), ("Escaneo completo", self.full_scan, False),
                                    ("Escanear carpeta…", self.folder_scan, False),
                                    ("Escanear fichero…", self.file_scan, False)):
            b = QPushButton(text)
            if primary:
                b.setObjectName("primary")
            b.clicked.connect(slot)
            row.addWidget(b)
        self.cancel_btn = QPushButton("Cancelar")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(lambda: self._scan_cancel and self._scan_cancel.set())
        row.addWidget(self.cancel_btn)
        row.addStretch()
        v.addLayout(row)
        self.scan_status = QLabel("Selecciona un tipo de escaneo.")
        self.scan_status.setObjectName("muted")
        v.addWidget(self.scan_status)
        self.scan_table = make_table(["Veredicto", "Fichero", "Detecciones"])
        self.scan_table.setColumnWidth(0, 110)
        self.scan_table.setColumnWidth(1, 420)
        v.addWidget(self.scan_table, 1)
        row2 = QHBoxLayout()
        q = QPushButton("Poner en cuarentena los seleccionados")
        q.setObjectName("danger")
        q.clicked.connect(self._quarantine_selected_scan)
        row2.addWidget(q)
        row2.addStretch()
        v.addLayout(row2)

    def quick_scan(self) -> None:
        self._start_scan(self.engine.scanner.quick_scan_targets(), "rápido", risky_only=True)

    def full_scan(self) -> None:
        self._start_scan(self.engine.scanner.full_scan_targets(), "completo")

    def folder_scan(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Carpeta a escanear", str(Path.home()))
        if folder:
            self._start_scan([Path(folder)], "personalizado")

    def file_scan(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "Ficheros a escanear", str(Path.home()))
        if files:
            self._start_scan([Path(f) for f in files], "personalizado")

    def _start_scan(self, roots: list, kind: str, risky_only: bool = False) -> None:
        if self._scan_cancel is not None:
            QMessageBox.information(self, "OpenGuard", "Ya hay un escaneo en curso.")
            return
        self.nav.setCurrentRow(1)
        self._show()
        self.scan_table.setRowCount(0)
        self._scan_cancel = threading.Event()
        self.cancel_btn.setEnabled(True)
        self.scan_status.setText(f"Escaneo {kind} en curso…")
        cancel = self._scan_cancel

        def work():
            summary = self.engine.scanner.scan_paths(roots, progress=self.bridge.scan_progress.emit,
                                                     on_threat=self.bridge.scan_threat.emit, cancel=cancel,
                                                     risky_only=risky_only)
            self.bridge.scan_done.emit(summary)

        threading.Thread(target=work, daemon=True).start()

    def _on_scan_progress(self, n: int, path: str) -> None:
        if path:
            self.scan_status.setText(f"{n} ficheros analizados… {path[-90:]}")

    def _on_scan_threat(self, result) -> None:
        r = self.scan_table.rowCount()
        self.scan_table.insertRow(r)
        self.scan_table.setItem(r, 0, item(result.verdict.upper(), VERDICT_COLORS[result.verdict], result))
        self.scan_table.setItem(r, 1, item(result.path))
        self.scan_table.setItem(r, 2, item(result.summary))

    def _on_scan_done(self, summary) -> None:
        self._scan_cancel = None
        self.cancel_btn.setEnabled(False)
        n = len(summary.threats)
        self.scan_status.setText(
            f"{'Escaneo cancelado' if summary.cancelled else 'Escaneo terminado'}: {summary.scanned} ficheros en "
            f"{summary.duration:.0f} s · {summary.errors} sin acceso · "
            + (f"<b style='color:#ff4d6d'>{n} amenazas</b>" if n else "<b style='color:#3ddc97'>sin amenazas</b>"))
        for result in summary.threats:
            self.engine.alert_from_scan(result, "Escaneo manual")
        if self.tray:
            self.tray.showMessage("OpenGuard", f"Escaneo terminado: {n} amenazas encontradas.",
                                  QSystemTrayIcon.Warning if n else QSystemTrayIcon.Information, 5000)

    def _quarantine_selected_scan(self) -> None:
        rows = sorted({i.row() for i in self.scan_table.selectedIndexes()}, reverse=True)
        if not rows:
            return
        if QMessageBox.question(self, "Cuarentena", f"¿Mover {len(rows)} ficheros a cuarentena?") != QMessageBox.Yes:
            return
        errors = []
        for r in rows:
            result = self.scan_table.item(r, 0).data(Qt.UserRole)
            try:
                self.engine.quarantine.add(result.path, result.summary)
                self.scan_table.removeRow(r)
            except Exception as exc:
                errors.append(f"{result.path}: {exc}")
        if errors:
            QMessageBox.warning(self, "Cuarentena", "\n".join(errors))
        self.refresh_dashboard()

    # ================================================================== URLs
    def _page_urls(self, page: QWidget) -> None:
        v = QVBoxLayout(page)
        t = QLabel("Comprobación de URLs y enlaces")
        t.setObjectName("title")
        v.addWidget(t)
        sub = QLabel("El análisis es 100% local: la URL nunca se visita ni se envía a terceros.")
        sub.setObjectName("muted")
        v.addWidget(sub)
        row = QHBoxLayout()
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("Pega aquí un enlace sospechoso (de un SMS, correo, WhatsApp…)")
        self.url_input.returnPressed.connect(self._check_url)
        row.addWidget(self.url_input, 1)
        b = QPushButton("Comprobar")
        b.setObjectName("primary")
        b.clicked.connect(self._check_url)
        row.addWidget(b)
        f = QPushButton("Analizar correo / documento…")
        f.clicked.connect(self._check_links_file)
        row.addWidget(f)
        v.addLayout(row)
        self.url_result = QTextBrowser()
        self.url_result.setMaximumHeight(170)
        v.addWidget(self.url_result)
        self.links_table = make_table(["Veredicto", "Riesgo", "Enlace", "Motivos"])
        self.links_table.setColumnWidth(0, 110)
        self.links_table.setColumnWidth(1, 60)
        self.links_table.setColumnWidth(2, 380)
        v.addWidget(self.links_table, 1)

        box = QGroupBox("Protección adicional")
        bl = QVBoxLayout(box)
        self.clipboard_cb = QCheckBox("Vigilar el portapapeles: avisar al copiar un enlace peligroso")
        self.clipboard_cb.setChecked(True)
        bl.addWidget(self.clipboard_cb)
        ws_row = QHBoxLayout()
        self.ws_label = QLabel()
        ws_row.addWidget(self.ws_label, 1)
        on = QPushButton("Activar protección web")
        on.clicked.connect(lambda: self._webshield(True))
        off = QPushButton("Desactivar")
        off.clicked.connect(lambda: self._webshield(False))
        ws_row.addWidget(on)
        ws_row.addWidget(off)
        bl.addLayout(ws_row)
        v.addWidget(box)
        self._refresh_webshield()

    def _render_report(self, report) -> str:
        color = VERDICT_COLORS[report.verdict]
        reasons = "".join(f"<li>{r}</li>" for r in report.reasons) or "<li>No se encontraron indicios de riesgo.</li>"
        advice = {"malicious": "No abras este enlace ni introduzcas datos.",
                  "suspicious": "Ten precaución: verifica el remitente y accede a la web escribiendo tú la dirección.",
                  "safe": "No se han encontrado indicios de riesgo (eso no garantiza que sea seguro).",
                  "invalid": "No es una URL válida."}[report.verdict]
        return (f"<p><b style='color:{color}; font-size:16px'>{report.verdict_label}</b> "
                f"<span style='color:#8aa4c8'>(puntuación de riesgo {report.score})</span><br>"
                f"<code>{report.url}</code></p><ul>{reasons}</ul><p><i>{advice}</i></p>")

    def _check_url(self) -> None:
        url = self.url_input.text().strip()
        if url:
            self.url_result.setHtml(self._render_report(self.engine.url_checker.check(url)))

    def _check_links_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Correo o documento", str(Path.home()),
                                              "Correos y documentos (*.eml *.html *.htm *.pdf *.docx *.xlsx *.pptx "
                                              "*.txt *.svg);;Todos (*)")
        if not path:
            return
        try:
            links = extract_links(path)
        except Exception as exc:
            QMessageBox.warning(self, "OpenGuard", f"No se pudo leer el fichero: {exc}")
            return
        self.links_table.setRowCount(0)
        counts = {"malicious": 0, "suspicious": 0, "safe": 0, "invalid": 0}
        reports = sorted((self.engine.url_checker.check(l.url, l.text) for l in links), key=lambda r: -r.score)
        for report in reports:
            counts[report.verdict] += 1
            r = self.links_table.rowCount()
            self.links_table.insertRow(r)
            self.links_table.setItem(r, 0, item(report.verdict_label, VERDICT_COLORS[report.verdict]))
            self.links_table.setItem(r, 1, item(report.score))
            self.links_table.setItem(r, 2, item(report.url))
            self.links_table.setItem(r, 3, item("; ".join(report.reasons)))
        self.url_result.setHtml(
            f"<p><b>{Path(path).name}</b>: {len(links)} enlaces · "
            f"<span style='color:#ff4d6d'>{counts['malicious']} peligrosos</span> · "
            f"<span style='color:#ffb347'>{counts['suspicious']} sospechosos</span> · "
            f"<span style='color:#3ddc97'>{counts['safe']} sin riesgo detectado</span></p>")

    def _check_clipboard(self) -> None:
        if not self.clipboard_cb.isChecked():
            return
        text = QApplication.clipboard().text().strip()
        if not text or text == self._last_clipboard or len(text) > 2000:
            return
        self._last_clipboard = text
        if not text.lower().startswith(("http://", "https://", "www.")) or " " in text:
            return
        report = self.engine.url_checker.check(text)
        if report.verdict in ("malicious", "suspicious") and self.tray:
            self.tray.showMessage(f"OpenGuard: enlace {report.verdict_label.lower()}",
                                  f"{text[:80]}\n{'; '.join(report.reasons[:2])}", QSystemTrayIcon.Warning, 8000)
        elif report.verdict in ("malicious", "suspicious"):
            QMessageBox.warning(self, "Enlace peligroso", self._render_report(report))

    def _refresh_webshield(self) -> None:
        st = webshield.status()
        self.ws_label.setText(("Protección web <b style='color:#3ddc97'>activa</b>: "
                               f"{st['domains']} dominios maliciosos bloqueados en todo el sistema")
                              if st.get("enabled") else
                              "Protección web <b>inactiva</b>: bloquea dominios de phishing/malware para todas las "
                              "aplicaciones (requiere administrador).")

    def _webshield(self, enable: bool) -> None:
        try:
            if enable:
                n = webshield.enable(self.engine.intel)
                QMessageBox.information(self, "OpenGuard", f"Protección web activada ({n} dominios bloqueados).")
            else:
                webshield.disable()
            self.engine.webshield_changed()
        except Exception as exc:
            QMessageBox.warning(self, "OpenGuard", str(exc))
        self._refresh_webshield()

    # ================================================================== red
    def _page_network(self, page: QWidget) -> None:
        v = QVBoxLayout(page)
        t = QLabel("Conexiones de red")
        t.setObjectName("title")
        v.addWidget(t)
        self.net_only_ext = QCheckBox("Mostrar solo conexiones establecidas")
        self.net_only_ext.setChecked(True)
        v.addWidget(self.net_only_ext)
        self.net_table = make_table(["Proceso", "PID", "Local", "Remoto", "Estado", "Amenaza"])
        for i, w in enumerate((170, 70, 200, 220, 110)):
            self.net_table.setColumnWidth(i, w)
        v.addWidget(self.net_table, 1)
        row = QHBoxLayout()
        b = QPushButton("Bloquear IP remota")
        b.setObjectName("danger")
        b.clicked.connect(self._net_block)
        k = QPushButton("Terminar proceso")
        k.setObjectName("danger")
        k.clicked.connect(self._net_kill)
        row.addWidget(b)
        row.addWidget(k)
        row.addStretch()
        v.addLayout(row)

    def refresh_network(self) -> None:
        conns = list_connections(self.engine.intel)
        if self.net_only_ext.isChecked():
            conns = [c for c in conns if c.status == "ESTABLISHED"]
        conns.sort(key=lambda c: (not c.threat, c.process.lower()))
        self.net_table.setRowCount(len(conns))
        for r, c in enumerate(conns):
            color = "#ff4d6d" if c.threat else None
            self.net_table.setItem(r, 0, item(c.process, color, c))
            self.net_table.setItem(r, 1, item(c.pid or ""))
            self.net_table.setItem(r, 2, item(c.laddr))
            self.net_table.setItem(r, 3, item(c.raddr, color))
            self.net_table.setItem(r, 4, item(c.status))
            self.net_table.setItem(r, 5, item(c.threat, color))

    def _selected_conn(self):
        rows = {i.row() for i in self.net_table.selectedIndexes()}
        return self.net_table.item(rows.pop(), 0).data(Qt.UserRole) if rows else None

    def _net_block(self) -> None:
        c = self._selected_conn()
        if c and c.rip:
            alert = Alert("network", Severity.MEDIUM, f"Bloqueo manual de {c.rip}", target={"ip": c.rip},
                          actions=[ACTION_BLOCK_IP])
            self.engine.db.add_alert(alert)
            ok, msg = self.engine.responder.execute(alert, ACTION_BLOCK_IP)
            (QMessageBox.information if ok else QMessageBox.warning)(self, "OpenGuard", msg)

    def _net_kill(self) -> None:
        c = self._selected_conn()
        if not c or not c.pid:
            return
        if QMessageBox.question(self, "OpenGuard", f"¿Terminar {c.process} (PID {c.pid})?") != QMessageBox.Yes:
            return
        alert = Alert("process", Severity.MEDIUM, f"Terminación manual de {c.process}", target={"pid": c.pid},
                      actions=[ACTION_KILL])
        self.engine.db.add_alert(alert)
        ok, msg = self.engine.responder.execute(alert, ACTION_KILL)
        (QMessageBox.information if ok else QMessageBox.warning)(self, "OpenGuard", msg)

    # ================================================================== alertas
    def _page_alerts(self, page: QWidget) -> None:
        v = QVBoxLayout(page)
        t = QLabel("Alertas")
        t.setObjectName("title")
        v.addWidget(t)
        self.alerts_show_all = QCheckBox("Mostrar también resueltas e ignoradas")
        self.alerts_show_all.toggled.connect(self.refresh_alerts)
        v.addWidget(self.alerts_show_all)
        self.alerts_table = make_table(["Fecha", "Gravedad", "Tipo", "Alerta", "Estado"])
        for i, w in enumerate((130, 80, 90, 560)):
            self.alerts_table.setColumnWidth(i, w)
        self.alerts_table.itemSelectionChanged.connect(self._on_alert_selected)
        v.addWidget(self.alerts_table, 2)
        self.alert_detail = QTextBrowser()
        v.addWidget(self.alert_detail, 1)
        self.alert_buttons = QHBoxLayout()
        v.addLayout(self.alert_buttons)

    def refresh_alerts(self) -> None:
        alerts = self.engine.db.list_alerts(500, None if self.alerts_show_all.isChecked() else "open")
        self.alerts_table.setRowCount(len(alerts))
        for r, a in enumerate(alerts):
            color = SEV_COLORS[a.severity]
            self.alerts_table.setItem(r, 0, item(time.strftime("%d/%m/%Y %H:%M", time.localtime(a.timestamp)), None, a))
            self.alerts_table.setItem(r, 1, item(a.severity.label, color))
            self.alerts_table.setItem(r, 2, item(a.category))
            self.alerts_table.setItem(r, 3, item(a.title))
            self.alerts_table.setItem(r, 4, item(a.status))

    def _clear_alert_buttons(self) -> None:
        while self.alert_buttons.count():
            w = self.alert_buttons.takeAt(0).widget()
            if w:
                w.deleteLater()

    def _on_alert_selected(self) -> None:
        rows = {i.row() for i in self.alerts_table.selectedIndexes()}
        self._clear_alert_buttons()
        if not rows:
            return
        alert: Alert = self.alerts_table.item(rows.pop(), 0).data(Qt.UserRole)
        info = "".join(f"<li><span style='color:#8aa4c8'>{k}</span>: {v}</li>" for k, v in alert.target.items()
                       if v not in (None, ""))
        self.alert_detail.setHtml(f"<b style='color:{SEV_COLORS[alert.severity]}'>{alert.title}</b>"
                                  f"<p>{alert.detail}</p><ul>{info}</ul>")
        if alert.status != "open":
            return
        for action in alert.actions:
            b = QPushButton(ACTION_LABELS.get(action, action))
            b.setObjectName("danger")
            b.clicked.connect(lambda _=False, a=alert, act=action: self._do_action(a, act))
            self.alert_buttons.addWidget(b)
        ign = QPushButton("Ignorar")
        ign.clicked.connect(lambda: (self.engine.responder.ignore(alert), self.refresh_alerts(), self._clear_alert_buttons()))
        self.alert_buttons.addWidget(ign)
        self.alert_buttons.addStretch()

    def _do_action(self, alert: Alert, action: str) -> None:
        ok, msg = self.engine.responder.execute(alert, action)
        (QMessageBox.information if ok else QMessageBox.warning)(self, "OpenGuard", msg)
        self.refresh_alerts()
        self.refresh_dashboard()

    def _on_alert(self, alert: Alert) -> None:
        if self.tray and alert.severity >= Severity.MEDIUM and self.engine.config.get("notifications", True):
            self.tray.showMessage(f"OpenGuard: amenaza {alert.severity.label.lower()}", alert.title,
                                  QSystemTrayIcon.Critical if alert.severity >= Severity.HIGH else QSystemTrayIcon.Warning,
                                  8000)
        self.refresh_dashboard()
        if self.pages.currentIndex() == 4:
            self.refresh_alerts()

    # ---- modo preguntar ----
    def _enqueue_ask(self, alert: Alert) -> None:
        self._ask_queue.append(alert)
        if not self._asking:
            QTimer.singleShot(0, self._process_ask)

    def _process_ask(self) -> None:
        if not self._ask_queue:
            self._asking = False
            return
        self._asking = True
        alert = self._ask_queue.popleft()
        dialog = ThreatDialog(alert, self)
        dialog.setWindowFlag(Qt.WindowStaysOnTopHint, True)
        if dialog.exec() == QDialog.Accepted and dialog.choice:
            if dialog.choice == "ignore":
                self.engine.responder.ignore(alert)
            else:
                ok, msg = self.engine.responder.execute(alert, dialog.choice)
                if not ok:
                    QMessageBox.warning(self, "OpenGuard", msg)
        self.refresh_dashboard()
        QTimer.singleShot(0, self._process_ask)

    # ================================================================== cuarentena
    def _page_quarantine(self, page: QWidget) -> None:
        v = QVBoxLayout(page)
        t = QLabel("Cuarentena")
        t.setObjectName("title")
        v.addWidget(t)
        sub = QLabel("Los ficheros en cuarentena están cifrados y no pueden ejecutarse.")
        sub.setObjectName("muted")
        v.addWidget(sub)
        self.q_table = make_table(["Fecha", "Ubicación original", "Detección"])
        self.q_table.setColumnWidth(0, 130)
        self.q_table.setColumnWidth(1, 450)
        v.addWidget(self.q_table, 1)
        row = QHBoxLayout()
        r = QPushButton("Restaurar")
        r.clicked.connect(self._q_restore)
        d = QPushButton("Eliminar definitivamente")
        d.setObjectName("danger")
        d.clicked.connect(self._q_delete)
        row.addWidget(r)
        row.addWidget(d)
        row.addStretch()
        v.addLayout(row)

    def refresh_quarantine(self) -> None:
        items = self.engine.quarantine.list()
        self.q_table.setRowCount(len(items))
        for r, q in enumerate(items):
            self.q_table.setItem(r, 0, item(time.strftime("%d/%m/%Y %H:%M", time.localtime(q["ts"])), None, q["id"]))
            self.q_table.setItem(r, 1, item(q["original_path"]))
            self.q_table.setItem(r, 2, item(q["detection"]))

    def _q_selected(self) -> list[str]:
        return [self.q_table.item(r, 0).data(Qt.UserRole) for r in {i.row() for i in self.q_table.selectedIndexes()}]

    def _q_restore(self) -> None:
        ids = self._q_selected()
        if ids and QMessageBox.question(self, "Restaurar", "Restaurar un fichero detectado puede ser peligroso. "
                                        "¿Continuar?") == QMessageBox.Yes:
            for qid in ids:
                try:
                    self.engine.quarantine.restore(qid)
                except Exception as exc:
                    QMessageBox.warning(self, "OpenGuard", str(exc))
            self.refresh_quarantine()

    def _q_delete(self) -> None:
        ids = self._q_selected()
        if ids and QMessageBox.question(self, "Eliminar", f"¿Eliminar {len(ids)} elementos para siempre?") == QMessageBox.Yes:
            for qid in ids:
                self.engine.quarantine.delete(qid)
            self.refresh_quarantine()

    # ================================================================== ajustes
    def _page_settings(self, page: QWidget) -> None:
        cfg = self.engine.config
        v = QVBoxLayout(page)
        t = QLabel("Ajustes")
        t.setObjectName("title")
        v.addWidget(t)
        form = QFormLayout()
        self.mode_combo = QComboBox()
        for key, label in (("ask", "Preguntarme qué hacer (recomendado)"), ("auto", "Actuar automáticamente"),
                           ("alert", "Solo avisar")):
            self.mode_combo.addItem(label, key)
        self.mode_combo.setCurrentIndex(max(0, self.mode_combo.findData(cfg.get("response_mode"))))
        form.addRow("Ante una amenaza:", self.mode_combo)
        self.notif_cb = QCheckBox("Mostrar notificaciones")
        self.notif_cb.setChecked(bool(cfg.get("notifications", True)))
        form.addRow("", self.notif_cb)
        v.addLayout(form)

        box = QGroupBox("Módulos")
        bl = QGridLayout(box)
        self.module_cbs: dict[str, QCheckBox] = {}
        for i, (key, label) in enumerate((("realtime", "Protección en tiempo real de ficheros"),
                                          ("process_monitor", "Análisis de comportamiento de procesos"),
                                          ("network_monitor", "Monitor de red y anomalías"),
                                          ("intrusion", "Detección de intrusiones"),
                                          ("persistence", "Vigilancia del arranque automático"),
                                          ("integrity", "Integridad de ficheros críticos"))):
            cb = QCheckBox(label)
            cb.setChecked(bool(cfg.get(f"{key}.enabled", True)))
            self.module_cbs[key] = cb
            bl.addWidget(cb, i // 2, i % 2)
        v.addWidget(box)

        lists = QHBoxLayout()
        self.rt_paths = QPlainTextEdit("\n".join(cfg.get("realtime.paths", [])))
        self.wl_paths = QPlainTextEdit("\n".join(cfg.get("whitelist.paths", [])))
        self.wl_procs = QPlainTextEdit("\n".join(cfg.get("whitelist.processes", [])))
        self.wl_domains = QPlainTextEdit("\n".join(cfg.get("whitelist.domains", [])))
        for title, widget in (("Carpetas vigiladas en tiempo real", self.rt_paths),
                              ("Exclusiones (rutas)", self.wl_paths), ("Procesos de confianza", self.wl_procs),
                              ("Dominios de confianza", self.wl_domains)):
            g = QGroupBox(title)
            QVBoxLayout(g).addWidget(widget)
            lists.addWidget(g)
        v.addLayout(lists, 1)
        row = QHBoxLayout()
        save = QPushButton("Guardar y aplicar")
        save.setObjectName("primary")
        save.clicked.connect(self._save_settings)
        base = QPushButton("Regenerar líneas base")
        base.setToolTip("Acepta el estado actual del arranque automático y ficheros críticos como legítimo")
        base.clicked.connect(self._reset_baselines)
        row.addWidget(save)
        row.addWidget(base)
        row.addStretch()
        info = QLabel(f"Datos: {cfg.path.parent}")
        info.setObjectName("muted")
        row.addWidget(info)
        v.addLayout(row)

    @staticmethod
    def _lines(widget: QPlainTextEdit) -> list[str]:
        return [line.strip() for line in widget.toPlainText().splitlines() if line.strip()]

    def _save_settings(self) -> None:
        cfg = self.engine.config
        cfg.set("response_mode", self.mode_combo.currentData(), save=False)
        cfg.set("notifications", self.notif_cb.isChecked(), save=False)
        for key, cb in self.module_cbs.items():
            cfg.set(f"{key}.enabled", cb.isChecked(), save=False)
        cfg.set("realtime.paths", self._lines(self.rt_paths), save=False)
        cfg.set("whitelist.paths", self._lines(self.wl_paths), save=False)
        cfg.set("whitelist.processes", self._lines(self.wl_procs), save=False)
        cfg.set("whitelist.domains", self._lines(self.wl_domains), save=False)
        cfg.save()
        self.engine.restart()
        self.refresh_dashboard()
        QMessageBox.information(self, "OpenGuard", "Ajustes guardados y protección reiniciada.")

    def _reset_baselines(self) -> None:
        self.engine.reset_baselines()
        QMessageBox.information(self, "OpenGuard", "Líneas base regeneradas.")

    # ================================================================== común
    def _on_page(self, index: int) -> None:
        self.pages.setCurrentIndex(index)
        {0: self.refresh_dashboard, 3: self.refresh_network, 4: self.refresh_alerts,
         5: self.refresh_quarantine}.get(index, lambda: None)()

    def _periodic(self) -> None:
        if not self.isVisible():
            return
        index = self.pages.currentIndex()
        if index == 3:
            self.refresh_network()
        elif index == 0:
            self.refresh_dashboard()


def run_gui() -> int:
    setup_logging(console=False)
    if sys.platform.startswith("linux") and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY") \
            and not os.environ.get("QT_QPA_PLATFORM"):
        print("No hay entorno gráfico disponible. Usa 'openguard monitor' para el modo sin interfaz.")
        return 1
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("OpenGuard")
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(STYLE)
    engine = Engine(Config())
    engine.desktop_notifications = False
    window = MainWindow(engine)
    engine.start()
    window.show()
    if engine.intel.last_update() == 0:
        QTimer.singleShot(800, lambda: QMessageBox.question(
            window, "OpenGuard", "La base de firmas aún no se ha descargado. ¿Descargarla ahora? (puede tardar unos "
            "minutos)") == QMessageBox.Yes and window.update_signatures())
    return app.exec()
