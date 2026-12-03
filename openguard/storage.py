"""Base de datos SQLite de la aplicación: alertas, cuarentena, IPs bloqueadas y estado."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .events import Alert, Severity
from .paths import data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, ts REAL, category TEXT, severity INTEGER, title TEXT,
    detail TEXT, target TEXT, actions TEXT, status TEXT, note TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY, ts REAL, original_path TEXT, sha256 TEXT, size INTEGER,
    mode INTEGER, detection TEXT
);
CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, ts REAL, reason TEXT, backend TEXT);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
"""


class Database:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else data_dir() / "openguard.db"
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def _exec(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            rows = cur.fetchall()
            self._conn.commit()
            return rows

    # ---- alertas -------------------------------------------------------
    def add_alert(self, alert: Alert) -> None:
        self._exec(
            "INSERT OR REPLACE INTO alerts (id, ts, category, severity, title, detail, target, actions, status)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (alert.id, alert.timestamp, alert.category, int(alert.severity), alert.title, alert.detail,
             json.dumps(alert.target, default=str), json.dumps(alert.actions), alert.status))

    def list_alerts(self, limit: int = 200, status: str | None = None) -> list[Alert]:
        if status:
            rows = self._exec("SELECT * FROM alerts WHERE status=? ORDER BY ts DESC LIMIT ?", (status, limit))
        else:
            rows = self._exec("SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,))
        return [self._row_to_alert(r) for r in rows]

    def get_alert(self, alert_id: str) -> Alert | None:
        rows = self._exec("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return self._row_to_alert(rows[0]) if rows else None

    def set_alert_status(self, alert_id: str, status: str, note: str = "") -> None:
        self._exec("UPDATE alerts SET status=?, note=? WHERE id=?", (status, note, alert_id))

    def clear_alerts(self) -> None:
        self._exec("DELETE FROM alerts")

    def alert_counts(self, since: float = 0) -> dict[str, int]:
        rows = self._exec("SELECT status, COUNT(*) AS n FROM alerts WHERE ts>=? GROUP BY status", (since,))
        return {r["status"]: r["n"] for r in rows}

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> Alert:
        return Alert(category=row["category"], severity=Severity(row["severity"]), title=row["title"],
                     detail=row["detail"], target=json.loads(row["target"] or "{}"),
                     actions=json.loads(row["actions"] or "[]"), id=row["id"], timestamp=row["ts"],
                     status=row["status"])

    # ---- cuarentena ----------------------------------------------------
    def add_quarantine(self, qid: str, original_path: str, sha256: str, size: int, mode: int,
                       detection: str) -> None:
        self._exec("INSERT INTO quarantine VALUES (?,?,?,?,?,?,?)",
                   (qid, time.time(), original_path, sha256, size, mode, detection))

    def list_quarantine(self) -> list[dict]:
        return [dict(r) for r in self._exec("SELECT * FROM quarantine ORDER BY ts DESC")]

    def get_quarantine(self, qid: str) -> dict | None:
        rows = self._exec("SELECT * FROM quarantine WHERE id=?", (qid,))
        return dict(rows[0]) if rows else None

    def remove_quarantine(self, qid: str) -> None:
        self._exec("DELETE FROM quarantine WHERE id=?", (qid,))

    # ---- IPs bloqueadas ------------------------------------------------
    def add_blocked_ip(self, ip: str, reason: str, backend: str) -> None:
        self._exec("INSERT OR REPLACE INTO blocked_ips VALUES (?,?,?,?)", (ip, time.time(), reason, backend))

    def remove_blocked_ip(self, ip: str) -> None:
        self._exec("DELETE FROM blocked_ips WHERE ip=?", (ip,))

    def list_blocked_ips(self) -> list[dict]:
        return [dict(r) for r in self._exec("SELECT * FROM blocked_ips ORDER BY ts DESC")]

    # ---- clave/valor ---------------------------------------------------
    def kv_get(self, key: str, default: Any = None) -> Any:
        rows = self._exec("SELECT value FROM kv WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def kv_set(self, key: str, value: Any) -> None:
        self._exec("INSERT OR REPLACE INTO kv VALUES (?,?)", (key, json.dumps(value, default=str)))

    def kv_delete(self, key: str) -> None:
        self._exec("DELETE FROM kv WHERE key=?", (key,))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
