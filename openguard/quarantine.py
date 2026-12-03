"""Cuarentena: aísla ficheros cifrándolos (XOR) para que no puedan ejecutarse, con opción de restaurar."""
from __future__ import annotations

import hashlib
import logging
import os
import uuid
from pathlib import Path

from .paths import quarantine_dir
from .storage import Database

log = logging.getLogger(__name__)
KEY = b"OpenGuard-Quarantine-Key-v1"


def _xor_stream(src, dst) -> None:
    offset = 0
    klen = len(KEY)
    while chunk := src.read(1024 * 1024):
        key = (KEY * (len(chunk) // klen + 2))[offset % klen: offset % klen + len(chunk)]
        # XOR rápido con enteros grandes (mucho más veloz que byte a byte)
        mixed = int.from_bytes(chunk, "big") ^ int.from_bytes(key, "big")
        dst.write(mixed.to_bytes(len(chunk), "big"))
        offset += len(chunk)


class QuarantineError(Exception):
    pass


class Quarantine:
    def __init__(self, db: Database):
        self.db = db

    def _stored(self, qid: str) -> Path:
        return quarantine_dir() / f"{qid}.qbin"

    def add(self, path: str | Path, detection: str) -> str:
        path = Path(path)
        if not path.is_file():
            raise QuarantineError(f"No existe el fichero: {path}")
        st = path.stat()
        qid = uuid.uuid4().hex[:12]
        stored = self._stored(qid)
        sha = hashlib.sha256()
        try:
            with open(path, "rb") as src, open(stored, "wb") as dst:
                class _Hashing:
                    def read(self_inner, n):
                        chunk = src.read(n)
                        sha.update(chunk)
                        return chunk
                _xor_stream(_Hashing(), dst)
            os.remove(path)
        except OSError as exc:
            stored.unlink(missing_ok=True)
            raise QuarantineError(f"No se pudo poner en cuarentena {path}: {exc}") from exc
        self.db.add_quarantine(qid, str(path), sha.hexdigest(), st.st_size, st.st_mode & 0o777, detection)
        log.info("Fichero %s en cuarentena (id %s)", path, qid)
        return qid

    def restore(self, qid: str, destination: str | Path | None = None) -> Path:
        record = self.db.get_quarantine(qid)
        if not record:
            raise QuarantineError(f"Elemento de cuarentena desconocido: {qid}")
        dest = Path(destination) if destination else Path(record["original_path"])
        if dest.exists():
            raise QuarantineError(f"Ya existe un fichero en {dest}; restaura en otra ubicación")
        dest.parent.mkdir(parents=True, exist_ok=True)
        stored = self._stored(qid)
        with open(stored, "rb") as src, open(dest, "wb") as dst:
            _xor_stream(src, dst)
        try:
            os.chmod(dest, record["mode"] or 0o644)
        except OSError:
            pass
        stored.unlink(missing_ok=True)
        self.db.remove_quarantine(qid)
        log.info("Restaurado %s desde cuarentena", dest)
        return dest

    def delete(self, qid: str) -> None:
        if not self.db.get_quarantine(qid):
            raise QuarantineError(f"Elemento de cuarentena desconocido: {qid}")
        self._stored(qid).unlink(missing_ok=True)
        self.db.remove_quarantine(qid)

    def list(self) -> list[dict]:
        return self.db.list_quarantine()
