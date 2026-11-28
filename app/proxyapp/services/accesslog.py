"""Tail nginx JSON access logs into SQLite for the dashboard."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path

from .. import db
from ..config import ACCESS_LOG, ACCESS_OFFSET, LOGS_DIR

log = logging.getLogger("accesslog")
_state = {"offset": 0, "inode": 0}
_lock = threading.Lock()
_last_cleanup = 0.0


def _read_offset() -> None:
    try:
        _state["offset"] = int(ACCESS_OFFSET.read_text().strip())
    except (OSError, ValueError):
        _state["offset"] = 0


def _save_offset() -> None:
    try:
        ACCESS_OFFSET.write_text(str(_state["offset"]))
    except OSError:
        pass


def _mapping_by_port() -> dict[int, int]:
    return {int(row["port"]): int(row["id"]) for row in db.query("SELECT id, port FROM mappings")}


def ingest() -> int:
    if not ACCESS_LOG.exists():
        return 0
    stat = ACCESS_LOG.stat()
    inode = int(getattr(stat, "st_ino", 0))
    if inode != _state["inode"] or stat.st_size < _state["offset"]:
        _state["inode"] = inode
        _state["offset"] = 0
    if stat.st_size == _state["offset"]:
        return 0

    mapping_ports = _mapping_by_port()
    inserted = 0
    with open(ACCESS_LOG, "r", encoding="utf-8", errors="ignore") as fh:
        fh.seek(_state["offset"])
        lines = fh.readlines()
        _state["offset"] = fh.tell()
    if not lines:
        return 0

    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            port = int(item.get("port") or 0)
            rows.append(
                (
                    float(item.get("ts") or time.time()),
                    mapping_ports.get(port),
                    port,
                    str(item.get("remote") or "")[:64],
                    str(item.get("method") or "")[:16],
                    str(item.get("uri") or "")[:512],
                    int(item.get("status") or 0),
                    int(item.get("bytes") or 0),
                    str(item.get("host") or "")[:255],
                    str(item.get("ua") or "")[:300],
                )
            )
        except (ValueError, TypeError):
            continue

    if rows:
        with db.connection() as conn:
            conn.executemany(
                """INSERT INTO access_log(ts, mapping_id, port, remote, method, uri, status, bytes, host, ua)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            conn.commit()
        inserted = len(rows)
    _save_offset()
    return inserted


def cleanup() -> None:
    global _last_cleanup
    if time.time() - _last_cleanup < 3600:
        return
    _last_cleanup = time.time()
    cutoff = time.time() - 30 * 86400
    db.execute("DELETE FROM access_log WHERE ts < ?", (cutoff,))
    db.execute("DELETE FROM sessions WHERE expires_at < ? OR revoked = 1", (time.time() - 86400,))
    db.execute("DELETE FROM pending_logins WHERE expires_at < ?", (time.time() - 3600,))
    from datetime import timedelta

    cutoff_audit = (db.utcnow() - timedelta(days=365)).isoformat(timespec="seconds")
    db.execute("DELETE FROM audit WHERE ts < ?", (cutoff_audit,))


def start() -> None:
    _read_offset()

    def loop() -> None:
        while True:
            try:
                with _lock:
                    ingest()
                cleanup()
            except Exception:  # noqa: BLE001
                log.exception("access log ingestion failed")
            time.sleep(15)

    threading.Thread(target=loop, name="access-log", daemon=True).start()


def summary(hours: int = 24) -> dict:
    since = time.time() - hours * 3600
    total = db.query_one("SELECT COUNT(*) AS n, COALESCE(SUM(bytes),0) AS b FROM access_log WHERE ts >= ?", (since,))
    status = db.query(
        "SELECT status, COUNT(*) AS n FROM access_log WHERE ts >= ? GROUP BY status ORDER BY n DESC",
        (since,),
    )
    top_paths = db.query(
        "SELECT uri, COUNT(*) AS n FROM access_log WHERE ts >= ? GROUP BY uri ORDER BY n DESC LIMIT 10",
        (since,),
    )
    top_ips = db.query(
        "SELECT remote, COUNT(*) AS n FROM access_log WHERE ts >= ? GROUP BY remote ORDER BY n DESC LIMIT 10",
        (since,),
    )
    by_mapping = db.query(
        """SELECT m.id, m.name, m.port, COUNT(a.id) AS n
             FROM mappings m LEFT JOIN access_log a
               ON a.port = m.port AND a.ts >= ?
            GROUP BY m.id ORDER BY n DESC""",
        (since,),
    )
    recent = db.query(
        "SELECT * FROM access_log WHERE ts >= ? ORDER BY ts DESC LIMIT 100", (since,)
    )
    return {
        "total": int(total["n"] or 0) if total else 0,
        "bytes": int(total["b"] or 0) if total else 0,
        "status": status,
        "top_paths": top_paths,
        "top_ips": top_ips,
        "by_mapping": by_mapping,
        "recent": recent,
    }
