"""Certificate renewal scheduler."""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

from .. import db
from . import tasks

log = logging.getLogger("renew")
_last_attempt: dict[int, float] = {}
_lock = threading.Lock()


def _parse(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _window_seconds() -> int:
    try:
        days = int(db.get_setting("renew_days", "7") or 7)
    except ValueError:
        days = 7
    days = max(1, min(365, days))
    return days * 86400


def tick() -> None:
    window = _window_seconds()
    now = datetime.now(timezone.utc)
    rows = db.query(
        "SELECT * FROM certs WHERE source IN ('acme','step') AND status = 'active' AND auto_renew = 1"
    )
    for row in rows:
        not_after = _parse(row["not_after"] or "")
        not_before = _parse(row["not_before"] or "")
        if not not_after:
            continue
        lifetime = (not_after - not_before).total_seconds() if not_before else window
        remaining = (not_after - now).total_seconds()
        effective = min(window, max(3600.0, lifetime * 0.66))
        if remaining > effective:
            continue
        cert_id = int(row["id"])
        with _lock:
            last = _last_attempt.get(cert_id, 0.0)
            if time.time() - last < 1800:
                continue
            _last_attempt[cert_id] = time.time()
        if tasks.start_renew(cert_id):
            log.info("queued renewal for cert %s (%s days left)", cert_id, remaining // 86400)


def start() -> None:
    def loop() -> None:
        while True:
            try:
                tick()
            except Exception:  # noqa: BLE001
                log.exception("renewal tick failed")
            time.sleep(180)

    threading.Thread(target=loop, name="renew-loop", daemon=True).start()
