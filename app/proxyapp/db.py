"""SQLite access layer.

Small helper functions instead of an ORM: the schema is intentionally compact
so it can be inspected and repaired with the sqlite3 CLI on the NAS.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterable

from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    credential_epoch INTEGER NOT NULL DEFAULT 1,
    key_public_pem TEXT,
    key_created_at TEXT,
    force_key_reenroll INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    csrf TEXT NOT NULL,
    remember INTEGER NOT NULL DEFAULT 0,
    persist_seconds INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    expires_at REAL NOT NULL,
    ip TEXT,
    ua TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pending_logins (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    nonce TEXT NOT NULL,
    remember INTEGER NOT NULL DEFAULT 0,
    persist_seconds INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    ip TEXT
);

CREATE TABLE IF NOT EXISTS port_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    port INTEGER NOT NULL,
    purpose TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    note TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by INTEGER
);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    port INTEGER NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'assigned',
    note TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    port INTEGER NOT NULL UNIQUE,
    mode TEXT NOT NULL,
    public_host TEXT,
    public_path TEXT NOT NULL DEFAULT '/',
    upstream TEXT NOT NULL,
    upstream_tls_verify INTEGER NOT NULL DEFAULT 1,
    cert_id INTEGER,
    status TEXT NOT NULL DEFAULT 'active',
    last_error TEXT,
    access_enabled INTEGER NOT NULL DEFAULT 0,
    access_token_hash TEXT,
    access_token_ver INTEGER NOT NULL DEFAULT 1,
    access_token_updated_at TEXT,
    token_page_https INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_user_id INTEGER,
    mapping_id INTEGER,
    kind TEXT NOT NULL DEFAULT 'mapping',
    source TEXT NOT NULL,
    common_name TEXT,
    sans TEXT,
    serial TEXT,
    fingerprint TEXT,
    not_before TEXT,
    not_after TEXT,
    cert_path TEXT,
    key_path TEXT,
    chain_path TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    last_error TEXT,
    days INTEGER NOT NULL DEFAULT 0,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    renewed_at TEXT
);

CREATE TABLE IF NOT EXISTS cert_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    mapping_id INTEGER,
    identifiers TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    note TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by INTEGER,
    cert_id INTEGER,
    days INTEGER NOT NULL DEFAULT 7,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_request_id INTEGER,
    domain TEXT NOT NULL,
    type TEXT NOT NULL,
    token TEXT,
    keyauth TEXT,
    txt_name TEXT,
    txt_value TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cert_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_id INTEGER NOT NULL,
    mapping_id INTEGER,
    kind TEXT,
    source TEXT,
    common_name TEXT,
    sans TEXT,
    serial TEXT,
    fingerprint TEXT,
    not_before TEXT,
    not_after TEXT,
    cert_path TEXT,
    key_path TEXT,
    chain_path TEXT,
    created_at TEXT NOT NULL,
    note TEXT,
    restored_at TEXT
);

CREATE TABLE IF NOT EXISTS dns_providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    config_enc TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    user_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT,
    ip TEXT
);

CREATE TABLE IF NOT EXISTS access_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    mapping_id INTEGER,
    port INTEGER,
    remote TEXT,
    method TEXT,
    uri TEXT,
    status INTEGER,
    bytes INTEGER,
    host TEXT,
    ua TEXT,
    archived INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_access_ts ON access_log(ts);
CREATE INDEX IF NOT EXISTS idx_access_port ON access_log(port);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
"""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return utcnow().isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def connection():
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


MAPPING_MIGRATIONS = {
    "access_enabled": "INTEGER NOT NULL DEFAULT 0",
    "access_token_hash": "TEXT",
    "access_token_ver": "INTEGER NOT NULL DEFAULT 1",
    "access_token_updated_at": "TEXT",
    "token_page_https": "INTEGER NOT NULL DEFAULT 1",
}


CERT_MIGRATIONS = {
    "days": "INTEGER NOT NULL DEFAULT 0",
    "auto_renew": "INTEGER NOT NULL DEFAULT 1",
}

CERT_REQUEST_MIGRATIONS = {
    "days": "INTEGER NOT NULL DEFAULT 7",
    "auto_renew": "INTEGER NOT NULL DEFAULT 1",
}

SESSION_MIGRATIONS = {
    "persist_seconds": "INTEGER NOT NULL DEFAULT 0",
}

PENDING_LOGIN_MIGRATIONS = {
    "persist_seconds": "INTEGER NOT NULL DEFAULT 0",
}

ACCESS_LOG_MIGRATIONS = {
    "archived": "INTEGER NOT NULL DEFAULT 0",
}


def init_db() -> None:
    with connection() as conn:
        conn.executescript(SCHEMA)
        for table, migrations in (
            ("mappings", MAPPING_MIGRATIONS),
            ("certs", CERT_MIGRATIONS),
            ("cert_requests", CERT_REQUEST_MIGRATIONS),
            ("sessions", SESSION_MIGRATIONS),
            ("pending_logins", PENDING_LOGIN_MIGRATIONS),
            ("access_log", ACCESS_LOG_MIGRATIONS),
        ):
            columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name, ddl in migrations.items():
                if name not in columns:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
        # Preserve old "remember me" sessions as 48h absolute sessions.
        conn.execute(
            "UPDATE sessions SET persist_seconds=172800 WHERE remember=1 AND persist_seconds=0"
        )
        conn.execute(
            "UPDATE pending_logins SET persist_seconds=172800 WHERE remember=1 AND persist_seconds=0"
        )
        conn.commit()


def query(sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
    with connection() as conn:
        return list(conn.execute(sql, tuple(params)).fetchall())


def query_one(sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
    with connection() as conn:
        return conn.execute(sql, tuple(params)).fetchone()


def execute(sql: str, params: Iterable[Any] = ()) -> int:
    with connection() as conn:
        cur = conn.execute(sql, tuple(params))
        conn.commit()
        return int(cur.lastrowid or 0)


def execute_rowcount(sql: str, params: Iterable[Any] = ()) -> int:
    with connection() as conn:
        cur = conn.execute(sql, tuple(params))
        conn.commit()
        return int(cur.rowcount)


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #
def get_setting(key: str, default: str | None = None) -> str | None:
    row = query_one("SELECT value FROM settings WHERE key = ?", (key,))
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    execute(
        """INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
        (key, value, now_iso()),
    )


def get_json_setting(key: str, default: Any = None) -> Any:
    raw = get_setting(key)
    if raw is None:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def set_json_setting(key: str, value: Any) -> None:
    set_setting(key, json.dumps(value, ensure_ascii=False))


def settings_dict() -> dict[str, str]:
    return {row["key"]: row["value"] for row in query("SELECT key, value FROM settings")}


# --------------------------------------------------------------------------- #
# audit
# --------------------------------------------------------------------------- #
def audit(user_id: int | None, action: str, detail: str = "", ip: str | None = None) -> None:
    execute(
        "INSERT INTO audit(ts, user_id, action, detail, ip) VALUES (?, ?, ?, ?, ?)",
        (now_iso(), user_id, action, detail, ip),
    )
