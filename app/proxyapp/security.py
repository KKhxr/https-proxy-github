"""Authentication, sessions, CSRF and the login-proxy.key second factor."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from typing import Any

import bcrypt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from itsdangerous import BadSignature, URLSafeTimedSerializer

from . import db
from .config import (
    IDLE_MINUTES,
    PENDING_LOGIN_SECONDS,
    SECRET,
    SESSION_COOKIE,
)

SESSION_SALT = "proxy-session-v1"
_cookie_serializer = URLSafeTimedSerializer(SECRET, salt=SESSION_SALT)

PERSIST_SESSION = 0
PERSIST_2H = 2 * 3600
PERSIST_7D = 7 * 24 * 3600
PERSIST_OPTIONS = {PERSIST_SESSION, PERSIST_2H, PERSIST_7D}
MAX_SESSION_SECONDS = PERSIST_7D


def parse_persist(value) -> int:
    try:
        seconds = int(str(value or "0"))
    except (TypeError, ValueError):
        return PERSIST_SESSION
    return seconds if seconds in PERSIST_OPTIONS else PERSIST_SESSION

_PASSWORD_MIN = 10

# Dummy hash used to keep the timing of "unknown user" close to a real check.
_DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt(rounds=12))


# --------------------------------------------------------------------------- #
# passwords
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password_hash:
        bcrypt.checkpw(b"x", _DUMMY_HASH)
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def password_problem(password: str) -> str | None:
    if len(password) < _PASSWORD_MIN:
        return f"密码至少 {_PASSWORD_MIN} 位"
    if password.lower() == password or password.upper() == password:
        return "密码需要同时包含字母大小写"
    if not any(ch.isdigit() for ch in password):
        return "密码需要包含数字"
    return None


# --------------------------------------------------------------------------- #
# cookies / sessions
# --------------------------------------------------------------------------- #
def sign_session_id(session_id: str) -> str:
    return _cookie_serializer.dumps(session_id)


def unsign_session_id(value: str) -> str | None:
    try:
        return _cookie_serializer.loads(value, max_age=MAX_SESSION_SECONDS + 300)
    except (BadSignature, TypeError):
        return None


def create_session(
    user_id: int,
    persist_seconds: int,
    ip: str | None,
    ua: str | None,
) -> tuple[str, str]:
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = time.time()
    persist_seconds = parse_persist(persist_seconds)
    ttl = persist_seconds if persist_seconds > 0 else (IDLE_MINUTES * 60)
    db.execute(
        """INSERT INTO sessions(id, user_id, csrf, remember, persist_seconds, created_at, last_seen, expires_at, ip, ua)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            sid,
            user_id,
            csrf,
            1 if persist_seconds else 0,
            persist_seconds,
            now,
            now,
            now + ttl,
            ip,
            (ua or "")[:300],
        ),
    )
    return sid, csrf


def load_session(sid: str | None) -> sqlite3.Row | None:
    if not sid:
        return None
    row = db.query_one("SELECT * FROM sessions WHERE id = ?", (sid,))
    if not row or row["revoked"]:
        return None
    now = time.time()
    if now > float(row["expires_at"]):
        return None
    persist_seconds = int(row["persist_seconds"] or 0)
    if persist_seconds <= 0 and now - float(row["last_seen"]) > IDLE_MINUTES * 60:
        return None
    return row


def touch_session(row: sqlite3.Row) -> None:
    now = time.time()
    if now - float(row["last_seen"]) < 45:
        return
    persist_seconds = int(row["persist_seconds"] or 0)
    if persist_seconds > 0:
        # Persistent sessions have an absolute expiry; only refresh last_seen.
        db.execute(
            "UPDATE sessions SET last_seen = ? WHERE id = ?",
            (now, row["id"]),
        )
        return
    db.execute(
        "UPDATE sessions SET last_seen = ?, expires_at = ? WHERE id = ?",
        (now, now + IDLE_MINUTES * 60, row["id"]),
    )


def revoke_session(sid: str) -> None:
    db.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (sid,))


def revoke_user_sessions(user_id: int) -> None:
    db.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))


def session_cookie_kwargs(persist_seconds: int, secure: bool) -> dict[str, Any]:
    persist_seconds = parse_persist(persist_seconds)
    return {
        "key": SESSION_COOKIE,
        "httponly": True,
        "samesite": "lax",
        "secure": secure,
        "path": "/",
        "max_age": persist_seconds if persist_seconds > 0 else None,
    }


def get_user(user_id: int) -> sqlite3.Row | None:
    return db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))


def authenticate(username: str, password: str) -> sqlite3.Row | None:
    user = db.query_one("SELECT * FROM users WHERE username = ?", (username.strip(),))
    if not user or not user["active"]:
        verify_password(password, _DUMMY_HASH.decode())
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    return user


# --------------------------------------------------------------------------- #
# login-proxy.key (ECDSA P-256, browser generated)
# --------------------------------------------------------------------------- #
def validate_public_key_pem(pem: str) -> str:
    pem = (pem or "").strip()
    if "BEGIN PUBLIC KEY" not in pem or len(pem) > 4096:
        raise ValueError("公钥格式不正确")
    try:
        key = serialization.load_pem_public_key(pem.encode())
    except Exception as exc:  # noqa: BLE001 - surface a friendly error
        raise ValueError("无法解析公钥") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("只接受 ECDSA P-256 公钥")
    return pem


def _raw_signature_to_der(signature: bytes) -> bytes:
    if len(signature) == 64:
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        return encode_dss_signature(r, s)
    return signature


def verify_login_signature(public_pem: str, nonce: str, signature_b64: str) -> bool:
    try:
        key = serialization.load_pem_public_key(public_pem.encode())
        signature = base64.b64decode(signature_b64, validate=True)
        der = _raw_signature_to_der(signature)
        key.verify(der, nonce.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError, Exception):  # noqa: BLE001
        return False


def create_pending_login(user_id: int, persist_seconds: int, ip: str | None) -> tuple[str, str]:
    pending_id = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(32)
    now = time.time()
    persist_seconds = parse_persist(persist_seconds)
    db.execute(
        """INSERT INTO pending_logins(id, user_id, nonce, remember, persist_seconds, attempts, created_at, expires_at, ip)
           VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)""",
        (
            pending_id,
            user_id,
            nonce,
            1 if persist_seconds else 0,
            persist_seconds,
            now,
            now + PENDING_LOGIN_SECONDS,
            ip,
        ),
    )
    return pending_id, nonce


def load_pending_login(pending_id: str) -> sqlite3.Row | None:
    row = db.query_one("SELECT * FROM pending_logins WHERE id = ?", (pending_id,))
    if not row:
        return None
    if time.time() > float(row["expires_at"]) or int(row["attempts"]) >= 8:
        return None
    return row


def bump_pending_attempt(pending_id: str) -> None:
    db.execute("UPDATE pending_logins SET attempts = attempts + 1 WHERE id = ?", (pending_id,))


def drop_pending_login(pending_id: str) -> None:
    db.execute("DELETE FROM pending_logins WHERE id = ?", (pending_id,))


# --------------------------------------------------------------------------- #
# CSRF / rate limit
# --------------------------------------------------------------------------- #
def csrf_ok(session: sqlite3.Row | None, token: str | None) -> bool:
    if not session or not token:
        return False
    return hmac.compare_digest(str(session["csrf"]), str(token))


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fails: dict[str, list[float]] = {}

    def too_many(self, key: str, limit: int = 8, window: int = 600) -> bool:
        now = time.time()
        with self._lock:
            items = [t for t in self._fails.get(key, []) if now - t < window]
            self._fails[key] = items
            return len(items) >= limit

    def record_failure(self, key: str) -> None:
        with self._lock:
            self._fails.setdefault(key, []).append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


login_limiter = RateLimiter()


def client_ip(scope_headers: dict[str, str], fallback: str | None) -> str:
    peer = (fallback or "").strip()
    # Only trust proxy headers when the TCP peer is the local nginx.
    if peer in {"127.0.0.1", "::1"}:
        real = scope_headers.get("x-real-ip")
        if real:
            return real.strip()
        forwarded = scope_headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return peer
