"""Per-mapping access token: hashing, signed cookies and safe redirects."""
from __future__ import annotations

import hashlib
import hmac
import re

from itsdangerous import BadSignature, URLSafeTimedSerializer
from itsdangerous.exc import SignatureExpired

from ..config import SECRET

COOKIE_PREFIX = "proxy_access_"
COOKIE_MAX_AGE = 7 * 24 * 3600
TOKEN_RE = re.compile(r"^\S{8,200}$")

_serializer = URLSafeTimedSerializer(SECRET, salt="mapping-access-v1")


class AccessError(ValueError):
    pass


def cookie_name(mapping_id: int) -> str:
    return f"{COOKIE_PREFIX}{int(mapping_id)}"


def hash_token(token: str) -> str:
    return hmac.new(SECRET, token.encode("utf-8"), hashlib.sha256).hexdigest()


def validate_token(token: str) -> str:
    token = (token or "").strip()
    if not TOKEN_RE.match(token):
        raise AccessError("访问令牌需 8–200 位，且不能包含空白字符")
    return token


def token_ok(token: str, stored_hash: str | None) -> bool:
    if not token or not stored_hash:
        return False
    return hmac.compare_digest(hash_token(token), stored_hash)


def issue_cookie(mapping) -> str:
    return _serializer.dumps(
        {"m": int(mapping["id"]), "v": int(mapping["access_token_ver"] or 1)}
    )


def cookie_status(mapping, value: str | None) -> str:
    """Return ok / missing / expired / stale / invalid for the access cookie."""
    if not value:
        return "missing"
    try:
        data = _serializer.loads(value, max_age=COOKIE_MAX_AGE)
    except SignatureExpired:
        return "expired"
    except (BadSignature, TypeError, ValueError):
        return "invalid"
    if not isinstance(data, dict) or data.get("m") != int(mapping["id"]):
        return "invalid"
    if data.get("v") != int(mapping["access_token_ver"] or 1):
        return "stale"
    return "ok"


def verify_cookie(mapping, value: str | None) -> bool:
    return cookie_status(mapping, value) == "ok"


def safe_next(value: str | None) -> str:
    value = (value or "").strip()
    if not value.startswith("/") or value.startswith("//"):
        return "/"
    if len(value) > 2000 or "\\" in value or "\r" in value or "\n" in value:
        return "/"
    return value
