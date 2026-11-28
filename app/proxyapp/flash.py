"""One-time flash messages stored in a signed cookie (not in the URL)."""
from __future__ import annotations

from itsdangerous import BadSignature, URLSafeTimedSerializer

from .config import COOKIE_SECURE, SECRET

FLASH_COOKIE = "proxy_flash"
_MAX_AGE = 120
_serializer = URLSafeTimedSerializer(SECRET, salt="flash-v1")


def set_flash(response, kind: str, text: str) -> None:
    value = _serializer.dumps({"kind": kind, "text": str(text)[:800]})
    response.set_cookie(
        FLASH_COOKIE,
        value,
        max_age=_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        path="/",
    )


def read_flash(value: str | None):
    if not value:
        return None
    try:
        data = _serializer.loads(value, max_age=_MAX_AGE)
    except (BadSignature, TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    kind = data.get("kind")
    text = data.get("text")
    if kind not in {"ok", "err"} or not text:
        return None
    return {"kind": kind, "text": str(text)}


def clear_flash(response) -> None:
    response.delete_cookie(FLASH_COOKIE, path="/")
