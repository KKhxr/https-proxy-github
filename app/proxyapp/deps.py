"""FastAPI dependencies and the HTML auth-redirect exception."""
from __future__ import annotations

import sqlite3

from fastapi import HTTPException, Request

from . import security


class AuthRedirect(Exception):
    def __init__(self, location: str, status_code: int = 303) -> None:
        self.location = location
        self.status_code = status_code


def login_target(request: Request) -> str:
    return "/login"


def current_user(request: Request) -> sqlite3.Row | None:
    return getattr(request.state, "user", None)


def require_user(request: Request) -> sqlite3.Row:
    user = current_user(request)
    if not user:
        raise AuthRedirect(login_target(request))
    if user["force_key_reenroll"] and request.url.path != "/admin/security/key":
        raise AuthRedirect("/admin/security/key")
    return user


def require_admin(request: Request) -> sqlite3.Row:
    user = require_user(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return user


def require_portal_user(request: Request) -> sqlite3.Row:
    user = require_user(request)
    if user["role"] not in {"user", "admin"}:
        raise HTTPException(status_code=403, detail="账号不可用")
    return user


def require_surface(request: Request, allowed: set[str]) -> None:
    surface = getattr(request.state, "surface", "direct")
    if surface == "direct":
        return
    if surface not in allowed:
        raise HTTPException(status_code=404, detail="Not found")


def session_for(request: Request) -> sqlite3.Row | None:
    return getattr(request.state, "session", None)


def ensure_csrf(request: Request, token: str | None) -> None:
    if not security.csrf_ok(session_for(request), token):
        raise HTTPException(status_code=400, detail="CSRF 校验失败，请刷新页面重试")
