"""Login / logout, including the login-proxy.key second factor."""
from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from .. import db, security
from ..config import COOKIE_SECURE
from ..web import render

router = APIRouter()


def _safe_next(value: str | None) -> str:
    value = (value or "").strip()
    if value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return "/"


def _secure(request: Request) -> bool:
    return COOKIE_SECURE and request.state.surface != "admin-http"


def _home(user, surface: str = "direct") -> str:
    if user["role"] == "admin" and surface in {"admin", "admin-http", "direct"}:
        return "/admin"
    return "/portal"


def _set_session(response, sid: str, persist_seconds: int, request: Request) -> None:
    response.set_cookie(
        value=security.sign_session_id(sid),
        **security.session_cookie_kwargs(persist_seconds, _secure(request)),
    )


@router.get("/login")
def login_page(request: Request, next: str = "/"):
    if db.get_setting("setup_done") != "1":
        return RedirectResponse("/setup", status_code=303)
    user = getattr(request.state, "user", None)
    if user:
        return RedirectResponse(_safe_next(next) if next != "/" else _home(user, request.state.surface), status_code=303)
    return render(request, "login.html", error=None, next=_safe_next(next), persist=0)


@router.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    persist: str = Form("0"),
    next: str = Form("/"),
):
    ip = getattr(request.state, "client_ip", "")
    persist_seconds = security.parse_persist(persist)
    key = f"{ip}|{username.strip().lower()}"
    if security.login_limiter.too_many(key):
        return render(
            request,
            "login.html",
            error="尝试次数过多，请 10 分钟后再试",
            next=_safe_next(next),
            persist=persist_seconds,
        )

    user = security.authenticate(username, password)
    if not user:
        security.login_limiter.record_failure(key)
        db.audit(None, "auth.login_failed", username, ip)
        return render(
            request,
            "login.html",
            error="用户名或密码错误",
            next=_safe_next(next),
            persist=persist_seconds,
        )

    if request.state.surface in {"admin", "admin-http", "direct"} and user["role"] != "admin":
        return render(
            request,
            "login.html",
            error="请从用户门户登录",
            next=_safe_next(next),
            persist=persist_seconds,
        )
    if request.state.surface == "portal" and user["role"] not in {"user", "admin"}:
        return render(
            request,
            "login.html",
            error="账号不可用",
            next=_safe_next(next),
            persist=persist_seconds,
        )

    security.login_limiter.reset(key)

    if user["key_public_pem"]:
        pending_id, nonce = security.create_pending_login(user["id"], persist_seconds, ip)
        return render(
            request,
            "login_key.html",
            pending_id=pending_id,
            nonce=nonce,
            next=_safe_next(next),
            error=None,
        )

    sid, _ = security.create_session(
        user["id"], persist_seconds, ip, request.headers.get("user-agent")
    )
    db.audit(user["id"], "auth.login", f"persist={persist_seconds}", ip)
    target = _safe_next(next) if next not in {"", "/"} else _home(user, request.state.surface)
    if user["must_change_password"]:
        target = "/portal/password" if user["role"] == "user" else "/admin/security"
    response = RedirectResponse(target, status_code=303)
    _set_session(response, sid, persist_seconds, request)
    return response


@router.post("/login/key")
def login_key_submit(
    request: Request,
    pending_id: str = Form(...),
    signature: str = Form(...),
    next: str = Form("/"),
):
    pending = security.load_pending_login(pending_id)
    if not pending:
        return render(
            request,
            "login.html",
            error="登录会话已过期，请重新输入密码",
            next=_safe_next(next),
            persist=0,
        )
    user = security.get_user(int(pending["user_id"]))
    if not user or not user["key_public_pem"]:
        return render(request, "login.html", error="账号状态异常", next=_safe_next(next), persist=0)
    if not security.verify_login_signature(user["key_public_pem"], pending["nonce"], signature):
        security.bump_pending_attempt(pending_id)
        return render(
            request,
            "login_key.html",
            pending_id=pending_id,
            nonce=pending["nonce"],
            next=_safe_next(next),
            error="密钥签名验证失败，请确认选择的是 login-proxy.key",
        )
    security.drop_pending_login(pending_id)
    persist_seconds = security.parse_persist(pending["persist_seconds"] or 0)
    sid, _ = security.create_session(
        user["id"],
        persist_seconds,
        getattr(request.state, "client_ip", ""),
        request.headers.get("user-agent"),
    )
    db.audit(user["id"], "auth.login_key", "key factor ok", getattr(request.state, "client_ip", ""))
    target = _safe_next(next) if next not in {"", "/"} else _home(user, request.state.surface)
    response = RedirectResponse(target, status_code=303)
    _set_session(response, sid, persist_seconds, request)
    return response


@router.post("/logout")
def logout(request: Request):
    session = getattr(request.state, "session", None)
    if session:
        security.revoke_session(session["id"])
        user = getattr(request.state, "user", None)
        db.audit(user["id"] if user else None, "auth.logout", "", getattr(request.state, "client_ip", ""))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(security.SESSION_COOKIE, path="/")
    return response
