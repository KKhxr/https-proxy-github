"""Public mapping access page and nginx auth_request endpoint."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response

from .. import db, security
from ..services import access
from ..web import render

router = APIRouter()
_limiter = security.RateLimiter()


def _client(request: Request) -> str:
    return getattr(request.state, "client_ip", "") or ""


def _mapping(port: int):
    return db.query_one(
        "SELECT * FROM mappings WHERE port = ? AND status = 'active'", (port,)
    )


def _port(request: Request) -> int:
    raw = request.headers.get("x-mapping-port") or request.query_params.get("port") or "0"
    try:
        return int(raw)
    except ValueError:
        return 0


def _next(request: Request) -> str:
    return access.safe_next(
        request.headers.get("x-original-uri") or request.query_params.get("next")
    )


def _cookie_notice(status: str) -> str | None:
    if status == "stale":
        return "访问令牌已被创建者更新，请重新输入新令牌。"
    if status == "expired":
        return "令牌验证已过期，请重新输入访问令牌。"
    if status == "invalid":
        return "令牌验证信息无效，请重新输入访问令牌。"
    return None


def _target(request: Request, mapping, next_path: str) -> str:
    scheme = "https" if str(mapping["mode"]).startswith("https-") else "http"
    host = request.url.hostname or "127.0.0.1"
    return f"{scheme}://{host}:{mapping['port']}{next_path}"


def _login(
    request: Request,
    mapping,
    next_url: str,
    action: str,
    error: str | None = None,
    status: int = 200,
    remember: bool = False,
    notice: str | None = None,
):
    response = render(
        request,
        "mapping_access.html",
        mapping=mapping,
        next=next_url,
        action=action,
        error=error,
        notice=notice,
        remember=remember,
        port=mapping["port"],
        _status_code=status,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/ca/root.pem")
def download_root():
    pem = (db.get_setting("step_root_pem") or db.get_setting("acme_root_pem") or "").strip()
    if "BEGIN CERTIFICATE" not in pem:
        return PlainTextResponse("根证书未配置\n", status_code=404)
    return Response(
        content=pem + "\n",
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="step-root-ca.pem"'},
    )


@router.get("/mapping-access")
def mapping_access_page(request: Request):
    mapping = _mapping(_port(request))
    if not mapping:
        return PlainTextResponse("映射不存在或未启用\n", status_code=404)
    next_url = _next(request)
    if not mapping["access_enabled"]:
        return RedirectResponse(_target(request, mapping, next_url), status_code=303)
    cookie_value = request.cookies.get(access.cookie_name(mapping["id"]))
    cookie_state = access.cookie_status(mapping, cookie_value)
    if cookie_state == "ok":
        return RedirectResponse(_target(request, mapping, next_url), status_code=303)
    response = _login(
        request,
        mapping,
        next_url,
        action="/mapping-access",
        notice=_cookie_notice(cookie_state),
    )
    if cookie_value and cookie_state != "missing":
        response.delete_cookie(access.cookie_name(mapping["id"]), path="/")
    return response


@router.post("/mapping-access")
async def mapping_access_submit(request: Request):
    form = await request.form()
    port_raw = request.headers.get("x-mapping-port") or form.get("port") or request.query_params.get("port")
    try:
        port = int(str(port_raw))
    except (TypeError, ValueError):
        port = 0
    mapping = _mapping(port)
    if not mapping:
        return PlainTextResponse("映射不存在或未启用\n", status_code=404)
    next_url = access.safe_next(str(form.get("next") or _next(request)))
    if not mapping["access_enabled"]:
        return RedirectResponse(_target(request, mapping, next_url), status_code=303)

    key = f"mapping:{_client(request)}:{port}"
    if _limiter.too_many(key, limit=12, window=600):
        return _login(
            request,
            mapping,
            next_url,
            "/mapping-access",
            "尝试次数过多，请稍后再试",
            429,
            bool(form.get("remember")),
        )

    token = str(form.get("token") or "")
    remember = bool(form.get("remember"))
    if access.token_ok(token, mapping["access_token_hash"]):
        _limiter.reset(key)
        response = RedirectResponse(_target(request, mapping, next_url), status_code=303)
        cookie_kwargs = {
            "key": access.cookie_name(mapping["id"]),
            "value": access.issue_cookie(mapping),
            "httponly": True,
            "samesite": "lax",
            "secure": str(mapping["mode"]).startswith("https-"),
            "path": "/",
        }
        if remember:
            cookie_kwargs["max_age"] = access.COOKIE_MAX_AGE
        response.set_cookie(**cookie_kwargs)
        return response

    _limiter.record_failure(key)
    return _login(
        request,
        mapping,
        next_url,
        action="/mapping-access",
        error="访问令牌不正确",
        status=401,
        remember=remember,
    )


@router.get("/access")
def portal_access_page(request: Request):
    mapping = _mapping(_port(request))
    if not mapping:
        return PlainTextResponse("映射不存在或未启用\n", status_code=404)
    next_url = _next(request)
    if not mapping["access_enabled"]:
        return RedirectResponse(_target(request, mapping, next_url), status_code=303)
    cookie_value = request.cookies.get(access.cookie_name(mapping["id"]))
    cookie_state = access.cookie_status(mapping, cookie_value)
    if cookie_state == "ok":
        return RedirectResponse(_target(request, mapping, next_url), status_code=303)
    response = _login(
        request,
        mapping,
        next_url,
        action="/access",
        notice=_cookie_notice(cookie_state),
    )
    if cookie_value and cookie_state != "missing":
        response.delete_cookie(access.cookie_name(mapping["id"]), path="/")
    return response


@router.post("/access")
async def portal_access_submit(request: Request):
    form = await request.form()
    try:
        port = int(str(form.get("port") or request.query_params.get("port") or "0"))
    except (TypeError, ValueError):
        port = 0
    mapping = _mapping(port)
    if not mapping:
        return PlainTextResponse("映射不存在或未启用\n", status_code=404)
    next_url = access.safe_next(str(form.get("next") or _next(request)))
    if not mapping["access_enabled"]:
        return RedirectResponse(_target(request, mapping, next_url), status_code=303)

    key = f"mapping:{_client(request)}:{port}"
    if _limiter.too_many(key, limit=12, window=600):
        return _login(request, mapping, next_url, "/access", "尝试次数过多，请稍后再试", 429, bool(form.get("remember")))

    token = str(form.get("token") or "")
    remember = bool(form.get("remember"))
    if not access.token_ok(token, mapping["access_token_hash"]):
        _limiter.record_failure(key)
        return _login(request, mapping, next_url, "/access", "访问令牌不正确", 401, remember)

    _limiter.reset(key)
    response = RedirectResponse(_target(request, mapping, next_url), status_code=303)
    cookie_kwargs = {
        "key": access.cookie_name(mapping["id"]),
        "value": access.issue_cookie(mapping),
        "httponly": True,
        "samesite": "lax",
        "secure": str(mapping["mode"]).startswith("https-"),
        "path": "/",
    }
    if remember:
        cookie_kwargs["max_age"] = access.COOKIE_MAX_AGE
    response.set_cookie(**cookie_kwargs)
    return response


@router.get("/internal/mapping-auth")
def mapping_auth(request: Request):
    mapping = _mapping(_port(request))
    if not mapping:
        return Response(status_code=401, headers={"WWW-Authenticate": 'Bearer realm="mapping"'})
    if not mapping["access_enabled"]:
        return Response(status_code=204)

    if access.verify_cookie(mapping, request.cookies.get(access.cookie_name(mapping["id"]))):
        return Response(status_code=204)

    auth = request.headers.get("authorization") or ""
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    token = token or (request.headers.get("x-access-token") or "").strip()
    if access.token_ok(token, mapping["access_token_hash"]):
        return Response(status_code=204)

    return Response(status_code=401, headers={"WWW-Authenticate": 'Bearer realm="mapping"'})
