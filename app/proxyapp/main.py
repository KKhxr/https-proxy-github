from __future__ import annotations

import logging
import os
import pathlib
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import db, security
from .config import APP_AUTHOR, APP_DEVELOPER, APP_NAME, APP_VERSION, BILIBILI_NAME, BILIBILI_URL, DATA_DIR, GITHUB_REPO, GITEE_REPO
from .deps import AuthRedirect
from .flash import FLASH_COOKIE, clear_flash, read_flash
from .routes import admin, auth, mapping_access, portal, setup
from .services import accesslog, nginx, renew
from .web import render  # noqa: F401  (keeps template env import predictable)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    nginx.ensure_bootstrap_cert()
    try:
        nginx.apply_all(reload=False)
    except Exception:  # noqa: BLE001
        log.exception("initial nginx config render failed")
    db.execute(
        "UPDATE cert_requests SET status='failed', last_error='服务重启，签发任务中断，请重试' WHERE status='issuing'"
    )
    db.execute("UPDATE challenges SET status='expired' WHERE status='pending'")
    if os.getenv("DISABLE_BACKGROUND") != "1":
        renew.start()
        accesslog.start()
    threading.Thread(target=_initial_reload, name="initial-reload", daemon=True).start()
    log.info("service started, data dir=%s", DATA_DIR)
    yield
    log.info("service stopped")


def _initial_reload() -> None:
    time.sleep(2)
    try:
        nginx.apply_all(reload=True, timeout=6, strict=False)
    except Exception:  # noqa: BLE001
        log.warning("initial nginx reload failed (watcher not ready?)")


app = FastAPI(
    title="内网 HTTPS 代理",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
@app.get("/version")
def version_info():
    return {
        "name": APP_NAME,
        "version": APP_VERSION,
        "author": APP_AUTHOR,
        "developer": APP_DEVELOPER,
        "github": GITHUB_REPO,
        "gitee": GITEE_REPO,
        "bilibili": BILIBILI_NAME,
        "bilibili_url": BILIBILI_URL,
    }


@app.get("/about")
def about_page(request: Request):
    return render(request, "about.html")


app.mount("/static", StaticFiles(directory=str(pathlib.Path(__file__).parent / "static")), name="static")


@app.middleware("http")
async def load_identity(request: Request, call_next):
    surface = request.headers.get("x-proxy-surface", "direct")
    if surface not in {"admin", "admin-http", "portal", "mapping", "direct"}:
        surface = "direct"
    request.state.surface = surface
    if surface == "mapping":
        return PlainTextResponse("Not found\n", status_code=404)
    request.state.client_ip = security.client_ip(
        dict(request.headers), request.client.host if request.client else ""
    )
    flash_cookie = request.cookies.get(FLASH_COOKIE)
    request.state.flash = read_flash(flash_cookie)
    sid = security.unsign_session_id(request.cookies.get(security.SESSION_COOKIE))
    session = security.load_session(sid)
    request.state.session = session
    user = None
    if session:
        candidate = security.get_user(int(session["user_id"]))
        if candidate and candidate["active"]:
            user = candidate
            security.touch_session(session)
        else:
            security.revoke_session(session["id"])
    request.state.user = user
    request.state.csrf = session["csrf"] if session else ""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    if flash_cookie and FLASH_COOKIE not in (response.headers.get("set-cookie") or ""):
        clear_flash(response)
    return response


@app.exception_handler(AuthRedirect)
async def auth_redirect_handler(request: Request, exc: AuthRedirect):
    return RedirectResponse(exc.location, status_code=exc.status_code)


@app.get("/healthz", response_class=PlainTextResponse)
def healthz():
    return PlainTextResponse("ok\n", headers={"X-App-Version": APP_VERSION})


@app.get("/")
def index(request: Request):
    if db.get_setting("setup_done") != "1":
        return RedirectResponse("/setup", status_code=303)
    user = getattr(request.state, "user", None)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user["role"] == "admin" and request.state.surface in {"admin", "admin-http", "direct"}:
        return RedirectResponse("/admin", status_code=303)
    return RedirectResponse("/portal", status_code=303)


app.include_router(setup.router)
app.include_router(auth.router)
app.include_router(mapping_access.router)
app.include_router(admin.router)
app.include_router(portal.router)
