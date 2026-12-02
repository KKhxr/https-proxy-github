"""First-run setup wizard: super admin credentials + login-proxy.key."""
from __future__ import annotations

import json
import re
from typing import Optional

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import JSONResponse, RedirectResponse

from .. import db, security
from ..config import COOKIE_SECURE, SETUP_TOKEN
from ..services import certs, nginx
from ..web import render

router = APIRouter()
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _is_setup_done() -> bool:
    return db.get_setting("setup_done") == "1"


@router.get("/setup")
def setup_page(request: Request):
    if _is_setup_done():
        return RedirectResponse("/login", status_code=303)
    return render(request, "setup.html", error=None, setup_token_required=bool(SETUP_TOKEN))


@router.post("/setup")
async def setup_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    confirm: str = Form(...),
    public_key_pem: str = Form(...),
    setup_token: str = Form(""),
    admin_cert: Optional[UploadFile] = File(None),
    admin_key: Optional[UploadFile] = File(None),
    admin_pem: Optional[UploadFile] = File(None),
    pfx_password: str = Form(""),
):
    if _is_setup_done():
        return JSONResponse({"ok": False, "error": "已经初始化过了"}, status_code=409)
    if SETUP_TOKEN and setup_token.strip() != SETUP_TOKEN:
        return JSONResponse({"ok": False, "error": "初始化口令不正确"}, status_code=400)
    username = username.strip()
    if not USERNAME_RE.match(username):
        return JSONResponse({"ok": False, "error": "用户名需 3-32 位，仅字母数字 . _ -"}, status_code=400)
    if password != confirm:
        return JSONResponse({"ok": False, "error": "两次密码不一致"}, status_code=400)
    problem = security.password_problem(password)
    if problem:
        return JSONResponse({"ok": False, "error": problem}, status_code=400)
    try:
        public_key_pem = security.validate_public_key_pem(public_key_pem)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    cert_pem = key_pem = chain_pem = ""
    cert_meta = None
    if admin_cert or admin_key or admin_pem:
        try:
            cert_pem, key_pem, chain_pem, cert_meta = certs.build_from_upload(
                cert_text=(await admin_cert.read()).decode("utf-8", "ignore") if admin_cert else "",
                key_text=(await admin_key.read()).decode("utf-8", "ignore") if admin_key else "",
                bundle_text=(await admin_pem.read()).decode("utf-8", "ignore") if admin_pem else "",
            )
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"ok": False, "error": f"管理口证书无效：{exc}"}, status_code=400)

    user_id = db.execute(
        """INSERT INTO users(username, password_hash, role, active, credential_epoch, key_public_pem,
                             key_created_at, created_at, updated_at)
           VALUES (?, ?, 'admin', 1, 1, ?, ?, ?, ?)""",
        (
            username,
            security.hash_password(password),
            public_key_pem,
            db.now_iso(),
            db.now_iso(),
            db.now_iso(),
        ),
    )
    if cert_pem and cert_meta:
        nginx.install_admin_cert(cert_pem, key_pem, chain_pem)
        db.execute(
            """INSERT INTO certs(owner_user_id, kind, source, common_name, sans, serial, fingerprint,
                                 not_before, not_after, status, created_at)
               VALUES (?, 'admin', 'upload', ?, ?, ?, ?, ?, ?, 'active', ?)""",
            (
                user_id,
                cert_meta.get("common_name", ""),
                json.dumps(cert_meta.get("sans", []), ensure_ascii=False),
                cert_meta.get("serial", ""),
                cert_meta.get("fingerprint", ""),
                cert_meta.get("not_before", ""),
                cert_meta.get("not_after", ""),
                db.now_iso(),
            ),
        )

    db.set_setting("setup_done", "1")
    db.set_setting("admin_configured_at", db.now_iso())
    setup_host = request.url.hostname or "127.0.0.1"
    if not db.get_setting("portal_common_name"):
        db.set_setting("portal_common_name", "https-proxy")
    if not db.get_setting("portal_sans") and setup_host != "https-proxy":
        db.set_setting("portal_sans", setup_host)
    if not db.get_setting("admin_common_name"):
        db.set_setting("admin_common_name", "https-proxy")
    if not db.get_setting("admin_sans") and setup_host != "https-proxy":
        db.set_setting("admin_sans", setup_host)
    db.audit(user_id, "setup.complete", f"admin={username}", getattr(request.state, "client_ip", "") or None)

    sid, _ = security.create_session(user_id, 0, getattr(request.state, "client_ip", "") or None, request.headers.get("user-agent"))
    secure = COOKIE_SECURE and request.state.surface != "admin-http"
    response = JSONResponse({"ok": True, "redirect": "/admin"})
    response.set_cookie(value=security.sign_session_id(sid), **security.session_cookie_kwargs(0, secure))
    try:
        nginx.apply_all(reload=True, strict=False, timeout=5)
    except Exception:  # noqa: BLE001
        pass
    return response
