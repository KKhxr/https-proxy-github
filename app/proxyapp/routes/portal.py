"""User portal: own services, port requests, certificate renewals."""
from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import db, deps, security
from ..config import MAPPING_PORT_MAX, MAPPING_PORT_MIN, RESERVED_PORTS
from ..services import access, certs, nginx, tasks
from ..web import render
from ..flash import set_flash

router = APIRouter(prefix="/portal")
MODES = {"http-http", "http-https", "https-http", "https-https"}


def _guard(request: Request):
    deps.require_surface(request, {"portal", "direct"})
    user = deps.require_portal_user(request)
    if user["must_change_password"] and request.url.path != "/portal/password":
        raise deps.AuthRedirect("/portal/password")
    return user


async def _form(request: Request):
    form = await request.form()
    deps.ensure_csrf(request, form.get("_csrf"))
    return form


def _red(url: str, ok: str | None = None, err: str | None = None):
    response = RedirectResponse(url, status_code=303)
    if ok:
        set_flash(response, "ok", ok)
    elif err:
        set_flash(response, "err", err)
    return response


@router.get("")
@router.get("/")
def dashboard(request: Request):
    user = _guard(request)
    mappings = db.query(
        """SELECT m.*, c.not_after AS cert_not_after, c.status AS cert_status, c.id AS cert_id
             FROM mappings m LEFT JOIN certs c ON c.id = m.cert_id
            WHERE m.user_id = ? ORDER BY m.port""",
        (user["id"],),
    )
    ports = db.query("SELECT * FROM ports WHERE user_id = ? ORDER BY port", (user["id"],))
    requests_rows = db.query(
        "SELECT * FROM port_requests WHERE user_id = ? ORDER BY id DESC LIMIT 50", (user["id"],)
    )
    cert_requests = db.query(
        """SELECT r.*, m.port FROM cert_requests r LEFT JOIN mappings m ON m.id = r.mapping_id
            WHERE r.user_id = ? ORDER BY r.id DESC LIMIT 50""",
        (user["id"],),
    )
    challenges = tasks.pending_challenges(user["id"])
    return render(
        request,
        "portal/dashboard.html",
        user=user,
        mappings=mappings,
        ports=ports,
        requests=requests_rows,
        cert_requests=cert_requests,
        challenges=challenges,
        modes=sorted(MODES),
    )


@router.get("/ports")
def ports_page(request: Request):
    user = _guard(request)
    rows = db.query(
        "SELECT * FROM port_requests WHERE user_id = ? ORDER BY id DESC LIMIT 100", (user["id"],)
    )
    ports = db.query("SELECT * FROM ports WHERE user_id = ? ORDER BY port", (user["id"],))
    return render(request, "portal/ports.html", user=user, requests=rows, ports=ports)


@router.post("/ports")
async def ports_request(request: Request):
    user = _guard(request)
    form = await _form(request)
    try:
        port = int(str(form.get("port", "0")))
    except ValueError:
        return _red("/portal/ports", err="端口必须是数字")
    if not (MAPPING_PORT_MIN <= port <= MAPPING_PORT_MAX) or port in RESERVED_PORTS:
        return _red("/portal/ports", err="端口超出允许范围")
    if db.query_one("SELECT 1 FROM ports WHERE port = ?", (port,)):
        return _red("/portal/ports", err="端口已被占用")
    if db.query_one("SELECT 1 FROM port_requests WHERE port = ? AND status='pending'", (port,)):
        return _red("/portal/ports", err="该端口已有待审批申请")
    db.execute(
        "INSERT INTO port_requests(user_id, port, purpose, status, created_at) VALUES (?, ?, ?, 'pending', ?)",
        (user["id"], port, str(form.get("purpose", ""))[:200], db.now_iso()),
    )
    db.audit(user["id"], "port.request", f"port={port}")
    return _red("/portal/ports", ok="申请已提交，等待管理员审批")


@router.get("/mappings/new")
def mapping_new(request: Request):
    user = _guard(request)
    free_ports = db.query(
        """SELECT p.* FROM ports p WHERE p.user_id = ?
             AND p.port NOT IN (SELECT port FROM mappings) ORDER BY p.port""",
        (user["id"],),
    )
    return render(request, "portal/mapping_new.html", user=user, ports=free_ports, modes=sorted(MODES))


@router.post("/mappings")
async def mapping_create(request: Request):
    user = _guard(request)
    form = await _form(request)
    try:
        port = int(str(form.get("port", "0")))
        name = str(form.get("name", "")).strip()[:80]
        mode = str(form.get("mode", ""))
        upstream = nginx.validate_upstream(str(form.get("upstream", "")))
        public_host = nginx.validate_public_host(str(form.get("public_host", "")))
        public_path = nginx.normalize_path(str(form.get("public_path", "/")))
        if mode not in MODES or not name:
            raise ValueError("名称或模式不合法")
        if mode.startswith("https-") and nginx.host_path_conflict(public_host, public_path):
            raise ValueError("该访问域名 + 路径已被其他 HTTPS 映射占用")
        if not db.query_one("SELECT 1 FROM ports WHERE user_id = ? AND port = ?", (user["id"], port)):
            raise ValueError("这个端口没有分配给你")
        if db.query_one("SELECT 1 FROM mappings WHERE port = ?", (port,)):
            raise ValueError("端口已被映射占用")
    except ValueError as exc:
        return _red("/portal/mappings/new", err=str(exc))

    tls = mode.startswith("https-")
    identifiers = []
    if tls:
        try:
            identifiers = certs.identifiers_for_mapping(name, str(form.get("identifiers", "")))
        except certs.CertError as exc:
            return _red("/portal/mappings/new", err=str(exc))
    source = "step" if any(i["type"] == "ip" for i in identifiers) or "." not in name else "acme"

    access_enabled = 1 if form.get("access_enabled") else 0
    token_page_https = 1 if form.get("access_https") else 0
    access_token = str(form.get("access_token") or "").strip()
    access_hash = None
    if access_token:
        try:
            access_token = access.validate_token(access_token)
        except access.AccessError as exc:
            return _red("/portal/mappings/new", err=str(exc))
        access_hash = access.hash_token(access_token)
    if access_enabled and not access_hash:
        return _red("/portal/mappings/new", err="开启访问验证时必须设置访问令牌")

    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_host, public_path, upstream,
               upstream_tls_verify, status, access_enabled, access_token_hash, access_token_ver,
               access_token_updated_at, token_page_https, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            user["id"],
            name,
            port,
            mode,
            public_host,
            public_path,
            upstream,
            1 if form.get("upstream_tls_verify") else 0,
            "pending_approval",
            access_enabled,
            access_hash,
            1,
            db.now_iso() if access_hash else None,
            token_page_https,
            db.now_iso(),
            db.now_iso(),
        ),
    )
    if tls:
        db.execute(
            """INSERT INTO cert_requests(user_id, mapping_id, identifiers, source, status, note, created_at)
               VALUES (?, ?, ?, ?, 'waiting_mapping', '', ?)""",
            (user["id"], mapping_id, json.dumps(identifiers), source, db.now_iso()),
        )
    db.audit(user["id"], "mapping.create", f"id={mapping_id} port={port} pending_approval")
    return _red("/portal", ok="映射已提交，等待管理员审批")


@router.get("/mappings/{mapping_id}/access")
def mapping_access_page(request: Request, mapping_id: int):
    user = _guard(request)
    row = db.query_one(
        "SELECT * FROM mappings WHERE id = ? AND user_id = ?", (mapping_id, user["id"])
    )
    if not row:
        return _red("/portal", err="映射不存在")
    return render(
        request,
        "mapping_access_settings.html",
        mapping=row,
        has_token=bool(row["access_token_hash"]),
        action=f"/portal/mappings/{mapping_id}/access",
        back="/portal",
    )


@router.post("/mappings/{mapping_id}/access")
async def mapping_access_save(request: Request, mapping_id: int):
    user = _guard(request)
    form = await _form(request)
    row = db.query_one(
        "SELECT * FROM mappings WHERE id = ? AND user_id = ?", (mapping_id, user["id"])
    )
    if not row:
        return _red("/portal", err="映射不存在")

    enabled = 1 if form.get("enabled") else 0
    token_text = str(form.get("token") or "").strip()
    token_hash = row["access_token_hash"]
    version = int(row["access_token_ver"] or 1)
    if token_text:
        try:
            token_text = access.validate_token(token_text)
        except access.AccessError as exc:
            return render(
                request,
                "mapping_access_settings.html",
                mapping=row,
                has_token=bool(token_hash),
                action=f"/portal/mappings/{mapping_id}/access",
                back="/portal",
                error=str(exc),
            )
        token_hash = access.hash_token(token_text)
        version += 1
    if enabled and not token_hash:
        return render(
            request,
            "mapping_access_settings.html",
            mapping=row,
            has_token=False,
            action=f"/portal/mappings/{mapping_id}/access",
            back="/portal",
            error="开启访问验证时必须设置访问令牌",
        )

    db.execute(
        """UPDATE mappings SET access_enabled=?, access_token_hash=?, access_token_ver=?,
               access_token_updated_at=?, updated_at=? WHERE id=?""",
        (
            enabled,
            token_hash,
            version,
            db.now_iso() if token_text else row["access_token_updated_at"],
            db.now_iso(),
            mapping_id,
        ),
    )
    try:
        ok, error = nginx.apply_all(reload=True, strict=False)
    except Exception as exc:  # noqa: BLE001
        ok, error = False, str(exc)
    db.audit(user["id"], "mapping.access", f"id={mapping_id} enabled={enabled}")
    if not ok:
        return _red("/portal", err="访问验证已保存但 nginx 未生效，请联系管理员查看日志")
    return _red("/portal", ok="访问验证设置已保存")


def _mapping_cert(mapping):
    if not mapping["cert_id"]:
        return None
    return db.query_one(
        "SELECT * FROM certs WHERE id = ? AND status = 'active'", (mapping["cert_id"],)
    )


def _edit_identifiers(mapping, cert):
    if cert:
        try:
            return ", ".join(json.loads(cert["sans"] or "[]"))
        except (TypeError, ValueError):
            return ""
    request_row = db.query_one(
        "SELECT * FROM cert_requests WHERE mapping_id = ? ORDER BY id DESC LIMIT 1",
        (mapping["id"],),
    )
    if request_row:
        try:
            return ", ".join(i.get("value", "") for i in json.loads(request_row["identifiers"] or "[]"))
        except (TypeError, ValueError):
            return ""
    return ""


@router.get("/mappings/{mapping_id}/edit")
def mapping_edit_page(request: Request, mapping_id: int):
    user = _guard(request)
    row = db.query_one(
        "SELECT * FROM mappings WHERE id = ? AND user_id = ?", (mapping_id, user["id"])
    )
    if not row:
        return _red("/portal", err="映射不存在")
    cert = _mapping_cert(row)
    return render(
        request,
        "portal/mapping_edit.html",
        user=user,
        mapping=row,
        cert=cert,
        identifiers=_edit_identifiers(row, cert),
        modes=sorted(MODES),
        error=None,
    )


@router.post("/mappings/{mapping_id}/edit")
async def mapping_update(request: Request, mapping_id: int):
    user = _guard(request)
    form = await _form(request)
    row = db.query_one(
        "SELECT * FROM mappings WHERE id = ? AND user_id = ?", (mapping_id, user["id"])
    )
    if not row:
        return _red("/portal", err="映射不存在")

    cert = _mapping_cert(row)
    try:
        name = str(form.get("name", "")).strip()[:80]
        mode = str(form.get("mode", ""))
        upstream = nginx.validate_upstream(str(form.get("upstream", "")))
        public_host = nginx.validate_public_host(str(form.get("public_host", "")))
        public_path = nginx.normalize_path(str(form.get("public_path", "/")))
        if mode not in MODES or not name:
            raise ValueError("名称或模式不合法")
    except ValueError as exc:
        return render(
            request,
            "portal/mapping_edit.html",
            user=user,
            mapping=row,
            cert=cert,
            identifiers=_edit_identifiers(row, cert),
            modes=sorted(MODES),
            error=str(exc),
        )

    if mode.startswith("https-") and nginx.host_path_conflict(public_host, public_path, mapping_id):
        return render(
            request,
            "portal/mapping_edit.html",
            user=user,
            mapping=row,
            cert=cert,
            identifiers=_edit_identifiers(row, cert),
            modes=sorted(MODES),
            error="该访问域名 + 路径已被其他 HTTPS 映射占用",
        )
    if cert and name != row["name"]:
        return render(
            request,
            "portal/mapping_edit.html",
            user=user,
            mapping=row,
            cert=cert,
            identifiers=_edit_identifiers(row, cert),
            modes=sorted(MODES),
            error="证书已签发，映射名称作为证书 SAN 不能直接修改；请先申请新证书",
        )

    tls = mode.startswith("https-")
    identifiers_text = str(form.get("identifiers", "")).strip()
    identifiers = []
    source = "acme"
    if tls and not cert:
        try:
            identifiers = certs.identifiers_for_mapping(name, identifiers_text)
        except certs.CertError as exc:
            return render(
                request,
                "portal/mapping_edit.html",
                user=user,
                mapping=row,
                cert=cert,
                identifiers=identifiers_text or _edit_identifiers(row, cert),
                modes=sorted(MODES),
                error=str(exc),
            )
        source = "step" if any(i["type"] == "ip" for i in identifiers) or "." not in name else "acme"

    if row["status"] in {"pending_approval", "rejected"}:
        db.execute(
            """UPDATE mappings SET name=?, mode=?, public_host=?, public_path=?, upstream=?,
                   upstream_tls_verify=?, status='pending_approval', last_error='', updated_at=?
                 WHERE id=?""",
            (
                name,
                mode,
                public_host,
                public_path,
                upstream,
                1 if form.get("upstream_tls_verify") else 0,
                db.now_iso(),
                mapping_id,
            ),
        )
        if tls:
            waiting = db.query_one(
                """SELECT * FROM cert_requests WHERE mapping_id=?
                     AND status IN ('waiting_mapping','rejected') ORDER BY id DESC LIMIT 1""",
                (mapping_id,),
            )
            if waiting:
                db.execute(
                    """UPDATE cert_requests SET identifiers=?, source=?, status='waiting_mapping',
                           note='', decided_at=NULL, decided_by=NULL, cert_id=NULL, last_error=''
                         WHERE id=?""",
                    (json.dumps(identifiers), source, waiting["id"]),
                )
            else:
                db.execute(
                    """INSERT INTO cert_requests(user_id, mapping_id, identifiers, source, status, note, created_at)
                       VALUES (?, ?, ?, ?, 'waiting_mapping', '', ?)""",
                    (user["id"], mapping_id, json.dumps(identifiers), source, db.now_iso()),
                )
        else:
            db.execute("DELETE FROM cert_requests WHERE mapping_id = ?", (mapping_id,))
        db.audit(user["id"], "mapping.update_pending", f"id={mapping_id} mode={mode}")
        return _red("/portal", ok="映射已重新提交，等待管理员审批")

    pending = db.query_one(
        """SELECT * FROM cert_requests WHERE mapping_id = ?
             AND status IN ('pending','approved','issuing') ORDER BY id DESC LIMIT 1""",
        (mapping_id,),
    )

    if tls and not cert:
        if pending:
            db.execute(
                """UPDATE cert_requests SET identifiers=?, source=?, status='pending', note='',
                       decided_at=NULL, decided_by=NULL, last_error='' WHERE id=?""",
                (json.dumps(identifiers), source, pending["id"]),
            )
        else:
            db.execute(
                """INSERT INTO cert_requests(user_id, mapping_id, identifiers, source, status, note, created_at)
                   VALUES (?, ?, ?, ?, 'pending', '', ?)""",
                (user["id"], mapping_id, json.dumps(identifiers), source, db.now_iso()),
            )
        new_status = "disabled" if row["status"] == "disabled" else "pending_cert"
        cert_id = None
    elif tls:
        new_status = "disabled" if row["status"] == "disabled" else "active"
        cert_id = cert["id"]
    else:
        db.execute(
            """UPDATE cert_requests SET status='cancelled', decided_at=?, decided_by=?
                 WHERE mapping_id=? AND status IN ('pending','approved','issuing')""",
            (db.now_iso(), user["id"], mapping_id),
        )
        new_status = "disabled" if row["status"] == "disabled" else "active"
        cert_id = row["cert_id"]

    db.execute(
        """UPDATE mappings SET name=?, mode=?, public_host=?, public_path=?, upstream=?,
               upstream_tls_verify=?, cert_id=?, status=?, token_page_https=?, last_error='', updated_at=? WHERE id=?""",
        (
            name,
            mode,
            public_host,
            public_path,
            upstream,
            1 if form.get("upstream_tls_verify") else 0,
            cert_id,
            new_status,
            1 if form.get("access_https") else 0,
            db.now_iso(),
            mapping_id,
        ),
    )
    try:
        ok, error = nginx.apply_all(reload=True, strict=False)
    except Exception as exc:  # noqa: BLE001
        ok, error = False, str(exc)
    db.audit(user["id"], "mapping.update", f"id={mapping_id} mode={mode} status={new_status}")
    if not ok:
        db.execute(
            "UPDATE mappings SET status='error', last_error=?, updated_at=? WHERE id=?",
            (error[:800], db.now_iso(), mapping_id),
        )
        return _red("/portal", err="映射已保存但 nginx 未生效，请联系管理员查看日志")
    if new_status == "pending_cert":
        return _red("/portal", ok="映射已更新，等待管理员批准证书签发")
    return _red("/portal", ok="映射配置已更新")


@router.post("/mappings/{mapping_id}/renew")
async def mapping_renew(request: Request, mapping_id: int):
    user = _guard(request)
    await _form(request)
    row = db.query_one(
        "SELECT m.*, c.id AS cert_id, c.source FROM mappings m LEFT JOIN certs c ON c.id=m.cert_id WHERE m.id=? AND m.user_id=?",
        (mapping_id, user["id"]),
    )
    if not row or not row["cert_id"]:
        return _red("/portal", err="证书不存在")
    if row["source"] not in {"acme", "step"}:
        return _red("/portal", err="该证书不支持自动续签")
    tasks.start_renew(int(row["cert_id"]))
    db.audit(user["id"], "cert.renew_request", f"mapping={mapping_id}")
    return _red("/portal", ok="续签已提交")


@router.post("/challenges/{challenge_id}/confirm")
async def challenge_confirm(request: Request, challenge_id: int):
    user = _guard(request)
    await _form(request)
    row = db.query_one(
        """SELECT c.* FROM challenges c JOIN cert_requests r ON r.id = c.cert_request_id
            WHERE c.id = ? AND r.user_id = ?""",
        (challenge_id, user["id"]),
    )
    if not row:
        return _red("/portal", err="验证不存在")
    if not tasks.confirm_manual_challenge(challenge_id):
        return _red("/portal", err="该验证已结束")
    db.audit(user["id"], "cert.challenge_confirm", f"challenge={challenge_id}")
    return _red("/portal", ok="已确认，继续验证")


@router.get("/go/{mapping_id}")
def go_to_mapping(request: Request, mapping_id: int):
    user = _guard(request)
    row = db.query_one(
        "SELECT * FROM mappings WHERE id = ? AND user_id = ? AND status = 'active'",
        (mapping_id, user["id"]),
    )
    if not row:
        return _red("/portal", err="映射不存在或未启用")
    scheme = "https" if row["mode"].startswith("https-") else "http"
    host = request.url.hostname or "127.0.0.1"
    path = row["public_path"] or "/"
    return RedirectResponse(f"{scheme}://{host}:{row['port']}{path}", status_code=302)


@router.get("/password")
def password_page(request: Request):
    user = _guard(request)
    if user["role"] == "admin":
        return RedirectResponse("/admin/security", status_code=303)
    return render(request, "portal/password.html", user=user, error=None)


@router.post("/password")
async def password_change(request: Request):
    user = _guard(request)
    if user["role"] == "admin":
        return RedirectResponse("/admin/security", status_code=303)
    form = await _form(request)
    current = str(form.get("current_password", ""))
    new = str(form.get("new_password", ""))
    confirm = str(form.get("confirm", ""))
    if not security.verify_password(current, user["password_hash"]):
        return render(request, "portal/password.html", user=user, error="当前密码不正确")
    if new != confirm:
        return render(request, "portal/password.html", user=user, error="两次密码不一致")
    problem = security.password_problem(new)
    if problem:
        return render(request, "portal/password.html", user=user, error=problem)
    db.execute(
        """UPDATE users SET password_hash=?, must_change_password=0, credential_epoch=credential_epoch+1,
               updated_at=? WHERE id=?""",
        (security.hash_password(new), db.now_iso(), user["id"]),
    )
    session = getattr(request.state, "session", None)
    if session:
        db.execute(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id != ?",
            (user["id"], session["id"]),
        )
    db.audit(user["id"], "user.password_change", "")
    return _red("/portal", ok="密码已更新")
