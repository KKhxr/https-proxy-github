"""Admin console: users, ports, mappings, certificates, logs, settings."""
from __future__ import annotations

import ipaddress
import json
import shutil
import socket
import uuid

import httpx
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import crypto, db, deps, security
from ..config import (
    ADMIN_PORT,
    CERTS_DIR,
    MAX_RENEW_DAYS,
    MAPPING_PORT_MAX,
    MAPPING_PORT_MIN,
    RESERVED_PORTS,
    TMP_DIR,
)
from ..services import access, acme_client, certs, dnsproviders, history, nginx, stepca, tasks
from ..web import render
from ..flash import set_flash

router = APIRouter(prefix="/admin")
MODES = {"http-http", "http-https", "https-http", "https-https"}


def _validate_https_endpoint(value: str, label: str) -> None:
    if not value:
        return
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"{label} 必须是 https:// 地址")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(info[4][0]) for info in infos]
    except (socket.gaierror, ValueError) as exc:
        raise ValueError(f"{label} 主机无法解析：{exc}") from exc
    for address in addresses:
        if address.is_link_local or address.is_unspecified or address.is_multicast:
            raise ValueError(f"{label} 不能指向链路本地/未指定/组播地址")


def _guard(request: Request):
    deps.require_surface(request, {"admin", "admin-http", "direct"})
    user = deps.require_admin(request)
    if user["must_change_password"] and request.url.path not in {
        "/admin/security",
        "/admin/security/password",
        "/admin/security/username",
    }:
        raise deps.AuthRedirect("/admin/security")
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


def _port_available(port: int) -> bool:
    if not (MAPPING_PORT_MIN <= port <= MAPPING_PORT_MAX) or port in RESERVED_PORTS:
        return False
    if db.query_one("SELECT 1 FROM ports WHERE port = ?", (port,)):
        return False
    if db.query_one("SELECT 1 FROM mappings WHERE port = ?", (port,)):
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _upsert_kind_cert(kind: str, source: str, info: dict, path_info: dict | None = None) -> None:
    row = db.query_one("SELECT id FROM certs WHERE kind = ?", (kind,))
    values = (
        source,
        info.get("common_name", ""),
        json.dumps(info.get("sans", []), ensure_ascii=False),
        info.get("serial", ""),
        info.get("fingerprint", ""),
        info.get("not_before", ""),
        info.get("not_after", ""),
        (path_info or {}).get("fullchain", ""),
        (path_info or {}).get("privkey", ""),
        (path_info or {}).get("chain", ""),
    )
    if row:
        db.execute(
            """UPDATE certs SET source=?, common_name=?, sans=?, serial=?, fingerprint=?,
                   not_before=?, not_after=?, cert_path=?, key_path=?, chain_path=?,
                   status='active', last_error='', renewed_at=? WHERE id=?""",
            values + (db.now_iso(), row["id"]),
        )
    else:
        db.execute(
            """INSERT INTO certs(kind, source, common_name, sans, serial, fingerprint,
                   not_before, not_after, cert_path, key_path, chain_path, status, created_at, renewed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
            (kind,) + values + (db.now_iso(), db.now_iso()),
        )


# --------------------------------------------------------------------------- #
# dashboard
# --------------------------------------------------------------------------- #
@router.get("")
@router.get("/")
def dashboard(request: Request):
    user = _guard(request)
    counts = {
        "users": db.query_one("SELECT COUNT(*) AS n FROM users")["n"],
        "mappings": db.query_one("SELECT COUNT(*) AS n FROM mappings")["n"],
        "certs": db.query_one("SELECT COUNT(*) AS n FROM certs WHERE kind='mapping'")["n"],
        "port_requests": db.query_one("SELECT COUNT(*) AS n FROM port_requests WHERE status='pending'")["n"],
        "cert_requests": db.query_one("SELECT COUNT(*) AS n FROM cert_requests WHERE status='pending'")["n"],
        "challenges": db.query_one("SELECT COUNT(*) AS n FROM challenges WHERE status='pending'")["n"],
    }
    expiring = db.query(
        "SELECT * FROM certs WHERE status='active' ORDER BY not_after ASC LIMIT 8"
    )
    recent = db.query("SELECT * FROM audit ORDER BY id DESC LIMIT 12")
    return render(
        request,
        "admin/dashboard.html",
        counts=counts,
        expiring=expiring,
        recent=recent,
        user=user,
    )


# --------------------------------------------------------------------------- #
# users
# --------------------------------------------------------------------------- #
@router.get("/users")
def users_page(request: Request):
    _guard(request)
    users = db.query(
        """SELECT u.*, (SELECT COUNT(*) FROM mappings m WHERE m.user_id = u.id) AS mapping_count,
                          (SELECT COUNT(*) FROM ports p WHERE p.user_id = u.id) AS port_count
             FROM users u ORDER BY u.id"""
    )
    return render(request, "admin/users.html", users=users)


@router.post("/users")
async def users_create(request: Request):
    admin = _guard(request)
    form = await _form(request)
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    role = "user"
    if not username or len(username) > 32 or not username.replace("_", "").replace("-", "").replace(".", "").isalnum():
        return _red("/admin/users", err="用户名不合法")
    if db.query_one("SELECT 1 FROM users WHERE username = ?", (username,)):
        return _red("/admin/users", err="用户名已存在")
    problem = security.password_problem(password)
    if problem:
        return _red("/admin/users", err=problem)
    user_id = db.execute(
        """INSERT INTO users(username, password_hash, role, active, must_change_password,
                             credential_epoch, created_at, updated_at)
           VALUES (?, ?, ?, 1, 1, 1, ?, ?)""",
        (username, security.hash_password(password), role, db.now_iso(), db.now_iso()),
    )
    db.audit(admin["id"], "user.create", f"{username} id={user_id}", request.client.host if request.client else None)
    return _red("/admin/users", ok="用户已创建")


@router.post("/users/{user_id}/reset")
async def users_reset(request: Request, user_id: int):
    admin = _guard(request)
    form = await _form(request)
    password = str(form.get("password", ""))
    problem = security.password_problem(password)
    if problem:
        return _red("/admin/users", err=problem)
    target = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not target:
        return _red("/admin/users", err="用户不存在")
    db.execute(
        """UPDATE users SET password_hash=?, must_change_password=1, credential_epoch=credential_epoch+1,
               key_public_pem=NULL, force_key_reenroll=CASE WHEN role='admin' THEN 1 ELSE 0 END,
               updated_at=? WHERE id=?""",
        (security.hash_password(password), db.now_iso(), user_id),
    )
    security.revoke_user_sessions(user_id)
    db.audit(admin["id"], "user.reset", f"{target['username']}", request.client.host if request.client else None)
    return _red("/admin/users", ok="密码已重置，用户下次登录需修改")


@router.post("/users/{user_id}/toggle")
async def users_toggle(request: Request, user_id: int):
    admin = _guard(request)
    await _form(request)
    if user_id == admin["id"]:
        return _red("/admin/users", err="不能停用自己")
    target = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not target:
        return _red("/admin/users", err="用户不存在")
    active = 0 if target["active"] else 1
    if not active and target["role"] == "admin":
        remaining = db.query_one(
            "SELECT COUNT(*) AS n FROM users WHERE role='admin' AND active=1 AND id != ?",
            (user_id,),
        )["n"]
        if not remaining:
            return _red("/admin/users", err="不能停用最后一名启用的管理员")
    db.execute("UPDATE users SET active=?, updated_at=? WHERE id=?", (active, db.now_iso(), user_id))
    if not active:
        security.revoke_user_sessions(user_id)
    db.audit(admin["id"], "user.toggle", f"{target['username']} active={active}")
    return _red("/admin/users", ok="状态已更新")


# --------------------------------------------------------------------------- #
# ports
# --------------------------------------------------------------------------- #
@router.get("/ports")
def ports_page(request: Request):
    _guard(request)
    requests_rows = db.query(
        """SELECT r.*, u.username FROM port_requests r JOIN users u ON u.id = r.user_id
           ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END, r.id DESC"""
    )
    allocated = db.query(
        """SELECT p.*, u.username,
                  (SELECT COUNT(*) FROM mappings m WHERE m.port = p.port) AS mapping_count
             FROM ports p JOIN users u ON u.id = p.user_id ORDER BY p.port"""
    )
    return render(request, "admin/ports.html", requests=requests_rows, ports=allocated)


@router.post("/ports/requests/{request_id}/approve")
async def ports_approve(request: Request, request_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM port_requests WHERE id = ?", (request_id,))
    if not row or row["status"] != "pending":
        return _red("/admin/ports", err="申请不存在或已处理")
    if not _port_available(int(row["port"])):
        return _red("/admin/ports", err=f"端口 {row['port']} 不可用")
    db.execute(
        "INSERT INTO ports(user_id, port, status, note, created_at) VALUES (?, ?, 'assigned', ?, ?)",
        (row["user_id"], row["port"], row["purpose"], db.now_iso()),
    )
    db.execute(
        "UPDATE port_requests SET status='approved', decided_at=?, decided_by=? WHERE id=?",
        (db.now_iso(), admin["id"], request_id),
    )
    db.audit(admin["id"], "port.approve", f"port={row['port']} user={row['user_id']}")
    return _red("/admin/ports", ok=f"端口 {row['port']} 已分配给用户")


@router.post("/ports/requests/{request_id}/reject")
async def ports_reject(request: Request, request_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM port_requests WHERE id = ?", (request_id,))
    if not row or row["status"] != "pending":
        return _red("/admin/ports", err="申请不存在或已处理")
    db.execute(
        "UPDATE port_requests SET status='rejected', decided_at=?, decided_by=? WHERE id=?",
        (db.now_iso(), admin["id"], request_id),
    )
    db.audit(admin["id"], "port.reject", f"port={row['port']}")
    return _red("/admin/ports", ok="已拒绝")


@router.post("/ports/{port_id}/revoke")
async def ports_revoke(request: Request, port_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM ports WHERE id = ?", (port_id,))
    if not row:
        return _red("/admin/ports", err="端口不存在")
    if db.query_one("SELECT 1 FROM mappings WHERE port = ?", (row["port"],)):
        return _red("/admin/ports", err="该端口仍有映射，先删除映射")
    db.execute("DELETE FROM ports WHERE id = ?", (port_id,))
    db.audit(admin["id"], "port.revoke", f"port={row['port']}")
    return _red("/admin/ports", ok="端口已回收")


# --------------------------------------------------------------------------- #
# mappings
# --------------------------------------------------------------------------- #
@router.get("/mappings")
def mappings_page(request: Request):
    _guard(request)
    rows = db.query(
        """SELECT m.*, u.username, c.not_after AS cert_not_after, c.status AS cert_status,
                  (SELECT r.id FROM cert_requests r
                    WHERE r.mapping_id = m.id AND r.status = 'pending'
                    ORDER BY r.id DESC LIMIT 1) AS pending_request_id,
                  (SELECT r.identifiers FROM cert_requests r
                    WHERE r.mapping_id = m.id AND r.status = 'pending'
                    ORDER BY r.id DESC LIMIT 1) AS pending_identifiers
             FROM mappings m JOIN users u ON u.id = m.user_id
             LEFT JOIN certs c ON c.id = m.cert_id ORDER BY m.port"""
    )
    users = db.query("SELECT id, username FROM users WHERE active=1 ORDER BY username")
    ports = db.query(
        """SELECT p.*, u.username FROM ports p JOIN users u ON u.id = p.user_id
           WHERE p.port NOT IN (SELECT port FROM mappings) ORDER BY p.port"""
    )
    pending = db.query_one("SELECT COUNT(*) AS n FROM cert_requests WHERE status='pending'")["n"]
    pending_mappings = db.query_one(
        "SELECT COUNT(*) AS n FROM mappings WHERE status='pending_approval'"
    )["n"]
    return render(
        request,
        "admin/mappings.html",
        mappings=rows,
        users=users,
        ports=ports,
        modes=sorted(MODES),
        pending_cert_count=pending,
        pending_mapping_count=pending_mappings,
    )


@router.post("/mappings")
async def mappings_create(request: Request):
    admin = _guard(request)
    form = await _form(request)
    try:
        user_id = int(str(form.get("user_id", "0")))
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
        owner = db.query_one("SELECT * FROM users WHERE id = ? AND active=1", (user_id,))
        if not owner:
            raise ValueError("用户不存在")
        allocated = db.query_one("SELECT 1 FROM ports WHERE user_id = ? AND port = ?", (user_id, port))
        if not allocated:
            raise ValueError("该端口未分配给此用户")
        if db.query_one("SELECT 1 FROM mappings WHERE port = ?", (port,)):
            raise ValueError("端口已被映射占用")
    except ValueError as exc:
        return _red("/admin/mappings", err=str(exc))

    tls = mode.startswith("https-")
    identifiers = []
    if tls:
        try:
            identifiers = certs.identifiers_for_mapping(name, str(form.get("identifiers", "")))
        except certs.CertError as exc:
            return _red("/admin/mappings", err=str(exc))
    source = "step" if any(i["type"] == "ip" for i in identifiers) or "." not in name else "acme"

    access_enabled = 1 if form.get("access_enabled") else 0
    token_page_https = 1 if form.get("access_https") else 0
    access_token = str(form.get("access_token") or "").strip()
    access_hash = None
    if access_token:
        try:
            access_token = access.validate_token(access_token)
        except access.AccessError as exc:
            return _red("/admin/mappings", err=str(exc))
        access_hash = access.hash_token(access_token)
    if access_enabled and not access_hash:
        return _red("/admin/mappings", err="开启访问验证时必须设置访问令牌")

    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_host, public_path, upstream,
               upstream_tls_verify, status, access_enabled, access_token_hash, access_token_ver,
               access_token_updated_at, token_page_https, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            user_id,
            name,
            port,
            mode,
            public_host,
            public_path,
            upstream,
            1 if form.get("upstream_tls_verify") else 0,
            "pending_cert" if tls else "active",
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
        request_id = db.execute(
            """INSERT INTO cert_requests(user_id, mapping_id, identifiers, source, status, note, created_at, decided_at, decided_by)
               VALUES (?, ?, ?, ?, 'approved', '', ?, ?, ?)""",
            (user_id, mapping_id, json.dumps(identifiers), source, db.now_iso(), db.now_iso(), admin["id"]),
        )
        tasks.start_issue(request_id)
    else:
        try:
            ok, error = nginx.apply_all(reload=True, strict=False)
        except Exception as exc:  # noqa: BLE001
            ok, error = False, str(exc)
        if not ok:
            db.execute(
                "UPDATE mappings SET status='error', last_error=?, updated_at=? WHERE id=?",
                (error[:800], db.now_iso(), mapping_id),
            )
            return _red("/admin/mappings", err=f"映射已保存但 nginx 未生效：{error}")
    db.audit(admin["id"], "mapping.create", f"id={mapping_id} port={port} mode={mode}")
    return _red("/admin/mappings", ok="映射已创建" + ("，证书签发中" if tls else ""))


@router.post("/mappings/{mapping_id}/toggle")
async def mappings_toggle(request: Request, mapping_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM mappings WHERE id = ?", (mapping_id,))
    if not row:
        return _red("/admin/mappings", err="映射不存在")
    new_status = "disabled" if row["status"] == "active" else "active"
    if new_status == "active" and row["mode"].startswith("https-"):
        cert = db.query_one("SELECT * FROM certs WHERE id = ? AND status='active'", (row["cert_id"],))
        if not cert:
            return _red("/admin/mappings", err="证书未就绪，不能启用")
    db.execute("UPDATE mappings SET status=?, updated_at=? WHERE id=?", (new_status, db.now_iso(), mapping_id))
    try:
        ok, error = nginx.apply_all(reload=True, strict=False)
    except Exception as exc:  # noqa: BLE001
        ok, error = False, str(exc)
    if not ok:
        db.execute(
            "UPDATE mappings SET status='error', last_error=?, updated_at=? WHERE id=?",
            (error[:800], db.now_iso(), mapping_id),
        )
        return _red("/admin/mappings", err=f"状态已修改但 nginx 未生效：{error}")
    db.audit(admin["id"], "mapping.toggle", f"id={mapping_id} status={new_status}")
    return _red("/admin/mappings", ok="状态已更新")


@router.post("/mappings/{mapping_id}/revoke")
async def mappings_revoke(request: Request, mapping_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM mappings WHERE id = ?", (mapping_id,))
    if not row:
        return _red("/admin/mappings", err="映射不存在")

    cert_rows = db.query("SELECT * FROM certs WHERE mapping_id = ?", (mapping_id,))
    if row["cert_id"] and not any(c["id"] == row["cert_id"] for c in cert_rows):
        extra = db.query_one("SELECT * FROM certs WHERE id = ?", (row["cert_id"],))
        if extra:
            cert_rows.append(extra)

    warnings: list[str] = []
    for cert in cert_rows:
        try:
            if cert["source"] == "step" and cert["serial"]:
                serial = str(int(str(cert["serial"]), 16))
                ok, detail = stepca.revoke(serial)
                if not ok:
                    warnings.append(detail)
                    db.audit(admin["id"], "cert.revoke_failed", f"cert={cert['id']}: {detail}")
            elif cert["source"] == "acme" and cert["cert_path"]:
                path = Path(cert["cert_path"])
                if path.exists():
                    ok, detail = acme_client.revoke_cert(path.read_text(encoding="utf-8"))
                    if not ok:
                        warnings.append(detail)
                        db.audit(admin["id"], "cert.revoke_failed", f"cert={cert['id']}: {detail}")
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"证书 {cert['id']} 吊销失败：{exc}")
            db.audit(admin["id"], "cert.revoke_failed", f"cert={cert['id']}: {exc}")

    db.execute("DELETE FROM cert_requests WHERE mapping_id = ?", (mapping_id,))
    for cert in cert_rows:
        db.execute("DELETE FROM cert_history WHERE cert_id = ?", (cert["id"],))
        db.execute("DELETE FROM certs WHERE id = ?", (cert["id"],))
        shutil.rmtree(CERTS_DIR / "history" / str(cert["id"]), ignore_errors=True)
    db.execute("DELETE FROM certs WHERE mapping_id = ?", (mapping_id,))
    db.execute("DELETE FROM mappings WHERE id = ?", (mapping_id,))
    shutil.rmtree(CERTS_DIR / "mappings" / str(mapping_id), ignore_errors=True)
    try:
        nginx.apply_all(reload=True, strict=False)
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"nginx 未热加载：{exc}")
    db.audit(admin["id"], "mapping.revoke", f"id={mapping_id} port={row['port']}")
    if warnings:
        return _red("/admin/mappings", err="映射已删除，但：" + "；".join(warnings)[:300])
    return _red("/admin/mappings", ok="映射和证书已吊销并删除")


@router.post("/mappings/{mapping_id}/approve")
async def mappings_approve(request: Request, mapping_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM mappings WHERE id = ?", (mapping_id,))
    if not row or row["status"] != "pending_approval":
        return _red("/admin/mappings", err="映射不存在或不在待审批状态")

    tls = str(row["mode"]).startswith("https-")
    if nginx.host_path_conflict(nginx.validate_public_host(row["public_host"]), nginx.normalize_path(row["public_path"]), mapping_id):
        return _red("/admin/mappings", err="该访问域名 + 路径已被其他 HTTPS 映射占用")
    if tls:
        waiting = db.query_one(
            """SELECT * FROM cert_requests WHERE mapping_id=? AND status='waiting_mapping'
               ORDER BY id DESC LIMIT 1""",
            (mapping_id,),
        )
        if not waiting:
            return _red("/admin/mappings", err="证书申请信息缺失，请让用户重新提交映射")
        db.execute(
            "UPDATE cert_requests SET status='pending', note='' WHERE id=?",
            (waiting["id"],),
        )
        db.execute(
            "UPDATE mappings SET status='pending_cert', last_error='', updated_at=? WHERE id=?",
            (db.now_iso(), mapping_id),
        )
        message = "映射已批准，等待证书审批"
    else:
        db.execute(
            "UPDATE mappings SET status='active', last_error='', updated_at=? WHERE id=?",
            (db.now_iso(), mapping_id),
        )
        try:
            ok, error = nginx.apply_all(reload=True, strict=False)
        except Exception as exc:  # noqa: BLE001
            ok, error = False, str(exc)
        if not ok:
            db.execute(
                "UPDATE mappings SET status='error', last_error=?, updated_at=? WHERE id=?",
                (error[:800], db.now_iso(), mapping_id),
            )
            return _red("/admin/mappings", err=f"映射已批准但 nginx 未生效：{error}")
        message = "映射已批准并生效"
    db.audit(admin["id"], "mapping.approve", f"id={mapping_id} port={row['port']}")
    return _red("/admin/mappings", ok=message)


@router.post("/mappings/{mapping_id}/reject")
async def mappings_reject(request: Request, mapping_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM mappings WHERE id = ?", (mapping_id,))
    if not row or row["status"] != "pending_approval":
        return _red("/admin/mappings", err="映射不存在或不在待审批状态")
    db.execute(
        "UPDATE mappings SET status='rejected', last_error='管理员拒绝', updated_at=? WHERE id=?",
        (db.now_iso(), mapping_id),
    )
    db.execute(
        """UPDATE cert_requests SET status='rejected', note='映射审批未通过'
             WHERE mapping_id=? AND status='waiting_mapping'""",
        (mapping_id,),
    )
    try:
        ok, error = nginx.apply_all(reload=True, strict=False)
    except Exception as exc:  # noqa: BLE001
        ok, error = False, str(exc)
    db.audit(admin["id"], "mapping.reject", f"id={mapping_id} port={row['port']}")
    if not ok:
        return _red("/admin/mappings", err=f"映射已拒绝，但 nginx 热加载失败：{error}")
    return _red("/admin/mappings", ok="映射已拒绝")


@router.post("/mappings/{mapping_id}/delete")
async def mappings_delete(request: Request, mapping_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM mappings WHERE id = ?", (mapping_id,))
    if not row:
        return _red("/admin/mappings", err="映射不存在")
    db.execute("DELETE FROM cert_requests WHERE mapping_id = ?", (mapping_id,))
    db.execute("DELETE FROM mappings WHERE id = ?", (mapping_id,))
    db.execute("UPDATE certs SET status='revoked' WHERE mapping_id = ?", (mapping_id,))
    try:
        import shutil

        shutil.rmtree(CERTS_DIR / "mappings" / str(mapping_id), ignore_errors=True)
        nginx.apply_all(reload=True, strict=False)
    except Exception:  # noqa: BLE001
        pass
    db.audit(admin["id"], "mapping.delete", f"id={mapping_id} port={row['port']}")
    return _red("/admin/mappings", ok="映射已删除")


@router.get("/mappings/{mapping_id}/access")
def mapping_access_page(request: Request, mapping_id: int):
    _guard(request)
    row = db.query_one("SELECT * FROM mappings WHERE id = ?", (mapping_id,))
    if not row:
        return _red("/admin/mappings", err="映射不存在")
    return render(
        request,
        "mapping_access_settings.html",
        mapping=row,
        has_token=bool(row["access_token_hash"]),
        action=f"/admin/mappings/{mapping_id}/access",
        back="/admin/mappings",
    )


@router.post("/mappings/{mapping_id}/access")
async def mapping_access_save(request: Request, mapping_id: int):
    admin = _guard(request)
    form = await _form(request)
    row = db.query_one("SELECT * FROM mappings WHERE id = ?", (mapping_id,))
    if not row:
        return _red("/admin/mappings", err="映射不存在")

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
                action=f"/admin/mappings/{mapping_id}/access",
                back="/admin/mappings",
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
            action=f"/admin/mappings/{mapping_id}/access",
            back="/admin/mappings",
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
    db.audit(admin["id"], "mapping.access", f"id={mapping_id} enabled={enabled}")
    if not ok:
        return _red("/admin/mappings", err=f"访问验证已保存但 nginx 未热加载：{error}")
    return _red("/admin/mappings", ok="访问验证设置已保存")


def _ring_for_kind(kind: str):
    row = db.query_one(
        "SELECT * FROM certs WHERE kind = ? ORDER BY id DESC LIMIT 1", (kind,)
    )
    if row:
        ring = certs.remaining_ring(row, key=kind)
        if ring:
            return ring
    for candidate in (
        CERTS_DIR / kind / "fullchain.pem",
        CERTS_DIR / "bootstrap" / "fullchain.pem",
    ):
        if not candidate.exists():
            continue
        try:
            info = certs.cert_info(certs.load_certificates(candidate.read_text())[0])
        except Exception:  # noqa: BLE001
            continue
        ring = certs.remaining_ring(info, key=kind)
        if ring:
            ring["is_bootstrap"] = "bootstrap" in str(candidate)
            ring["source"] = "bootstrap" if ring["is_bootstrap"] else kind
            return ring
    return None


# --------------------------------------------------------------------------- #
# certificates
# --------------------------------------------------------------------------- #
def _save_cert_identity(form, prefix: str) -> None:
    common = str(form.get(f"{prefix}_common_name") or "").strip()
    sans = str(form.get(f"{prefix}_sans") or "").strip()
    try:
        identifiers = certs.identifiers_for_mapping(common, sans)
    except certs.CertError as exc:
        raise ValueError(str(exc).replace("映射名称", "证书名称")) from exc
    db.set_setting(f"{prefix}_common_name", identifiers[0]["value"])
    db.set_setting(f"{prefix}_sans", ",".join(i["value"] for i in identifiers[1:]))


@router.get("/certs")
def certs_page(request: Request):
    _guard(request)
    rows = db.query(
        """SELECT c.*, u.username, m.port, m.name AS mapping_name,
                  (SELECT COUNT(*) FROM cert_history h WHERE h.cert_id = c.id) AS history_count
             FROM certs c LEFT JOIN users u ON u.id = c.owner_user_id
             LEFT JOIN mappings m ON m.id = c.mapping_id
            ORDER BY CASE c.status WHEN 'active' THEN 0 ELSE 1 END, c.not_after"""
    )
    requests_rows = db.query(
        """SELECT r.*, u.username, m.port FROM cert_requests r
             JOIN users u ON u.id = r.user_id LEFT JOIN mappings m ON m.id = r.mapping_id
            WHERE r.status != 'waiting_mapping'
            ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END, r.id DESC LIMIT 100"""
    )
    challenges = tasks.pending_challenges()
    portal_cert = db.query_one("SELECT * FROM certs WHERE kind='portal' ORDER BY id DESC LIMIT 1")
    admin_cert = db.query_one("SELECT * FROM certs WHERE kind='admin' ORDER BY id DESC LIMIT 1")
    return render(
        request,
        "admin/certs.html",
        certs=rows,
        requests=requests_rows,
        challenges=challenges,
        portal_cert=portal_cert,
        admin_cert=admin_cert,
        portal_ring=_ring_for_kind("portal"),
        admin_ring=_ring_for_kind("admin"),
        step_ready=stepca.configured(),
        portal_common=db.get_setting("portal_common_name", "https-proxy"),
        portal_sans=db.get_setting("portal_sans", ""),
        admin_common=db.get_setting("admin_common_name", "https-proxy"),
        admin_sans=db.get_setting("admin_sans", ""),
    )


@router.post("/certs/requests/{request_id}/approve")
async def cert_approve(request: Request, request_id: int):
    admin = _guard(request)
    form = await _form(request)
    row = db.query_one("SELECT * FROM cert_requests WHERE id = ?", (request_id,))
    if not row or row["status"] not in {"pending", "failed"}:
        return _red("/admin/certs", err="申请不存在或已处理")
    try:
        days = int(str(form.get("days") or "7"))
    except ValueError:
        return _red("/admin/certs", err="签发天数必须是 1–356 的整数")
    if not 1 <= days <= 356:
        return _red("/admin/certs", err="签发天数必须是 1–356 天")
    auto_renew = 1 if form.get("auto_renew") else 0
    try:
        identifiers = json.loads(row["identifiers"] or "[]")
    except (TypeError, ValueError):
        identifiers = []
    wildcard = any(str(item.get("value", "")).startswith("*.") for item in identifiers if isinstance(item, dict))
    if wildcard and not form.get("allow_wildcard"):
        return _red("/admin/certs", err="通配符证书需要额外勾选“允许通配符”后才能批准")
    db.execute(
        """UPDATE cert_requests SET status='approved', days=?, auto_renew=?,
               decided_at=?, decided_by=? WHERE id=?""",
        (days, auto_renew, db.now_iso(), admin["id"], request_id),
    )
    tasks.start_issue(request_id)
    db.audit(
        admin["id"],
        "cert.approve",
        f"request={request_id} days={days} auto_renew={auto_renew}",
    )
    return _red("/admin/certs", ok=f"已批准，有效期 {days} 天，正在签发")


@router.post("/certs/requests/{request_id}/reject")
async def cert_reject(request: Request, request_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM cert_requests WHERE id = ?", (request_id,))
    if not row or row["status"] not in {"pending", "failed"}:
        return _red("/admin/certs", err="申请不存在或已处理")
    db.execute(
        "UPDATE cert_requests SET status='rejected', decided_at=?, decided_by=? WHERE id=?",
        (db.now_iso(), admin["id"], request_id),
    )
    if row["mapping_id"]:
        db.execute("UPDATE mappings SET status='error', last_error='证书申请被拒绝' WHERE id=?", (row["mapping_id"],))
    db.audit(admin["id"], "cert.reject", f"request={request_id}")
    return _red("/admin/certs", ok="已拒绝")


@router.post("/certs/{cert_id}/renew")
async def cert_renew(request: Request, cert_id: int):
    admin = _guard(request)
    await _form(request)
    row = db.query_one("SELECT * FROM certs WHERE id = ?", (cert_id,))
    if not row:
        return _red("/admin/certs", err="证书不存在")
    if row["source"] not in {"acme", "step"}:
        return _red("/admin/certs", err="手动上传的证书不能自动续签")
    tasks.start_renew(cert_id)
    db.audit(admin["id"], "cert.renew_request", f"cert={cert_id}")
    return _red("/admin/certs", ok="已提交续签")


@router.post("/certs/upload")
async def cert_upload(request: Request):
    admin = _guard(request)
    form = await _form(request)
    kind = str(form.get("kind", "admin"))
    if kind not in {"admin", "portal"}:
        return _red("/admin/certs", err="未知证书用途")

    async def _read(name: str) -> bytes:
        item = form.get(name)
        if item is None or not hasattr(item, "read"):
            return b""
        return await item.read()

    try:
        cert_pem, key_pem, chain_pem, info = certs.build_from_upload(
            cert_text=(await _read("cert_file")).decode("utf-8", "ignore"),
            key_text=(await _read("key_file")).decode("utf-8", "ignore"),
            bundle_text=(await _read("bundle_file")).decode("utf-8", "ignore"),
            pfx_bytes=(await _read("pfx_file")) or None,
            pfx_password=str(form.get("pfx_password", "")),
        )
    except Exception as exc:  # noqa: BLE001
        return _red("/admin/certs", err=f"证书无效：{exc}")

    current = db.query_one("SELECT * FROM certs WHERE kind = ?", (kind,))
    history.snapshot(current, "before upload")
    if kind == "admin":
        nginx.install_admin_cert(cert_pem, key_pem, chain_pem)
    else:
        nginx.install_portal_cert(cert_pem, key_pem, chain_pem)
    path_info = {
        "fullchain": str(CERTS_DIR / kind / "fullchain.pem"),
        "privkey": str(CERTS_DIR / kind / "privkey.pem"),
        "chain": str(CERTS_DIR / kind / "chain.pem"),
    }
    _upsert_kind_cert(kind, "upload", info, path_info)
    ok, error = nginx.apply_all(reload=True, strict=False)
    db.audit(admin["id"], "cert.upload", f"kind={kind}")
    if not ok:
        return _red("/admin/certs", err=f"证书已保存但 nginx 未热加载：{error}")
    return _red("/admin/certs", ok="证书已安装")


@router.get("/certs/{cert_id}/history")
def cert_history_page(request: Request, cert_id: int):
    _guard(request)
    cert = db.query_one("SELECT * FROM certs WHERE id = ?", (cert_id,))
    if not cert:
        return _red("/admin/certs", err="证书不存在")
    rows = history.history_for(cert_id)
    return render(request, "admin/cert_history.html", cert=cert, rows=rows)


@router.post("/certs/history/{history_id}/restore")
async def cert_history_restore(request: Request, history_id: int):
    admin = _guard(request)
    await _form(request)
    ok, error = history.restore(history_id)
    db.audit(admin["id"], "cert.rollback", f"history={history_id}")
    if not ok:
        return _red(f"/admin/certs", err=error)
    return _red("/admin/certs", ok="已回滚到所选证书")


@router.post("/certs/admin-issue")
async def cert_admin_issue(request: Request):
    admin = _guard(request)
    form = await _form(request)
    if "admin_common_name" in form or "admin_sans" in form:
        try:
            _save_cert_identity(form, "admin")
        except ValueError as exc:
            return _red("/admin/certs", err=str(exc))
    if not stepca.configured():
        return _red(
            "/admin/certs",
            err="step-ca 尚未配置完整：请先在“设置 → step-ca”填写 provisioner 密码并获取根证书",
        )
    ok, detail = stepca.test_connection()
    if not ok:
        return _red("/admin/certs", err=f"step-ca 测试失败：{detail}")
    tasks.start_admin_cert()
    db.audit(admin["id"], "cert.admin_request", "")
    return _red("/admin/certs", ok="已提交管理口证书签发，完成后刷新页面查看新环")


@router.post("/certs/portal-issue")
async def cert_portal_issue(request: Request):
    admin = _guard(request)
    await _form(request)
    mode = db.get_setting("portal_cert_mode", "step") or "step"
    if mode == "upload":
        return _red("/admin/certs", err="门户证书当前设置为手动上传，请使用下方上传区续签")
    if mode == "step" and not stepca.configured():
        return _red(
            "/admin/certs",
            err="step-ca 尚未配置完整：请先在“设置 → step-ca”填写 provisioner 密码并获取根证书",
        )
    tasks.start_portal_cert()
    db.audit(admin["id"], "cert.portal_request", "")
    return _red("/admin/certs", ok="已提交门户证书签发，完成后刷新页面查看新环")


@router.post("/certs/portal-replace")
async def cert_portal_replace(request: Request):
    admin = _guard(request)
    form = await _form(request)
    try:
        _save_cert_identity(form, "portal")
    except ValueError as exc:
        return _red("/admin/certs", err=str(exc))
    mode = db.get_setting("portal_cert_mode", "step") or "step"
    if mode == "upload":
        return _red("/admin/certs", err="门户证书当前设置为手动上传，不能自动更换重签")
    if mode == "step" and not stepca.configured():
        return _red(
            "/admin/certs",
            err="step-ca 尚未配置完整：请先在“设置 → step-ca”填写 provisioner 密码并获取根证书",
        )
    if not tasks.start_portal_cert(replace_old=True):
        return _red("/admin/certs", err="门户证书任务正在运行，请稍后再试")
    db.audit(admin["id"], "cert.portal_replace", "吊销旧证书并重签")
    return _red("/admin/certs", ok="已提交吊销旧门户证书并重签，完成后刷新页面查看新环")


@router.post("/challenges/{challenge_id}/confirm")
async def challenge_confirm(request: Request, challenge_id: int):
    admin = _guard(request)
    await _form(request)
    ok = tasks.confirm_manual_challenge(challenge_id)
    if not ok:
        return _red("/admin/certs", err="该验证已结束或不存在")
    db.audit(admin["id"], "cert.challenge_confirm", f"challenge={challenge_id}")
    return _red("/admin/certs", ok="已确认，继续验证")


# --------------------------------------------------------------------------- #
# logs / audit
# --------------------------------------------------------------------------- #
@router.get("/logs")
def logs_page(request: Request, hours: int = 24):
    _guard(request)
    from ..services import accesslog

    data = accesslog.summary(max(1, min(24 * 30, hours)))
    return render(request, "admin/logs.html", data=data, hours=hours)


@router.post("/logs/clear")
async def logs_clear(request: Request):
    admin = _guard(request)
    await _form(request)
    from ..services import accesslog

    try:
        result = accesslog.clear_with_backup()
    except Exception as exc:  # noqa: BLE001
        return _red("/admin/logs", err=f"清除日志失败：{exc}")
    db.audit(admin["id"], "logs.clear", f"rows={result['rows']}")
    return _red(
        "/admin/logs",
        ok=f"已清空 {result['rows']} 条明细，累计统计保留；完整备份保存在 data/logs/backup/",
    )


@router.get("/audit")
def audit_page(request: Request):
    _guard(request)
    rows = db.query(
        """SELECT a.*, u.username FROM audit a LEFT JOIN users u ON u.id = a.user_id
           ORDER BY a.id DESC LIMIT 300"""
    )
    return render(request, "admin/audit.html", rows=rows)


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #
SIMPLE_SETTINGS = [
    "acme_directory",
    "acme_email",
    "acme_eab_kid",
    "acme_challenge",
    "acme_root_pem",
    "dns_resolvers",
    "step_ca_url",
    "step_root_pem",
    "step_provisioner",
    "portal_cert_mode",
    "portal_common_name",
    "portal_sans",
    "admin_common_name",
    "admin_sans",
    "remote_admin_ip",
    "admin_allowed_cidrs",
]


@router.get("/settings")
def settings_page(request: Request):
    _guard(request)
    settings = db.settings_dict()
    providers = db.query("SELECT id, name, type, active FROM dns_providers ORDER BY id")
    acme_error = None
    return render(
        request,
        "admin/settings.html",
        s=settings,
        providers=providers,
        acme_error=acme_error,
    )


@router.post("/settings")
async def settings_save(request: Request):
    admin = _guard(request)
    form = await _form(request)
    cidr_raw = str(form.get("admin_allowed_cidrs", "") or "")
    if cidr_raw.strip():
        for line in cidr_raw.replace(",", "\n").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ipaddress.ip_network(line, strict=False)
            except ValueError:
                return _red("/admin/settings", err=f"管理 ACL 中有非法 CIDR：{line}")
    remote_ip = str(form.get("remote_admin_ip", "")).strip()
    if remote_ip:
        try:
            ipaddress.ip_address(remote_ip)
        except ValueError:
            return _red("/admin/settings", err="远程管理 IP 不合法，请填写 IPv4 或 IPv6 地址")
    try:
        _validate_https_endpoint(str(form.get("step_ca_url", "") or ""), "step-ca URL")
        _validate_https_endpoint(str(form.get("acme_directory", "") or ""), "ACME 目录")
    except ValueError as exc:
        return _red("/admin/settings", err=str(exc))
    for key in SIMPLE_SETTINGS:
        if key in form:
            db.set_setting(key, str(form.get(key, "")).strip())

    db.set_setting("acme_http01_enabled", "1" if form.get("acme_http01_enabled") else "0")
    db.set_setting("acme_skip_verify", "1" if form.get("acme_skip_verify") else "0")
    db.set_setting("insecure_http_admin", "1" if form.get("insecure_http_admin") else "0")

    try:
        days = int(str(form.get("renew_days", "7")))
    except ValueError:
        days = 7
    db.set_setting("renew_days", str(max(1, min(MAX_RENEW_DAYS, days))))

    try:
        step_days = int(str(form.get("step_cert_days", "356")))
    except ValueError:
        step_days = 356
    db.set_setting("step_cert_days", str(max(1, min(356, step_days))))

    if form.get("step_provisioner_password"):
        db.set_setting("step_provisioner_password_enc", crypto.encrypt_text(str(form.get("step_provisioner_password"))))
    eab_hmac = str(form.get("acme_eab_hmac") or "").strip()
    if eab_hmac:
        db.set_setting("acme_eab_hmac_enc", crypto.encrypt_text(eab_hmac))
    if form.get("dns_provider_id"):
        db.set_setting("dns_provider_id", str(form.get("dns_provider_id")))
    if form.get("dns_mode"):
        db.set_setting("dns_mode", str(form.get("dns_mode")))

    ok, error = nginx.apply_all(reload=True, strict=False)
    db.audit(admin["id"], "settings.update", "; ".join(SIMPLE_SETTINGS))
    if not ok:
        return _red("/admin/settings", err=f"设置已保存但 nginx 未热加载：{error}")
    return _red("/admin/settings", ok="设置已保存")


def _add_check(checks: list[dict], name: str, status: str, detail: str = "") -> None:
    checks.append({"name": name, "status": status, "detail": detail})


def _root_verify(pem: str, filename: str) -> tuple[str | bool, str | None]:
    if not pem.strip():
        return False, "未配置根证书，TLS 校验已跳过"
    try:
        certs.load_certificates(pem)
    except Exception as exc:  # noqa: BLE001
        return False, f"根证书解析失败：{exc}"
    path = TMP_DIR / f"settings-test-{uuid.uuid4().hex}.pem"
    path.write_text(pem, encoding="utf-8")
    return str(path), None


@router.get("/settings/test-step")
def settings_test_step(request: Request):
    _guard(request)
    checks: list[dict] = []
    ca_url = (db.get_setting("step_ca_url") or "").rstrip("/")
    provisioner = (db.get_setting("step_provisioner") or "").strip()
    step_root = db.get_setting("step_root_pem") or ""
    acme_dir = (db.get_setting("acme_directory") or "").strip()
    acme_root = db.get_setting("acme_root_pem") or step_root
    skip = db.get_setting("acme_skip_verify") == "1"

    if not ca_url:
        _add_check(checks, "step-ca URL", "err", "还没有填写 step-ca URL")
    else:
        verify, warning = _root_verify(step_root, "settings-test-step-root.pem")
        _add_check(checks, "step 根证书", "warn" if warning else "ok", warning or "根证书已配置")
        try:
            response = httpx.get(ca_url + "/health", verify=verify, timeout=10)
            if response.status_code == 200:
                _add_check(checks, "step-ca /health", "ok", f"{ca_url}/health 返回 200")
            else:
                _add_check(checks, "step-ca /health", "err", f"HTTP {response.status_code}")
        except Exception as exc:  # noqa: BLE001
            _add_check(checks, "step-ca /health", "err", str(exc))

        try:
            response = httpx.get(ca_url + "/roots.pem", verify=False, timeout=10)
            fetched = certs.load_certificates(response.text)[0]
            fetched_info = certs.cert_info(fetched)
            configured = certs.load_certificates(step_root)[0] if step_root.strip() else None
            if configured:
                configured_info = certs.cert_info(configured)
                if configured_info["fingerprint"] == fetched_info["fingerprint"]:
                    _add_check(checks, "根证书指纹", "ok", fetched_info["fingerprint"])
                else:
                    _add_check(
                        checks,
                        "根证书指纹",
                        "warn",
                        f"本地配置 {configured_info['fingerprint']}，CA 返回 {fetched_info['fingerprint']}",
                    )
            else:
                _add_check(checks, "根证书", "warn", "本地未配置根证书；可点“从 step-ca 获取根证书”")
        except Exception as exc:  # noqa: BLE001
            _add_check(checks, "根证书", "err", f"读取 /roots.pem 失败：{exc}")

        try:
            response = httpx.get(ca_url + "/1.0/provisioners", verify=verify, timeout=10)
            payload = response.json()
            items = payload.get("provisioners", [])
            names = [item.get("name", "") for item in items]
            if not provisioner:
                _add_check(checks, "JWK provisioner", "err", f"未填写 provisioner；CA 现有：{', '.join(names) or '无'}")
            else:
                item = next((x for x in items if x.get("name") == provisioner), None)
                if not item:
                    _add_check(checks, "JWK provisioner", "err", f"CA 上找不到 {provisioner}；现有：{', '.join(names)}")
                elif item.get("type") != "JWK":
                    _add_check(checks, "JWK provisioner", "warn", f"{provisioner} 的类型是 {item.get('type')}，IP 证书需要 JWK")
                elif not item.get("encryptedKey"):
                    _add_check(checks, "JWK provisioner", "warn", f"{provisioner} 没有 encryptedKey")
                else:
                    _add_check(checks, "JWK provisioner", "ok", f"{provisioner} 存在（JWK，含 encryptedKey）")
        except Exception as exc:  # noqa: BLE001
            _add_check(checks, "JWK provisioner", "err", f"读取 provisioner 列表失败：{exc}")

    if not acme_dir:
        _add_check(checks, "ACME 目录", "err", "还没有填写 ACME 目录 URL")
    else:
        acme_verify, warning = _root_verify(acme_root, "settings-test-acme-root.pem")
        if skip:
            acme_verify, warning = False, "已勾选跳过 ACME TLS 校验"
        _add_check(checks, "ACME 根证书", "warn" if warning else "ok", warning or "ACME 根证书已配置")
        try:
            response = httpx.get(acme_dir, verify=acme_verify, timeout=10)
            payload = response.json()
            missing = [k for k in ("newNonce", "newAccount", "newOrder") if not payload.get(k)]
            if missing:
                _add_check(checks, "ACME 目录", "err", f"缺少字段：{', '.join(missing)}")
            else:
                _add_check(checks, "ACME 目录", "ok", "newNonce / newAccount / newOrder 均存在")
        except Exception as exc:  # noqa: BLE001
            _add_check(checks, "ACME 目录", "err", str(exc))

    if ca_url and provisioner:
        ok, detail = stepca.test_connection()
        _add_check(checks, "JWK provisioner 密码", "ok" if ok else "err", detail)
    else:
        _add_check(checks, "JWK provisioner 密码", "err", "缺少 CA URL 或 provisioner，无法测试密码")

    return render(
        request,
        "admin/settings_test.html",
        checks=checks,
        ca_url=ca_url,
        provisioner=provisioner,
        acme_dir=acme_dir,
    )


@router.post("/settings/fetch-root")
async def settings_fetch_root(request: Request):
    admin = _guard(request)
    await _form(request)
    base = (db.get_setting("step_ca_url") or "https://127.0.0.1:9000").rstrip("/")
    existing_root = (db.get_setting("step_root_pem") or "").strip()
    verify_path = None
    if existing_root:
        verify_path = TMP_DIR / f"fetch-root-{uuid.uuid4().hex}.pem"
        verify_path.write_text(existing_root, encoding="utf-8")
    try:
        response = httpx.get(
            base + "/roots.pem",
            verify=str(verify_path) if verify_path else False,
            timeout=10,
        )
        response.raise_for_status()
        pem = response.text.strip()
        if "BEGIN CERTIFICATE" not in pem:
            raise ValueError("返回内容不是 PEM 证书")
        db.set_setting("step_root_pem", pem)
        db.set_setting("acme_root_pem", pem)
    except Exception as exc:  # noqa: BLE001
        return _red("/admin/settings", err=f"获取根证书失败：{exc}")
    finally:
        if verify_path:
            verify_path.unlink(missing_ok=True)
    db.audit(admin["id"], "settings.fetch_root", base)
    return _red("/admin/settings", ok="已从 step-ca 获取根证书并填入两个 PEM 字段，请保存")


@router.post("/settings/dns")
async def dns_add(request: Request):
    admin = _guard(request)
    form = await _form(request)
    name = str(form.get("name", "")).strip()[:60]
    provider_type = str(form.get("type", "")).strip()
    raw = str(form.get("config", "")).strip()
    if not name or provider_type not in dnsproviders.PROVIDERS:
        return _red("/admin/settings", err="名称或类型不合法")
    try:
        config = json.loads(raw)
        dnsproviders.PROVIDERS[provider_type](config)
    except Exception as exc:  # noqa: BLE001
        return _red("/admin/settings", err=f"配置无效：{exc}")
    db.execute(
        "INSERT INTO dns_providers(name, type, config_enc, active, created_at) VALUES (?, ?, ?, 1, ?)",
        (name, provider_type, crypto.encrypt_text(json.dumps(config, ensure_ascii=False)), db.now_iso()),
    )
    db.audit(admin["id"], "dns.add", f"{name} {provider_type}")
    return _red("/admin/settings", ok="DNS 服务商已添加")


@router.post("/settings/dns/{provider_id}/delete")
async def dns_delete(request: Request, provider_id: int):
    admin = _guard(request)
    await _form(request)
    db.execute("DELETE FROM dns_providers WHERE id = ?", (provider_id,))
    if db.get_setting("dns_provider_id") == str(provider_id):
        db.set_setting("dns_provider_id", "")
    db.audit(admin["id"], "dns.delete", f"id={provider_id}")
    return _red("/admin/settings", ok="已删除")


# --------------------------------------------------------------------------- #
# security / key enrollment
# --------------------------------------------------------------------------- #
@router.get("/security")
def security_page(request: Request):
    user = _guard(request)
    return render(request, "admin/security.html", error=None)


@router.post("/security/password")
async def security_password(request: Request):
    user = _guard(request)
    form = await _form(request)
    current = str(form.get("current_password", ""))
    new = str(form.get("new_password", ""))
    confirm = str(form.get("confirm", ""))
    if not security.verify_password(current, user["password_hash"]):
        return render(request, "admin/security.html", error="当前密码不正确")
    if new != confirm:
        return render(request, "admin/security.html", error="两次密码不一致")
    problem = security.password_problem(new)
    if problem:
        return render(request, "admin/security.html", error=problem)
    db.execute(
        """UPDATE users SET password_hash=?, credential_epoch=credential_epoch+1,
               key_public_pem=NULL, force_key_reenroll=1, must_change_password=0, updated_at=?
           WHERE id=?""",
        (security.hash_password(new), db.now_iso(), user["id"]),
    )
    session = getattr(request.state, "session", None)
    if session:
        db.execute(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id != ?",
            (user["id"], session["id"]),
        )
    db.audit(user["id"], "admin.password_change", "key invalidated")
    return RedirectResponse("/admin/security/key", status_code=303)


@router.post("/security/username")
async def security_username(request: Request):
    user = _guard(request)
    form = await _form(request)
    current = str(form.get("current_password", ""))
    username = str(form.get("username", "")).strip()
    if not security.verify_password(current, user["password_hash"]):
        return render(request, "admin/security.html", error="当前密码不正确")
    if not username or len(username) > 32 or not username.replace("_", "").replace("-", "").replace(".", "").isalnum():
        return render(request, "admin/security.html", error="用户名不合法")
    if db.query_one("SELECT 1 FROM users WHERE username = ? AND id != ?", (username, user["id"])):
        return render(request, "admin/security.html", error="用户名已存在")
    db.execute(
        """UPDATE users SET username=?, credential_epoch=credential_epoch+1,
               key_public_pem=NULL, force_key_reenroll=1, updated_at=? WHERE id=?""",
        (username, db.now_iso(), user["id"]),
    )
    session = getattr(request.state, "session", None)
    if session:
        db.execute(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id != ?",
            (user["id"], session["id"]),
        )
    db.audit(user["id"], "admin.username_change", username)
    return RedirectResponse("/admin/security/key", status_code=303)


@router.get("/security/key")
def security_key_page(request: Request):
    user = _guard(request)
    return render(request, "admin/enroll_key.html", username=user["username"])


@router.post("/security/key")
async def security_key_submit(request: Request):
    user = _guard(request)
    form = await _form(request)
    try:
        pem = security.validate_public_key_pem(str(form.get("public_key_pem", "")))
    except ValueError as exc:
        return render(request, "admin/enroll_key.html", username=user["username"], error=str(exc))
    db.execute(
        """UPDATE users SET key_public_pem=?, key_created_at=?, force_key_reenroll=0,
               credential_epoch=credential_epoch+1, updated_at=? WHERE id=?""",
        (pem, db.now_iso(), db.now_iso(), user["id"]),
    )
    db.audit(user["id"], "admin.key_enroll", "login-proxy.key replaced")
    return RedirectResponse("/admin", status_code=303)
