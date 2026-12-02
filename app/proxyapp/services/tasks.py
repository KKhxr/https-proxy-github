"""Background certificate jobs: first issuance, renewal and manual DNS waits."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from .. import db
from ..config import CERTS_DIR
from . import acme_client, certs, history, nginx, stepca


class TaskError(RuntimeError):
    pass


_running: set[str] = set()
_lock = threading.Lock()
_manual_events: dict[int, threading.Event] = {}
_manual_lock = threading.Lock()


def _start(key: str, func, *args) -> bool:
    with _lock:
        if key in _running:
            return False
        _running.add(key)
    threading.Thread(target=_runner, args=(key, func, args), daemon=True).start()
    return True


def _runner(key: str, func, args) -> None:
    try:
        func(*args)
    finally:
        with _lock:
            _running.discard(key)


def _setting(key: str, default: str = "") -> str:
    return db.get_setting(key, default) or default


def _cert_dir(mapping_id: int) -> Path:
    return CERTS_DIR / "mappings" / str(mapping_id)


# --------------------------------------------------------------------------- #
# manual DNS-01
# --------------------------------------------------------------------------- #
def _create_manual_challenge(request_id: int, txt_name: str, txt_value: str) -> int:
    challenge_id = db.execute(
        """INSERT INTO challenges(cert_request_id, domain, type, txt_name, txt_value, status, created_at)
           VALUES (?, ?, 'dns-01', ?, ?, 'pending', ?)""",
        (request_id, txt_name.removeprefix("_acme-challenge."), txt_name, txt_value, db.now_iso()),
    )
    with _manual_lock:
        _manual_events[challenge_id] = threading.Event()
    return challenge_id


def _wait_manual(challenge_id: int, timeout: int) -> bool:
    with _manual_lock:
        event = _manual_events.get(challenge_id)
    if event is None:
        return False
    try:
        return event.wait(timeout=timeout)
    finally:
        with _manual_lock:
            _manual_events.pop(challenge_id, None)
        db.execute(
            "UPDATE challenges SET status = 'done' WHERE id = ? AND status = 'pending'",
            (challenge_id,),
        )


def confirm_manual_challenge(challenge_id: int) -> bool:
    with _manual_lock:
        event = _manual_events.get(challenge_id)
    if not event:
        return False
    db.execute("UPDATE challenges SET status = 'confirmed' WHERE id = ?", (challenge_id,))
    event.set()
    return True


def pending_challenges(user_id: int | None = None):
    if user_id is None:
        return db.query(
            """SELECT c.*, r.user_id FROM challenges c
               LEFT JOIN cert_requests r ON r.id = c.cert_request_id
               WHERE c.status = 'pending' ORDER BY c.id DESC"""
        )
    return db.query(
        """SELECT c.*, r.user_id FROM challenges c
           JOIN cert_requests r ON r.id = c.cert_request_id
           WHERE c.status = 'pending' AND r.user_id = ? ORDER BY c.id DESC""",
        (user_id,),
    )


# --------------------------------------------------------------------------- #
# issuance
# --------------------------------------------------------------------------- #
def start_issue(request_id: int) -> bool:
    return _start(f"issue:{request_id}", _issue_request, request_id)


def start_renew(cert_id: int) -> bool:
    return _start(f"renew:{cert_id}", _renew_cert, cert_id)


def _issue_material(identifiers: list[dict], source: str, request_id: int, days: int | None = None):
    domains = [i["value"] for i in identifiers if i.get("type") == "dns"]
    ips = [i["value"] for i in identifiers if i.get("type") == "ip"]
    common_name = (domains or ips)[0]

    if source == "step" or ips:
        issue_days = int(days) if days is not None else int(_setting("step_cert_days", "365") or 365)
        issue_days = max(1, min(356, issue_days))
        cert_pem, key_pem, chain_pem, info = stepca.issue(common_name, domains + ips, issue_days)
        return {
            "cert_pem": cert_pem,
            "key_pem": key_pem,
            "chain_pem": chain_pem,
            "info": info,
        }

    challenge_type = _setting("acme_challenge", "dns-01")
    manual = _setting("dns_mode", "provider") == "manual"

    if manual:
        manual_cb = lambda name, value: _create_manual_challenge(request_id, name, value)  # noqa: E731
        wait_cb = _wait_manual
    else:
        manual_cb = None
        wait_cb = None

    return acme_client.issue(
        domains,
        challenge_type=challenge_type,
        manual_cb=manual_cb,
        wait_cb=wait_cb,
    )


def _issue_request(request_id: int) -> None:
    request = db.query_one("SELECT * FROM cert_requests WHERE id = ?", (request_id,))
    if not request or request["status"] not in {"approved", "issuing"}:
        return
    mapping = db.query_one("SELECT * FROM mappings WHERE id = ?", (request["mapping_id"],))
    if not mapping:
        db.execute(
            "UPDATE cert_requests SET status='failed', last_error=? WHERE id=?",
            ("映射不存在", request_id),
        )
        return

    db.execute("UPDATE cert_requests SET status='issuing', last_error='' WHERE id=?", (request_id,))
    identifiers = json.loads(request["identifiers"])
    try:
        base_type, base_value = certs.classify_identifier(mapping["name"])
        if not any(i.get("type") == base_type and i.get("value") == base_value for i in identifiers):
            identifiers.insert(0, {"type": base_type, "value": base_value})
    except certs.CertError:
        pass
    try:
        days = int(request["days"] or 7)
        days = max(1, min(356, days))
        result = _issue_material(identifiers, request["source"], request_id, days=days)
        previous = db.query_one("SELECT * FROM certs WHERE id = ?", (mapping["cert_id"],)) if mapping["cert_id"] else None
        history.snapshot(previous, f"reissue mapping={mapping['id']}")
        paths = certs.write_bundle(
            _cert_dir(int(mapping["id"])),
            result["cert_pem"],
            result["key_pem"],
            result.get("chain_pem", ""),
        )
        info = result["info"]
        cert_id = db.execute(
            """INSERT INTO certs(owner_user_id, mapping_id, kind, source, common_name, sans, serial,
                                 fingerprint, not_before, not_after, cert_path, key_path, chain_path,
                                 days, auto_renew, status, created_at, renewed_at)
               VALUES (?, ?, 'mapping', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
            (
                request["user_id"],
                mapping["id"],
                request["source"],
                info.get("common_name", ""),
                json.dumps(info.get("sans", []), ensure_ascii=False),
                info.get("serial", ""),
                info.get("fingerprint", ""),
                info.get("not_before", ""),
                info.get("not_after", ""),
                paths["fullchain"],
                paths["privkey"],
                paths["chain"],
                days,
                int(request["auto_renew"] or 0),
                db.now_iso(),
                db.now_iso(),
            ),
        )
        db.execute(
            "UPDATE mappings SET cert_id=?, status='active', last_error='', updated_at=? WHERE id=?",
            (cert_id, db.now_iso(), mapping["id"]),
        )
        db.execute(
            "UPDATE cert_requests SET status='issued', cert_id=?, decided_at=? WHERE id=?",
            (cert_id, db.now_iso(), request_id),
        )
        db.audit(request["user_id"], "cert.issue", f"mapping={mapping['id']} cert={cert_id}")
        try:
            nginx.apply_all(reload=True, strict=False)
        except Exception:  # noqa: BLE001 - config errors are surfaced on the mapping page
            pass
    except Exception as exc:  # noqa: BLE001
        message = str(exc)[:800]
        db.execute(
            "UPDATE cert_requests SET status='failed', last_error=? WHERE id=?",
            (message, request_id),
        )
        db.execute(
            "UPDATE mappings SET status='error', last_error=?, updated_at=? WHERE id=?",
            (message, db.now_iso(), mapping["id"]),
        )
        db.audit(request["user_id"], "cert.issue_failed", f"mapping={mapping['id']}: {message}")


# --------------------------------------------------------------------------- #
# renewal
# --------------------------------------------------------------------------- #
def _renew_cert(cert_id: int) -> None:
    row = db.query_one("SELECT * FROM certs WHERE id = ?", (cert_id,))
    if not row:
        return
    try:
        if row["kind"] == "portal":
            common = _setting("portal_common_name", "https-proxy")
            extra = [v.strip() for v in _setting("portal_sans", "").split(",") if v.strip()]
            sans = [common] + extra
            if row["source"] != "acme":
                remote = _setting("remote_admin_ip", "").strip()
                if remote:
                    sans.append(remote)
            sans = list(dict.fromkeys(sans))
        elif row["kind"] == "admin":
            common = _setting("admin_common_name", "https-proxy")
            extra = [v.strip() for v in _setting("admin_sans", "").split(",") if v.strip()]
            remote = _setting("remote_admin_ip", "").strip()
            sans = list(dict.fromkeys([common] + extra + ([remote] if remote else [])))
        else:
            sans = json.loads(row["sans"] or "[]")
        identifiers = [
            {"type": "ip" if _looks_like_ip(v) else "dns", "value": v} for v in sans
        ]
        if not identifiers:
            raise TaskError("证书没有任何 SAN，无法续签")

        try:
            renew_days = int(row["days"] or 0)
        except (TypeError, ValueError):
            renew_days = 0
        if renew_days <= 0:
            renew_days = int(_setting("step_cert_days", "365") or 365)
        renew_days = max(1, min(356, renew_days))

        if row["kind"] in {"portal", "admin"}:
            result = _issue_material(identifiers, row["source"], 0, days=renew_days)
            history.snapshot(row, f"renew {row['kind']}")
            target = CERTS_DIR / ("portal" if row["kind"] == "portal" else "admin")
            paths = certs.write_bundle(target, result["cert_pem"], result["key_pem"], result.get("chain_pem", ""))
        else:
            mapping = db.query_one("SELECT * FROM mappings WHERE id = ?", (row["mapping_id"],))
            if not mapping:
                raise TaskError("映射不存在")
            result = _issue_material(identifiers, row["source"], 0, days=renew_days)
            history.snapshot(row, f"renew mapping={mapping['id']}")
            paths = certs.write_bundle(_cert_dir(int(mapping["id"])), result["cert_pem"], result["key_pem"], result.get("chain_pem", ""))

        info = result["info"]
        db.execute(
            """UPDATE certs SET common_name=?, serial=?, fingerprint=?, not_before=?, not_after=?,
                               cert_path=?, key_path=?, chain_path=?, status='active', last_error='',
                               renewed_at=? WHERE id=?""",
            (
                info.get("common_name", ""),
                info.get("serial", ""),
                info.get("fingerprint", ""),
                info.get("not_before", ""),
                info.get("not_after", ""),
                paths["fullchain"],
                paths["privkey"],
                paths["chain"],
                db.now_iso(),
                cert_id,
            ),
        )
        db.audit(row["owner_user_id"], "cert.renew", f"cert={cert_id}")
        try:
            nginx.apply_all(reload=True, strict=False)
        except Exception:  # noqa: BLE001
            pass
    except Exception as exc:  # noqa: BLE001
        db.execute(
            "UPDATE certs SET last_error=? WHERE id=?",
            (str(exc)[:800], cert_id),
        )
        db.audit(row["owner_user_id"], "cert.renew_failed", f"cert={cert_id}: {exc}")


def _looks_like_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# admin / portal certificates
# --------------------------------------------------------------------------- #
def start_admin_cert() -> bool:
    return _start("admin-cert", _issue_admin_cert)


def _issue_admin_cert() -> None:
    common_name = _setting("admin_common_name", "https-proxy")
    extra = [v.strip() for v in _setting("admin_sans", "").split(",") if v.strip()]
    remote = _setting("remote_admin_ip", "").strip()
    sans = list(dict.fromkeys([common_name] + extra + ([remote] if remote else [])))
    existing = db.query_one("SELECT * FROM certs WHERE kind='admin' ORDER BY id DESC LIMIT 1")
    identifiers = [
        {"type": "ip" if _looks_like_ip(v) else "dns", "value": v} for v in sans
    ]
    try:
        result = _issue_material(identifiers, "step", 0)
        history.snapshot(existing, "reissue admin")
        paths = certs.write_bundle(
            CERTS_DIR / "admin",
            result["cert_pem"],
            result["key_pem"],
            result.get("chain_pem", ""),
        )
        info = result["info"]
        if existing:
            db.execute(
                """UPDATE certs SET source='step', common_name=?, sans=?, serial=?, fingerprint=?,
                       not_before=?, not_after=?, cert_path=?, key_path=?, chain_path=?,
                       status='active', last_error='', renewed_at=? WHERE id=?""",
                (
                    info.get("common_name", ""),
                    json.dumps(info.get("sans", []), ensure_ascii=False),
                    info.get("serial", ""),
                    info.get("fingerprint", ""),
                    info.get("not_before", ""),
                    info.get("not_after", ""),
                    paths["fullchain"],
                    paths["privkey"],
                    paths["chain"],
                    db.now_iso(),
                    existing["id"],
                ),
            )
        else:
            db.execute(
                """INSERT INTO certs(kind, source, common_name, sans, serial, fingerprint,
                       not_before, not_after, cert_path, key_path, chain_path, status, created_at, renewed_at)
                   VALUES ('admin', 'step', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
                (
                    info.get("common_name", ""),
                    json.dumps(info.get("sans", []), ensure_ascii=False),
                    info.get("serial", ""),
                    info.get("fingerprint", ""),
                    info.get("not_before", ""),
                    info.get("not_after", ""),
                    paths["fullchain"],
                    paths["privkey"],
                    paths["chain"],
                    db.now_iso(),
                    db.now_iso(),
                ),
            )
        db.audit(None, "cert.admin", "管理口证书已由 step-ca 签发")
        nginx.apply_all(reload=True, strict=False)
    except Exception as exc:  # noqa: BLE001
        message = str(exc)[:800]
        if existing:
            db.execute("UPDATE certs SET last_error=? WHERE id=?", (message, existing["id"]))
        db.audit(None, "cert.admin_failed", message)


def start_portal_cert(replace_old: bool = False) -> bool:
    return _start("portal-cert", _issue_portal_cert, replace_old)


def _revoke_old_portal_cert(row, old_cert_pem: str | None = None) -> tuple[bool, str]:
    try:
        if row["source"] == "step" and row["serial"]:
            return stepca.revoke(str(int(str(row["serial"]), 16)))
        if row["source"] == "acme":
            if old_cert_pem:
                return acme_client.revoke_cert(old_cert_pem)
            path = Path(row["cert_path"] or "")
            if path.exists():
                return acme_client.revoke_cert(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return False, f"旧门户证书吊销失败：{exc}"
    return False, "旧证书来源不支持 CA 吊销，已保留本地记录"


def _issue_portal_cert(replace_old: bool = False) -> None:
    mode = _setting("portal_cert_mode", "step")
    common_name = _setting("portal_common_name", "https-proxy")
    extra = [v.strip() for v in _setting("portal_sans", "").split(",") if v.strip()]
    sans = [common_name] + extra
    remote = _setting("remote_admin_ip", "").strip()
    if mode != "acme" and remote:
        sans.append(remote)
    sans = list(dict.fromkeys(sans))
    identifiers = [{"type": "ip" if _looks_like_ip(v) else "dns", "value": v} for v in sans]
    try:
        if mode == "acme":
            domains = [i["value"] for i in identifiers if i["type"] == "dns"]
            if not domains:
                raise TaskError("门户使用 ACME 时必须配置域名")
            result = acme_client.issue(domains, challenge_type=_setting("acme_challenge", "dns-01"))
            source = "acme"
        elif mode == "upload":
            raise TaskError("门户证书设置为手动上传，请到 SSL 设置上传")
        else:
            result = _issue_material(identifiers, "step", 0)
            source = "step"

        existing = db.query_one("SELECT * FROM certs WHERE kind='portal'")
        old_cert_pem = None
        if replace_old and existing and existing["source"] == "acme" and existing["cert_path"]:
            try:
                old_cert_pem = Path(existing["cert_path"]).read_text(encoding="utf-8")
            except OSError:
                old_cert_pem = None
        history.snapshot(existing, "reissue portal")
        paths = certs.write_bundle(
            CERTS_DIR / "portal",
            result["cert_pem"],
            result["key_pem"],
            result.get("chain_pem", ""),
        )
        info = result["info"]
        if existing:
            db.execute(
                """UPDATE certs SET source=?, common_name=?, sans=?, serial=?, fingerprint=?,
                       not_before=?, not_after=?, cert_path=?, key_path=?, chain_path=?,
                       status='active', last_error='', renewed_at=? WHERE id=?""",
                (
                    source,
                    info.get("common_name", ""),
                    json.dumps(info.get("sans", []), ensure_ascii=False),
                    info.get("serial", ""),
                    info.get("fingerprint", ""),
                    info.get("not_before", ""),
                    info.get("not_after", ""),
                    paths["fullchain"],
                    paths["privkey"],
                    paths["chain"],
                    db.now_iso(),
                    existing["id"],
                ),
            )
        else:
            db.execute(
                """INSERT INTO certs(kind, source, common_name, sans, serial, fingerprint,
                       not_before, not_after, cert_path, key_path, chain_path, status, created_at, renewed_at)
                   VALUES ('portal', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)""",
                (
                    source,
                    info.get("common_name", ""),
                    json.dumps(info.get("sans", []), ensure_ascii=False),
                    info.get("serial", ""),
                    info.get("fingerprint", ""),
                    info.get("not_before", ""),
                    info.get("not_after", ""),
                    paths["fullchain"],
                    paths["privkey"],
                    paths["chain"],
                    db.now_iso(),
                    db.now_iso(),
                ),
            )
        db.audit(None, "cert.portal", "门户证书已更新")
        nginx.apply_all(reload=True, strict=False)
        if replace_old and existing:
            revoked, detail = _revoke_old_portal_cert(existing, old_cert_pem)
            db.audit(
                None,
                "cert.portal_old_revoked" if revoked else "cert.portal_old_revoke_failed",
                detail[:800],
            )
    except Exception as exc:  # noqa: BLE001
        db.audit(None, "cert.portal_failed", str(exc)[:800])
        existing = db.query_one("SELECT id FROM certs WHERE kind='portal'")
        if existing:
            db.execute("UPDATE certs SET last_error=? WHERE id=?", (str(exc)[:800], existing["id"]))
