"""Certificate file snapshots and rollback.

Every successful reissue/renewal first copies the currently deployed PEM files
into data/certs/history/<cert_id>/<timestamp>/ and records a row.  Rollback
copies a snapshot back over the deployed paths and reloads nginx.
"""
from __future__ import annotations

import shutil
import time
import uuid
from pathlib import Path

from .. import db
from ..config import CERTS_DIR
from . import certs


def _get(row, key: str):
    try:
        return row[key]
    except (IndexError, KeyError):
        return None


def snapshot(cert_row, note: str = "") -> int | None:
    if not cert_row:
        return None
    cert_path = _get(cert_row, "cert_path")
    key_path = _get(cert_row, "key_path")
    chain_path = _get(cert_row, "chain_path")
    if not cert_path or not key_path:
        return None
    src_cert = Path(cert_path)
    src_key = Path(key_path)
    if not src_cert.exists() or not src_key.exists():
        return None

    stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    target = CERTS_DIR / "history" / str(cert_row["id"]) / stamp
    target.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_cert, target / "fullchain.pem")
    shutil.copy2(src_key, target / "privkey.pem")
    chain_src = Path(chain_path) if chain_path else None
    if chain_src and chain_src.exists():
        shutil.copy2(chain_src, target / "chain.pem")
    else:
        (target / "chain.pem").write_text("", encoding="utf-8")
    (target / "privkey.pem").chmod(0o600)
    for name in ("fullchain.pem", "chain.pem"):
        try:
            (target / name).chmod(0o644)
        except OSError:
            pass

    return db.execute(
        """INSERT INTO cert_history(cert_id, mapping_id, kind, source, common_name, sans, serial,
               fingerprint, not_before, not_after, cert_path, key_path, chain_path, created_at, note)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            cert_row["id"],
            _get(cert_row, "mapping_id"),
            _get(cert_row, "kind"),
            _get(cert_row, "source"),
            _get(cert_row, "common_name"),
            _get(cert_row, "sans"),
            _get(cert_row, "serial"),
            _get(cert_row, "fingerprint"),
            _get(cert_row, "not_before"),
            _get(cert_row, "not_after"),
            str(target / "fullchain.pem"),
            str(target / "privkey.pem"),
            str(target / "chain.pem"),
            db.now_iso(),
            note,
        ),
    )


def history_for(cert_id: int):
    return db.query(
        "SELECT * FROM cert_history WHERE cert_id = ? ORDER BY id DESC", (cert_id,)
    )


def restore(history_id: int) -> tuple[bool, str]:
    row = db.query_one("SELECT * FROM cert_history WHERE id = ?", (history_id,))
    if not row:
        return False, "历史记录不存在"
    current = db.query_one("SELECT * FROM certs WHERE id = ?", (row["cert_id"],))
    if not current:
        return False, "当前证书记录不存在"

    src_cert = Path(row["cert_path"])
    src_key = Path(row["key_path"])
    if not src_cert.exists() or not src_key.exists():
        return False, "历史文件已丢失，无法回滚"
    try:
        cert_text = src_cert.read_text(encoding="utf-8")
        key_text = src_key.read_text(encoding="utf-8")
        leaf = certs.load_certificates(cert_text)[0]
        certs.validate_pair(leaf, certs.load_private_key(key_text))
    except Exception as exc:  # noqa: BLE001
        return False, f"快照证书/私钥校验失败：{exc}"

    cert_path = current["cert_path"] or str(
        CERTS_DIR / ("mappings" if current["kind"] == "mapping" else current["kind"]) / "fullchain.pem"
    )
    target_dir = Path(cert_path).parent
    if current["kind"] == "mapping" and current["mapping_id"]:
        target_dir = CERTS_DIR / "mappings" / str(current["mapping_id"])
    target_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_cert, target_dir / "fullchain.pem")
    shutil.copy2(src_key, target_dir / "privkey.pem")
    (target_dir / "privkey.pem").chmod(0o600)
    chain_src = Path(row["chain_path"]) if row["chain_path"] else None
    if chain_src and chain_src.exists():
        shutil.copy2(chain_src, target_dir / "chain.pem")
    else:
        (target_dir / "chain.pem").write_text("", encoding="utf-8")

    root_pem = db.get_setting("step_root_pem") or ""
    for name in ("fullchain.pem", "chain.pem"):
        path = target_dir / name
        if path.exists():
            text = path.read_text(encoding="utf-8")
            updated = certs.append_root_to_chain(text, root_pem)
            if updated != text:
                path.write_text(updated, encoding="utf-8")

    db.execute(
        """UPDATE certs SET common_name=?, sans=?, serial=?, fingerprint=?, not_before=?, not_after=?,
               cert_path=?, key_path=?, chain_path=?, status='active', last_error='' WHERE id=?""",
        (
            row["common_name"],
            row["sans"],
            row["serial"],
            row["fingerprint"],
            row["not_before"],
            row["not_after"],
            str(target_dir / "fullchain.pem"),
            str(target_dir / "privkey.pem"),
            str(target_dir / "chain.pem"),
            current["id"],
        ),
    )
    db.execute("UPDATE cert_history SET restored_at = ? WHERE id = ?", (db.now_iso(), history_id))

    from . import nginx

    ok, error = nginx.apply_all(reload=True, strict=False)
    if not ok:
        return False, f"文件已回滚但 nginx 未热加载：{error}"
    return True, ""
