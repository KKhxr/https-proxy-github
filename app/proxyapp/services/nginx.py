"""Render nginx site configs and trigger the in-container reload watcher."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from .. import db
from ..config import (
    ACME_DIR,
    ADMIN_PORT,
    APP_PORT,
    CERTS_DIR,
    DATA_DIR,
    HTTP_PORT,
    NGINX_DIR,
    PORTAL_PORT,
    SITES_DIR,
    TMP_DIR,
)
from . import certs

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "nginx_templates"
_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=False,
    trim_blocks=True,
    lstrip_blocks=True,
    undefined=StrictUndefined,
)
RELOAD_REQUEST = NGINX_DIR / "reload.request"
SITES_PREV = NGINX_DIR / "sites.prev"
RELOAD_STATUS = NGINX_DIR / "status.json"
RELOAD_LOCK = TMP_DIR / "nginx-apply.lock"

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,252})$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._~!&'()*+,=:@%/-]{0,200}$")


class NginxError(ValueError):
    pass


# --------------------------------------------------------------------------- #
# cert locations
# --------------------------------------------------------------------------- #
def cert_paths(kind: str) -> tuple[Path, Path]:
    base = CERTS_DIR / kind if kind in {"admin", "portal", "bootstrap"} else CERTS_DIR / "mappings" / kind
    return base / "fullchain.pem", base / "privkey.pem"


def _usable(kind: str) -> tuple[Path, Path]:
    full, key = cert_paths(kind)
    if full.exists() and key.exists():
        return full, key
    return cert_paths("bootstrap")


def ensure_bootstrap_cert() -> None:
    full, key = cert_paths("bootstrap")
    if full.exists() and key.exists():
        return
    hostname = socket.gethostname() or "localhost"
    cert_pem, key_pem = certs.generate_self_signed(
        "proxy-bootstrap",
        ["localhost", "127.0.0.1", hostname],
        days=3650,
    )
    certs.write_bundle(CERTS_DIR / "bootstrap", cert_pem, key_pem)


def install_admin_cert(cert_pem: str, key_pem: str, chain_pem: str = "") -> None:
    certs.write_bundle(CERTS_DIR / "admin", cert_pem, key_pem, chain_pem)


def install_portal_cert(cert_pem: str, key_pem: str, chain_pem: str = "") -> None:
    certs.write_bundle(CERTS_DIR / "portal", cert_pem, key_pem, chain_pem)


# --------------------------------------------------------------------------- #
# validation
# --------------------------------------------------------------------------- #
def validate_public_host(value: str | None) -> str | None:
    value = (value or "").strip()
    if not value:
        return None
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,100}", value) or ".." in value:
        raise NginxError("访问域名不合法")
    if value.startswith("-") or value.endswith("-"):
        raise NginxError("访问域名不合法")
    return value.lower()


def host_path_conflict(host: str | None, path: str, exclude_id: int | None = None) -> int | None:
    if not host:
        return None
    sql = """SELECT id FROM mappings
             WHERE public_host = ? AND public_path = ?
               AND mode LIKE 'https-%'
               AND status NOT IN ('rejected', 'disabled')"""
    params: list[object] = [host, path]
    if exclude_id is not None:
        sql += " AND id != ?"
        params.append(exclude_id)
    sql += " LIMIT 1"
    row = db.query_one(sql, params)
    return int(row["id"]) if row else None


def normalize_path(value: str | None) -> str:
    value = (value or "/").strip() or "/"
    if not value.startswith("/"):
        value = "/" + value
    if len(value) > 200 or ".." in value or not PATH_RE.match(value):
        raise NginxError("路径不合法（只允许字母数字和 ._~!$&'()*+,=:@%/-）")
    return value


def validate_upstream(value: str) -> str:
    value = (value or "").strip()
    if not value or any(ch in value for ch in "\r\n\t ;{}'\"`\\$#"):
        raise NginxError("上游地址不合法")
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise NginxError("上游必须是 http:// 或 https:// 地址")
    if parts.username or parts.password:
        raise NginxError("上游地址不能包含用户名密码")
    try:
        port = parts.port
    except ValueError as exc:
        raise NginxError("上游端口不合法") from exc
    if port is not None and not (1 <= port <= 65535):
        raise NginxError("上游端口不合法")
    if not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", parts.netloc):
        raise NginxError("上游主机名不合法")

    host = parts.hostname
    if not host:
        raise NginxError("上游主机名不合法")
    default_port = 443 if parts.scheme == "https" else 80
    try:
        effective_port = parts.port or default_port
    except ValueError as exc:
        raise NginxError("上游端口不合法") from exc

    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise NginxError(f"上游主机名无法解析：{host}") from exc
        addresses = set()
        for info in infos:
            try:
                addresses.add(ipaddress.ip_address(info[4][0]))
            except ValueError:
                continue
    if not addresses:
        raise NginxError(f"上游主机名无法解析：{host}")

    service_ports = {APP_PORT, HTTP_PORT, PORTAL_PORT, ADMIN_PORT, 9000}
    for address in addresses:
        if address.is_link_local or address.is_unspecified or address.is_multicast:
            raise NginxError("上游地址不允许使用链路本地/未指定/组播地址")
        if effective_port in service_ports:
            raise NginxError(f"上游不能指向本站管理/证书服务端口 {effective_port}")
    return value


def _setting_bool(key: str, default: bool = False) -> bool:
    value = db.get_setting(key)
    if value is None:
        return default
    return value in {"1", "true", "yes", "on"}


def _allowed_cidrs() -> list[str]:
    import ipaddress

    raw = db.get_setting("admin_allowed_cidrs", "") or ""
    result = []
    for line in re.split(r"[\n,]+", raw):
        line = line.strip()
        if not line:
            continue
        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        result.append(str(network))
    if not result:
        # Fail closed to private/intranet sources instead of exposing the admin vhost globally.
        return [
            "127.0.0.1/32",
            "::1/128",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
        ]
    return result


# --------------------------------------------------------------------------- #
# config build
# --------------------------------------------------------------------------- #
def _mapping_rows():
    return db.query(
        """SELECT m.*, c.cert_path AS cert_file, c.key_path AS key_file,
                  c.not_after AS cert_not_after, c.status AS cert_status
             FROM mappings m
             LEFT JOIN certs c ON c.id = m.cert_id
            ORDER BY m.port"""
    )


def build_configs() -> dict[str, str]:
    ensure_bootstrap_cert()
    portal_full, portal_key = _usable("portal")
    admin_full, admin_key = _usable("admin")

    mappings = [row for row in _mapping_rows() if row["status"] == "active"]
    http_redirects: dict[str, dict[str, int]] = {}
    default_paths: list[dict[str, object]] = []

    mapping_blocks: dict[str, str] = {}
    tpl_mapping = _env.get_template("mapping.conf.j2")

    for row in mappings:
        mode = row["mode"]
        tls = mode.startswith("https-")
        location_path = normalize_path(row["public_path"])
        upstream = validate_upstream(row["upstream"])
        upstream_ssl = urlsplit(upstream).scheme == "https"
        host = validate_public_host(row["public_host"])

        cert_file = key_file = ""
        if tls:
            cert_file = row["cert_file"] or str(cert_paths(str(row["id"]))[0])
            key_file = row["key_file"] or str(cert_paths(str(row["id"]))[1])
            try:
                Path(cert_file).resolve().relative_to(CERTS_DIR.resolve())
                Path(key_file).resolve().relative_to(CERTS_DIR.resolve())
            except ValueError:
                continue
            if not Path(cert_file).exists() or not Path(key_file).exists():
                # certificate not issued yet: keep the mapping out of nginx
                continue

        ca_file = str(CERTS_DIR / "ca" / "root.pem")
        if not Path(ca_file).exists():
            ca_file = str(cert_paths("bootstrap")[0])

        content = tpl_mapping.render(
            port=int(row["port"]),
            tls=tls,
            server_name=host or "_",
            cert_file=cert_file,
            key_file=key_file,
            body_size="64m",
            location_path=location_path,
            upstream=upstream,
            upstream_ssl=upstream_ssl,
            upstream_verify=bool(row["upstream_tls_verify"]),
            ca_file=ca_file,
            access_enabled=bool(row["access_enabled"]),
            token_page_https=bool(row["token_page_https"]),
            app_addr=f"127.0.0.1:{APP_PORT}",
            portal_port=PORTAL_PORT,
        )
        mapping_blocks[f"40-mapping-{row['id']}.conf"] = content

        if tls and location_path:
            if host:
                slot = http_redirects.setdefault(host, {})
                slot[location_path] = int(row["port"])
            elif location_path != "/" and not any(
                item["path"] == location_path for item in default_paths
            ):
                default_paths.append({"path": location_path, "port": int(row["port"])})

    host_redirects = []
    for host, paths in sorted(http_redirects.items()):
        host_redirects.append(
            {
                "host": host,
                "has_root": "/" in paths,
                "paths": [{"path": p, "port": port} for p, port in sorted(paths.items())],
            }
        )

    configs: dict[str, str] = {
        "00-http.conf": _env.get_template("http.conf.j2").render(
            http_port=HTTP_PORT,
            portal_port=PORTAL_PORT,
            app_addr=f"127.0.0.1:{APP_PORT}",
            data_dir=str(DATA_DIR),
            acme_enabled=_setting_bool("acme_http01_enabled", False),
            insecure_admin=_setting_bool("insecure_http_admin", False),
            default_path_redirects=default_paths,
            host_redirects=host_redirects,
        ),
        "10-portal.conf": _env.get_template("portal.conf.j2").render(
            portal_port=PORTAL_PORT,
            app_addr=f"127.0.0.1:{APP_PORT}",
            cert_file=str(portal_full),
            key_file=str(portal_key),
        ),
        "20-admin.conf": _env.get_template("admin.conf.j2").render(
            admin_port=ADMIN_PORT,
            app_addr=f"127.0.0.1:{APP_PORT}",
            cert_file=str(admin_full),
            key_file=str(admin_key),
            allowed_cidrs=_allowed_cidrs(),
        ),
    }
    configs.update(mapping_blocks)
    return configs


# --------------------------------------------------------------------------- #
# apply
# --------------------------------------------------------------------------- #
def _write_sites(configs: dict[str, str]) -> None:
    SITES_DIR.mkdir(parents=True, exist_ok=True)
    for old in SITES_DIR.glob("*.conf"):
        old.unlink(missing_ok=True)
    for name, content in configs.items():
        if not name.endswith(".conf") or "/" in name:
            raise NginxError("非法配置文件名")
        target = SITES_DIR / name
        tmp = target.with_suffix(".conf.tmp")
        tmp.write_text(content.rstrip() + "\n", encoding="utf-8")
        os.replace(tmp, target)


def _trigger_reload(timeout: float = 15.0) -> tuple[bool, str]:
    if os.getenv("NGINX_SKIP_RELOAD") == "1":
        return True, ""
    request_id = uuid.uuid4().hex
    tmp = RELOAD_REQUEST.with_suffix(".tmp")
    tmp.write_text(json.dumps({"id": request_id}), encoding="utf-8")
    os.replace(tmp, RELOAD_REQUEST)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data = json.loads(RELOAD_STATUS.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if data and data.get("id") == request_id:
            if data.get("ok"):
                return True, ""
            return False, str(data.get("error") or "nginx 配置校验失败")
        time.sleep(0.3)
    return False, "nginx 热加载器无响应（检查 nginx 容器是否在运行）"


def apply_all(reload: bool = True, timeout: float = 15.0, strict: bool = True) -> tuple[bool, str]:
    """Render everything to disk and reload nginx with automatic rollback."""
    lock = _FileLock(RELOAD_LOCK)
    lock.acquire()
    backup: Path | None = None
    try:
        configs = build_configs()
        backup = SITES_PREV
        shutil.rmtree(backup, ignore_errors=True)
        if SITES_DIR.exists():
            shutil.copytree(SITES_DIR, backup)
        try:
            _write_sites(configs)
            if not reload:
                return True, ""
            ok, error = _trigger_reload(timeout)
        except Exception as exc:  # noqa: BLE001
            if backup is not None:
                shutil.rmtree(SITES_DIR, ignore_errors=True)
                shutil.copytree(backup, SITES_DIR)
            raise exc
        if ok:
            return True, ""
        if backup is not None:
            shutil.rmtree(SITES_DIR, ignore_errors=True)
            shutil.copytree(backup, SITES_DIR)
            _trigger_reload(timeout=8)
        if strict:
            raise NginxError(error)
        return False, error
    finally:
        shutil.rmtree(SITES_PREV, ignore_errors=True)
        lock.release()


class _FileLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh = None

    def acquire(self, timeout: float = 30.0) -> None:
        import fcntl

        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a+")
        deadline = time.time() + timeout
        while True:
            try:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.time() > deadline:
                    raise NginxError("等待 nginx 配置锁超时")
                time.sleep(0.2)

    def release(self) -> None:
        if self._fh:
            import fcntl

            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            self._fh.close()
            self._fh = None
