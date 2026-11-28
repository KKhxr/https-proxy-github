"""Runtime configuration.

Everything persistent lives under DATA_DIR so the whole service can be backed up
by copying one directory.  Environment variables are only used for bootstrap
values; most operational settings are stored in the SQLite database and edited
from the admin console.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from pathlib import Path

APP_NAME = "内网 HTTPS 代理"
APP_SLUG = "intranet-https-proxy"

DATA_DIR = Path(os.getenv("DATA_DIR", "/data")).expanduser()
APP_PORT = int(os.getenv("APP_PORT", "18081"))
HTTP_PORT = int(os.getenv("HTTP_PORT", "20080"))
PORTAL_PORT = int(os.getenv("PORTAL_PORT", "20443"))
ADMIN_PORT = int(os.getenv("ADMIN_PORT", "20943"))

COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1").strip().lower() not in {"0", "false", "no"}
SETUP_TOKEN = os.getenv("SETUP_TOKEN", "").strip()
STEP_BIN = os.getenv("STEP_BIN", "/usr/local/bin/step")

CERTS_DIR = DATA_DIR / "certs"
NGINX_DIR = DATA_DIR / "nginx"
SITES_DIR = NGINX_DIR / "sites"
LOGS_DIR = DATA_DIR / "logs"
ACME_DIR = DATA_DIR / "acme"
TMP_DIR = DATA_DIR / "tmp"
DB_PATH = DATA_DIR / "app.db"
SECRET_PATH = DATA_DIR / "secret.key"
ACCESS_LOG = LOGS_DIR / "access.log"
ACCESS_OFFSET = LOGS_DIR / ".access.offset"

SESSION_COOKIE = "proxy_session"
REMEMBER_HOURS = 48
IDLE_MINUTES = 120
PENDING_LOGIN_SECONDS = 300
SETUP_LOCK_KEY = "setup_done"

# Ports owned by the service itself; users may not map them.
RESERVED_PORTS = {HTTP_PORT, PORTAL_PORT, ADMIN_PORT, APP_PORT, 9000, 22, 80, 443, 445, 139}
MAPPING_PORT_MIN = 20000
MAPPING_PORT_MAX = 65000

DEFAULT_RENEW_DAYS = 7
MIN_RENEW_HOURS = 24
MAX_RENEW_DAYS = 365

SURFACES = {"admin", "admin-http", "portal", "direct"}


def ensure_dirs() -> None:
    for path in (DATA_DIR, CERTS_DIR, NGINX_DIR, SITES_DIR, LOGS_DIR, ACME_DIR, TMP_DIR):
        path.mkdir(parents=True, exist_ok=True)


def _load_secret() -> bytes:
    env_secret = os.getenv("APP_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    if SECRET_PATH.exists():
        value = SECRET_PATH.read_bytes().strip()
        if value:
            return value
    value = secrets.token_urlsafe(48).encode("utf-8")
    SECRET_PATH.write_bytes(value)
    try:
        SECRET_PATH.chmod(0o600)
    except OSError:
        pass
    return value


ensure_dirs()
SECRET = _load_secret()
FERNET_KEY = base64.urlsafe_b64encode(hashlib.sha256(SECRET).digest())
