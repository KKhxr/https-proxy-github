from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP_DIR))

_TMP = Path(tempfile.mkdtemp(prefix="proxy-tests-"))
os.environ["DATA_DIR"] = str(_TMP)
os.environ["APP_SECRET"] = "unit-test-secret"
os.environ["COOKIE_SECURE"] = "0"
os.environ["NGINX_SKIP_RELOAD"] = "1"
os.environ["SETUP_TOKEN"] = ""
os.environ["DISABLE_BACKGROUND"] = "1"

from proxyapp import db  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_database():
    for path in _TMP.glob("app.db*"):
        path.unlink(missing_ok=True)
    db.init_db()
    yield
