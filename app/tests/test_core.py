from __future__ import annotations

import base64
import json
import re

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from proxyapp import crypto, db
from proxyapp.main import app
from proxyapp import security
from proxyapp.services import access, accesslog, acme_client, certs, history, nginx

CSRF_RE = re.compile(r'name="_csrf" value="([^"]+)"')


def new_keypair():
    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return key, pub


def csrf(text: str) -> str:
    match = CSRF_RE.search(text)
    assert match, "csrf token missing"
    return match.group(1)


def setup_admin(client: TestClient, key, pub: str) -> None:
    response = client.post(
        "/setup",
        data={
            "username": "admin",
            "password": "Passw0rdTest",
            "confirm": "Passw0rdTest",
            "public_key_pem": pub,
        },
    )
    assert response.status_code == 200
    assert response.json()["ok"] is True


def admin_key_login(key, persist: str = "0") -> TestClient:
    client = TestClient(app)
    response = client.post(
        "/login",
        data={"username": "admin", "password": "Passw0rdTest", "persist": persist},
        headers={"X-Proxy-Surface": "admin"},
    )
    pending = re.search(r'name="pending_id" value="([^"]+)"', response.text)
    assert pending
    nonce = json.loads(
        re.search(r'signWithKey\(text, ("(?:[^"\\]|\\.)*")\)', response.text).group(1)
    )
    signature = base64.b64encode(
        key.sign(nonce.encode(), ec.ECDSA(hashes.SHA256()))
    ).decode()
    response = client.post(
        "/login/key",
        data={"pending_id": pending.group(1), "signature": signature, "next": "/"},
        headers={"X-Proxy-Surface": "admin"},
    )
    assert response.url.path == "/admin"
    return client


def test_about_page_shows_version_author_and_repos():
    with TestClient(app) as client:
        response = client.get("/about")
        assert response.status_code == 200
        assert "KKhxr" in response.text
        assert "v1.1" in response.text
        assert "github.com/KKhxr/https-proxy" in response.text
        assert "gitee.com/KKhxr/https-proxy" in response.text
        assert "热爱电学的小朋友" in response.text
        assert "space.bilibili.com/3546940740470917" in response.text


def test_version_endpoint_and_health_header():
    with TestClient(app) as client:
        response = client.get("/version")
        assert response.status_code == 200
        data = response.json()
        assert data["version"] == "v1.1"
        assert data["author"] == "KKhxr"
        assert data["github"] == "https://github.com/KKhxr/https-proxy"
        assert data["bilibili"] == "热爱电学的小朋友"
        assert data["bilibili_url"] == "https://space.bilibili.com/3546940740470917"
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.headers.get("x-app-version") == "v1.1"


def test_mapping_surface_is_denied():
    with TestClient(app) as client:
        response = client.get("/about", headers={"X-Proxy-Surface": "mapping"})
        assert response.status_code == 404
        response = client.get("/healthz", headers={"X-Proxy-Surface": "mapping"})
        assert response.status_code == 404


def test_setup_and_admin_dashboard():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        response = client.get("/admin")
        assert response.status_code == 200
        assert "概览" in response.text
        assert "admin" in response.text


def test_admin_login_with_key():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
    client = admin_key_login(key)
    assert client.get("/admin/users").status_code == 200


def test_login_rejects_wrong_password():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
    client = TestClient(app)
    response = client.post(
        "/login",
        data={"username": "admin", "password": "wrong-password"},
        headers={"X-Proxy-Surface": "admin"},
    )
    assert "用户名或密码错误" in response.text


def test_user_port_and_mapping_flow():
    key, pub = new_keypair()
    with TestClient(app) as admin:
        setup_admin(admin, key, pub)
        response = admin.get("/admin")
        response = admin.post(
            "/admin/users",
            data={"_csrf": csrf(response.text), "username": "alice", "password": "AlicePass1"},
        )
        assert response.status_code == 200

    with TestClient(app) as user:
        user.post(
            "/login",
            data={"username": "alice", "password": "AlicePass1"},
            headers={"X-Proxy-Surface": "portal"},
        )
        page = user.get("/portal/password", headers={"X-Proxy-Surface": "portal"})
        response = user.post(
            "/portal/password",
            data={
                "_csrf": csrf(page.text),
                "current_password": "AlicePass1",
                "new_password": "AlicePass2",
                "confirm": "AlicePass2",
            },
            headers={"X-Proxy-Surface": "portal"},
        )
        assert response.status_code == 200
        page = user.get("/portal", headers={"X-Proxy-Surface": "portal"})
        response = user.post(
            "/portal/ports",
            data={"_csrf": csrf(page.text), "port": "30002", "purpose": "demo"},
            headers={"X-Proxy-Surface": "portal"},
        )
        assert response.status_code == 200

    admin = admin_key_login(key)
    page = admin.get("/admin/ports")
    response = admin.post("/admin/ports/requests/1/approve", data={"_csrf": csrf(page.text)})
    assert response.status_code == 200
    assert db.query_one("SELECT 1 FROM ports WHERE port = 30002")

    with TestClient(app) as user:
        user.post(
            "/login",
            data={"username": "alice", "password": "AlicePass2"},
            headers={"X-Proxy-Surface": "portal"},
        )
        page = user.get("/portal/mappings/new", headers={"X-Proxy-Surface": "portal"})
        response = user.post(
            "/portal/mappings",
            data={
                "_csrf": csrf(page.text),
                "port": "30002",
                "name": "demo",
                "mode": "http-http",
                "upstream": "http://127.0.0.1:8081",
                "public_host": "demo.lan",
                "public_path": "/",
                "identifiers": "",
            },
            headers={"X-Proxy-Surface": "portal"},
        )
        assert response.status_code == 200

        created = db.query_one("SELECT * FROM mappings WHERE port = 30002")
        assert created["status"] == "pending_approval"
        edit_page = user.get(
            f"/portal/mappings/{created['id']}/edit", headers={"X-Proxy-Surface": "portal"}
        )
        assert edit_page.status_code == 200
        response = user.post(
            f"/portal/mappings/{created['id']}/edit",
            data={
                "_csrf": csrf(edit_page.text),
                "name": "demo2",
                "mode": "http-http",
                "upstream": "http://127.0.0.1:8082",
                "public_host": "demo2.lan",
                "public_path": "/",
                "upstream_tls_verify": "",
            },
            headers={"X-Proxy-Surface": "portal"},
        )
        assert response.status_code == 200

    mapping = db.query_one("SELECT * FROM mappings WHERE port = 30002")
    assert mapping and mapping["status"] == "pending_approval"

    admin = admin_key_login(key)
    page = admin.get("/admin/mappings")
    response = admin.post(
        f"/admin/mappings/{mapping['id']}/approve", data={"_csrf": csrf(page.text)}
    )
    assert response.status_code == 200
    mapping = db.query_one("SELECT * FROM mappings WHERE port = 30002")
    assert mapping and mapping["status"] == "active"
    assert mapping["name"] == "demo2"
    assert mapping["upstream"] == "http://127.0.0.1:8082"
    assert "demo2" in user.get("/portal", headers={"X-Proxy-Surface": "portal"}).text


def test_nginx_config_contains_mapping():
    key, pub = new_keypair()
    with TestClient(app) as admin:
        setup_admin(admin, key, pub)
    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status, created_at, updated_at)
           VALUES (1, 'demo', 30010, 'http-http', '/', 'http://127.0.0.1:8081', 'active', ?, ?)""",
        (db.now_iso(), db.now_iso()),
    )
    configs = nginx.build_configs()
    content = configs[f"40-mapping-{mapping_id}.conf"]
    assert "listen 30010;" in content
    assert "proxy_pass http://127.0.0.1:8081;" in content


def test_upstream_and_path_validation():
    with pytest.raises(nginx.NginxError):
        nginx.validate_upstream("http://127.0.0.1:8080; include /etc/passwd")
    with pytest.raises(nginx.NginxError):
        nginx.validate_upstream("ftp://127.0.0.1")
    with pytest.raises(nginx.NginxError):
        nginx.normalize_path("/../../etc/passwd")
    assert nginx.normalize_path("app") == "/app"


def test_self_signed_certificate_and_pair():
    cert_pem, key_pem = certs.generate_self_signed("demo.lan", ["demo.lan", "192.0.2.10"])
    leaf = certs.load_certificates(cert_pem)[0]
    info = certs.cert_info(leaf)
    assert "demo.lan" in info["dns_sans"]
    assert "192.0.2.10" in info["ip_sans"]
    certs.validate_pair(leaf, certs.load_private_key(key_pem))
    other = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(certs.CertError):
        certs.validate_pair(leaf, other)


def test_identifier_parsing():
    parsed = certs.parse_identifier_list(["demo.lan,192.0.2.10", "*.example.com"])
    assert {"type": "dns", "value": "demo.lan"} in parsed
    assert {"type": "ip", "value": "192.0.2.10"} in parsed
    assert {"type": "dns", "value": "*.example.com"} in parsed
    with pytest.raises(certs.CertError):
        certs.parse_identifier_list(["not a domain!"])


def test_acme_dns_value_and_name():
    keyauth = "abc.def"
    expected = base64.urlsafe_b64encode(
        __import__("hashlib").sha256(keyauth.encode()).digest()
    ).rstrip(b"=").decode()
    assert acme_client._txt_value(keyauth) == expected
    assert acme_client._acme_name("*.example.com") == "_acme-challenge.example.com"


def test_cert_history_snapshot_and_restore():
    from proxyapp.config import CERTS_DIR

    cert_a, key_a = certs.generate_self_signed("a.lan", ["a.lan"])
    paths = certs.write_bundle(CERTS_DIR / "mappings" / "99", cert_a, key_a)
    cert_id = db.execute(
        """INSERT INTO certs(kind, source, common_name, sans, status, created_at,
               cert_path, key_path, chain_path, not_after, fingerprint)
           VALUES ('mapping', 'upload', 'a.lan', '["a.lan"]', 'active', ?, ?, ?, ?, ?, ?)""",
        (db.now_iso(), paths["fullchain"], paths["privkey"], paths["chain"], "2030-01-01T00:00:00+00:00", "aa"),
    )
    row = db.query_one("SELECT * FROM certs WHERE id = ?", (cert_id,))
    history_id = history.snapshot(row, "test snapshot")
    assert history_id

    cert_b, key_b = certs.generate_self_signed("b.lan", ["b.lan"])
    certs.write_bundle(CERTS_DIR / "mappings" / "99", cert_b, key_b)
    ok, error = history.restore(history_id)
    assert ok, error
    restored = (CERTS_DIR / "mappings" / "99" / "fullchain.pem").read_text()
    assert "a.lan" in certs.cert_info(certs.load_certificates(restored)[0])["dns_sans"]


def test_mapping_access_token_flow():
    token = "token12345"
    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status,
               access_enabled, access_token_hash, access_token_ver, created_at, updated_at)
           VALUES (1, 'secure', 30030, 'http-http', '/', 'http://127.0.0.1:8081', 'active',
                   1, ?, 1, ?, ?)""",
        (access.hash_token(token), db.now_iso(), db.now_iso()),
    )
    headers = {"X-Mapping-Port": "30030"}
    with TestClient(app, follow_redirects=False) as client:
        assert client.get("/internal/mapping-auth", headers=headers).status_code == 401
        assert (
            client.get(
                "/internal/mapping-auth", headers={**headers, "X-Access-Token": token}
            ).status_code
            == 204
        )
        assert (
            client.get(
                "/internal/mapping-auth", headers={**headers, "Authorization": f"Bearer {token}"}
            ).status_code
            == 204
        )
        page = client.get("/mapping-access", headers=headers)
        assert page.status_code == 200
        assert "访问验证" in page.text
        response = client.post(
            "/mapping-access",
            data={"token": token, "next": "/hello?a=1"},
            headers=headers,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "http://testserver:30030/hello?a=1"
        assert client.cookies.get(f"proxy_access_{mapping_id}")
        assert client.get("/internal/mapping-auth", headers=headers).status_code == 204

    with TestClient(app, follow_redirects=False) as wrong:
        assert (
            wrong.post(
                "/mapping-access",
                data={"token": "wrong-token", "next": "/"},
                headers=headers,
            ).status_code
            == 401
        )


def test_http_mapping_uses_https_token_page():
    token = "token12345"
    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status,
               access_enabled, access_token_hash, access_token_ver, created_at, updated_at)
           VALUES (1, 'http-token', 30092, 'http-http', '/', 'http://127.0.0.1:8081', 'active',
                   1, ?, 1, ?, ?)""",
        (access.hash_token(token), db.now_iso(), db.now_iso()),
    )
    with TestClient(app, follow_redirects=False) as client:
        page = client.get("/access?port=30092&next=/hello?a=1")
        assert page.status_code == 200
        assert "访问验证" in page.text
        response = client.post(
            "/access",
            data={"port": "30092", "token": token, "next": "/hello?a=1"},
        )
        assert response.status_code == 303
        assert response.headers["location"] == "http://testserver:30092/hello?a=1"
        assert "Secure" not in response.headers.get("set-cookie", "")
        assert client.cookies.get(f"proxy_access_{mapping_id}")
        assert (
            client.get(
                "/internal/mapping-auth", headers={"X-Mapping-Port": "30092"}
            ).status_code
            == 204
        )


def test_stale_and_expired_access_cookies_prompt_reentry():
    import time
    from unittest.mock import patch

    token = "token12345"
    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status,
               access_enabled, access_token_hash, access_token_ver, token_page_https,
               created_at, updated_at)
           VALUES (1, 'stale-token', 30088, 'http-http', '/', 'http://127.0.0.1:8081', 'active',
                   1, ?, 1, 1, ?, ?)""",
        (access.hash_token(token), db.now_iso(), db.now_iso()),
    )
    with TestClient(app, follow_redirects=False) as client:
        response = client.post(
            "/access", data={"port": "30088", "token": token, "next": "/"}
        )
        assert response.status_code == 303
        cookie_name = access.cookie_name(mapping_id)
        cookie_value = client.cookies.get(cookie_name)
        assert cookie_value
        db.execute(
            "UPDATE mappings SET access_token_ver=2, access_token_hash=? WHERE id=?",
            (access.hash_token("token67890"), mapping_id),
        )
        page = client.get("/access?port=30088", cookies={cookie_name: cookie_value})
        assert page.status_code == 200
        assert "访问令牌已被创建者更新" in page.text
        assert "重新输入新令牌" in page.text

    row = db.query_one("SELECT * FROM mappings WHERE id=?", (mapping_id,))
    with patch("time.time", return_value=time.time() - 8 * 24 * 3600):
        expired = access.issue_cookie(row)
    with TestClient(app, follow_redirects=False) as expired_client:
        page = expired_client.get(
            "/access?port=30088", cookies={cookie_name: expired}
        )
        assert page.status_code == 200
        assert "令牌验证已过期" in page.text
        assert "重新输入访问令牌" in page.text


def test_access_remember_me_controls_cookie_lifetime():
    token = "token12345"
    db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status,
               access_enabled, access_token_hash, access_token_ver, token_page_https,
               created_at, updated_at)
           VALUES (1, 'remember-token', 30089, 'http-http', '/', 'http://127.0.0.1:8081', 'active',
                   1, ?, 1, 1, ?, ?)""",
        (access.hash_token(token), db.now_iso(), db.now_iso()),
    )
    data = {"port": "30089", "token": token, "next": "/"}
    with TestClient(app, follow_redirects=False) as remembered:
        response = remembered.post("/access", data={**data, "remember": "on"})
        assert response.status_code == 303
        assert "Max-Age=604800" in response.headers.get("set-cookie", "")
    with TestClient(app, follow_redirects=False) as session_only:
        response = session_only.post("/access", data=data)
        assert response.status_code == 303
        assert "Max-Age" not in response.headers.get("set-cookie", "")


def test_legacy_fernet_ciphertext_still_decrypts():
    from cryptography.fernet import Fernet
    from proxyapp.config import LEGACY_FERNET_KEY

    token = Fernet(LEGACY_FERNET_KEY).encrypt(b"legacy-secret").decode("ascii")
    assert crypto.decrypt_text(token) == "legacy-secret"
    assert crypto.decrypt_text(crypto.encrypt_text("new-secret")) == "new-secret"


def test_public_host_conflict_detection():
    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_host, public_path, upstream, status, created_at, updated_at)
           VALUES (1, 'conflict', 30090, 'https-http', 'conflict.lan', '/', 'http://127.0.0.1:8081',
                   'active', ?, ?)""",
        (db.now_iso(), db.now_iso()),
    )
    assert nginx.host_path_conflict("conflict.lan", "/") == mapping_id
    assert nginx.host_path_conflict("conflict.lan", "/", mapping_id) is None


def test_upstream_and_redirect_hardening():
    with pytest.raises(nginx.NginxError):
        nginx.validate_upstream("http://x.invalid/")
    with pytest.raises(nginx.NginxError):
        nginx.validate_upstream("http://169.254.169.254/")
    with pytest.raises(nginx.NginxError):
        nginx.validate_upstream("http://127.0.0.1:20943/")
    assert nginx.validate_upstream("http://127.0.0.1:3782/") == "http://127.0.0.1:3782/"
    with pytest.raises(nginx.NginxError):
        nginx.validate_public_host("a" * 101)
    assert access.safe_next("/\\evil.com") == "/"


def test_nginx_access_config():
    nginx.ensure_bootstrap_cert()
    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status,
               access_enabled, access_token_hash, access_token_ver, created_at, updated_at)
           VALUES (1, 'secure', 30031, 'http-http', '/', 'http://127.0.0.1:8081', 'active',
                   1, ?, 1, ?, ?)""",
        (access.hash_token("token12345"), db.now_iso(), db.now_iso()),
    )
    cfg = nginx.build_configs()[f"40-mapping-{mapping_id}.conf"]
    assert "auth_request /__proxy_auth;" in cfg
    assert "location = /__proxy_auth" in cfg
    assert 'X-Proxy-Surface "mapping"' in cfg
    assert 'X-Mapping-Port ""' in cfg
    assert "location @proxy_login_https" in cfg
    assert "https://$host:20443/access?port=30031&next=$uri" in cfg
    assert "location = /__proxy_login" not in cfg
    assert "X-Mapping-Port 30031" in cfg


def test_nginx_access_local_token_page_when_https_unchecked():
    nginx.ensure_bootstrap_cert()
    mapping_id = db.execute(
        """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status,
               access_enabled, access_token_hash, access_token_ver, token_page_https,
               created_at, updated_at)
           VALUES (1, 'local-token', 30032, 'http-http', '/', 'http://127.0.0.1:8081', 'active',
                   1, ?, 1, 0, ?, ?)""",
        (access.hash_token("token12345"), db.now_iso(), db.now_iso()),
    )
    cfg = nginx.build_configs()[f"40-mapping-{mapping_id}.conf"]
    assert "location = /__proxy_login" in cfg
    assert "error_page 401 = /__proxy_login;" in cfg
    assert "@proxy_login_https" not in cfg


def test_remaining_ring():
    cert_pem, _ = certs.generate_self_signed("ring.lan", ["ring.lan"], days=30)
    info = certs.cert_info(certs.load_certificates(cert_pem)[0])
    ring = certs.remaining_ring(info, "portal")
    assert ring is not None
    assert ring["unit"] == "天"
    assert 0 < ring["percent"] <= 100
    assert ring["c1"].startswith("#") and ring["c2"].startswith("#")
    assert "天" in ring["remaining_text"]

    expired_pem, _ = certs.generate_self_signed("old.lan", ["old.lan"], days=0)
    expired = certs.cert_info(certs.load_certificates(expired_pem)[0])
    ring2 = certs.remaining_ring(expired, "admin")
    assert ring2 is not None
    assert ring2["remaining_text"] == "已过期"
    assert ring2["percent"] == 0


def test_append_root_and_root_download():
    root_pem, _ = certs.generate_self_signed("Test Root", ["root.local"], days=3650)
    chain = certs.append_root_to_chain("", root_pem)
    assert len(certs.load_certificates(chain)) == 1
    chain2 = certs.append_root_to_chain(chain, root_pem)
    assert len(certs.load_certificates(chain2)) == 1

    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        assert client.get("/ca/root.pem").status_code == 404
        db.set_setting("step_root_pem", root_pem)
        response = client.get("/ca/root.pem")
        assert response.status_code == 200
        assert "BEGIN CERTIFICATE" in response.text


def test_remote_admin_ip_setting_validation():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        page = client.get("/admin/settings")
        token = csrf(page.text)
        response = client.post(
            "/admin/settings",
            data={"_csrf": token, "remote_admin_ip": "not-an-ip"},
        )
        assert "远程管理 IP 不合法" in response.text
        assert not db.get_setting("remote_admin_ip")

        response = client.post(
            "/admin/settings",
            data={"_csrf": token, "remote_admin_ip": "203.0.113.10"},
        )
        assert response.status_code == 200
        assert db.get_setting("remote_admin_ip") == "203.0.113.10"
        assert "203.0.113.10" in client.get("/admin/settings").text


def test_flash_message_uses_cookie_and_auto_refreshes():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        page = client.get("/admin/users")
        response = client.post(
            "/admin/users",
            data={"_csrf": csrf(page.text), "username": "flashuser", "password": "FlashPass1"},
        )
        assert response.status_code == 200
        assert "用户已创建" in response.text
        assert "?ok=" not in str(response.url)
        assert "setTimeout" in response.text and "2000" in response.text
        assert "用户已创建" not in client.get("/admin/users").text


def test_mapping_name_is_first_certificate_san():
    identifiers = certs.identifiers_for_mapping("app", "192.0.2.10")
    assert identifiers[0] == {"type": "dns", "value": "app"}
    assert identifiers[1] == {"type": "ip", "value": "192.0.2.10"}
    assert len(certs.identifiers_for_mapping("app", "")) == 1
    with pytest.raises(certs.CertError):
        certs.identifiers_for_mapping("我的 博客", "")


def test_clear_logs_keeps_full_backup():
    import time
    from pathlib import Path

    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        db.execute(
            """INSERT INTO access_log(ts, mapping_id, port, remote, method, uri, status, bytes, host, ua)
               VALUES (?, NULL, 30001, '192.0.2.1', 'GET', '/demo', 200, 123, 'demo.lan', 'test')""",
            (time.time(),),
        )
        accesslog.ACCESS_LOG.parent.mkdir(parents=True, exist_ok=True)
        accesslog.ACCESS_LOG.write_text(
            '{"ts":%d,"port":30001,"uri":"/demo"}\n' % int(time.time()),
            encoding="utf-8",
        )
        page = client.get("/admin/logs")
        assert "清除日志" in page.text
        response = client.post("/admin/logs/clear", data={"_csrf": csrf(page.text)})
        assert response.status_code == 200
        row = db.query_one("SELECT COUNT(*) AS n, COALESCE(SUM(archived),0) AS a FROM access_log")
        assert row["n"] == 1
        assert row["a"] == 1
        summary = accesslog.summary(24)
        assert summary["total"] == 1
        assert summary["bytes"] == 123
        assert summary["recent"] == []

    backups = sorted((accesslog.LOGS_DIR / "backup").glob("access-log-*.jsonl"))
    assert backups
    assert "/demo" in backups[-1].read_text(encoding="utf-8")
    raw_backups = sorted((accesslog.LOGS_DIR / "backup").glob("nginx-access-*.log"))
    assert raw_backups and "/demo" in raw_backups[-1].read_text(encoding="utf-8")


def test_cert_approval_sets_validity_and_auto_renew(monkeypatch):
    from proxyapp.routes import admin as admin_routes

    monkeypatch.setattr(admin_routes.tasks, "start_issue", lambda request_id: True)
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        mapping_id = db.execute(
            """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status, created_at, updated_at)
               VALUES (1, 'approve-days', 30087, 'https-http', '/', 'http://127.0.0.1:8081',
                       'pending_cert', ?, ?)""",
            (db.now_iso(), db.now_iso()),
        )
        request_id = db.execute(
            """INSERT INTO cert_requests(user_id, mapping_id, identifiers, source, status, note, created_at)
               VALUES (1, ?, ?, 'step', 'pending', '', ?)""",
            (mapping_id, '[{"type": "ip", "value": "192.0.2.10"}]', db.now_iso()),
        )
        page = client.get("/admin/certs")
        token = csrf(page.text)
        response = client.post(
            f"/admin/certs/requests/{request_id}/approve",
            data={"_csrf": token, "days": "0"},
        )
        assert response.status_code == 200
        assert "1–356" in response.text
        assert db.query_one("SELECT status FROM cert_requests WHERE id=?", (request_id,))["status"] == "pending"

        response = client.post(
            f"/admin/certs/requests/{request_id}/approve",
            data={"_csrf": token, "days": "30", "auto_renew": "on"},
        )
        assert response.status_code == 200
        row = db.query_one("SELECT status, days, auto_renew FROM cert_requests WHERE id=?", (request_id,))
        assert row["status"] == "approved"
        assert row["days"] == 30
        assert row["auto_renew"] == 1


def test_admin_key_login_keeps_persistence_choice():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
    admin_key_login(key, persist="604800")
    row = db.query_one(
        "SELECT persist_seconds FROM sessions WHERE user_id=1 ORDER BY created_at DESC LIMIT 1"
    )
    assert row["persist_seconds"] == 604800


def test_login_persistence_options():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
    user_id = db.execute(
        """INSERT INTO users(username, password_hash, role, active, must_change_password,
               credential_epoch, created_at, updated_at)
           VALUES ('persistuser', ?, 'user', 1, 0, 1, ?, ?)""",
        (security.hash_password("PersistPass1"), db.now_iso(), db.now_iso()),
    )
    for value, expected_max_age in ((0, None), (7200, 7200), (604800, 604800)):
        with TestClient(app, follow_redirects=False) as client:
            response = client.post(
                "/login",
                data={
                    "username": "persistuser",
                    "password": "PersistPass1",
                    "persist": str(value),
                    "next": "/",
                },
                headers={"X-Proxy-Surface": "portal"},
            )
            assert response.status_code == 303
            set_cookie = response.headers.get("set-cookie", "")
            if expected_max_age is None:
                assert "Max-Age" not in set_cookie
            else:
                assert f"Max-Age={expected_max_age}" in set_cookie
            row = db.query_one(
                "SELECT persist_seconds FROM sessions WHERE user_id=? ORDER BY created_at DESC LIMIT 1",
                (user_id,),
            )
            assert row["persist_seconds"] == value


def test_admin_mapping_approval_queues_certificate():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        mapping_id = db.execute(
            """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status, created_at, updated_at)
               VALUES (1, 'approve-map', 30084, 'https-http', '/', 'http://127.0.0.1:8081',
                       'pending_approval', ?, ?)""",
            (db.now_iso(), db.now_iso()),
        )
        request_id = db.execute(
            """INSERT INTO cert_requests(user_id, mapping_id, identifiers, source, status, note, created_at)
               VALUES (1, ?, ?, 'step', 'waiting_mapping', '', ?)""",
            (mapping_id, '[{"type": "ip", "value": "192.0.2.30"}]', db.now_iso()),
        )
        page = client.get("/admin/mappings")
        assert "批准映射" in page.text
        response = client.post(
            f"/admin/mappings/{mapping_id}/approve", data={"_csrf": csrf(page.text)}
        )
        assert response.status_code == 200
        assert db.query_one("SELECT status FROM mappings WHERE id=?", (mapping_id,))["status"] == "pending_cert"
        assert db.query_one("SELECT status FROM cert_requests WHERE id=?", (request_id,))["status"] == "pending"


def test_portal_cert_san_custom_and_replace(monkeypatch):
    from proxyapp.routes import admin as admin_routes

    monkeypatch.setattr(admin_routes.stepca, "configured", lambda: True)
    called = {}
    monkeypatch.setattr(
        admin_routes.tasks,
        "start_portal_cert",
        lambda replace_old=False: called.setdefault("replace_old", replace_old) or True,
    )
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        page = client.get("/admin/certs")
        assert page.status_code == 200
        assert 'name="portal_common_name"' in page.text
        response = client.post(
            "/admin/certs/portal-replace",
            data={
                "_csrf": csrf(page.text),
                "portal_common_name": "portal.example.lan",
                "portal_sans": "192.0.2.20",
            },
        )
        assert response.status_code == 200
        assert called.get("replace_old") is True
        assert db.get_setting("portal_common_name") == "portal.example.lan"
        assert db.get_setting("portal_sans") == "192.0.2.20"
        assert "吊销旧门户证书并重签" in response.text

        monkeypatch.setattr(admin_routes.stepca, "test_connection", lambda: (True, ""))
        monkeypatch.setattr(admin_routes.tasks, "start_admin_cert", lambda: True)
        page = client.get("/admin/certs")
        response = client.post(
            "/admin/certs/admin-issue",
            data={
                "_csrf": csrf(page.text),
                "admin_common_name": "admin.example.lan",
                "admin_sans": "192.0.2.21",
            },
        )
        assert response.status_code == 200
        assert db.get_setting("admin_common_name") == "admin.example.lan"
        assert db.get_setting("admin_sans") == "192.0.2.21"


def test_admin_revoke_mapping_and_certificate():
    from proxyapp.config import CERTS_DIR

    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        mapping_id = db.execute(
            """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status, created_at, updated_at)
               VALUES (1, 'revoke-test', 30094, 'http-http', '/', 'http://127.0.0.1:8081',
                       'active', ?, ?)""",
            (db.now_iso(), db.now_iso()),
        )
        cert_pem, key_pem = certs.generate_self_signed("revoke.lan", ["revoke.lan"])
        paths = certs.write_bundle(CERTS_DIR / "mappings" / str(mapping_id), cert_pem, key_pem)
        cert_id = db.execute(
            """INSERT INTO certs(owner_user_id, mapping_id, kind, source, common_name, sans, serial,
                   fingerprint, not_before, not_after, cert_path, key_path, chain_path, status, created_at)
               VALUES (1, ?, 'mapping', 'upload', 'revoke.lan', '[]', '', '', '', '', ?, ?, ?, 'active', ?)""",
            (mapping_id, paths["fullchain"], paths["privkey"], paths["chain"], db.now_iso()),
        )
        db.execute("UPDATE mappings SET cert_id = ? WHERE id = ?", (cert_id, mapping_id))
        page = client.get("/admin/mappings")
        response = client.post(
            f"/admin/mappings/{mapping_id}/revoke", data={"_csrf": csrf(page.text)}
        )
        assert response.status_code == 200
        assert not db.query_one("SELECT 1 FROM mappings WHERE id = ?", (mapping_id,))
        assert not db.query_one("SELECT 1 FROM certs WHERE id = ?", (cert_id,))
        assert not (CERTS_DIR / "mappings" / str(mapping_id)).exists()


def test_admin_sees_pending_cert_approval():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        mapping_id = db.execute(
            """INSERT INTO mappings(user_id, name, port, mode, public_path, upstream, status, created_at, updated_at)
               VALUES (1, 'pending', 30095, 'https-http', '/', 'http://127.0.0.1:8081',
                       'pending_cert', ?, ?)""",
            (db.now_iso(), db.now_iso()),
        )
        db.execute(
            """INSERT INTO cert_requests(user_id, mapping_id, identifiers, source, status, note, created_at)
               VALUES (1, ?, ?, 'step', 'pending', '', ?)""",
            (mapping_id, '[{"type": "ip", "value": "192.0.2.10"}]', db.now_iso()),
        )
        certs_page = client.get("/admin/certs")
        assert "批准" in certs_page.text
        assert "192.0.2.10" in certs_page.text
        mappings_page = client.get("/admin/mappings")
        assert "批准证书" in mappings_page.text
        assert "待审批证书" in mappings_page.text


def test_settings_test_page_renders():
    key, pub = new_keypair()
    with TestClient(app) as client:
        setup_admin(client, key, pub)
        response = client.get("/admin/settings/test-step")
        assert response.status_code == 200
        assert "step-ca / ACME 连接测试" in response.text
        assert "step-ca URL" in response.text


def test_password_policy():
    from proxyapp import security

    assert security.password_problem("short") is not None
    assert security.password_problem("alllowercase1") is not None
    assert security.password_problem("GoodPassw0rd") is None
