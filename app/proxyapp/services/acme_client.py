"""ACME (RFC 8555) issuance with DNS-01 / HTTP-01 and optional EAB.

Uses the `acme` package (certbot's client).  The library's ClientV2 API builds
the order from a CSR, so the key/CSR is generated before the order is created.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import re
import time
from pathlib import Path
from typing import Callable

import josepy as jose
from acme import client as acme_client
from acme import crypto_util, errors, messages
from josepy.util import ComparableX509
from acme.client import ClientNetwork
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .. import crypto, db
from ..config import ACME_DIR, CERTS_DIR, TMP_DIR
from . import certs, dnsproviders

ACCOUNT_KEY_SETTING = "acme_account_key_pem"


class AcmeError(RuntimeError):
    pass


def _setting(key: str, default: str = "") -> str:
    return db.get_setting(key, default) or default


def directory_url() -> str:
    return _setting("acme_directory", "https://127.0.0.1:9000/acme/acme/directory")


def _account_key() -> jose.JWKRSA:
    stored = _setting(ACCOUNT_KEY_SETTING)
    if stored:
        if stored.startswith("gAAAA"):
            try:
                pem = crypto.decrypt_text(stored)
            except crypto.SecretError as exc:
                raise AcmeError(str(exc)) from exc
        else:
            pem = stored
        key = serialization.load_pem_private_key(pem.encode(), password=None)
        return jose.JWKRSA(key=key)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    db.set_setting(ACCOUNT_KEY_SETTING, crypto.encrypt_text(pem))
    return jose.JWKRSA(key=key)


def _root_pem() -> str:
    root = _setting("acme_root_pem")
    if root:
        return root
    candidate = CERTS_DIR / "ca" / "root.pem"
    if candidate.exists():
        return candidate.read_text(encoding="utf-8")
    return ""


def _network() -> ClientNetwork:
    net = ClientNetwork(key=_account_key(), timeout=30)
    if _setting("acme_skip_verify") == "1":
        net.verify_ssl = False
        return net
    root = _root_pem()
    if root:
        path = TMP_DIR / "acme-root.pem"
        path.write_text(root, encoding="utf-8")
        net.verify_ssl = str(path)
    return net


def _make_client() -> tuple[acme_client.ClientV2, ClientNetwork]:
    net = _network()
    try:
        response = net.get(directory_url())
        directory = messages.Directory.from_json(response.json())
        client = acme_client.ClientV2(directory, net)
    except Exception as exc:  # noqa: BLE001
        raise AcmeError(f"无法连接 ACME 目录 {directory_url()}：{exc}") from exc
    return client, net


def revoke_cert(cert_pem: str) -> tuple[bool, str]:
    try:
        import OpenSSL.crypto

        cert = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, cert_pem.encode())
        client, net = _make_client()
        _register(client, net)
        client.revoke(ComparableX509(cert), 0)
        return True, "已在 ACME 服务端吊销"
    except Exception as exc:  # noqa: BLE001
        return False, f"ACME 吊销失败：{exc}"


def _register(client: acme_client.ClientV2, net: ClientNetwork) -> None:
    try:
        client.new_account(
            messages.NewRegistration.from_data(
                email=_setting("acme_email") or None,
                terms_of_service_agreed=True,
            )
        )
        return
    except errors.ConflictError as exc:
        # Account already exists for this key; step-ca returns 200 + Location
        # and the library raises.  Subsequent requests must use the account
        # URL as JWS "kid" instead of the bare JWK.
        location = getattr(exc, "location", None)
        if location:
            net.account = {"uri": location}
            return
        raise AcmeError(f"ACME 账号已存在但缺少 Location：{exc}") from exc
    except errors.Error as exc:
        kid = _setting("acme_eab_kid")
        hmac_b64 = ""
        stored_hmac = _setting("acme_eab_hmac_enc")
        if stored_hmac:
            try:
                hmac_b64 = crypto.decrypt_text(stored_hmac)
            except Exception:  # noqa: BLE001
                hmac_b64 = ""
        if not hmac_b64:
            hmac_b64 = _setting("acme_eab_hmac")
        if not (kid and hmac_b64):
            raise AcmeError(f"ACME 账号注册失败：{exc}") from exc
        try:
            eab = messages.ExternalAccountBinding.from_data(
                account_public_key=net.key,
                kid=kid,
                hmac_key=hmac_b64,
                directory=client.directory,
            )
            client.new_account(
                messages.NewRegistration.from_data(
                    email=_setting("acme_email") or None,
                    terms_of_service_agreed=True,
                    external_account_binding=eab,
                )
            )
        except Exception as exc2:  # noqa: BLE001
            raise AcmeError(f"ACME EAB 账号注册失败：{exc2}") from exc2


def _pick_challenge(authzr, challenge_type: str):
    for challb in authzr.body.challenges:
        if challb.typ == challenge_type:
            return challb
    return None


def _txt_value(key_authorization: str) -> str:
    digest = hashlib.sha256(key_authorization.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _acme_name(fqdn: str) -> str:
    fqdn = fqdn.strip().rstrip(".")
    if fqdn.startswith("*."):
        fqdn = fqdn[2:]
    return f"_acme-challenge.{fqdn}"


def issue(
    domains: list[str],
    challenge_type: str = "dns-01",
    manual_cb: Callable[[str, str], int] | None = None,
    wait_cb: Callable[[int, int], bool] | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict:
    domains = [d.strip().rstrip(".") for d in domains if d.strip()]
    if not domains:
        raise AcmeError("没有可签发的域名")

    def note(msg: str) -> None:
        if progress:
            try:
                progress(msg)
            except Exception:  # noqa: BLE001
                pass

    client, net = _make_client()
    _register(client, net)

    key_pem, csr_pem = certs.generate_key_and_csr(domains[0], domains)
    try:
        order = client.new_order(csr_pem.encode("ascii"))
    except errors.Error as exc:
        raise AcmeError(f"创建 ACME 订单失败：{exc}") from exc

    provider = None
    if challenge_type == "dns-01" and manual_cb is None:
        provider = dnsproviders.active_provider()
        if provider is None:
            raise AcmeError("DNS-01 需要先在设置里添加并启用一个 DNS 服务商")

    cleanup: list[tuple[str, str, str]] = []
    try:
        for authzr in order.authorizations:
            fqdn = authzr.body.identifier.value
            challb = _pick_challenge(authzr, challenge_type)
            if challb is None:
                raise AcmeError(f"{fqdn} 没有可用的 {challenge_type} 验证方式")

            try:
                response = challb.response(net.key)
            except Exception as exc:  # noqa: BLE001
                raise AcmeError(f"生成验证响应失败：{exc}") from exc
            keyauth = response.key_authorization
            note(f"处理验证：{fqdn} / {challenge_type}")

            if challenge_type == "dns-01":
                txt_value = _txt_value(keyauth)
                txt_name = _acme_name(fqdn)
                if manual_cb is not None:
                    challenge_id = manual_cb(txt_name, txt_value)
                    note(f"等待手动添加 TXT：{txt_name}")
                    if not wait_cb or not wait_cb(challenge_id, 1800):
                        raise AcmeError(f"等待手动 DNS TXT 超时：{txt_name}")
                else:
                    record_id = provider.create_txt(txt_name, txt_value)
                    cleanup.append((txt_name, txt_value, record_id))
                    note(f"已写入 TXT，等待 DNS 生效：{txt_name}")
                    resolvers = [
                        r.strip()
                        for r in (_setting("dns_resolvers") or "").split(",")
                        if r.strip()
                    ]
                    if not dnsproviders.wait_for_txt(txt_name, txt_value, resolvers, timeout=120):
                        raise AcmeError(f"DNS TXT 未生效：{txt_name}")
            elif challenge_type == "http-01":
                if _setting("acme_http01_enabled") != "1":
                    raise AcmeError("HTTP-01 默认关闭，请在设置中启用（且 CA 必须能访问 80 端口）")
                if not re.fullmatch(r"[A-Za-z0-9_-]{43}", str(challb.token or "")):
                    raise AcmeError("HTTP-01 token 格式非法")
                challenge_dir = ACME_DIR / ".well-known" / "acme-challenge"
                challenge_dir.mkdir(parents=True, exist_ok=True)
                (challenge_dir / challb.token).write_text(keyauth, encoding="utf-8")
                note(f"已写入 HTTP-01 验证文件：{challb.token}")
            else:
                raise AcmeError(f"不支持的验证方式：{challenge_type}")

            try:
                client.answer_challenge(challb, response)
            except errors.Error as exc:
                raise AcmeError(f"提交验证失败：{exc}") from exc

            note(f"等待 CA 验证：{fqdn}")
            deadline = time.time() + 120
            while True:
                authzr, _ = client.poll(authzr)
                if authzr.body.status == messages.STATUS_VALID:
                    break
                if authzr.body.status == messages.STATUS_INVALID:
                    raise AcmeError(f"{fqdn} 验证未通过")
                if time.time() > deadline:
                    raise AcmeError(f"{fqdn} 验证超时（状态 {authzr.body.status}）")
                time.sleep(3)

        note("验证通过，正在签发")
        try:
            order = client.finalize_order(
                order,
                deadline=datetime.datetime.now() + datetime.timedelta(seconds=180),
            )
        except errors.Error as exc:
            raise AcmeError(f"签发失败：{exc}") from exc

        fullchain = order.fullchain_pem
        blocks = certs.split_blocks(fullchain)
        if not blocks:
            raise AcmeError("CA 没有返回证书")
        leaf_pem = blocks[0]
        chain_pem = "".join(blocks[1:])
        chain_pem = certs.append_root_to_chain(chain_pem, _root_pem())
        info = certs.cert_info(certs.load_certificates(leaf_pem)[0])
        note("证书签发完成")
        return {
            "cert_pem": leaf_pem,
            "key_pem": key_pem,
            "chain_pem": chain_pem,
            "info": info,
            "domains": domains,
        }
    finally:
        for name, value, record_id in cleanup:
            try:
                provider.delete_txt(name, value, record_id)  # type: ignore[union-attr]
            except Exception:  # noqa: BLE001
                pass
