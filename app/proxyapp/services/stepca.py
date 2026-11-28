"""step-ca JWK provisioner client (used for IP SAN certificates)."""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .. import crypto, db
from ..config import STEP_BIN, TMP_DIR
from . import certs


class StepCAError(RuntimeError):
    pass


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _clean(text: str) -> str:
    return _ANSI_RE.sub("", text or "").strip()


def _setting(key: str, default: str = "") -> str:
    return db.get_setting(key, default) or default


def configured() -> bool:
    return bool(
        _setting("step_ca_url")
        and _setting("step_provisioner")
        and _setting("step_provisioner_password_enc")
        and _setting("step_root_pem")
    )


def test_connection() -> tuple[bool, str]:
    """Validate CA URL + JWK provisioner + password without issuing a certificate."""
    if not configured():
        return False, "step-ca 配置不完整（缺少 CA URL / provisioner / 密码 / 根证书）"
    step_bin = shutil.which(STEP_BIN) or shutil.which("step")
    if not step_bin:
        return False, "容器内没有 step CLI"

    ca_url = _setting("step_ca_url")
    provisioner = _setting("step_provisioner")
    root_pem = _setting("step_root_pem")
    try:
        password = crypto.decrypt_text(_setting("step_provisioner_password_enc"))
    except crypto.SecretError as exc:
        return False, str(exc)
    if not password:
        return False, "provisioner 密码为空"

    workdir = Path(tempfile.mkdtemp(prefix="step-test-", dir=str(TMP_DIR)))
    try:
        root_file = workdir / "root.pem"
        password_file = workdir / "password.txt"
        root_file.write_text(root_pem, encoding="utf-8")
        password_file.write_text(password, encoding="utf-8")
        password_file.chmod(0o600)
        cmd = [
            step_bin,
            "ca",
            "token",
            "probe",
            "--ca-url",
            ca_url,
            "--root",
            str(root_file),
            "--provisioner",
            provisioner,
            "--provisioner-password-file",
            str(password_file),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode == 0:
            return True, f"provisioner {provisioner} 密码正确，成功生成测试 token（未签发证书）"
        detail = [line for line in _clean(proc.stderr or "").splitlines() if line.strip()]
        message = " | ".join(detail[-2:]) or f"exit {proc.returncode}"
        if "invalid password" in message.lower() or "failed to decrypt" in message.lower():
            return False, "JWK provisioner 密码不正确（无法解密 provisioner key）"
        return False, "step ca token 失败：" + message
    except subprocess.TimeoutExpired:
        return False, "step ca token 超时（30 秒）"
    except Exception as exc:  # noqa: BLE001
        return False, f"step ca token 失败：{exc}"
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def revoke(serial: str) -> tuple[bool, str]:
    """Best-effort revocation through step-ca (JWK provisioner token)."""
    if not configured():
        return False, "step-ca 配置不完整"
    step_bin = shutil.which(STEP_BIN) or shutil.which("step")
    if not step_bin:
        return False, "容器内没有 step CLI"
    ca_url = _setting("step_ca_url")
    provisioner = _setting("step_provisioner")
    root_pem = _setting("step_root_pem")
    try:
        password = crypto.decrypt_text(_setting("step_provisioner_password_enc"))
    except crypto.SecretError as exc:
        return False, str(exc)
    if not password:
        return False, "provisioner 密码为空"

    workdir = Path(tempfile.mkdtemp(prefix="step-revoke-", dir=str(TMP_DIR)))
    try:
        root_file = workdir / "root.pem"
        password_file = workdir / "password.txt"
        root_file.write_text(root_pem, encoding="utf-8")
        password_file.write_text(password, encoding="utf-8")
        password_file.chmod(0o600)

        token_cmd = [
            step_bin, "ca", "token", serial, "--revoke",
            "--ca-url", ca_url, "--root", str(root_file),
            "--provisioner", provisioner,
            "--provisioner-password-file", str(password_file),
        ]
        token_proc = subprocess.run(token_cmd, capture_output=True, text=True, timeout=30)
        if token_proc.returncode != 0:
            detail = _clean(token_proc.stderr or token_proc.stdout).splitlines()
            return False, "生成吊销 token 失败：" + (" | ".join(detail[-2:]) or f"exit {token_proc.returncode}")
        token = (token_proc.stdout or "").strip().splitlines()
        token = token[-1] if token else ""
        if not token:
            return False, "step 没有返回吊销 token"

        revoke_cmd = [
            step_bin, "ca", "revoke", serial,
            "--token", token,
            "--ca-url", ca_url,
            "--root", str(root_file),
            "--reasonCode", "0",
        ]
        proc = subprocess.run(revoke_cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode == 0:
            return True, "已在 step-ca 吊销"
        detail = _clean(proc.stderr or proc.stdout).splitlines()
        return False, "step ca revoke 失败：" + (" | ".join(detail[-3:]) or f"exit {proc.returncode}")
    except subprocess.TimeoutExpired:
        return False, "step ca revoke 超时"
    except Exception as exc:  # noqa: BLE001
        return False, f"step ca revoke 失败：{exc}"
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def issue(common_name: str, sans: list[str], days: int = 365) -> tuple[str, str, str, dict]:
    if not configured():
        raise StepCAError("step-ca 尚未配置（CA 地址 / provisioner / provisioner key）")
    step_bin = shutil.which(STEP_BIN) or shutil.which("step")
    if not step_bin:
        raise StepCAError("容器内没有 step CLI，无法签发 IP SAN 证书")

    ca_url = _setting("step_ca_url")
    provisioner = _setting("step_provisioner")
    root_pem = _setting("step_root_pem")
    try:
        provisioner_password = crypto.decrypt_text(_setting("step_provisioner_password_enc"))
    except crypto.SecretError as exc:
        raise StepCAError(str(exc)) from exc

    if not root_pem:
        raise StepCAError("step-ca 根证书未配置")
    if not provisioner_password:
        raise StepCAError("step-ca provisioner 密码为空")

    workdir = Path(tempfile.mkdtemp(prefix="step-", dir=str(TMP_DIR)))
    try:
        root_file = workdir / "root.pem"
        password_file = workdir / "password.txt"
        crt_file = workdir / "cert.pem"
        out_key_file = workdir / "key.pem"
        root_file.write_text(root_pem, encoding="utf-8")
        password_file.write_text(provisioner_password, encoding="utf-8")
        password_file.chmod(0o600)

        subject = common_name
        cmd = [
            step_bin,
            "ca",
            "certificate",
            subject,
            str(crt_file),
            str(out_key_file),
            "--force",
            "--ca-url",
            ca_url,
            "--root",
            str(root_file),
            "--provisioner",
            provisioner,
            "--provisioner-password-file",
            str(password_file),
            "--not-after",
            f"{max(1, int(days)) * 24}h",
        ]
        for san in sans:
            cmd.extend(["--san", san])

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            detail = [line for line in _clean(proc.stderr or proc.stdout or "").splitlines() if line.strip()]
            raise StepCAError("step ca certificate 失败：" + (" | ".join(detail[-3:]) or f"exit {proc.returncode}"))
        if not crt_file.exists() or not out_key_file.exists():
            raise StepCAError("step 未生成证书文件")

        pem_text = crt_file.read_text(encoding="utf-8")
        cert_list = certs.load_certificates(pem_text)
        leaf_pem = certs.cert_to_pem(cert_list[0])
        chain_pem = "".join(certs.cert_to_pem(c) for c in cert_list[1:])
        chain_pem = certs.append_root_to_chain(chain_pem, root_pem)
        key_pem = out_key_file.read_text(encoding="utf-8")
        info = certs.cert_info(cert_list[0])
        return leaf_pem, key_pem, chain_pem, info
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
