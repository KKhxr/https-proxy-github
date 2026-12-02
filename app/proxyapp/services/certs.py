"""Certificate parsing, validation and generation helpers."""
from __future__ import annotations

import ipaddress
import math
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----",
    re.DOTALL,
)
DNS_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(\*\.)?([A-Za-z0-9-]{1,63})(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class CertError(ValueError):
    pass


def split_blocks(text: str) -> list[str]:
    return [m.group(0).strip() + "\n" for m in PEM_BLOCK_RE.finditer(text or "")]


def load_certificates(pem_text: str) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    for block in split_blocks(pem_text):
        if "CERTIFICATE" not in block:
            continue
        try:
            certs.append(x509.load_pem_x509_certificate(block.encode()))
        except ValueError as exc:
            raise CertError("证书 PEM 解析失败") from exc
    if not certs:
        raise CertError("没有找到 CERTIFICATE 块")
    return certs


def load_private_key(pem_text: str):
    for block in split_blocks(pem_text):
        if "PRIVATE KEY" not in block:
            continue
        try:
            return serialization.load_pem_private_key(block.encode(), password=None)
        except ValueError as exc:
            raise CertError("私钥解析失败（暂不支持带口令的 PEM 私钥，请用 PFX 上传）") from exc
    raise CertError("没有找到 PRIVATE KEY 块")


def key_to_pem(key) -> str:
    return (
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        .decode("ascii")
    )


def cert_to_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def append_root_to_chain(chain_pem: str, root_pem: str) -> str:
    """Append the configured trust anchor to a leaf/intermediate chain.

    TLS servers normally send leaf + intermediate only, but this intranet uses
    a private CA; including the root makes the chain explicit for clients that
    can import it.  The root is only appended when it actually issued the last
    certificate in the chain.
    """
    if not (root_pem or "").strip():
        return chain_pem
    try:
        roots = load_certificates(root_pem)
        chain = load_certificates(chain_pem) if (chain_pem or "").strip() else []
    except CertError:
        return chain_pem
    known = {c.fingerprint(hashes.SHA256()) for c in chain}
    result = (chain_pem or "").strip()
    for root in roots:
        fp = root.fingerprint(hashes.SHA256())
        if fp in known:
            continue
        if chain and root.subject != chain[-1].issuer:
            continue
        block = cert_to_pem(root)
        result = (result + "\n" + block) if result else block
        chain.append(root)
        known.add(fp)
    return (result + "\n") if result else ""


def _spki_public_bytes(key) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def validate_pair(cert: x509.Certificate, key) -> None:
    if _spki_public_bytes(cert.public_key()) != _spki_public_bytes(key.public_key()):
        raise CertError("证书与私钥不匹配")


def _validity(cert, utc_attr: str, naive_attr: str):
    value = getattr(cert, utc_attr, None)
    if value is None:
        value = getattr(cert, naive_attr)
    return value


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def cert_info(cert: x509.Certificate) -> dict[str, Any]:
    try:
        sans_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = list(sans_ext.get_values_for_type(x509.DNSName))
        ips = [str(ip) for ip in sans_ext.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns, ips = [], []
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = cn_attrs[0].value if cn_attrs else ""
    not_before = _utc(_validity(cert, "not_valid_before_utc", "not_valid_before"))
    not_after = _utc(_validity(cert, "not_valid_after_utc", "not_valid_after"))
    return {
        "common_name": cn,
        "sans": dns + ips,
        "dns_sans": dns,
        "ip_sans": ips,
        "serial": format(cert.serial_number, "x"),
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(":"),
        "not_before": not_before.isoformat(timespec="seconds"),
        "not_after": not_after.isoformat(timespec="seconds"),
        "days_left": (not_after - datetime.now(timezone.utc)).days,
    }


def days_left(not_after_iso: str) -> int:
    try:
        dt = datetime.fromisoformat(not_after_iso)
    except ValueError:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - datetime.now(timezone.utc)).days


def _field(obj, key: str, default=None):
    try:
        return obj[key]
    except (KeyError, IndexError, TypeError):
        return getattr(obj, key, default)


def _parse_dt(value) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _human_remaining(seconds: float) -> tuple[str, str, str]:
    if seconds <= 0:
        return "0", "天", "已过期"
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    if days >= 730:
        years = days / 365.0
        shown = f"{years:.1f}".rstrip("0").rstrip(".")
        return shown, "年", f"{shown} 年"
    if days >= 1:
        text = f"{days} 天" + (f" {hours} 小时" if hours else "")
        return str(days), "天", text
    if hours >= 1:
        text = f"{hours} 小时" + (f" {minutes} 分钟" if minutes else "")
        return str(hours), "小时", text
    return str(max(1, minutes)), "分钟", f"{max(1, minutes)} 分钟"


def remaining_ring(cert, key: str = "") -> dict | None:
    """Data for the SVG remaining-validity ring (used by the certificate page)."""
    not_before = _parse_dt(_field(cert, "not_before"))
    not_after = _parse_dt(_field(cert, "not_after"))
    if not not_after:
        return None
    now = datetime.now(timezone.utc)
    total = (not_after - not_before).total_seconds() if not_before else 365 * 86400
    remaining = (not_after - now).total_seconds()
    percent = 0.0 if total <= 0 else max(0.0, min(100.0, remaining / total * 100.0))
    value, unit, text = _human_remaining(remaining)

    if percent >= 60:
        c1, c2 = "#10b981", "#06b6d4"
    elif percent >= 25:
        c1, c2 = "#f59e0b", "#f97316"
    else:
        c1, c2 = "#ef4444", "#b91c1c"

    circumference = 2 * math.pi * 64
    return {
        "key": key,
        "value": value,
        "unit": unit,
        "remaining_text": text,
        "percent": round(percent, 1),
        "dash": round(circumference * percent / 100.0, 2),
        "circumference": round(circumference, 2),
        "c1": c1,
        "c2": c2,
        "common_name": _field(cert, "common_name", "") or "",
        "source": _field(cert, "source", "") or "",
        "status": _field(cert, "status", "") or "",
        "not_after": not_after.isoformat(timespec="seconds"),
        "is_bootstrap": False,
    }


def _san_list(sans: list[str]) -> x509.SubjectAlternativeName:
    items: list[x509.GeneralName] = []
    for value in sans:
        value = value.strip()
        if not value:
            continue
        try:
            items.append(x509.IPAddress(ipaddress.ip_address(value)))
        except ValueError:
            items.append(x509.DNSName(value))
    if not items:
        raise CertError("至少需要一个 SAN")
    return x509.SubjectAlternativeName(items)


def generate_self_signed(
    common_name: str,
    sans: list[str],
    days: int = 3650,
    key_type: str = "rsa",
) -> tuple[str, str]:
    if key_type == "ec":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta_minutes(5))
        .not_valid_after(now + _days(days))
        .add_extension(_san_list(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    cert = builder.sign(key, hashes.SHA256())
    return cert_to_pem(cert), key_to_pem(key)


def timedelta_minutes(minutes: int):
    from datetime import timedelta

    return timedelta(minutes=minutes)


def _days(days: int):
    from datetime import timedelta

    return timedelta(days=days)


def generate_key_and_csr(common_name: str, sans: list[str], key_type: str = "rsa") -> tuple[str, str]:
    if key_type == "ec":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64])]))
        .add_extension(_san_list(sans), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key_to_pem(key), csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def load_pfx(data: bytes, password: str | None) -> tuple[str, str, str]:
    try:
        key, cert, additional = pkcs12.load_key_and_certificates(
            data, (password or "").encode("utf-8")
        )
    except Exception as exc:  # noqa: BLE001
        raise CertError("PFX/P12 解析失败，密码可能不正确") from exc
    if not key or not cert:
        raise CertError("PFX 中没有私钥或证书")
    chain = "".join(cert_to_pem(c) for c in (additional or []))
    return cert_to_pem(cert), key_to_pem(key), chain


def build_from_upload(
    cert_text: str = "",
    key_text: str = "",
    bundle_text: str = "",
    pfx_bytes: bytes | None = None,
    pfx_password: str | None = None,
) -> tuple[str, str, str, dict[str, Any]]:
    """Return (leaf_pem, key_pem, chain_pem, info) from uploaded material."""
    if pfx_bytes:
        cert_pem, key_pem, chain = load_pfx(pfx_bytes, pfx_password)
        leaf = x509.load_pem_x509_certificate(cert_pem.encode())
        validate_pair(leaf, load_private_key(key_pem))
        return cert_pem, key_pem, chain, cert_info(leaf)

    combined = "\n".join(part for part in (cert_text, key_text, bundle_text) if part)
    blocks = split_blocks(combined)
    cert_blocks = [b for b in blocks if "CERTIFICATE" in b]
    key_blocks = [b for b in blocks if "PRIVATE KEY" in b]
    if not cert_blocks:
        raise CertError("缺少证书")
    if not key_blocks:
        raise CertError("缺少私钥")

    leaf = x509.load_pem_x509_certificate(cert_blocks[0].encode())
    key = load_private_key("\n".join(key_blocks))
    validate_pair(leaf, key)
    chain = "".join(cert_blocks[1:]) if len(cert_blocks) > 1 else ""
    return cert_to_pem(leaf), key_to_pem(key), chain, cert_info(leaf)


def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_bundle(directory: Path, cert_pem: str, key_pem: str, chain_pem: str = "") -> dict[str, str]:
    directory.mkdir(parents=True, exist_ok=True)
    fullchain = cert_pem + (chain_pem or "")
    _atomic_write_text(directory / "fullchain.pem", fullchain)
    _atomic_write_text(directory / "privkey.pem", key_pem, 0o600)
    _atomic_write_text(directory / "cert.pem", cert_pem)
    _atomic_write_text(directory / "chain.pem", chain_pem or "")
    key_path = directory / "privkey.pem"
    try:
        os.chown(key_path, 0, int(os.getenv("NGINX_GID", "101")))
        key_path.chmod(0o640)
    except OSError:
        try:
            key_path.chmod(0o600)
        except OSError:
            pass
    return {
        "fullchain": str(directory / "fullchain.pem"),
        "privkey": str(directory / "privkey.pem"),
        "cert": str(directory / "cert.pem"),
        "chain": str(directory / "chain.pem"),
    }


def classify_identifier(value: str) -> tuple[str, str]:
    value = (value or "").strip().rstrip(".")
    if not value:
        raise CertError("标识符不能为空")
    try:
        ip = ipaddress.ip_address(value)
        return "ip", str(ip)
    except ValueError:
        pass
    if not DNS_RE.match(value):
        raise CertError(f"非法域名或 IP：{value}")
    return "dns", value.lower()


def identifiers_for_mapping(name: str, raw: str) -> list[dict[str, str]]:
    """Mapping name is always the first SAN; raw adds optional extra names/IPs."""
    try:
        typ, value = classify_identifier(name)
    except CertError as exc:
        raise CertError(f"映射名称要作为证书 SAN，必须是合法域名或 IP：{exc}") from exc
    result = [{"type": typ, "value": value}]
    if (raw or "").strip():
        for item in parse_identifier_list([raw]):
            if item not in result:
                result.append(item)
    return result


def parse_identifier_list(values: list[str]) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in values:
        for part in re.split(r"[,，\s]+", raw or ""):
            if not part:
                continue
            typ, value = classify_identifier(part)
            if typ == "dns" and value.startswith("*.") and len(result) > 0:
                # a wildcard must stand alone for ACME; keep it but let caller decide
                pass
            key = (typ, value)
            if key not in seen:
                seen.add(key)
                result.append({"type": typ, "value": value})
    if not result:
        raise CertError("至少填写一个域名或 IP")
    return result
