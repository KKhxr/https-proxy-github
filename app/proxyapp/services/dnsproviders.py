"""DNS-01 providers.

Only the TXT record operations needed by ACME are implemented.  Provider
credentials are stored encrypted in SQLite (see crypto.py).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import dns.name
import dns.query
import dns.resolver
import dns.tsig
import dns.tsigkeyring
import dns.update
import httpx

from .. import crypto, db


class DNSError(RuntimeError):
    pass


def _zone_suffix_match(fqdn: str, zones: list[str]) -> str:
    fqdn = fqdn.rstrip(".").lower()
    candidates = [z.rstrip(".").lower() for z in zones if z]
    matches = [z for z in candidates if fqdn == z or fqdn.endswith("." + z)]
    if not matches:
        raise DNSError(f"找不到 {fqdn} 对应的 DNS 区域，请检查服务商账号权限")
    return max(matches, key=len)


def _relative(fqdn: str, zone: str) -> str:
    fqdn = fqdn.rstrip(".")
    zone = zone.rstrip(".")
    if fqdn == zone:
        return "@"
    return fqdn[: -(len(zone) + 1)]


def wait_for_txt(fqdn: str, value: str, resolvers: list[str] | None = None, timeout: int = 120) -> bool:
    nameservers = resolvers or ["223.5.5.5", "1.1.1.1"]
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = nameservers
    resolver.timeout = 3
    resolver.lifetime = 3
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            answer = resolver.resolve(fqdn, "TXT")
            for rdata in answer:
                joined = "".join(part.decode("utf-8", "ignore") for part in rdata.strings)
                if joined.strip() == value.strip():
                    return True
        except Exception:  # noqa: BLE001 - NXDOMAIN / timeout are expected while propagating
            pass
        time.sleep(3)
    return False


class BaseProvider:
    type = ""

    def __init__(self, config: dict) -> None:
        self.config = config or {}

    def find_zone(self, fqdn: str) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    def create_txt(self, fqdn: str, value: str, ttl: int = 60) -> str:
        raise NotImplementedError

    def delete_txt(self, fqdn: str, value: str, record_id: str = "") -> None:
        raise NotImplementedError


class AliyunProvider(BaseProvider):
    type = "aliyun"
    endpoint = "https://alidns.aliyuncs.com/"

    def __init__(self, config: dict) -> None:
        super().__init__(config)
        self.key_id = self.config.get("access_key_id", "")
        self.key_secret = self.config.get("access_key_secret", "")
        if not self.key_id or not self.key_secret:
            raise DNSError("阿里云 DNS 缺少 AccessKey")
        self._zones: list[str] | None = None

    def _sign(self, params: dict) -> dict:
        params = dict(params)
        params.update(
            {
                "AccessKeyId": self.key_id,
                "Action": params["Action"],
                "Format": "JSON",
                "SignatureMethod": "HMAC-SHA1",
                "SignatureNonce": uuid.uuid4().hex,
                "SignatureVersion": "1.0",
                "Timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "Version": "2015-01-09",
            }
        )
        canonical = "&".join(
            f"{quote(str(k), safe='~')}={quote(str(v), safe='~')}" for k, v in sorted(params.items())
        )
        string_to_sign = "GET&%2F&" + quote(canonical, safe="~")
        digest = hmac.new(
            (self.key_secret + "&").encode(), string_to_sign.encode(), hashlib.sha1
        ).digest()
        params["Signature"] = base64.b64encode(digest).decode()
        return params

    def _call(self, action: str, **kwargs):
        params = self._sign({"Action": action, **kwargs})
        try:
            resp = httpx.get(self.endpoint, params=params, timeout=20)
        except httpx.HTTPError as exc:
            raise DNSError(f"阿里云 DNS 请求失败：{exc}") from exc
        try:
            data = resp.json()
        except ValueError as exc:
            raise DNSError("阿里云 DNS 返回非 JSON") from exc
        if resp.status_code >= 400 or "Code" in data:
            raise DNSError(f"阿里云 DNS 错误：{data.get('Code')} {data.get('Message')}")
        return data

    def find_zone(self, fqdn: str) -> str:
        if self._zones is None:
            data = self._call("DescribeDomains", **{"PageSize": 100, "PageNumber": 1})
            self._zones = [item["DomainName"] for item in data.get("Domains", {}).get("Domain", [])]
        return _zone_suffix_match(fqdn, self._zones or [])

    def create_txt(self, fqdn: str, value: str, ttl: int = 60) -> str:
        zone = self.find_zone(fqdn)
        data = self._call(
            "AddDomainRecord",
            DomainName=zone,
            RR=_relative(fqdn, zone),
            Type="TXT",
            Value=value,
            TTL=ttl,
        )
        return str(data.get("RecordId", ""))

    def delete_txt(self, fqdn: str, value: str, record_id: str = "") -> None:
        if record_id:
            try:
                self._call("DeleteDomainRecord", RecordId=record_id)
            except DNSError:
                pass


class TencentProvider(BaseProvider):
    type = "tencent"
    endpoint = "https://dnspod.tencentcloudapi.com"
    service = "dnspod"
    version = "2021-03-23"

    def __init__(self, config: dict) -> None:
        super().__init__(config)
        self.secret_id = self.config.get("secret_id", "")
        self.secret_key = self.config.get("secret_key", "")
        if not self.secret_id or not self.secret_key:
            raise DNSError("腾讯云 DNSPod 缺少 SecretId/SecretKey")
        self._zones: list[str] | None = None

    @staticmethod
    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    def _call(self, action: str, payload: dict):
        host = urlsplit(self.endpoint).hostname
        timestamp = int(time.time())
        date = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d")
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        canonical_request = "\n".join(
            [
                "POST",
                "/",
                "",
                f"content-type:application/json; charset=utf-8\nhost:{host}\n",
                "content-type;host",
                hashlib.sha256(body.encode()).hexdigest(),
            ]
        )
        scope = f"{date}/{self.service}/tc3_request"
        string_to_sign = "\n".join(
            [
                "TC3-HMAC-SHA256",
                str(timestamp),
                scope,
                hashlib.sha256(canonical_request.encode()).hexdigest(),
            ]
        )
        secret_date = self._hmac(("TC3" + self.secret_key).encode(), date)
        secret_service = self._hmac(secret_date, self.service)
        secret_signing = self._hmac(secret_service, "tc3_request")
        signature = hmac.new(secret_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
        authorization = (
            f"TC3-HMAC-SHA256 Credential={self.secret_id}/{scope}, "
            f"SignedHeaders=content-type;host, Signature={signature}"
        )
        headers = {
            "Authorization": authorization,
            "Content-Type": "application/json; charset=utf-8",
            "Host": host,
            "X-TC-Action": action,
            "X-TC-Version": self.version,
            "X-TC-Timestamp": str(timestamp),
        }
        try:
            resp = httpx.post(self.endpoint, content=body, headers=headers, timeout=20)
        except httpx.HTTPError as exc:
            raise DNSError(f"腾讯云 DNSPod 请求失败：{exc}") from exc
        try:
            data = resp.json()
        except ValueError as exc:
            raise DNSError("腾讯云 DNSPod 返回非 JSON") from exc
        response = data.get("Response", {})
        if "Error" in response:
            err = response["Error"]
            raise DNSError(f"腾讯云 DNSPod 错误：{err.get('Code')} {err.get('Message')}")
        return response

    def find_zone(self, fqdn: str) -> str:
        if self._zones is None:
            response = self._call("DescribeDomainList", {"Offset": 0, "Limit": 100})
            self._zones = [item["Name"] for item in response.get("DomainList", [])]
        return _zone_suffix_match(fqdn, self._zones or [])

    def create_txt(self, fqdn: str, value: str, ttl: int = 60) -> str:
        zone = self.find_zone(fqdn)
        response = self._call(
            "CreateRecord",
            {
                "Domain": zone,
                "SubDomain": _relative(fqdn, zone),
                "RecordType": "TXT",
                "RecordLine": "默认",
                "Value": value,
                "TTL": ttl,
            },
        )
        return str(response.get("RecordId", ""))

    def delete_txt(self, fqdn: str, value: str, record_id: str = "") -> None:
        if not record_id:
            return
        zone = self.find_zone(fqdn)
        try:
            self._call("DeleteRecord", {"Domain": zone, "RecordId": int(record_id)})
        except (DNSError, ValueError):
            pass


class CloudflareProvider(BaseProvider):
    type = "cloudflare"
    endpoint = "https://api.cloudflare.com/client/v4"

    def __init__(self, config: dict) -> None:
        super().__init__(config)
        self.token = self.config.get("api_token", "")
        if not self.token:
            raise DNSError("Cloudflare 缺少 API Token")
        self._zones: list[dict] | None = None

    def _request(self, method: str, path: str, **kwargs):
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            resp = httpx.request(method, self.endpoint + path, headers=headers, timeout=20, **kwargs)
        except httpx.HTTPError as exc:
            raise DNSError(f"Cloudflare 请求失败：{exc}") from exc
        try:
            data = resp.json()
        except ValueError as exc:
            raise DNSError("Cloudflare 返回非 JSON") from exc
        if not data.get("success", False):
            raise DNSError(f"Cloudflare 错误：{data.get('errors')}")
        return data.get("result")

    def find_zone(self, fqdn: str) -> str:
        if self._zones is None:
            self._zones = []
            page = 1
            while page <= 10:
                result = self._request("GET", f"/zones", params={"per_page": 50, "page": page})
                self._zones.extend(result or [])
                if not result or len(result) < 50:
                    break
                page += 1
        zones = [z["name"] for z in (self._zones or [])]
        return _zone_suffix_match(fqdn, zones)

    def _zone_id(self, zone: str) -> str:
        for item in self._zones or []:
            if item["name"].lower() == zone.lower():
                return item["id"]
        raise DNSError("找不到 Cloudflare Zone ID")

    def create_txt(self, fqdn: str, value: str, ttl: int = 60) -> str:
        zone = self.find_zone(fqdn)
        result = self._request(
            "POST",
            f"/zones/{self._zone_id(zone)}/dns_records",
            json={"type": "TXT", "name": fqdn, "content": value, "ttl": ttl},
        )
        return str((result or {}).get("id", ""))

    def delete_txt(self, fqdn: str, value: str, record_id: str = "") -> None:
        if not record_id:
            return
        try:
            zone = self.find_zone(fqdn)
            self._request("DELETE", f"/zones/{self._zone_id(zone)}/dns_records/{record_id}")
        except DNSError:
            pass


class RFC2136Provider(BaseProvider):
    type = "rfc2136"

    def __init__(self, config: dict) -> None:
        super().__init__(config)
        self.server = self.config.get("server", "")
        self.port = int(self.config.get("port") or 53)
        self.zone = (self.config.get("zone") or "").rstrip(".")
        self.key_name = self.config.get("key_name", "")
        self.key_secret = self.config.get("key_secret", "")
        if not self.server or not self.zone:
            raise DNSError("RFC2136 缺少 server/zone")

    def _update(self):
        if self.key_name and self.key_secret:
            keyring = dns.tsigkeyring.from_text({self.key_name: self.key_secret})
            return dns.update.Update(
                self.zone,
                keyring=keyring,
                keyname=self.key_name,
                keyalgorithm=dns.tsig.HMAC_SHA256,
            )
        return dns.update.Update(self.zone)

    def find_zone(self, fqdn: str) -> str:
        fqdn = fqdn.rstrip(".").lower()
        if fqdn == self.zone or fqdn.endswith("." + self.zone):
            return self.zone
        raise DNSError(f"RFC2136 配置的 zone={self.zone} 不匹配 {fqdn}")

    def create_txt(self, fqdn: str, value: str, ttl: int = 60) -> str:
        update = self._update()
        update.add(dns.name.from_text(fqdn), ttl, "TXT", value)
        try:
            dns.query.tcp(update, self.server, port=self.port, timeout=10)
        except Exception as exc:  # noqa: BLE001
            raise DNSError(f"RFC2136 更新失败：{exc}") from exc
        return ""

    def delete_txt(self, fqdn: str, value: str, record_id: str = "") -> None:
        update = self._update()
        update.delete(dns.name.from_text(fqdn), "TXT")
        try:
            dns.query.tcp(update, self.server, port=self.port, timeout=10)
        except Exception:  # noqa: BLE001
            pass


PROVIDERS = {
    "aliyun": AliyunProvider,
    "tencent": TencentProvider,
    "cloudflare": CloudflareProvider,
    "rfc2136": RFC2136Provider,
}


def provider_from_row(row) -> BaseProvider:
    try:
        config = json.loads(crypto.decrypt_text(row["config_enc"]))
    except (crypto.SecretError, ValueError) as exc:
        raise DNSError("DNS 凭据解密失败") from exc
    cls = PROVIDERS.get(row["type"])
    if not cls:
        raise DNSError(f"不支持的 DNS 服务商类型：{row['type']}")
    return cls(config)


def active_provider() -> BaseProvider | None:
    provider_id = db.get_setting("dns_provider_id")
    if not provider_id:
        return None
    row = db.query_one("SELECT * FROM dns_providers WHERE id = ? AND active = 1", (provider_id,))
    if not row:
        return None
    return provider_from_row(row)
