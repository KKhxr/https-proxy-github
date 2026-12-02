# Intranet HTTPS Proxy (Python + nginx + Docker)

`v1.1` · KKhxr · [GitHub](https://github.com/KKhxr/https-proxy-github) · [Gitee](https://gitee.com/KKhxr/https-proxy-github) · Bilibili: [热爱电学的小朋友](https://space.bilibili.com/3546940740470917)

> **中文文档 → [README.zh-CN.md](README.zh-CN.md)** ｜ The Chinese README is the primary document; this English file mirrors it section by section for GitHub's default view.

Put every HTTP-only service on your intranet behind one HTTPS front door — with a multi-user
console for port approval, mappings, certificate issuance/renewal and access statistics.
Certificates come from your existing **step-ca** (ACME + JWK) or from a manual upload.

> 📺 **Intro video (Bilibili, Chinese, 1:48):** <https://www.bilibili.com/video/BV1Dx1TzqEhG/>
> — what it solves, how a request flows, and what the security model is.

![Intranet HTTPS Proxy](docs/cover.png)

> ⚠️ **Disclaimer**
> This project is provided **"as is"**, for learning and self-hosted use. It has **not**
> been through an independent professional security audit, and **the code may contain bugs
> or vulnerabilities** — including issues that could expose your intranet. Deploy it at your
> own risk, test it in a staging environment first, and keep your own backups. The authors
> accept **no liability** for any direct or indirect loss, data breach or service outage
> caused by using this project. See [LICENSE](LICENSE) for the full warranty disclaimer.

> Target environment: Linux + Docker + Compose v2.
> If ports 80/443 are already taken by fnOS or another web server, this project stays in the
> 20000 range by default.

---

## 1. Ports and architecture

| Port | Purpose | Notes |
| --- | --- | --- |
| `20080` | HTTP entry | 301 to the matching HTTPS port by default; optional plaintext admin (not recommended) |
| `20443` | User portal | User login, own services, port requests, renewals |
| `20943` | Admin console | Superadmin login, certificate upload/approval, users/ports/mappings, logs, settings |
| `20000–65000` | Mapping ports | One dedicated listener per mapping, allocated to users by the superadmin |
| `127.0.0.1:18081` | Python app | **Loopback only**, never exposed; avoids clashing with host 8080 |
| `9000` | Optional step-ca | Not deployed here; used as ACME/JWK client |

```
browser / intranet device
      │  https://NAS:20443  (user portal)
      │  https://NAS:20943  (admin console)
      │  https://NAS:30001  (business mapping, one port each)
      ▼
┌─────────────────────────────┐
│ nginx (host network)        │  20080 / 20443 / 20943 / 20000+
│  - TLS termination          │
│  - dynamic sites/*.conf     │
│  - hot-reload watcher       │
└──────────────┬──────────────┘
               │ http://127.0.0.1:18081
┌──────────────▼──────────────┐
│ FastAPI + SQLite            │  users/ports/mappings/certs/logs
│  - wizard, two-factor login │
│  - ACME(DNS-01) / step JWK  │──────► step-ca :9000
│  - cert approval/renewal    │
└─────────────────────────────┘
```

`docker compose` runs exactly two containers, `app` and `nginx`, both with
`network_mode: host`. That is what lets nginx `listen` on any port a user is granted later
without editing the compose port mapping each time.

---

## 2. Features

- First-run wizard: superadmin username, password, `login-proxy.key`, optional admin-console certificate
- Superadmin login = password + `login-proxy.key` browser signature (ECDSA P-256); the private key never leaves the browser
- Login persistence options: session cookie only / keep 2 hours / keep 7 days
- Renaming the admin or changing the password invalidates the old key and forces re-enrollment
- Normal users need only a password; created by the superadmin, forced password change on first login
- User requests a port → superadmin approves → user submits a mapping → superadmin approves the mapping
- Users may edit name, mode, upstream, access host/path of their own mappings; the port is fixed and the certificate name cannot change after issuance
- Four mapping modes: `http-http`, `http-https`, `https-http`, `https-https`
- Per-mapping access token: an optional token page in front of the mapping port, remembered for 7 days
- Certificate per HTTPS mapping:
  - DNS names: ACME DNS-01 (Aliyun / Tencent DNSPod / Cloudflare / RFC2136 / manual TXT)
  - IP addresses: step-ca JWK provisioner (ACME cannot issue IP SANs)
  - manual upload for the admin console / portal certificate
- First issuance needs superadmin approval; renewals do not
- Approval sets 1–356 day validity (default 7) and auto-renew
- Portal/admin certificate name and SANs are editable on the Certificates page; default name `https-proxy`
- One-click "revoke old portal certificate and reissue": the old certificate is revoked only after the new one succeeds
- Renewal window defaults to 7 days, configurable 1–365; short-lived certificates renew at 2/3 of life
- Certificate details: validity, SANs, serial, SHA-256 fingerprint, active file
- Ring gauges at the top of the Certificates page: portal / admin remaining lifetime, gradient ring, center countdown, renewal button
- Full chain from step-ca (leaf + intermediate + root) plus a downloadable root
- Advanced setting "remote admin IP": the tunnel IP is added to the admin and portal certificate SANs
- Certificate history/rollback: every renewal/rotation snapshots the current PEM; one-click rollback
- Admin "revoke": delete the mapping, delete local certificate files and records, and try to revoke at step-ca / the ACME server
- Access logs: nginx JSON logs ingested into SQLite, summarised by time/mapping/status/path
- Logs page "clear logs": clears recent detail only; cumulative request/traffic/status statistics are kept; full DB log and raw nginx log are backed up to `data/logs/backup/`
- Admin surface can be restricted by CIDR; when the ACL is empty it allows only loopback/intranet/tunnel private ranges by default; plaintext admin toggle (insecure)
- Fernet credentials use a salted scrypt KDF, with backward-compatible decryption of old ciphertext
- Upstream TLS verification is on by default (can be disabled per mapping)
- Optional `SETUP_TOKEN`, CLI admin reset when the key is lost
- "About" page in the top bar shows author, developer, GitHub/Gitee repos and version

---

## 3. Layout

```
https-proxy/
├── docker-compose.yml
├── .env.example
├── app/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── requirements.lock
│   ├── requirements-dev.txt
│   ├── proxyapp/
│   │   ├── main.py            FastAPI entrypoint
│   │   ├── config.py          paths/ports/secrets
│   │   ├── db.py              SQLite schema and queries
│   │   ├── security.py        passwords, sessions, CSRF, login-proxy.key
│   │   ├── crypto.py          symmetric encryption for DNS/step credentials
│   │   ├── web.py             Jinja2 environment
│   │   ├── cli.py             admin reset
│   │   ├── routes/            setup / auth / admin / portal
│   │   ├── services/          nginx / certs / acme / stepca / dns / tasks / renew / accesslog
│   │   ├── nginx_templates/   nginx site templates
│   │   ├── templates/         Jinja2 pages
│   │   └── static/            CSS + login-proxy.key browser signing
│   └── tests/
├── nginx/
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── entrypoint.sh          bootstrap self-signed cert + first config
│   └── watcher.sh             nginx -t + reload + rollback on failure
├── scripts/
│   ├── deploy.sh
│   └── reset-admin.sh
└── data/                      runtime: SQLite / certs / nginx config / logs
```

---

## 4. Deployment

### 4.1 Prerequisites

- Docker and Compose v2 installed
- The current account can drive Docker; or deploy through the fnOS Docker panel / `trim-cli`
- 20080 / 20443 / 20943 and the mapping ports open in the firewall
- An existing step-ca (default `https://127.0.0.1:9000`)

### 4.2 Start

```bash
cd https-proxy
cp .env.example .env
# generate APP_SECRET; do not use the sample value
openssl rand -base64 48
# edit .env, set APP_SECRET to the value above
docker compose build
docker compose up -d
docker compose ps
```

Or:

```bash
./scripts/deploy.sh
```

> With `network_mode: host`, compose `ports:` are ignored — the containers bind host ports
> directly. Do not add `ports:` to the nginx service.

### 4.3 fnOS / trim-cli

If the current account lacks Docker permission, `docker compose` reports `permission denied`.
You can:

1. import this directory's `docker-compose.yml` in the NAS Docker panel;
2. run `scripts/deploy.sh` as an account with Docker permission;
3. add the account to the `docker` group and log in again.

Either way, `data/` must be mounted at `/data`, otherwise certificates and the database are lost.

### 4.4 First-run setup

1. Open `https://<NAS-IP>:20943/setup` (self-signed bootstrap certificate, the browser warning is expected)
2. Set the superadmin username and password; the browser generates an ECDSA P-256 key pair
3. Finish and **save `login-proxy.key` immediately**; the server keeps only the public key
4. Optional: upload the admin-console certificate (crt+key or a combined PEM)
5. Sign in, open Settings, configure step-ca and DNS, then issue the portal certificate

If `SETUP_TOKEN` is set, the wizard asks for the same token.

---

## 5. step-ca configuration

### 5.1 Basics

Example step-ca addresses (replace with your environment):

- CA URL: `https://127.0.0.1:9000`
- ACME directory: `https://127.0.0.1:9000/acme/acme/directory`
- Roots: `https://127.0.0.1:9000/roots.pem`

In **Settings → ACME**:

1. fill in the ACME directory URL
2. click *fetch root from step-ca*; both ACME and step root PEM fields are filled
3. save
4. if the ACME provisioner requires EAB, fill `EAB Key ID` and `EAB HMAC` (base64url)

> Prefer `127.0.0.1` for the ACME directory: the step-ca server certificate includes loopback
> SANs. If you use the NAS LAN IP instead, that IP must be in the CA certificate SANs.

### 5.2 DNS names: ACME DNS-01

- choose `DNS-01` in settings
- add an account under "DNS providers" and mark it as current
- a user creates an HTTPS mapping → the admin approves it on the Certificates page → the
  task orders the certificate, writes the TXT record, waits for propagation and issues

Provider config JSON:

```json
// Aliyun
{"access_key_id": "LTAI...", "access_key_secret": "..."}

// Tencent DNSPod
{"secret_id": "AKID...", "secret_key": "..."}

// Cloudflare
{"api_token": "..."}

// RFC2136 (BIND / AD DNS)
{"server": "192.0.2.10", "zone": "corp.lan", "key_name": "acme-key", "key_secret": "..."}
```

Manual mode: switch `DNS-01` mode to "add TXT manually". Issuance shows the TXT name/value;
after adding it press "added, continue validation". The task waits up to 30 minutes.

**Why HTTP-01 is off by default:** ACME HTTP-01 requires the CA to reach port **80** of the
name, which may already be taken by the host web server. Even with the switch on, step-ca
still dials port 80. DNS-01 is the path that works on this machine.

### 5.3 IP certificates: step-ca JWK provisioner

RFC 8555 / ACME identifiers are DNS-only, so IP mappings go through the step-ca JWK
provisioner (`step ca certificate`):

Settings → step-ca has a *test step-ca connection* button: it checks `/health`,
`/roots.pem`, `/1.0/provisioners` and the ACME directory, then runs `step ca token` to verify
the provisioner password (it does not issue a certificate). It uses saved settings, so save
before testing.

- `CA URL`: `https://127.0.0.1:9000`
- `JWK provisioner name`: an existing JWK provisioner in step-ca
- `Provisioner password`: its password
- `CA root PEM`: same as above, click *fetch root*
- `Certificate lifetime (days)`: 356 by default, adjustable per approval

step-ca's `/1.0/provisioners` returns the JWK provisioner's `encryptedKey`; the in-container
`step` CLI fetches it and decrypts with this password. The password is encrypted with a
Fernet key derived from `APP_SECRET` and stored in SQLite; **rotating `APP_SECRET` makes it
undecryptable** — re-enter it.

> The container needs the `step` CLI. The Dockerfile reuses the `step` binary from the local
> `smallstep/step-ca:latest` image instead of downloading it. The build host must be able to
> pull or already have that image; without it IP certificates report "no step CLI in the
> container" and you should upload the admin/portal certificates manually.

### 5.4 Portal certificate (20443)

The **name and SANs of the portal and admin certificates are editable on the Certificates
page**:

- default name: `https-proxy`
- SANs are comma separated; the name is automatically the first SAN
- the remote admin IP is added to the admin/portal certificate SANs
- default `portal certificate mode = step` (JWK signs IP/DNS SANs)

Below the portal certificate card:

```text
certificate name [https-proxy]
SANs            [https-proxy, <host IP>]
[save, revoke and reissue portal certificate]
```

Clicking it issues the new certificate first; only after the new files are written is the old
certificate revoked and nginx hot-reloaded. If issuance fails, the old certificate stays in
use.

The admin-console certificate works the same way: fill in name/SANs and press "save and
reissue admin certificate".

---

## 6. Workflows

### 6.1 Users and ports

1. Superadmin creates a user on the Users page (initial password)
2. The user signs in at `https://NAS:20443` and must change the password
3. The user requests a port in 20000–65000 with a purpose
4. The superadmin approves on the Ports page; the port becomes exclusive to that user
5. The user submits a mapping on the assigned port under "new mapping"
6. The superadmin presses "approve mapping" on the pending row in Mappings
   - HTTP mappings go live immediately after approval
   - HTTPS mappings enter certificate approval after approval
   - after rejection the user can edit and resubmit

### 6.2 Mappings

| Mode | Client → proxy | Proxy → upstream |
| --- | --- | --- |
| `http-http` | HTTP | HTTP |
| `http-https` | HTTP | HTTPS |
| `https-http` | HTTPS | HTTP (the usual "expose an intranet HTTP service over HTTPS") |
| `https-https` | HTTPS | HTTPS |

- HTTPS modes use the **mapping name** as the first SAN; extra domains/IPs are optional
- The mapping name must be a valid domain or IP; HTTP modes accept any name and issue no certificate
- Users may edit name, mode, upstream, host/path of their own mappings; the port is assigned by the admin and cannot change
- The mapping name cannot be changed after issuance; request a new certificate for a new name/SAN
- Switching to HTTPS without a certificate re-submits a certificate request for approval
- "Access host" is only used for the 20080 301 redirect; `https://IP:port` works without it
- "Path prefix" defaults to `/`; with `/app`, `https://IP:port/app/...` is forwarded upstream
- For HTTPS upstreams you may check "verify upstream certificate"; leave it off for self-signed intranet services
- Upstreams get a DNS pre-check; pointing at this site's admin/certificate ports and link-local addresses is blocked
- The mapping vhost forcibly overwrites `X-Proxy-Surface` to prevent forging an internal surface

### 6.3 Access tokens

Each mapping can require a token before traffic reaches the upstream:

- check "enable access token" when creating a mapping and enter an 8–200 character token without whitespace
- the same form has "force HTTPS on the token page" (on by default); for HTTP mappings the token page then goes to 20443, otherwise the token is entered on the mapping port
- existing mappings can toggle or rotate the token on the Mappings page under "access"
- tokens work for both HTTP and HTTPS mappings; whether the token page forces HTTPS is decided by that mapping flag
- default on: HTTP mappings redirect to `https://host:20443/access`; HTTPS mappings always serve the token page over HTTPS
- the token page offers "remember me (7 days)"; otherwise it is session-only
- rotating the token invalidates old cookies immediately and asks for the new token
- API / scripts can bypass the page with request headers:
  - `Authorization: Bearer <token>`
  - `X-Access-Token: <token>`

Only an HMAC-SHA-256 hash is stored; the page never echoes the token. Forgot it? Set a new
one on the "access" page. Verification is done by nginx `auth_request` against the app, so the
token page never reaches the upstream.

> Tokens on HTTP mappings travel in clear text; use HTTPS mappings for anything sensitive.

### 6.4 Certificates

- a new user mapping starts as `pending_approval` and does not listen yet
- approval on the admin Mappings page creates the listener; HTTPS mappings then enter certificate approval
- editing a pending/rejected mapping puts it back into pending approval
- the admin mapping list has two dangerous actions:
  - **revoke**: delete the mapping, delete local certificate files/records, try to revoke at the CA
  - **delete mapping**: remove the mapping only, keep the certificate record
- after a user creates an HTTPS mapping the certificate request is `pending`
- approval sets 1–356 days (default 7) and auto-renew; when auto-renew is off only manual renewal works
- superadmin approves on the Certificates page → issuance runs in the background → the mapping becomes `active`
- renewal can be triggered by user or admin without approval
- auto-renew checks every 3 minutes and renews when the remaining lifetime is below the window
- failures show on the mapping/certificate row and in the audit log

---

## 7. Security notes

- The chain contains your private step-ca root; client devices must install it as a trust anchor
- The admin console is HTTPS-only; `enable plaintext admin` is off by default — when on, `http://NAS:20080/admin` is plaintext and the page keeps warning
- Superadmin two factors: password + `login-proxy.key`; the private key only signs a nonce in the browser and is never uploaded
- Changing username/password bumps `credential_epoch`, clears the public key and forces a new key download
- Login persistence: session-only (2h idle expiry), 2 hours, or 7 days; the latter two are absolute expiry; cookie `HttpOnly`/`SameSite=Lax`
- Mapping access tokens: HMAC-SHA-256 only; the verification cookie is signed and bound to the mapping ID and token version; token page failures are rate-limited to 12 per 10 minutes
- Every state-changing POST validates CSRF; login is rate-limited per IP + username
- A failed mapping configuration is marked `error`, so one bad row cannot freeze the whole nginx pipeline
- The admin surface can be restricted by CIDR
- DNS/step credentials are Fernet-encrypted; `APP_SECRET` is the root key
- `data/certs/` contains private keys — treat backups as sensitive
- The app binds only `127.0.0.1:18081`; outside traffic can only come through nginx

---

## 8. Backup / restore

```bash
docker compose stop
tar czf https-proxy-data-$(date +%F).tgz data/
docker compose start
```

Restore: stop the containers, unpack over `data/`, start again. SQLite runs in WAL mode; for a
hot backup use `sqlite3 app.db ".backup"`.

---

## 9. Operations

```bash
docker compose logs -f app nginx
docker compose restart app nginx

# reset the admin (lost password or lost login-proxy.key)
./scripts/reset-admin.sh admin
# or
docker compose exec -e NEW_PASSWORD='NewPassw0rd' app python -m proxyapp.cli reset-admin --username admin
```

After a reset the admin can sign in with the password only, but is forced to
`/admin/security/key` to enroll a new key.

nginx hot-reload state:

```bash
cat data/nginx/status.json
cat data/logs/error.log
```

Clear access logs:

- on the admin Logs page press "clear logs"
- recent detail is cleared immediately; cumulative request/traffic/status/path statistics stay
- detail rows are marked archived and excluded from "latest 100"
- full backups go to:
  - `data/logs/backup/access-log-<time>.jsonl`
  - `data/logs/backup/nginx-access-<time>.log`
- backups are never auto-deleted; clean them up per your retention policy

`watcher.sh` runs `nginx -t` first, rolls back `sites/` on failure and writes `status.json`;
the app waits at most 15 seconds.

Upgrade:

```bash
git pull   # or overwrite the code
docker compose build
docker compose up -d
```

State lives in `data/` and survives container rebuilds.

---

## 10. Known limitations

1. **Host ports 80/443 may be taken by fnOS or another web server**: HTTP-01 may be unavailable, so ACME defaults to DNS-01.
2. **ACME does not sign IP addresses**: IP mappings/portal IP certificates use step-ca JWK or a manual upload.
3. **Building depends on the `smallstep/step-ca:latest` image**: without it IP certificates are unavailable.
4. Single-host deployment, no HA; nginx and the app share the host.
5. Mapping ports must be opened in the firewall/security group; this project does not touch the host firewall.
6. The `Host` header is passed through from the client by default; adjust the nginx template if an upstream needs a fixed Host.
7. Manually uploaded admin certificates cannot auto-renew; step-ca-issued ones can.
8. No built-in mail/webhook notifications; expiry is shown on the dashboard and certificates page.

---

## 11. Tests

```bash
cd https-proxy
python3 -m venv .venv
. .venv/bin/activate
pip install -r app/requirements-dev.txt
cd app
python -m pytest tests -q
```

Coverage: first-run, key login, user/port/mapping flows, mapping access tokens, approval
parameters, nginx config generation and injection checks, self-signed certificate/key pairing,
identifier parsing, ACME TXT computation, password policy.

Web layer only:

```bash
DATA_DIR=/tmp/proxy-dev APP_SECRET=dev COOKIE_SECURE=0 NGINX_SKIP_RELOAD=1 \
  uvicorn proxyapp.main:app --host 127.0.0.1 --port 18081
```

---

## 12. Troubleshooting

| Symptom | Check |
| --- | --- |
| Admin console unreachable | `docker compose ps`; `ss -ltn \| grep 20943`; `data/logs/error.log` |
| Stuck on the key page | Admin has `force_key_reenroll=1`; enroll and download a new key |
| "Mismatch" on certificate upload | Leaf certificate and private key must be a pair; check PFX password |
| Mapping returns 502 | Upstream address/port; `curl` from the NAS; `data/logs/error.log` |
| Certificate stays `pending` | Not approved, or ACME/DNS/JWK misconfigured — see `last_error` |
| DNS TXT not propagating | Check `dns_resolvers`; `dig TXT _acme-challenge.<domain>` |
| nginx does not reload | `docker compose logs nginx`; `cat data/nginx/status.json`; is the watcher alive |
| step certificate fails | `step version` in the container; JWK name/password/encrypted key |
| DNS errors after rotating `APP_SECRET` | Old credentials cannot be decrypted; re-enter them |
| "Incomplete chain / untrusted" | The chain already includes the root; install it on client devices |

---

## 13. Roadmap

- ACME auto-renewal for the admin console certificate
- Finer retention policy for certificate history (each renewal/rotation snapshots; rollback overwrites the current files)
- Per-mapping traffic quotas and rate limiting
- Mail / WeCom notifications
- Multi-node nginx with shared configuration

---

## 14. Open-source notes

- The repository does not contain `.env`, `data/`, certificates, private keys, SQLite databases or runtime logs
- Deploy from `.env.example` and generate an independent `APP_SECRET`
- Before committing, make sure `data/` and `.env` are not tracked
- License: see `LICENSE`

---

## 15. Security audit and changelog

- [SECURITY_AUDIT.md](SECURITY_AUDIT.md): v1.1 audit disposition, residual risks and boundaries
- [CHANGELOG.md](CHANGELOG.md): v1.1 security fixes and feature changes

---

## 中文说明

完整中文文档见 **[README.zh-CN.md](README.zh-CN.md)**，中文版是本文档的一手版本，包含同样内容的
逐节对照说明。
