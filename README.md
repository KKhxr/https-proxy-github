# Intranet HTTPS Proxy

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776ab.svg)](app/requirements.txt)
[![Docker Compose](https://img.shields.io/badge/docker-compose%20v2-2496ed.svg)](docker-compose.yml)
[![Platform: Linux](https://img.shields.io/badge/platform-linux%20%2B%20docker-6b7280.svg)](#requirements)

> **中文文档 → [README.zh-CN.md](README.zh-CN.md)** ｜ 中文说明是这个项目的一手文档，英文版为便于 GitHub 默认展示而提供。

Put every HTTP-only service on your intranet behind one HTTPS front door — with a
multi-user console for port requests, mappings, certificate issuance/renewal and
access statistics. Certificates come from your existing **step-ca** (ACME + JWK)
or from a manual upload.

> 📺 **Intro video (Bilibili, Chinese, 1:48):** <https://www.bilibili.com/video/BV1Dx1TzqEhG/>
> — what it solves, how a request flows, and what the security model is.

![Intranet HTTPS Proxy](docs/cover.png)

> ⚠️ **Disclaimer**
> This project is provided **"as is"**, for learning and self-hosted use. It has **not**
> been through a professional security audit, and **the code may contain bugs or
> vulnerabilities** — including issues that could expose your intranet. Deploy it at your
> own risk, test it in a staging environment first, and keep your own backups. The authors
> accept **no liability** for any direct or indirect loss, data breach or service outage
> caused by using this project. See [LICENSE](LICENSE) for the full warranty disclaimer.

---

## Contents

- [Why this exists](#why-this-exists)
- [Ports and topology](#ports-and-topology)
- [Features](#features)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [First-run wizard](#first-run-wizard)
- [step-ca: ACME and JWK](#step-ca-acme-and-jwk)
- [DNS providers](#dns-providers)
- [Daily workflows](#daily-workflows)
- [Security model](#security-model)
- [Backup and restore](#backup-and-restore)
- [Operations](#operations)
- [Limitations](#limitations)
- [Development and tests](#development-and-tests)
- [Troubleshooting](#troubleshooting)
- [Roadmap](#roadmap)
- [License](#license)

---

## Why this exists

An intranet is full of services that only speak HTTP: NAS panels, router UIs,
internal dashboards, home-grown APIs, printers. Browsers increasingly refuse
mixed content, camera/microphone APIs need a secure context, and every new
service seems to want its own port and its own ad-hoc certificate.

This project puts one nginx in front of all of them:

- **one HTTPS entry** per service, on a port you control;
- **one place** where ports are requested and approved, so 8081 stops becoming
  someone's private property;
- **one place** where certificates are issued, approved, rotated and rolled
  back — instead of a folder of hand-made PEM files with unknown expiry dates.

## Ports and topology

| Port | Purpose | Notes |
| --- | --- | --- |
| `20080` | HTTP entry | 301 redirect to the matching HTTPS port; optional plaintext admin (not recommended) |
| `20443` | User portal | Sign in, view services, request ports, renew certificates |
| `20943` | Admin console | Superadmin login, certificate approvals, users/ports/mappings, logs, settings |
| `20000–65000` | Mapping ports | One listener per mapping, allocated to a user by the superadmin |
| `127.0.0.1:18081` | Python app | **Loopback only**, never exposed; avoids clashing with a host service on 8080 |
| `9000` | Optional step-ca | Not deployed here; used as ACME/JWK client |

```
browser / intranet device
      │  https://nas:20443   (user portal)
      │  https://nas:20943   (admin console)
      │  https://nas:30001   (business mapping, one port each)
      ▼
┌─────────────────────────────┐
│ nginx (host network)        │  20080 / 20443 / 20943 / 20000+
│  - TLS termination          │
│  - dynamic sites/*.conf     │
│  - hot-reload watcher       │
└──────────────┬──────────────┘
               │ http://127.0.0.1:18081
┌──────────────▼──────────────┐
│ FastAPI + SQLite            │  users / ports / mappings / certs / logs
│  - first-run wizard         │
│  - two-factor admin login   │
│  - ACME (DNS-01) / step JWK │──────► step-ca :9000
│  - cert approval, renewal   │
└─────────────────────────────┘
```

`docker compose` runs exactly two containers, `app` and `nginx`, both with
`network_mode: host`. That is what lets nginx `listen` on any port a user is
granted later, without touching `docker-compose.yml` again.

## Features

- **First-run wizard** — admin username, password, `login-proxy.key`, optional
  admin-console certificate upload.
- **Two-factor superadmin login** — password plus a browser-side ECDSA P-256
  signature from `login-proxy.key`; the private key never leaves the browser.
  Renaming the admin or changing the password invalidates the key immediately.
- **Plain password login for normal users** — created by the superadmin, forced
  password change on first login.
- **Port request → approval → assignment** — users ask for a port in
  `20000–65000`, the superadmin approves, the port becomes exclusive to them.
- **Four mapping modes** — `http-http`, `http-https`, `https-http`, `https-https`.
- **Per-mapping access token** — optional token page in front of a mapping,
  remembered for 7 days; API clients can send
  `Authorization: Bearer <token>` or `X-Access-Token: <token>`.
- **Certificate per HTTPS mapping**:
  - DNS names: ACME **DNS-01** (Aliyun, Tencent DNSPod, Cloudflare, RFC2136 or
    manual TXT);
  - IP addresses: step-ca **JWK** provisioner (ACME cannot issue IP SANs);
  - manual upload for the portal and admin certificates.
- **Approval, renewal, rollback**
  - first issuance needs superadmin approval; renewals do not;
  - 1–356 day validity per certificate (default 7) and an auto-renew switch;
  - renewal window 1–365 days; short-lived certificates renew at 2/3 of life;
  - every renewal/rotation snapshots the previous PEM so the admin page can
    roll back;
  - certificate details: validity, SANs, serial, SHA-256 fingerprint, active file;
  - ring gauges for remaining portal/admin certificate lifetime;
  - full chain (leaf + intermediate + root) plus a downloadable root.
- **Access logs** — nginx JSON logs are ingested into SQLite and summarised by
  time, mapping, status code and path.
- **Hardening knobs** — CIDR allow-list for the admin surface, optional
  plaintext admin endpoint (off by default), optional `SETUP_TOKEN`, and a CLI to
  reset a lost admin account.

## Repository layout

```
https-proxy/
├── docker-compose.yml
├── .env.example
├── app/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── proxyapp/
│       ├── main.py            FastAPI entrypoint
│       ├── config.py          paths, ports, secret loading
│       ├── db.py              SQLite schema and queries
│       ├── security.py        passwords, sessions, CSRF, login key
│       ├── crypto.py          symmetric encryption for DNS/step credentials
│       ├── web.py             Jinja2 environment
│       ├── cli.py             admin reset
│       ├── routes/            setup / auth / admin / portal
│       ├── services/          nginx, certs, acme, stepca, dns, tasks, renew, accesslog
│       ├── nginx_templates/   nginx site templates
│       ├── templates/         Jinja2 pages
│       └── static/            CSS + login-proxy.key browser signing
├── nginx/
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── entrypoint.sh          bootstrap self-signed cert + first config
│   └── watcher.sh             nginx -t, reload, rollback on failure
├── scripts/
│   ├── deploy.sh
│   └── reset-admin.sh
├── docs/
│   └── cover.png              README hero image
└── data/                      runtime: SQLite, certs, nginx config, logs
```

## Requirements

- Linux host with **Docker** and **Compose v2** (the `host` network mode is a
  hard requirement — the nginx container listens on ports chosen at runtime);
- `20080`, `20443`, `20943` and the mapping ports you hand out open in the
  firewall / security group;
- an existing **step-ca** instance (default `https://127.0.0.1:9000`);
- a host where 80/443 may already be taken by fnOS or another web server — this
  project deliberately stays in the 20000 range.

## Quick start

```bash
cd https-proxy
cp .env.example .env
openssl rand -base64 48          # generate APP_SECRET — do not use the sample
# edit .env, set APP_SECRET to the value above
docker compose build
docker compose up -d
docker compose ps
```

or simply:

```bash
./scripts/deploy.sh
```

> With `network_mode: host`, compose `ports:` are ignored — the containers bind
> host ports directly. Do not add `ports:` to the nginx service.

Then open `https://<nas-ip>:20943/setup`. The bootstrap certificate is
self-signed, so the browser warning is expected the first time.

## First-run wizard

1. Open `https://<nas-ip>:20943/setup`.
2. Set the superadmin username and password; the browser generates an ECDSA
   P-256 key pair.
3. Finish the step and **save `login-proxy.key` immediately** — the server keeps
   only the public key.
4. Optionally upload the admin-console certificate (crt+key or a combined PEM).
5. Sign in, open **Settings**, configure step-ca and DNS, then issue the portal
   certificate.

If `SETUP_TOKEN` is set, the wizard asks for the same token.

## step-ca: ACME and JWK

### Endpoints

- CA URL: `https://127.0.0.1:9000`
- ACME directory: `https://127.0.0.1:9000/acme/acme/directory`
- Roots: `https://127.0.0.1:9000/roots.pem`

In **Settings → ACME**: paste the directory URL, click *fetch root from
step-ca* (it fills both ACME and step root PEM fields), save. If the ACME
provisioner requires EAB, fill in `EAB Key ID` and `EAB HMAC` (base64url).

> Prefer `127.0.0.1` for the ACME directory: the step-ca server certificate
> includes loopback SANs. If you use the NAS LAN IP instead, that IP must be in
> the CA certificate SANs.

### DNS names (ACME DNS-01)

Choose `DNS-01` in settings, add a DNS provider account, mark it as current.
A user creates an HTTPS mapping → the superadmin approves it in **Certificates**
→ the task orders the certificate, writes the TXT record, waits for propagation
and issues.

### IP addresses (step-ca JWK)

RFC 8555 identifiers are DNS-only, so IP SANs go through the step-ca JWK
provisioner (`step ca certificate`).

- `CA URL`: `https://127.0.0.1:9000`
- `JWK provisioner name`: an existing JWK provisioner in step-ca
- `Provisioner password`: its password
- `CA root PEM`: *fetch root* as above
- `Certificate lifetime (days)`: 356 by default, adjustable per approval

The *test step-ca connection* button checks `/health`, `/roots.pem`,
`/1.0/provisioners` and the ACME directory, then runs `step ca token` to verify
the provisioner password (it does not issue a certificate). It uses the saved
settings, so save before testing.

The `step` CLI inside the container is copied from the `smallstep/step-ca` image;
without that image, IP certificates are unavailable and you should upload the
admin/portal certificates manually.

Credentials are encrypted with a Fernet key derived from `APP_SECRET` and stored
in SQLite. **Rotating `APP_SECRET` makes them undecryptable** — re-enter them.

### Portal certificate (20443)

The portal is usually reached by host IP, so the default mode is `step`
(JWK-signed IP SAN). Configure JWK, then press *issue portal certificate per
settings* on the Certificates page. If the portal has a domain name, switch the
mode to `acme` and set the portal hostname (ACME only signs DNS names).

The admin console (20943) certificate is never auto-issued: upload it in the
wizard or on the Certificates page.

## DNS providers

`DNS-01` provider credentials are JSON:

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

Manual mode: switch the DNS-01 mode to *add TXT manually*; issuance shows the TXT
name/value, you add it and press *added, continue validation*. The task waits up
to 30 minutes.

**Why HTTP-01 is off by default:** ACME HTTP-01 requires the CA to reach port 80
of the name, which is often already taken by the host web server. Even with the
switch on, step-ca still dials port 80. DNS-01 is the path that works here.

## Daily workflows

### Users and ports

1. Superadmin creates a user in **Users** with an initial password.
2. The user signs in at `https://nas:20443` and must change the password.
3. The user requests a port in `20000–65000` with a purpose note.
4. The superadmin approves it in **Ports**; the port becomes exclusive.
5. The user creates a mapping on that port.

### Mapping modes

| Mode | Client → proxy | Proxy → upstream |
| --- | --- | --- |
| `http-http` | HTTP | HTTP |
| `http-https` | HTTP | HTTPS |
| `https-http` | HTTPS | HTTP (the usual "expose an intranet HTTP service over HTTPS") |
| `https-https` | HTTPS | HTTPS |

- HTTPS modes use the **mapping name** as the first SAN; extra domains/IPs are
  optional. The name must be a valid domain or IP.
- HTTP modes accept any display name and issue no certificate.
- Users may edit name, mode, upstream, host/path of their own mappings; the port
  is fixed once assigned, and the mapping name is locked after issuance.
- Switching to HTTPS without a certificate re-submits a request for approval.
- **Access host** is only used for the 20080 → HTTPS redirect;
  `https://ip:port` works without it.
- **Path prefix** defaults to `/`; with `/app`, `https://ip:port/app/...` is
  forwarded upstream.
- For HTTPS upstreams, *verify upstream certificate* is opt-in — leave it off
  for self-signed intranet services.

### Access tokens

Each mapping can require a token before traffic reaches the upstream:

- 8–200 characters, no whitespace;
- *force HTTPS on the token page* is on by default: HTTP mappings then redirect
  to `https://host:20443/access`; if off, the token is entered on the mapping
  port itself;
- HTTPS mappings always serve the token page over HTTPS;
- *remember me (7 days)* or session-only;
- rotating the token invalidates old cookies immediately;
- API clients bypass the page with `Authorization: Bearer <token>` or
  `X-Access-Token: <token>`.

Only an HMAC-SHA-256 hash is stored; the page never echoes the token. Verification
is done by nginx `auth_request` against the app, so the token page never reaches
the upstream.

> Tokens on HTTP mappings travel in clear text; use HTTPS mappings for anything
> sensitive.

### Certificates

- **Revoke** deletes the mapping, the local certificate files and the record, and
  tries to revoke at step-ca / the ACME server.
- **Delete mapping** removes only the mapping, keeping the certificate record.
- A new HTTPS mapping starts as `pending` until the superadmin approves it;
  approval sets 1–356 days (default 7) and auto-renew.
- Renewal does not need approval; auto-renew checks every 3 minutes and renews
  when the remaining lifetime is below the window.
- Failures show on the mapping/certificate row and in the audit log.
- Every renewal/rotation snapshots the previous PEM; a single click rolls back.

## Security model

- Admin console is HTTPS-only; the plaintext admin endpoint is off by default and
  warns continuously when enabled.
- Superadmin two factors: password + `login-proxy.key`. The private key signs a
  random nonce in the browser and is never uploaded.
- Changing username/password bumps `credential_epoch`, clears the public key and
  forces a new key download.
- Sessions: sliding 48 hours with *remember me*, otherwise 2 hours idle;
  cookies are `HttpOnly` and `SameSite=Lax`.
- Mapping tokens: HMAC-SHA-256 at rest, signed cookies bound to mapping id and
  token version, 12 failed attempts per 10 minutes per mapping page.
- CSRF is checked on every state-changing POST; logins are rate-limited per
  IP + username.
- Admin surface can be restricted by CIDR.
- DNS/step credentials are Fernet-encrypted; `APP_SECRET` is the root key.
- `data/certs/` holds private keys — treat backups as sensitive.
- The app binds `127.0.0.1:18081` only; the outside world can only come through
  nginx.

## Backup and restore

```bash
docker compose stop
tar czf https-proxy-data-$(date +%F).tgz data/
docker compose start
```

Restore: stop, unpack over `data/`, start. SQLite runs in WAL mode; for a hot
backup use `sqlite3 app.db ".backup"`.

## Operations

```bash
docker compose logs -f app nginx
docker compose restart app nginx

# reset the admin (lost password or lost login-proxy.key)
./scripts/reset-admin.sh admin
# or
docker compose exec -e NEW_PASSWORD='NewPassw0rd' app python -m proxyapp.cli reset-admin --username admin
```

After a reset the admin can log in with the password only, but is forced to
`/admin/security/key` to enroll a new key.

nginx hot reload state:

```bash
cat data/nginx/status.json
cat data/logs/error.log
```

`watcher.sh` runs `nginx -t` first, rolls back `sites/` on failure and writes
`status.json`; the app waits at most 15 seconds for the result.

Upgrade:

```bash
git pull          # or overwrite the code
docker compose build
docker compose up -d
```

State lives in `data/` and survives container rebuilds.

## Limitations

1. Host ports 80/443 may be taken by fnOS or another web server; HTTP-01 is
   therefore not the default, DNS-01 is.
2. ACME does not sign IP addresses: IP mappings/portal use step-ca JWK or a
   manual upload.
3. Building depends on the `smallstep/step-ca:latest` image for the `step`
   binary; without it IP certificates are unavailable.
4. Single-host deployment, no HA; nginx and the app share the host.
5. Mapping ports must be opened in the firewall/security group; this project does
   not touch the host firewall.
6. The `Host` header is passed through by default; adjust the nginx template if
   an upstream needs a fixed Host.
7. Manually uploaded admin certificates cannot auto-renew; step-ca-issued ones can.
8. No built-in mail/webhook notifications; expiry is shown in the dashboard and
   certificates page.

## Development and tests

```bash
cd https-proxy
python3 -m venv .venv
. .venv/bin/activate
pip install -r app/requirements.txt
cd app
python -m pytest tests -q
```

Coverage: first-run, key login, user/port/mapping flows, mapping access tokens,
approval parameters, nginx config generation and injection checks, self-signed
certificate/key pairing, identifier parsing, ACME TXT computation, password
policy.

Web layer only:

```bash
DATA_DIR=/tmp/proxy-dev APP_SECRET=dev COOKIE_SECURE=0 NGINX_SKIP_RELOAD=1 \
  uvicorn proxyapp.main:app --host 127.0.0.1 --port 18081
```

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Admin console unreachable | `docker compose ps`; `ss -ltn \| grep 20943`; `data/logs/error.log` |
| Stuck on the key page | Admin has `force_key_reenroll=1`; enroll and download a new key |
| "Mismatch" on certificate upload | Leaf certificate and private key must be a pair; check PFX password |
| Mapping returns 502 | Upstream address/port; `curl` from the NAS; `data/logs/error.log` |
| Certificate stays `pending` | Not approved, or ACME/DNS/JWK misconfigured — see `last_error` |
| TXT record not propagating | Check `dns_resolvers`; `dig TXT _acme-challenge.<domain>` |
| nginx does not reload | `docker compose logs nginx`; `cat data/nginx/status.json`; is the watcher alive |
| step certificate fails | `step version` in the container; JWK name/password/encrypted key |
| DNS errors after rotating `APP_SECRET` | Old credentials cannot be decrypted; re-enter them |
| "Incomplete chain / untrusted" | The chain already includes the root; install it on client devices |

## Roadmap

- ACME auto-renewal for the admin console certificate
- Retention policy for certificate history (rollback currently overwrites)
- Per-mapping traffic quotas and rate limiting
- Mail / WeCom notifications
- Multi-node nginx with shared configuration

## License

MIT — see [LICENSE](LICENSE).

By using this software you accept the disclaimer above and the MIT warranty clause:
it comes with **no warranty of any kind**, and the authors are not liable for any
damages arising from its use.

---

## 中文说明

完整中文文档见 **[README.zh-CN.md](README.zh-CN.md)**，中文版本是本文档的一手版本，
包含更详细的部署、step-ca 配置与排错说明。
