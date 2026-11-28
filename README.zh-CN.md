# 内网 HTTPS 代理

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776ab.svg)](app/requirements.txt)
[![Docker Compose](https://img.shields.io/badge/docker-compose%20v2-2496ed.svg)](docker-compose.yml)
[![Platform: Linux](https://img.shields.io/badge/platform-linux%20%2B%20docker-6b7280.svg)](#环境要求)

> **English → [README.md](README.md)** ｜ 中文版是本文档的一手版本，英文版用于 GitHub 默认展示。

把内网里只支持 HTTP 的服务，用统一的 HTTPS 入口暴露出来；同时提供一个多用户管理台，
负责端口审批、映射、证书签发/续签和访问统计。证书默认对接已有的 **step-ca**
（ACME + JWK），也支持手动上传。

> 📺 **B 站介绍视频（1 分 48 秒）：** <https://www.bilibili.com/video/BV1Dx1TzqEhG/>
> — 讲清楚它解决什么问题、请求怎么走、安全模型是什么。

![内网 HTTPS 代理](docs/cover.png)

> ⚠️ **免责声明**
> 本项目按**「现状」**提供，仅供学习与自建服务参考。它**没有经过专业安全审计，
> 代码可能存在缺陷或安全漏洞**，包括可能暴露你内网的漏洞。请先在测试环境验证，
> 备份好你自己的数据，再决定是否用于生产；由此产生的任何直接或间接损失、数据泄露
> 或服务中断，**作者不承担责任**。完整免责条款见 [LICENSE](LICENSE)。

---

## 目录

- [这是什么](#这是什么)
- [端口与拓扑](#端口与拓扑)
- [功能](#功能)
- [目录结构](#目录结构)
- [环境要求](#环境要求)
- [快速开始](#快速开始)
- [首次初始化](#首次初始化)
- [step-ca 配置](#step-ca-配置)
- [DNS 服务商](#dns-服务商)
- [使用流程](#使用流程)
- [安全设计](#安全设计)
- [备份与恢复](#备份与恢复)
- [运维](#运维)
- [已知限制](#已知限制)
- [开发与测试](#开发与测试)
- [故障排查](#故障排查)
- [路线图](#路线图)
- [许可证与开源说明](#许可证与开源说明)

---

## 这是什么

内网里塞满了只会说 HTTP 的服务：NAS 面板、路由器后台、内部看板、自建的接口、打印机。
浏览器越来越不接受混合内容，摄像头/麦克风这类 API 要求安全上下文，而每上新一个服务，
就多出一个端口和一张来路不明的手工证书。

这个项目在它们前面放一个 nginx：

- **一个 HTTPS 入口**，端口由你控制；
- **一个地方**申请和审批端口，8081 不再是某个人的私产；
- **一个地方**签发、审批、续期、回滚证书，而不是一堆不知道什么时候过期的 PEM 文件。

## 端口与拓扑

| 端口 | 用途 | 说明 |
| --- | --- | --- |
| `20080` | HTTP 入口 | 301 跳到对应 HTTPS 端口；可开启明文管理（不推荐） |
| `20443` | 用户门户 | 普通用户登录、查看服务、申请端口、续签 |
| `20943` | 管理台 | 超管登录、证书上传/审批、用户/端口/映射、日志、设置 |
| `20000–65000` | 映射端口 | 每条映射一个独立监听端口，由超管分配给用户 |
| `127.0.0.1:18081` | Python 应用 | **只绑定本机回环**，不对外暴露；避开宿主 8080 |
| `9000` | 可选 step-ca | 本项目不部署 step-ca，只作为 ACME/JWK 客户端 |

```
浏览器 / 内网设备
      │  https://NAS:20443  (用户门户)
      │  https://NAS:20943  (管理台)
      │  https://NAS:30001  (业务映射，每条一个端口)
      ▼
┌─────────────────────────────┐
│ nginx (host network)        │  20080 / 20443 / 20943 / 20000+
│  - TLS 终止                 │
│  - 动态 sites/*.conf        │
│  - 热加载 watcher           │
└──────────────┬──────────────┘
               │ http://127.0.0.1:18081
┌──────────────▼──────────────┐
│ FastAPI + SQLite            │  用户/端口/映射/证书/日志
│  - 初始化向导、双因素登录   │
│  - ACME(DNS-01) / step JWK  │──────► step-ca :9000
│  - 证书审批、续签、回滚     │
└─────────────────────────────┘
```

`docker compose` 里只有两个容器：`app` 和 `nginx`，都使用 `network_mode: host`。
这样 nginx 才能动态 `listen` 用户新增的任意端口，不需要每次改 compose 的端口映射。

## 功能

- **首次初始化向导**：超管用户名、密码、`login-proxy.key`、可选管理口证书上传。
- **超管双因素登录**：密码 + `login-proxy.key` 浏览器签名（ECDSA P-256），私钥不离开
  浏览器；改用户名/密码会立即作废旧 key。
- **普通用户密码登录**：超管创建，首次登录强制改密。
- **端口申请 → 审批 → 专属分配**：用户在 `20000–65000` 申请，超管批准后端口归其独占。
- **四种映射模式**：`http-http`、`http-https`、`https-http`、`https-https`。
- **映射级访问令牌**：可给单条映射加令牌页，验证通过记住 7 天；API 可直接带
  `Authorization: Bearer <token>` 或 `X-Access-Token: <token>`。
- **每条 HTTPS 映射独立证书**：
  - 域名：ACME **DNS-01**（阿里云 / 腾讯云 / Cloudflare / RFC2136 / 手动 TXT）；
  - IP：step-ca **JWK** provisioner（ACME 不支持 IP SAN）；
  - 门户与管理口：支持手动上传证书。
- **审批、续期、回滚**
  - 首次签发需超管审批，续签不需要；
  - 审批可设 1–356 天有效期（默认 7 天）和自动续签开关；
  - 续签窗口 1–365 天，短寿命证书按寿命的 2/3 提前续；
  - 每次续签/重签先快照旧 PEM，管理页一键回滚；
  - 证书详情：有效期、SAN、序列号、SHA-256 指纹、当前生效文件；
  - 门户/管理口证书剩余时间环形进度；
  - 证书链补齐（leaf + intermediate + root），并提供根证书下载。
- **访问日志**：nginx JSON 日志落入 SQLite，按时间/映射/状态码/路径统计。
- **加固开关**：管理口 CIDR 限制、明文管理接口开关（默认关闭）、可选 `SETUP_TOKEN`、
  管理员密钥丢失后的 CLI 重置。

## 目录结构

```
https-proxy/
├── docker-compose.yml
├── .env.example
├── app/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── proxyapp/
│       ├── main.py            FastAPI 入口
│       ├── config.py          路径/端口/密钥
│       ├── db.py              SQLite schema 与查询
│       ├── security.py        密码、会话、CSRF、login-proxy.key
│       ├── crypto.py          DNS/step 凭据的对称加密
│       ├── web.py             Jinja2 环境
│       ├── cli.py             重置管理员
│       ├── routes/            setup / auth / admin / portal
│       ├── services/          nginx / certs / acme / stepca / dns / tasks / renew / accesslog
│       ├── nginx_templates/   nginx site 模板
│       ├── templates/         Jinja2 页面
│       └── static/            CSS + login-proxy.key 浏览器签名
├── nginx/
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── entrypoint.sh          引导自签证书 + 首次配置
│   └── watcher.sh             nginx -t + reload + 失败回滚
├── scripts/
│   ├── deploy.sh
│   └── reset-admin.sh
├── docs/
│   └── cover.png              README 头图
└── data/                      运行期生成：SQLite / 证书 / nginx 配置 / 日志
```

## 环境要求

- Linux 宿主，已安装 **Docker** 与 **Compose v2**（`host` 网络模式是硬要求，
  因为 nginx 要监听运行时才确定的端口）；
- `20080`、`20443`、`20943` 以及后续分配的映射端口在防火墙/安全组放行；
- 已有一个 **step-ca** 实例（默认 `https://127.0.0.1:9000`）；
- 宿主 80/443 可能已被 fnOS 或其他 Web 服务占用 —— 本项目刻意使用 20000 段端口。

## 快速开始

```bash
cd https-proxy
cp .env.example .env
openssl rand -base64 48          # 生成 APP_SECRET，不要用示例值
# 编辑 .env，把 APP_SECRET 改成上面的值
docker compose build
docker compose up -d
docker compose ps
```

或者一步到位：

```bash
./scripts/deploy.sh
```

> `network_mode: host` 下 compose 的 `ports:` 不生效，端口就是容器直接监听宿主端口，
> 不要再给 nginx 配 `ports:`。

然后打开 `https://<NAS-IP>:20943/setup`。引导证书是自签的，浏览器提示不安全属正常现象。

## 首次初始化

1. 打开 `https://<NAS-IP>:20943/setup`。
2. 设置超管用户名、密码；浏览器会生成 ECDSA P-256 密钥对。
3. 完成后会下载 `login-proxy.key`，**立即保存**；服务器只存公钥。
4. 可选：在初始化页上传管理口证书（crt+key 或合并 PEM）。
5. 登录后进入「设置」，配置 step-ca 与 DNS，再签发门户证书。

如果设置了 `SETUP_TOKEN`，初始化页需要输入同一口令。

## step-ca 配置

### 基本信息

- CA URL：`https://127.0.0.1:9000`
- ACME 目录：`https://127.0.0.1:9000/acme/acme/directory`
- 根证书：`https://127.0.0.1:9000/roots.pem`

在「设置 → ACME」里填 ACME 目录 URL，点「从 step-ca 获取根证书」，会自动填入 ACME
和 step 两个根 PEM 字段，保存即可。若 ACME provisioner 要求 EAB，填 `EAB Key ID`
与 `EAB HMAC`（base64url）。

> ACME 目录 URL 建议用 `127.0.0.1`：step-ca 的服务端证书 SAN 包含回环地址。若改用 NAS
> 的局域网 IP，该 IP 必须在 CA 证书 SAN 里。

### 域名证书：ACME DNS-01

设置里选择 `DNS-01`，在「DNS 服务商」添加账号并设为当前服务商。用户创建 HTTPS 映射 →
超管在「证书」页批准 → 后台自动下单、写 TXT、等生效、签发。

### IP 证书：step-ca JWK

RFC 8555 的标识符只有 DNS，签不了 IP SAN，所以 IP 映射走 step-ca 的 JWK provisioner
（`step ca certificate`）。

- `CA URL`：`https://127.0.0.1:9000`
- `JWK Provisioner 名称`：step-ca 里已有的 JWK provisioner
- `Provisioner 密码`：该 provisioner 的密码
- `CA 根证书 PEM`：同上，点「获取根证书」
- `证书有效期（天）`：默认 356，管理员审批时可逐张调整

「测试 step-ca 连接」会检查 `/health`、`/roots.pem`、`/1.0/provisioners` 和 ACME 目录，
再调用 `step ca token` 验证 provisioner 密码（只生成 token，不签发证书）。该测试使用
已保存的设置，改完请先保存。

容器内的 `step` CLI 直接复用本地 `smallstep/step-ca` 镜像里的二进制；没有该镜像时 IP
证书不可用，可改用管理口/门户手动上传证书。

凭据用 `APP_SECRET` 派生的 Fernet key 加密后存 SQLite。**更换 `APP_SECRET` 会导致
无法解密**，需要重新填写。

### 门户证书（20443）

门户通常用宿主 IP 访问，所以默认 `门户证书模式 = step`（JWK 签 IP SAN）。配置好 JWK 后，
在「证书」页点「按设置签发门户证书」。如果门户有域名，可把模式改成 `acme` 并填门户访问名
（ACME 只签域名）。

管理口（20943）证书不自动签发，由超管在初始化页或「证书」页上传。

## DNS 服务商

`DNS-01` 的服务商凭据是 JSON：

```json
// 阿里云
{"access_key_id": "LTAI...", "access_key_secret": "..."}

// 腾讯云 DNSPod
{"secret_id": "AKID...", "secret_key": "..."}

// Cloudflare
{"api_token": "..."}

// RFC2136（BIND / AD DNS）
{"server": "192.0.2.10", "zone": "corp.lan", "key_name": "acme-key", "key_secret": "..."}
```

手动模式：把 DNS-01 模式改成「手动添加 TXT」。签发时页面显示 TXT 名称/值，加完后点
「已添加，继续验证」，任务最多等 30 分钟。

**HTTP-01 为什么默认关闭**：ACME 的 HTTP-01 要求 CA 访问域名的 **80 端口**，而 80 可能
已被宿主 Web 服务占用；即使打开开关，step-ca 仍然会连 80，无法通过。DNS-01 才是这台
机器上可行的路径。

## 使用流程

### 用户与端口

1. 超管在「用户」页创建普通用户（初始密码）。
2. 用户从 `https://NAS:20443` 登录，首次登录强制改密。
3. 用户「申请端口」：填 `20000–65000` 的端口和用途。
4. 超管在「端口」页批准，端口专属分配给该用户。
5. 用户用已分配端口「新建映射」。

### 映射模式

| 模式 | 客户端到代理 | 代理到上游 |
| --- | --- | --- |
| `http-http` | HTTP | HTTP |
| `http-https` | HTTP | HTTPS |
| `https-http` | HTTPS | HTTP（最常见的「内网 HTTP 服务用 HTTPS 暴露」） |
| `https-https` | HTTPS | HTTPS |

- HTTPS 模式把**映射名称**作为第一个 SAN，附加域名/IP 可选；名称必须是合法域名或 IP。
- HTTP 模式名称可自由填写，不签证书。
- 用户可以改自己映射的名称、模式、上游、访问域名/路径；端口由管理员分配不能改；
  已签发证书的映射名称不能直接修改。
- 改成 HTTPS 模式且没有证书时，会重新提交证书申请，审批后生效。
- 「访问域名」只用于 20080 的 301 跳转，不填也能用 `https://IP:端口` 访问。
- 「路径前缀」默认 `/`；填 `/app` 时 `https://IP:端口/app/...` 转发到上游。
- 上游 HTTPS 可勾选「校验上游证书」，内网自签上游一般不要勾。

### 访问令牌

每条映射可单独开启访问验证：

- 8–200 位、无空白字符；
- 「访问令牌页面强制 HTTPS」默认勾选：HTTP 映射会跳到 `https://主机:20443/access`，
  不勾选则在本端口输入；
- HTTPS 映射无论是否勾选，令牌页本身都是 HTTPS；
- 可勾选「记住我（7 天）」，不勾选只保留当前浏览器会话；
- 更换令牌后旧 Cookie 立即失效；
- API 客户端可绕过令牌页：`Authorization: Bearer <token>` 或
  `X-Access-Token: <token>`。

令牌只保存 HMAC-SHA-256 哈希，页面不会回显原值；验证由 nginx `auth_request` 调用应用
完成，令牌页不会转发到上游。

> HTTP 映射的令牌会以明文经过链路；对安全敏感的服务请用 HTTPS 映射。

### 证书

- **吊销**：删除映射 + 本地证书文件/记录，并尝试到 step-ca / ACME 吊销。
- **删除映射**：只删映射，保留证书记录。
- 新建 HTTPS 映射初始为 `pending`，超管在「证书」页批准时设有效期与自动续签。
- 续签不需要审批；自动续签每 3 分钟检查一次，剩余时间小于窗口就续。
- 失败原因显示在映射/证书行，也会写审计日志。
- 每次续签/重签先快照旧 PEM，一键回滚覆盖当前文件。

## 安全设计

- 管理口只支持 HTTPS；明文管理接口默认关闭，开启后页面持续警告。
- 超管双因素：密码 + `login-proxy.key`；私钥只在浏览器里签名随机数，不上传。
- 改用户名/密码会 `credential_epoch+1`、清空公钥、强制重新下载 key。
- 会话：勾选「记住我」滑动 48 小时，否则 2 小时空闲过期；Cookie `HttpOnly`/`SameSite=Lax`。
- 访问令牌：只存 HMAC-SHA-256，签名 Cookie 绑定映射 ID 与令牌版本，令牌页失败限速
  12 次/10 分钟。
- 所有后台 POST 校验 CSRF；登录有按 IP + 用户名的失败限速。
- 管理口可按 CIDR 限制来源。
- DNS/step 凭据用 Fernet 加密存储，`APP_SECRET` 是根密钥。
- `data/certs/` 里有私钥，备份/复制时按敏感数据对待。
- 应用只监听 `127.0.0.1:18081`，外部只能经过 nginx。

## 备份与恢复

```bash
docker compose stop
tar czf https-proxy-data-$(date +%F).tgz data/
docker compose start
```

恢复：停容器，解包覆盖 `data/`，再启动。SQLite 使用 WAL，热备请用
`sqlite3 app.db ".backup"`。

## 运维

```bash
docker compose logs -f app nginx
docker compose restart app nginx

# 重置管理员（忘记密码或丢失 login-proxy.key）
./scripts/reset-admin.sh admin
# 或
docker compose exec -e NEW_PASSWORD='NewPassw0rd' app python -m proxyapp.cli reset-admin --username admin
```

重置后管理员可以只用密码登录，但会被强制跳到 `/admin/security/key` 重新生成 key。

nginx 热加载状态：

```bash
cat data/nginx/status.json
cat data/logs/error.log
```

`watcher.sh` 每次先 `nginx -t`，失败会回滚 `sites/` 并写 `status.json`；应用最多等 15 秒。

升级：

```bash
git pull          # 或覆盖代码
docker compose build
docker compose up -d
```

数据在 `data/`，重建容器不会丢。

## 已知限制

1. 宿主 80/443 可能被 fnOS 或其他 Web 服务占用，HTTP-01 因此不是默认路径，ACME 默认 DNS-01。
2. ACME 不签 IP：IP 映射/门户走 step-ca JWK 或手动上传。
3. 构建依赖 `smallstep/step-ca:latest` 镜像里的 `step` 二进制，没有它 IP 证书不可用。
4. 单机部署，没有 HA；nginx 与应用在同一台宿主。
5. 映射端口需要在防火墙/安全组放行；本项目不改宿主防火墙。
6. `Host` 头默认透传客户端 Host；上游需要固定 Host 时请调整 nginx 模板。
7. 手动上传的管理口证书不能自动续；step-ca 签发的可以。
8. 没有内置邮件/Webhook 通知；到期信息在概览和证书页展示。

## 开发与测试

```bash
cd https-proxy
python3 -m venv .venv
. .venv/bin/activate
pip install -r app/requirements.txt
cd app
python -m pytest tests -q
```

测试覆盖：初始化、密钥登录、用户/端口/映射流程、映射访问令牌、证书审批参数、nginx
配置生成与注入校验、自签证书与私钥匹配、标识符解析、ACME TXT 计算、密码策略。

只跑 Web 层：

```bash
DATA_DIR=/tmp/proxy-dev APP_SECRET=dev COOKIE_SECURE=0 NGINX_SKIP_RELOAD=1 \
  uvicorn proxyapp.main:app --host 127.0.0.1 --port 18081
```

## 故障排查

| 现象 | 排查 |
| --- | --- |
| 管理口打不开 | `docker compose ps`；`ss -ltn \| grep 20943`；`data/logs/error.log` |
| 登录后一直跳 key 页 | 管理员 `force_key_reenroll=1`，生成并下载新 key |
| 上传证书报「不匹配」 | 确认 fullchain 叶子证书与私钥是一对；PFX 密码是否正确 |
| 映射 502 | 上游地址/端口不通；从 NAS `curl` 上游；看 `data/logs/error.log` |
| 证书一直 pending | 超管未批准；或 ACME/DNS/JWK 配置错误，看证书行 `last_error` |
| DNS TXT 不生效 | 检查 `dns_resolvers`；`dig TXT _acme-challenge.域名` |
| nginx 不热加载 | `docker compose logs nginx`；`cat data/nginx/status.json`；watcher 是否在跑 |
| step 证书失败 | 容器内 `step version`；JWK 名称/密码/加密 key 是否正确 |
| 换 APP_SECRET 后 DNS 报错 | 旧凭据无法解密，重新填写 DNS/step 凭据 |
| 浏览器报「证书链不完整/不受信任」 | 服务端链已含 root；在证书页/登录页下载根证书并装到设备信任库 |

## 路线图

- 管理口证书 ACME 自动续
- 证书历史保留策略（当前回滚会覆盖当前文件）
- 映射级流量配额/限速
- 邮件/企业微信通知
- 多节点 nginx + 共享配置

## 许可证与开源说明

MIT License，见 [LICENSE](LICENSE)。

使用本项目即表示接受上方的免责声明与 MIT 的免责条款：软件**不提供任何形式的担保**，
因使用它而产生的任何损失，作者不承担责任。

- 仓库不包含 `.env`、`data/`、证书、私钥、SQLite 数据库或运行日志
- 部署时请从 `.env.example` 复制并生成独立的 `APP_SECRET`
- 提交代码前请确认没有把 `data/` 或 `.env` 加入版本控制

---

## English

English documentation: **[README.md](README.md)**. The English file is the default on
GitHub and mirrors this document section by section.
