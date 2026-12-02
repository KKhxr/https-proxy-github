# 内网 HTTPS 代理（Python + nginx + Docker）

`v1.1` · 作者 KKhxr · [GitHub](https://github.com/KKhxr/https-proxy-github) · [Gitee](https://gitee.com/KKhxr/https-proxy-github) · Bilibili：[热爱电学的小朋友](https://space.bilibili.com/3546940740470917)

> **English → [README.md](README.md)** ｜ 中文版是本文档的一手版本，英文版用于 GitHub 默认展示。

把内网里只支持 HTTP 的服务，用统一的 HTTPS 入口暴露出来；同时提供一个多用户管理台，负责
端口审批、映射、证书签发/续签和访问统计。证书默认对接已有的 **step-ca**（ACME + JWK），
也支持手动上传。

> 📺 **B 站介绍视频（1 分 48 秒）：** <https://www.bilibili.com/video/BV1Dx1TzqEhG/>
> — 讲清楚它解决什么问题、请求怎么走、安全模型是什么。

![内网 HTTPS 代理](docs/cover.png)

> ⚠️ **免责声明**
> 本项目按**「现状」**提供，仅供学习与自建服务参考。它**没有经过独立专业安全审计，
> 代码可能存在缺陷或安全漏洞**，包括可能暴露你内网的漏洞。请先在测试环境验证，
> 备份好你自己的数据，再决定是否用于生产；由此产生的任何直接或间接损失、数据泄露
> 或服务中断，**作者不承担责任**。完整免责条款见 [LICENSE](LICENSE)。

> 目标环境：Linux + Docker + Compose v2。
> 如果宿主 80/443 已被 fnOS 或其他 Web 服务占用，本项目默认使用 20000 段端口。

---

## 1. 端口与架构

| 端口 | 用途 | 说明 |
| --- | --- | --- |
| `20080` | HTTP 入口 | 默认 301 跳到对应 HTTPS 端口；可开启明文管理（不推荐） |
| `20443` | 用户门户 | 普通用户登录、查看自己的服务、申请端口、续签 |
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
│  - 初始化向导、双因素登录    │
│  - ACME(DNS-01) / step JWK  │──────► step-ca :9000
│  - 证书审批、续签、回滚      │
└─────────────────────────────┘
```

`docker compose` 里只有两个容器：`app` 和 `nginx`，都使用 `network_mode: host`。
这样 nginx 才能动态 `listen` 用户新增的任意端口，不需要每次改 compose 的端口映射。

---

## 2. 功能

- 首次初始化向导：超管用户名、密码、`login-proxy.key`、可选管理口证书
- 超管登录 = 密码 + `login-proxy.key` 浏览器签名（ECDSA P-256），私钥不离开浏览器
- 登录页可选：不保持 Cookie / 保持 2 小时 / 保持 7 天
- 改用户名/密码会立即作废旧 key，并强制重新生成
- 普通用户只需密码；超管创建，首次登录强制改密
- 用户申请端口 → 超管审批 → 用户提交映射 → 超管审批映射
- 普通用户可以在门户编辑自己映射的名称、模式、上游、访问域名/路径；端口不可改，证书域名在签发后不可直接改
- 四种映射模式：`http-http`、`http-https`、`https-http`、`https-https`
- 每条映射可开启“访问令牌验证”：开启后访问映射端口先输入令牌，验证通过后记住 7 天
- 每条 HTTPS 映射独立证书：
  - 域名：ACME DNS-01（阿里云 / 腾讯云 / Cloudflare / RFC2136 / 手动 TXT）
  - IP：step-ca JWK provisioner（ACME 不支持 IP SAN）
  - 也支持手动上传管理口/门户证书
- 首次签发需超管审批；续签不需要审批
- 管理员批准证书时可设置 1–356 天有效期（默认 7 天）和是否自动续签
- 门户/管理口证书名称和 SAN 可在证书页自定义，默认名称 `https-proxy`
- 管理员可一键“吊销旧门户证书并重签”，新证书成功后才吊销旧证书
- 续签窗口默认 7 天，可设置 1–365 天；短寿命证书按寿命的 2/3 提前续
- 证书状态：有效期、SAN、序列号、SHA-256 指纹、当前生效证书
- 证书页顶部环形剩余时间：门户证书 / 管理口证书，渐变环 + 中心剩余时间 + 下方文字 + 续签按钮
- 证书链补全：step-ca 签发的 fullchain 包含 leaf + intermediate + root，并提供根证书下载
- 高级设置“远程管理 IP”：隧道软件使用的 IP，会加入管理口和用户门户证书 SAN
- 证书历史/回滚：每次续签/重签先快照当前 PEM 文件，管理页可一键回滚
- 管理端“吊销”：删除映射、删除本地证书文件和记录，并尝试到 step-ca / ACME 吊销
- 访问日志：nginx JSON 日志落入 SQLite，按时间/映射/状态码/路径统计
- 日志页“清除日志”：只清空最近明细，请求数/流量/状态码等累计统计保留；完整 DB 日志和 nginx 原始日志备份到 `data/logs/backup/`
- 管理台可限制来源网段；ACL 为空时默认只放行回环/内网/隧道私网段，可开关“HTTP 管理接口（不安全）”
- Fernet 凭据使用带盐 scrypt KDF，并兼容旧密文解密
- 上游默认开启 TLS 证书校验（可在单条映射关闭）
- 可选 `SETUP_TOKEN` 初始化口令、管理员密钥丢失后的 CLI 重置
- 顶栏“关于”页显示作者、开发者、GitHub/Gitee 仓库和版本号
- 顶栏“关于”页显示作者、开发者、GitHub/Gitee 仓库和版本号

---

## 3. 目录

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
│   │   ├── main.py            FastAPI 入口
│   │   ├── config.py          路径/端口/密钥
│   │   ├── db.py              SQLite schema 与查询
│   │   ├── security.py        密码、会话、CSRF、login-proxy.key
│   │   ├── crypto.py          DNS/step 凭据的对称加密
│   │   ├── web.py             Jinja2 环境
│   │   ├── cli.py             重置管理员
│   │   ├── routes/            setup / auth / admin / portal
│   │   ├── services/          nginx / certs / acme / stepca / dns / tasks / renew / accesslog
│   │   ├── nginx_templates/   nginx site 模板
│   │   ├── templates/         Jinja2 页面
│   │   └── static/            CSS + login-proxy.key 浏览器签名
│   └── tests/
├── nginx/
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── entrypoint.sh          引导自签证书 + 首次配置
│   └── watcher.sh             nginx -t + reload + 失败回滚
├── scripts/
│   ├── deploy.sh
│   └── reset-admin.sh
└── data/                      运行期生成：SQLite / 证书 / nginx 配置 / 日志
```

---

## 4. 部署

### 4.1 准备

- 已安装 Docker 与 Compose v2
- 当前账号能操作 Docker；或者用飞牛 Docker 面板 / `trim-cli` 部署
- 20080 / 20443 / 20943 及后续映射端口在防火墙放行
- 已有 step-ca（本项目默认 `https://127.0.0.1:9000`）

### 4.2 启动

```bash
cd https-proxy
cp .env.example .env
# 生成 APP_SECRET；不要用示例值
openssl rand -base64 48
# 编辑 .env，把 APP_SECRET 改成上面的值
docker compose build
docker compose up -d
docker compose ps
```

或：

```bash
./scripts/deploy.sh
```

> `network_mode: host` 下 compose 的 `ports:` 不生效，端口就是容器直接监听宿主端口。
> 不要给 nginx 再配 `ports:`。

### 4.3 飞牛 / trim-cli

如果当前账号没有 Docker 权限，`docker compose` 会报 `permission denied`。可以：

1. 用 NAS 的 Docker 面板导入本目录的 `docker-compose.yml`；
2. 用具备 Docker 权限的账号执行 `scripts/deploy.sh`；
3. 将当前账号加入 `docker` 组并重新登录。

不论哪种方式，`data/` 必须挂到 `/data`，否则证书和数据库会丢。

### 4.4 首次初始化

1. 打开 `https://<NAS-IP>:20943/setup`（自签引导证书，浏览器提示不安全是正常的）
2. 设置超管用户名、密码；浏览器会生成 ECDSA P-256 密钥对
3. 点击完成后会下载 `login-proxy.key`，**立即保存**；服务器只存公钥
4. 可选：在初始化页上传管理口证书（crt+key 或合并 PEM）
5. 登录后进入“设置”，配置 step-ca 和 DNS，再签发门户证书

如果开了 `SETUP_TOKEN`，初始化页要输入同一口令。

---

## 5. step-ca 配置

### 5.1 基本信息

示例 step-ca 地址（按实际环境替换）：

- CA URL：`https://127.0.0.1:9000`
- ACME 目录：`https://127.0.0.1:9000/acme/acme/directory`
- 根证书：`https://127.0.0.1:9000/roots.pem`

在“设置 → ACME”里：

1. 填 ACME 目录 URL
2. 点“从 step-ca 获取根证书”，会自动填入 ACME/step 两个根 PEM 字段
3. 保存
4. 如果 step-ca 的 ACME provisioner 要求 EAB，填 `EAB Key ID` 与 `EAB HMAC`（base64url）

> `ACME 目录 URL` 用 `127.0.0.1` 最稳，因为 step-ca 的服务端证书 SAN 包含回环地址；
> 如果用 NAS 的局域网 IP 访问，证书必须包含该 IP SAN。

### 5.2 域名证书：ACME DNS-01

- 设置里选择 `DNS-01`
- 在“DNS 服务商”添加一个账号，并选为“当前服务商”
- 用户创建 HTTPS 映射 → 管理员在“证书”页批准 → 后台自动下单、写 TXT、等生效、签发

各服务商配置 JSON：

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

手动模式：设置里把 `DNS-01` 模式改成“手动添加 TXT”。签发时页面会显示 TXT 名称/值，
加完后点“已添加，继续验证”，任务最多等 30 分钟。

**HTTP-01 为什么默认关闭**：ACME 的 HTTP-01 要求 CA 访问域名的 **80 端口**，而 80 可能已被
宿主 Web 服务占用。即使打开开关，step-ca 仍然会连 80，无法通过。DNS-01 是这台机器上的可行路径。

### 5.3 IP 证书：step-ca JWK provisioner

RFC 8555 / ACME 的标识符只有 DNS，不能签 IP SAN。本项目对 IP 映射走 step-ca 的
JWK provisioner（`step ca certificate`）：

设置 → step-ca 里有“测试 step-ca 连接”按钮：会检查 CA `/health`、`/roots.pem`、`/1.0/provisioners`、ACME 目录，并调用
`step ca token` 验证 provisioner 密码（只生成 token，不签发证书）。测试使用已保存的设置，改完请先保存。

- `CA URL`：`https://127.0.0.1:9000`
- `JWK Provisioner 名称`：step-ca 里已有的 JWK provisioner
- `Provisioner 密码`：JWK provisioner 的密码
- `CA 根证书 PEM`：同上，点“获取根证书”
- `证书有效期（天）`：默认 356（管理员审批时可以逐张调整）

step-ca 的 `/1.0/provisioners` 会返回 JWK provisioner 的 `encryptedKey`，容器内的 `step` CLI
会自动拉取并用这个密码解密。密码用 `APP_SECRET` 派生的 Fernet key 加密后存 SQLite；
**更换 APP_SECRET 会导致它无法解密**，需要重新填写。

> 容器内需要 `step` CLI。Dockerfile 直接复用本地 `smallstep/step-ca:latest` 镜像里的
> `step` 二进制，不再从 GitHub 下载。构建机需要能拉取/已有这个镜像；没有它时 IP 证书会报
> “容器内没有 step CLI”，可改用管理口/门户手动上传证书。

### 5.4 门户证书（20443）

门户和管理口证书的**名称 + SAN 都可以在“证书”页直接编辑**：

- 默认名称：`https-proxy`
- SAN 逗号分隔；名称会自动作为第一个 SAN
- 远程管理 IP 会自动加入管理口/门户证书 SAN
- 默认 `门户证书模式 = step`（JWK 签 IP/DNS SAN）

门户证书卡片下方提供：

```text
证书名称 [https-proxy]
SAN 列表 [https-proxy, <主机IP>]
[保存并吊销重签门户证书]
```

点击后先签发新证书，新证书写入成功后再吊销旧证书并热加载；如果新证书签发失败，旧证书继续使用。

管理口证书同样可在证书页填写名称/SAN 后点“保存并重签管理口证书”。

---

## 6. 使用流程

### 6.1 用户与端口

1. 超管“用户”页创建普通用户（初始密码）
2. 用户从 `https://NAS:20443` 登录，首次登录强制改密
3. 用户“申请端口”：填 20000–65000 的端口和用途
4. 超管“端口”页批准；端口专属分配给该用户
5. 用户在“新建映射”里用已分配端口提交映射
6. 超管在“映射”页“待审批”行点“批准映射”
   - HTTP 映射批准后立即生效
   - HTTPS 映射批准后进入证书申请，再走证书审批
   - 拒绝后用户可编辑并重新提交

### 6.2 映射

| 模式 | 客户端到代理 | 代理到上游 |
| --- | --- | --- |
| `http-http` | HTTP | HTTP |
| `http-https` | HTTP | HTTPS |
| `https-http` | HTTPS | HTTP（最常见的“内网 HTTP 服务用 HTTPS 暴露”） |
| `https-https` | HTTPS | HTTPS |

- HTTPS 模式会把**映射名称**作为证书的第一个 SAN；附加域名/IP 是可选项
- 映射名称要能作为域名或 IP；HTTP 模式名称可自由填写，不签证书
- 普通用户可以在门户“编辑”自己映射的名称、模式、上游、访问域名/路径；端口由管理员分配，不能改
- 已签发证书的映射名称不能直接修改；需要换名称/SAN 时先申请新证书
- 改成 HTTPS 模式且没有证书时，会重新提交证书申请，管理员批准后生效
- `访问域名` 只用于 20080 的 301 跳转；不填也能用 `https://IP:端口` 访问
- `路径前缀` 默认 `/`；填 `/app` 时，`https://IP:端口/app/...` 转发到上游
- 上游 HTTPS 可勾选“校验上游证书”；内网自签上游一般不要勾
- 上游地址会做 DNS 预检；禁止指向本站管理/证书端口和链路本地地址
- 映射 vhost 强制覆写 `X-Proxy-Surface`，防止伪造内部面

### 6.3 访问令牌

每条映射都可以单独开启访问验证：

- 创建映射时勾选“开启访问令牌验证”，并填写 8–200 位、无空白的令牌
- 同一表单可勾选“访问令牌页面强制 HTTPS”（默认勾选）；HTTP 映射勾选后令牌页跳到 20443，不勾选则在本端口输入
- 已创建的映射在“映射”列表点“访问验证”，可以随时开关或更换令牌
- 访问令牌对 HTTP/HTTPS 映射都可用；令牌页是否强制 HTTPS 由映射上的“访问令牌页面强制 HTTPS”决定
- 默认勾选：HTTP 映射会跳到 `https://主机:20443/access` 输入令牌
- HTTPS 映射无论是否勾选，令牌页本身都是 HTTPS
- 令牌页可选择“记住我（7 天）”；不勾选只保留当前浏览器会话
- 创建者更换令牌后，旧 Cookie 立即失效并提示重新输入
- 更换令牌会让旧 Cookie 立即失效
- API / 脚本可以直接带请求头，不经过令牌页：
  - `Authorization: Bearer <token>`
  - `X-Access-Token: <token>`

令牌只保存 HMAC-SHA-256 哈希，页面不会回显原值；忘记后在“访问验证”页设置一个新令牌即可。
验证由 nginx `auth_request` 调用应用完成，令牌页不会转发到上游。

> HTTP 映射的令牌会以明文经过链路；对安全敏感的服务请用 HTTPS 映射。

### 6.4 证书

- 普通用户新建映射后状态为 `pending_approval`，不会立即监听端口
- 管理端“映射”页批准后才创建监听；HTTPS 映射随后进入证书审批
- 用户编辑待审批/被拒绝的映射后会重新进入待审批状态
- 管理端映射列表有两个危险操作：
  - **吊销**：删除映射 + 删除本地证书文件/记录，并尝试到 CA 吊销证书
  - **删除映射**：只删映射，保留证书记录
- 用户创建 HTTPS 映射后，证书申请状态为 `pending`
- 审批时可设置 1–356 天有效期（默认 7 天）和自动续签；自动续签关闭后只能手动续签
- 超管“证书”页批准 → 后台签发 → 映射自动变 `active`
- 续签：用户/超管都可以点“续签”，不需要再审批
- 自动续签：后台每 3 分钟检查，剩余时间小于窗口就续
- 失败原因会显示在映射/证书行，也会写审计日志

---

## 7. 安全说明

- 证书链包含私有的 step-ca 根证书；访问端必须安装该根证书作为信任锚
- 管理口只支持 HTTPS；`启用 HTTP 管理接口` 默认关闭，开启后 `http://NAS:20080/admin`
  是明文，页面会持续警告
- 超管双因素：密码 + `login-proxy.key`；私钥只在浏览器里签名随机数，不上传
- 改用户名/密码会 `credential_epoch+1`、清空公钥、强制重新下载 key
- 登录持久化三档：不保持（浏览器会话 Cookie，2 小时空闲过期）、保持 2 小时、保持 7 天；后两者为绝对过期；Cookie `HttpOnly`/`SameSite=Lax`
- 映射访问令牌：只存 HMAC-SHA-256；验证 Cookie 签名并绑定映射 ID 和令牌版本；令牌页失败限速 12 次/10 分钟
- 所有后台 POST 校验 CSRF；登录有按 IP+用户名的失败限速
- 映射配置失败会标记 `error`，避免单条坏配置冻结全局 nginx 配置
- 管理口可按 CIDR 限制来源
- DNS/step 凭据用 Fernet 加密存储；`APP_SECRET` 是根密钥
- `data/certs/` 里有私钥，备份/复制时按敏感数据对待
- 应用只监听 `127.0.0.1:18081`，外网只能经过 nginx

---

## 8. 备份 / 恢复

```bash
docker compose stop
tar czf https-proxy-data-$(date +%F).tgz data/
docker compose start
```

恢复：停容器，解包覆盖 `data/`，再启动。SQLite 使用 WAL，热备请用 `sqlite3 app.db ".backup"`。

---

## 9. 运维

```bash
docker compose logs -f app nginx
docker compose restart app nginx

# 重置管理员（忘记密码或丢失 login-proxy.key）
./scripts/reset-admin.sh admin
# 或
docker compose exec -e NEW_PASSWORD='NewPassw0rd' app python -m proxyapp.cli reset-admin --username admin
```

重置后管理员可以只用密码登录，但会被强制跳转到 `/admin/security/key` 重新生成 key。

nginx 热加载状态：

```bash
cat data/nginx/status.json
cat data/logs/error.log
```

清除访问日志：

- 管理台“日志”页点“清除日志”
- 最近明细立即清空，累计请求数/出站流量/状态码/路径统计保留
- 明细行标记为归档，不参与“最近 100 条”
- 完整备份写入：
  - `data/logs/backup/access-log-<时间>.jsonl`
  - `data/logs/backup/nginx-access-<时间>.log`
- 备份不会自动删除，请按保留策略手动清理

`watcher.sh` 每次先 `nginx -t`，失败会回滚 `sites/` 并写 `status.json`；应用最多等 15 秒。

升级：

```bash
git pull   # 或覆盖代码
docker compose build
docker compose up -d
```

数据在 `data/`，重建容器不会丢。

---

## 10. 已知限制

1. **宿主 80/443 可能被 fnOS 或其他 Web 服务占用**：HTTP-01 可能不可用，ACME 默认 DNS-01。
2. **ACME 不签 IP**：IP 映射/门户 IP 证书走 step-ca JWK 或手动上传。
3. **构建依赖 `smallstep/step-ca:latest` 镜像**：没有该镜像时 IP 证书不可用。
4. 单机部署，没有 HA；nginx 和应用在同一台宿主。
5. 映射端口需要在防火墙/安全组放行；本项目不改宿主防火墙。
6. `host` 头默认透传客户端 Host；上游如果需要固定 Host，请在 nginx 模板里调整。
7. 手动上传的管理口证书不能自动续；用 step-ca 签发的管理口证书可以点“续签”续期。
8. 没有内置的邮件/Webhook 通知；到期信息在概览和证书页展示。

---

## 11. 测试

```bash
cd https-proxy
python3 -m venv .venv
. .venv/bin/activate
pip install -r app/requirements-dev.txt
cd app
python -m pytest tests -q
```

测试覆盖：初始化、密钥登录、用户/端口/映射流程、映射访问令牌、证书审批参数、
nginx 配置生成与注入校验、自签证书与私钥匹配、标识符解析、ACME TXT 计算、密码策略。

本地只跑 Web 层时：

```bash
DATA_DIR=/tmp/proxy-dev APP_SECRET=dev COOKIE_SECURE=0 NGINX_SKIP_RELOAD=1 \
  uvicorn proxyapp.main:app --host 127.0.0.1 --port 18081
```

---

## 12. 故障排查

| 现象 | 排查 |
| --- | --- |
| 管理口打不开 | `docker compose ps`；`ss -ltn \| grep 20943`；`data/logs/error.log` |
| 登录后一直跳 key 页 | 管理员 `force_key_reenroll=1`，生成并下载新 key |
| 上传证书报“不匹配” | 确认 fullchain 的叶子证书与私钥是一对；PFX 密码是否正确 |
| 映射 502 | 上游地址/端口不通；`curl` 从 NAS 访问上游；看 `data/logs/error.log` |
| 证书一直 pending | 超管未批准；或 ACME/DNS/JWK 配置错误，看证书行 `last_error` |
| DNS TXT 不生效 | 检查 `dns_resolvers`；手动 `dig TXT _acme-challenge.域名` |
| nginx 不热加载 | `docker compose logs nginx`；`cat data/nginx/status.json`；watcher 是否在跑 |
| step 证书失败 | 容器内 `step version`；JWK 名称/密码/加密 key 是否正确 |
| 更换 APP_SECRET 后 DNS 报错 | 旧凭据无法解密，重新填写 DNS/step 凭据 |
| 浏览器报“证书链不完整/不受信任” | 服务端链已含 root；在证书页/登录页下载根证书并安装到设备信任库 |

---

## 13. 后续可扩展

- 管理口证书 ACME 自动续
- 更细的证书历史保留策略（当前每次续签/重签自动快照，回滚覆盖当前文件）
- 映射级流量配额/限速
- 邮件/企业微信通知
- 多节点 nginx + 共享配置


---

## 14. 开源说明

- 仓库不包含 `.env`、`data/`、证书、私钥、SQLite 数据库或运行日志
- 部署时请从 `.env.example` 复制并生成独立的 `APP_SECRET`
- 提交代码前请确认没有把 `data/` 或 `.env` 加入版本控制
- 许可证见 `LICENSE`

---

## 15. 安全审计与变更记录

- [SECURITY_AUDIT.md](SECURITY_AUDIT.md)：v1.1 审计处置、残余风险和边界
- [CHANGELOG.md](CHANGELOG.md)：v1.1 安全修复与功能变更

---

## English

English documentation: **[README.md](README.md)**. The English file is the default on
GitHub and mirrors this document section by section.
