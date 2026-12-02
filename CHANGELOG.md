# Changelog

## v1.1 — 2026-12-02

### 安全修复

- 修复映射配置失败后状态仍为 active 导致 nginx 配置流水线被单条坏配置冻结的问题。
- upstream 增加 DNS 预检、地址类别检查，并禁止指向管理/证书服务端口。
- 映射 vhost 强制覆盖 `X-Proxy-Surface` 并清空 `X-Mapping-Port`，应用层拒绝 `mapping` surface。
- 管理端和用户门户的改动型 POST 全部补充 CSRF 校验。
- 修复反斜杠导致的登录后开放重定向。
- HTTP-01 challenge token 增加 RFC 8555 格式校验，避免路径拼接写入。
- 获取根证书时复用已配置根证书做 TLS 校验，降低信任锚投毒风险。
- Fernet 凭据密钥改用带盐 scrypt KDF，并保留旧密文解密兼容。
- watcher 回滚改用应用生成的 `sites.prev` 快照，避免备份“新坏配置”。
- nginx 配置错误不再把原始跨租户文本写入状态和用户界面；原始错误写入 nginx 日志。
- 管理 ACL 增加非法 CIDR 校验；空列表默认只放行回环、内网和隧道私网段。
- step-ca/ACME URL 增加 https、主机解析和地址类别校验。
- 新增 `(public_host, public_path)` 唯一性检查，防止 HTTP→HTTPS 301 劫持。
- 通配符证书需要管理员在证书审批时额外勾选确认。
- 运行时依赖抬底线并增加顶层 `requirements.lock`；pytest/pip-audit 移入开发依赖。
- 新映射默认开启上游 TLS 证书校验。
- nginx worker 改为 `nginx` 用户，证书私钥使用 nginx 组可读的 0640 权限。
- 日志备份目录 0700、备份文件 0600。
- 映射拒绝失败提示 nginx 热加载错误，不再静默吞掉。
- 证书私钥原子写入；回滚前校验证书/私钥配对。
- bootstrap 自签证书改为 CA:FALSE、365 天。
- 映射 body size 从 1024m 收紧到 64m。
- EAB HMAC 改为加密存储，页面不再回显明文。
- 管理端禁止停用最后一名启用的管理员。
- 证书路径增加 `data/certs` 前缀校验；ACME 临时文件使用随机文件名。
- watcher 增加监督重启；状态 JSON 不再携带原始 nginx 错误。

### 工作流与功能

- 普通用户新建映射改为管理员审批制：`pending_approval` → 批准/拒绝。
- HTTPS 映射审批后再进入证书审批；证书审批支持 1–356 天有效期和自动续签。
- 门户证书支持自定义名称/SAN，并可“吊销旧证书并重签”。
- 登录支持三档持久化：会话 Cookie、2 小时、7 天。
- 访问令牌支持“记住我”、HTTPS 令牌页、令牌变更/过期提示。
- 关于页增加版本、作者、开发者、GitHub/Gitee、Bilibili 信息。
- 日志清除保留累计统计，并备份完整明细到 `data/logs/backup/`。

### 打包

- 排除 `.env`、`data/`、数据库、证书、私钥、日志、缓存和旧压缩包。
- 测试套件 37 passed。
