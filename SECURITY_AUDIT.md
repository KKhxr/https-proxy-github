# 安全审计与修复记录

- 项目：内网 HTTPS 代理
- 版本：v1.1
- 记录日期：2026-12-02
- 审计方式：静态审计 + 路由/nginx 配置/服务层交叉复核
- 测试：37 passed
- 本记录不包含真实 IP、证书、私钥、数据库或运行日志

## 总体结论

v1.1 修复了首轮审计中的两个 High 的核心利用路径，并补齐了 CSRF、重定向、HTTP-01 token、映射 surface 等多项问题。当前没有已知 Critical；仍存在需要部署验证或后续迭代的残余风险。

## 处置对照

| 编号 | 状态 | v1.1 处置 |
| --- | --- | --- |
| H1 配置流水线毒化 | 已修复 | 失败置 error；DNS 预检；host 限长；default_paths 去重；映射审批制 |
| H2 upstream SSRF | 主要修复 | 地址类别检查；封禁管理/证书端口；覆盖 surface 头；应用拒绝 mapping surface。仍允许内网/回环上的非管理端口，以支持本地服务代理 |
| M1 POST CSRF | 已修复 | admin/portal 全部改动型 POST 使用 `_form` 校验 |
| M2 根证书拉取 | 部分修复 | 已配置根时用其校验 TLS；无根时仍为首次 TOFU，需人工确认指纹 |
| M3 Fernet KDF | 已修复 | scrypt + salt；旧密文通过 legacy key 兼容解密 |
| M4 watcher 回滚 | 已修复 | 使用 `sites.prev` 快照；应用与 watcher 都从正确快照恢复 |
| M5 nginx 错误泄露 | 已修复 | 状态只写泛化错误；原始错误写 nginx 配置错误日志；门户不展示原始文本 |
| M6 管理 ACL | 已修复 | 非法 CIDR 拒绝保存；空列表默认只放行回环/内网/隧道私网段 |
| M7 ACME/step URL | 已修复 | 强制 https，解析主机并拒绝链路本地/未指定/组播地址 |
| M8 HTTP-01 token | 已修复 | 43 位 base64url 正则校验 |
| M9 public_host 冲突 | 已修复 | 创建/编辑/批准检查 (host, path) 唯一性 |
| M10 通配符证书 | 已修复 | 证书批准需额外勾选“允许通配符” |
| M11 依赖 | 已修复 | 抬升 jinja2/python-multipart/requests 底线；增加 lockfile；pytest 移入 dev |
| M12 上游 TLS | 已修复 | 新映射默认开启校验，可在单条映射关闭 |
| M13 nginx worker | 已修复（源码） | `user nginx`；证书私钥 0640 + nginx 组；需在目标环境重建 nginx 镜像验证 |
| N1 mapping surface | 已修复 | 合法 surface 包含 mapping；应用层直接 404；移除 direct 无条件放行 |
| N2 公开版本信息 | 未改 | `/about`、`/version` 保持公开，属于产品展示取舍 |
| N3 管理员 7 天会话 | 未改 | 按用户要求保留管理员 7 天选项 |
| N4 日志备份权限 | 已修复 | 目录 0700，文件 0600 |
| N5 reject 吞异常 | 已修复 | 返回 nginx 热加载失败提示 |

## 残余风险

- H2 仍允许代理到内网/回环上的非管理服务端口；这是“内网 HTTP 服务代理”的产品能力，需通过管理员审批和网络边界控制。
- M2 首次无根证书时仍为 TOFU，建议部署时人工核对根证书指纹。
- L9 登录/登出 CSRF、L10 RFC2136 精确删除、L14 reset-admin 环境变量密码、L16 setup 竞态、L17 Host 构造跳转、L23 admin-http Cookie 等 Low 项尚未全部关闭。
- M13 需要重建 nginx 镜像并验证运行权限，源码已改。

## 报告边界

本记录是审计与修复摘要，不是完整原始审计报告；不包含攻击细节、真实环境信息或凭据。
