# Security

## Reporting

请通过仓库托管平台的私密安全公告（Security Advisory）报告漏洞，不要在公开 issue 中贴出
私钥、证书、访问令牌、真实 IP 或数据库内容。

## Deployment notes

- 不要提交 `.env`、`data/`、证书、私钥或 SQLite 数据库
- `APP_SECRET` 是凭据加密根密钥；泄露后请立即更换并重新填写 DNS/step-ca 凭据
- `data/certs/` 包含私钥，备份和传输时按敏感数据对待
- 管理口默认只允许 HTTPS；不要在生产环境开启明文管理接口
- 首次部署后请安装 step-ca 根证书，或为管理口/门户配置受信任证书
