#!/bin/sh
set -eu
APP_VERSION="v1.1"
printf '内网 HTTPS 代理 %s\n' "$APP_VERSION"
cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
    cp .env.example .env
    secret=$(openssl rand -base64 48 | tr -d '\n')
    awk -v s="$secret" '{ if ($0 ~ /^APP_SECRET=/) print "APP_SECRET=" s; else print }' .env > .env.tmp
    mv .env.tmp .env
    echo "已生成 .env；请检查端口、SETUP_TOKEN 等配置。"
fi

if ! docker compose version >/dev/null 2>&1; then
    echo "docker compose 不可用；请用飞牛 Docker 面板或 trim-cli 部署。" >&2
    exit 1
fi

docker compose build
docker compose up -d
docker compose ps
echo
echo "管理口: https://<NAS-IP>:20943/setup"
echo "用户门户: https://<NAS-IP>:20443"
