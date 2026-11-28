#!/bin/sh
set -eu

mkdir -p /data/nginx/sites /data/logs /data/certs/bootstrap /data/acme /data/tmp

if [ ! -s /data/certs/bootstrap/fullchain.pem ] || [ ! -s /data/certs/bootstrap/privkey.pem ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -subj "/CN=proxy-bootstrap" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -keyout /data/certs/bootstrap/privkey.pem \
        -out /data/certs/bootstrap/fullchain.pem >/dev/null 2>&1
    chmod 600 /data/certs/bootstrap/privkey.pem
fi

if [ -z "$(ls -A /data/nginx/sites 2>/dev/null)" ]; then
    cat > /data/nginx/sites/00-bootstrap.conf <<'EOF'
server {
    listen 20080 default_server;
    server_name _;
    return 503 "服务正在初始化，请稍候。\n";
}
server {
    listen 20443 ssl default_server;
    server_name _;
    ssl_certificate /data/certs/bootstrap/fullchain.pem;
    ssl_certificate_key /data/certs/bootstrap/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    return 503 "服务正在初始化，请稍候。\n";
}
server {
    listen 20943 ssl;
    server_name _;
    ssl_certificate /data/certs/bootstrap/fullchain.pem;
    ssl_certificate_key /data/certs/bootstrap/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    return 503 "服务正在初始化，请稍候。\n";
}
EOF
fi

/usr/local/bin/watcher.sh &
exec nginx -g 'daemon off;'
