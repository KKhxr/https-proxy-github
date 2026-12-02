#!/bin/sh
set -eu

mkdir -p /data/nginx/sites /data/logs /data/certs/bootstrap /data/acme /data/tmp

if getent group nginx >/dev/null 2>&1; then
    chgrp -R nginx /data/certs 2>/dev/null || true
    find /data/certs -name 'privkey.pem' -exec chmod 640 {} \; 2>/dev/null || true
fi

if [ ! -s /data/certs/bootstrap/fullchain.pem ] || [ ! -s /data/certs/bootstrap/privkey.pem ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -addext "basicConstraints=critical,CA:FALSE" \
        -subj "/CN=proxy-bootstrap" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -keyout /data/certs/bootstrap/privkey.pem \
        -out /data/certs/bootstrap/fullchain.pem >/dev/null 2>&1
    chmod 600 /data/certs/bootstrap/privkey.pem
fi

if getent group nginx >/dev/null 2>&1; then
    chgrp -R nginx /data/certs 2>/dev/null || true
    find /data/certs -name 'privkey.pem' -exec chmod 640 {} \; 2>/dev/null || true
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

(while true; do /usr/local/bin/watcher.sh; sleep 1; done) &
exec nginx -g 'daemon off;'
