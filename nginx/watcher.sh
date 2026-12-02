#!/bin/sh
set -u

while true; do
    if [ -f /data/nginx/reload.request ]; then
        id=$(sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /data/nginx/reload.request 2>/dev/null | head -1)
        if err=$(nginx -t 2>&1); then
            if nginx -s reload >/dev/null 2>&1; then
                printf '{"id":"%s","ok":true,"error":""}\n' "$id" > /data/nginx/status.json.tmp
            else
                printf '{"id":"%s","ok":false,"error":"nginx reload failed"}\n' "$id" > /data/nginx/status.json.tmp
            fi
        else
            printf '%s\n' "$err" >> /data/logs/nginx-config-error.log
            if [ -d /data/nginx/sites.prev ]; then
                rm -rf /data/nginx/sites
                cp -a /data/nginx/sites.prev /data/nginx/sites
            fi
            printf '{"id":"%s","ok":false,"error":"nginx config check failed (see nginx-config-error.log)"}\n' "$id" > /data/nginx/status.json.tmp
        fi

        mv /data/nginx/status.json.tmp /data/nginx/status.json
        rm -f /data/nginx/reload.request
    fi
    if [ -f /data/logs/access.log ]; then
        size=$(stat -c%s /data/logs/access.log 2>/dev/null || echo 0)
        if [ "$size" -gt 104857600 ]; then
            mv /data/logs/access.log /data/logs/access.log.1
            nginx -s reopen >/dev/null 2>&1 || true
        fi
    fi
    sleep 1
done
