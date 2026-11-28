#!/bin/sh
set -u

while true; do
    if [ -f /data/nginx/reload.request ]; then
        id=$(sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /data/nginx/reload.request 2>/dev/null | head -1)
        backup="/data/nginx/sites.bak.$$"
        rm -rf "$backup"
        if [ -d /data/nginx/sites ]; then
            cp -a /data/nginx/sites "$backup"
        fi

        if err=$(nginx -t 2>&1); then
            if nginx -s reload >/dev/null 2>&1; then
                printf '{"id":"%s","ok":true,"error":""}\n' "$id" > /data/nginx/status.json.tmp
            else
                printf '{"id":"%s","ok":false,"error":"nginx reload failed"}\n' "$id" > /data/nginx/status.json.tmp
            fi
        else
            safe=$(printf '%s' "$err" | tr '\n' ' ' | sed 's/"/\\"/g' | cut -c1-800)
            if [ -n "$backup" ] && [ -d "$backup" ]; then
                rm -rf /data/nginx/sites
                cp -a "$backup" /data/nginx/sites
            fi
            printf '{"id":"%s","ok":false,"error":"%s"}\n' "$id" "$safe" > /data/nginx/status.json.tmp
        fi

        mv /data/nginx/status.json.tmp /data/nginx/status.json
        remove=1
        rm -rf "$backup"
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
