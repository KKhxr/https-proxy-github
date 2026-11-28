FROM nginx:1.27-alpine

RUN apk add --no-cache openssl

COPY nginx.conf /etc/nginx/nginx.conf
COPY entrypoint.sh /entrypoint.sh
COPY watcher.sh /usr/local/bin/watcher.sh
RUN chmod +x /entrypoint.sh /usr/local/bin/watcher.sh

EXPOSE 20080 20443 20943
ENTRYPOINT ["/entrypoint.sh"]
