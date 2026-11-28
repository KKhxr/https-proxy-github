# The step CLI is needed for step-ca JWK issuance (IP SANs).  Reuse the binary
# that ships in the local step-ca image instead of downloading from GitHub.
FROM smallstep/step-ca:latest AS stepcli

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=stepcli /usr/local/bin/step /usr/local/bin/step

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY proxyapp ./proxyapp
RUN mkdir -p /data

EXPOSE 18081
CMD ["sh", "-c", "exec uvicorn proxyapp.main:app --host 127.0.0.1 --port ${APP_PORT:-18081} --workers 1 --proxy-headers --forwarded-allow-ips 127.0.0.1"]
