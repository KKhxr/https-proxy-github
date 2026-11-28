#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

USERNAME="${1:-admin}"
if [ -n "${NEW_PASSWORD:-}" ]; then
    docker compose exec -e NEW_PASSWORD="$NEW_PASSWORD" app python -m proxyapp.cli reset-admin --username "$USERNAME"
else
    docker compose exec app python -m proxyapp.cli reset-admin --username "$USERNAME"
fi
