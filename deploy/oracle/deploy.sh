#!/usr/bin/env bash
# Runs on the VM from /opt/go-api-gateway after the workflow copies the code there.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [[ ! -f .env ]]; then
  # First deploy: generate secrets once; they never leave the VM.
  umask 077
  {
    echo "GATEWAY_ADMIN_TOKEN=$(openssl rand -hex 24)"
    echo "GRAFANA_ADMIN_PASSWORD=$(openssl rand -hex 16)"
  } > .env
fi

export DOMAIN="${DOMAIN:?set DOMAIN, e.g. 1-2-3-4.sslip.io}"
compose=(docker compose -p go-api-gateway -f docker-compose.yml -f deploy/oracle/compose.demo.yml)
"${compose[@]}" up -d --build --wait --remove-orphans
# Their config files are bind-mounted one by one. rsync replaces a file instead of writing
# into it, so a container that was already running still sees the old copy.
"${compose[@]}" restart lb prometheus
docker image prune -f > /dev/null
"${compose[@]}" ps --format 'table {{.Service}}\t{{.Status}}'
