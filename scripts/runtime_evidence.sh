#!/usr/bin/env bash
# Usage: scripts/runtime_evidence.sh <image> <out.json>
# Runs scripts/runtime_probe.py inside <image> against real Postgres + Redis (as in production)
# and records which Debian packages / Python distributions the API process loaded.
set -euo pipefail
NET=sqp-probe-$$
PW=$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)
cleanup() { docker rm -f "$NET-db" "$NET-cache" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker network create "$NET" >/dev/null
docker run -d --name "$NET-db" --network "$NET" -e POSTGRES_USER=sqp -e POSTGRES_PASSWORD="$PW" -e POSTGRES_DB=sqp postgres:17-alpine >/dev/null
docker run -d --name "$NET-cache" --network "$NET" redis:7-alpine >/dev/null
for _ in $(seq 60); do docker exec "$NET-db" pg_isready -U sqp >/dev/null 2>&1 && break; sleep 1; done
docker run --rm --network "$NET" --user 0 -e SQP_ENV=local \
  -e SQP_DATABASE_URL="postgresql+psycopg_async://sqp:${PW}@$NET-db:5432/sqp" -e SQP_REDIS_URL="redis://$NET-cache:6379/0" \
  -v "$PWD/scripts/runtime_probe.py:/probe.py:ro" -w /srv -e PYTHONPATH=/srv --entrypoint python "$1" /probe.py > "$2"
python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sys.argv[1], d['status_codes'], len(d['os_packages']),'os pkgs', len(d['python_dists']),'py dists')" "$2"
