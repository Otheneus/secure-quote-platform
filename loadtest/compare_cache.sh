#!/usr/bin/env bash
# Runs the same load twice against the local compose stack (API at 1 vCPU): cache on, cache off.
# Usage: loadtest/compare_cache.sh <compose_dir> [users] [seconds]
set -euo pipefail
dir=$1 users=${2:-50} secs=${3:-60}
repo=$(pwd)
for mode in on off; do
  ttl=900; [ "$mode" = off ] && ttl=0
  (cd "$dir" && SQP_CACHE_TTL_S=$ttl docker compose -f docker-compose.yml -f docker-compose.load.yml up -d --wait >/dev/null 2>&1)
  for _ in $(seq 120); do curl -sf localhost:8000/readyz >/dev/null && break; sleep 1; done
  loadtest/run.sh "local_cache_${mode}" http://localhost:8000 "$users" "$secs"
  (cd "$dir" && docker compose exec -T db psql -U sqp -tAc "select count(*) from quotes" | sed "s/^/  quotes rows written: /")
  (cd "$dir" && docker compose down -v >/dev/null 2>&1)
done
