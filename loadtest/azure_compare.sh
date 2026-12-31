#!/usr/bin/env bash
# Same load as the local test, against the Azure Container App: cache on, then cache off.
#   loadtest/azure_compare.sh <resource-group> [users] [seconds]
# Raises the per-customer velocity limit for the test (the load generator reuses 200 customers, like the
# local run in docker-compose.load.yml) and puts the normal settings back afterwards.
set -euo pipefail
RG=${1:?resource group} users=${2:-50} secs=${3:-60}
set -a; . ~/.sqp-azure/"$RG".env; set +a
APP=sqp-api
URL=https://$(az containerapp show -n $APP -g "$RG" --query properties.configuration.ingress.fqdn -o tsv)
restore() { az containerapp update -n $APP -g "$RG" --remove-env-vars SQP_CACHE_TTL_S SQP_VELOCITY_LIMIT -o none; }
trap restore EXIT
for mode in on off; do
  ttl=900; [ "$mode" = off ] && ttl=0
  az containerapp update -n $APP -g "$RG" --set-env-vars SQP_CACHE_TTL_S=$ttl SQP_VELOCITY_LIMIT=100000000 -o none
  for _ in $(seq 60); do curl -sf "$URL/readyz" >/dev/null && break; sleep 5; done
  sleep 20   # let the old revision drain
  loadtest/run.sh "azure_cache_${mode}" "$URL" "$users" "$secs"
done
