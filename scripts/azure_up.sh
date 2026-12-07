#!/usr/bin/env bash
# One command: (re)create the whole Azure environment and deploy the current commit.
#   scripts/azure_up.sh <resource-group> [location]
# Needs: az CLI logged in (az login) with Contributor + User Access Administrator on the subscription.
set -euo pipefail
RG=${1:?resource group}
LOC=${2:-westeurope}
TAG=$(git rev-parse --short HEAD)
start=$(date +%s)

az group create -n "$RG" -l "$LOC" -o none
# secrets are generated here and only ever written to Key Vault (via the deployment)
PGPW=${SQP_PG_PASSWORD:-$(openssl rand -base64 30 | tr -dc "A-Za-z0-9" | head -c 32)Aa1}
APIKEY=${SQP_API_KEY:-$(openssl rand -hex 24)}

echo "[1/3] infrastructure"
az deployment group create -g "$RG" -f infra/bicep/main.bicep -n infra \
  -p postgresPassword="$PGPW" apiKeys="$APIKEY" -o none
ACR=$(az deployment group show -g "$RG" -n infra --query properties.outputs.acrName.value -o tsv)

echo "[2/3] image build in ACR ($TAG)"
az acr build -r "$ACR" -t "secure-quote-platform:$TAG" . -o none

echo "[3/3] container app"
SERVER=$(az acr show -n "$ACR" --query loginServer -o tsv)
az deployment group create -g "$RG" -f infra/bicep/main.bicep -n app \
  -p postgresPassword="$PGPW" apiKeys="$APIKEY" image="$SERVER/secure-quote-platform:$TAG" -o none
URL=$(az deployment group show -g "$RG" -n app --query properties.outputs.appUrl.value -o tsv)
for _ in $(seq 60); do curl -sf "$URL/readyz" >/dev/null && break; sleep 5; done
curl -s "$URL/readyz"; echo
echo "live: $URL   (deploy took $(( $(date +%s) - start ))s)"
echo "API key is in Key Vault secret sqp-api-keys"
