#!/usr/bin/env bash
# One command: (re)create the whole Azure environment and deploy the current commit.
#   scripts/azure_up.sh <resource-group> [location]
# Env knobs (all optional):
#   SQP_MIN_REPLICAS=1 SQP_MAX_REPLICAS=2   keep a short test cheap (min 0 = scale to zero, cold starts)
#   SQP_ACR_SKU=Basic                       Basic | Standard
#   SQP_BUILD=auto                          auto: try `az acr build`, fall back to local docker build + push
#                                           acr | local: force one of them
#   SQP_PG_SKU=Standard_B1ms SQP_PG_TIER=Burstable   try Standard_B2s, or Standard_D2ds_v5 + GeneralPurpose, if out of capacity
#   SQP_PG_PASSWORD / SQP_API_KEY           reuse existing secrets on a redeploy (otherwise new random ones)
# Needs: `az login` done, Owner (or Contributor + User Access Administrator) on the subscription,
# and Docker for the local build fallback.
set -euo pipefail
RG=${1:?resource group}
LOC=${2:-westeurope}
MINR=${SQP_MIN_REPLICAS:-1}
MAXR=${SQP_MAX_REPLICAS:-2}
ACR_SKU=${SQP_ACR_SKU:-Basic}
BUILD=${SQP_BUILD:-auto}
PG_SKU=${SQP_PG_SKU:-Standard_B1ms}
PG_TIER=${SQP_PG_TIER:-Burstable}
TAG=$(git rev-parse --short HEAD)
IMG=secure-quote-platform:$TAG
start=$(date +%s)

az account show --query "{subscription:name, user:user.name}" -o tsv
echo "[0/4] preflight: resource providers, region"
for ns in Microsoft.App Microsoft.ContainerRegistry Microsoft.DBforPostgreSQL Microsoft.Cache Microsoft.KeyVault \
          Microsoft.Network Microsoft.ManagedIdentity Microsoft.OperationalInsights Microsoft.Insights; do
  state=$(az provider show -n "$ns" --query registrationState -o tsv 2>/dev/null || echo NotRegistered)
  [ "$state" = Registered ] || { echo "  registering $ns"; az provider register -n "$ns" --wait -o none; }
done
az account list-locations --query "[?name=='$LOC'].name" -o tsv | grep -qx "$LOC" \
  || { echo "region $LOC is not available to this subscription" >&2; exit 1; }

az group create -n "$RG" -l "$LOC" -o none
# secrets are generated here and only ever written to Key Vault (via the deployment)
PGPW=${SQP_PG_PASSWORD:-$(openssl rand -base64 30 | tr -dc "A-Za-z0-9" | head -c 32)Aa1}
APIKEY=${SQP_API_KEY:-$(openssl rand -hex 24)}
# Kept on THIS machine only (mode 600, outside the repo): the API key for load tests (the vault has no public
# network access, so it cannot be read back from here) and the Postgres password for a redeploy.
mkdir -p ~/.sqp-azure && chmod 700 ~/.sqp-azure
(umask 077; printf 'SQP_API_KEY=%s\nSQP_PG_PASSWORD=%s\n' "$APIKEY" "$PGPW" > ~/.sqp-azure/"$RG".env)
P=(postgresPassword="$PGPW" apiKeys="$APIKEY" minReplicas="$MINR" maxReplicas="$MAXR" acrSku="$ACR_SKU" pgSku="$PG_SKU" pgTier="$PG_TIER")

echo "[1/4] validate (catches policy denials and SKUs a region or subscription refuses)"
az deployment group validate -g "$RG" -f infra/bicep/main.bicep -p "${P[@]}" -o none

echo "[2/4] infrastructure"
az deployment group create -g "$RG" -f infra/bicep/main.bicep -n infra -p "${P[@]}" -o none
ACR=$(az deployment group show -g "$RG" -n infra --query properties.outputs.acrName.value -o tsv)
SERVER=$(az acr show -n "$ACR" --query loginServer -o tsv)

echo "[3/4] image $IMG"
built=no
if [ "$BUILD" != local ]; then
  # ACR Tasks are paused for subscriptions on free credits (e.g. Azure for Students); fall back if it fails
  if az acr build -r "$ACR" -t "$IMG" . -o none; then built=acr
  elif [ "$BUILD" = acr ]; then echo "az acr build failed" >&2; exit 1
  else echo "  az acr build not available here; building locally"; fi
fi
if [ "$built" = no ]; then
  docker build --platform linux/amd64 -t "$SERVER/$IMG" .
  az acr login -n "$ACR"
  docker push "$SERVER/$IMG"
  built=local
fi
echo "  image built via: $built"

echo "[4/4] container app (replicas $MINR..$MAXR)"
az deployment group create -g "$RG" -f infra/bicep/main.bicep -n app -p "${P[@]}" image="$SERVER/$IMG" -o none
URL=$(az deployment group show -g "$RG" -n app --query properties.outputs.appUrl.value -o tsv)
for _ in $(seq 60); do curl -sf "$URL/readyz" >/dev/null && break; sleep 5; done
curl -s "$URL/readyz"; echo
echo "live: $URL   (deploy took $(( $(date +%s) - start ))s, image via $built)"
echo "API key: Key Vault secret sqp-api-keys, and ~/.sqp-azure/$RG.env on this machine (not printed)."
echo "Load test: loadtest/azure_compare.sh $RG"
echo "Tear down when done: scripts/azure_down.sh $RG"
