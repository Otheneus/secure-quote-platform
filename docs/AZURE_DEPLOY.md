# Deploying a short test to Azure

Status: **not deployed yet.** This page is the runbook for the first real deployment. The template builds
with `az bicep build`, `bicep lint` is clean, and Trivy finds no HIGH/CRITICAL misconfiguration. Nothing below
has been run against a subscription.

## 1. Sign in (you, once)

In WSL, from the repo root. The az CLI is installed without sudo in `~/tools/azcli` and linked to `~/tools/bin/az`.

```bash
export PATH=~/tools/bin:$PATH
az login --use-device-code          # prints a code to enter at https://microsoft.com/devicelogin
az account list -o table            # find the Azure for Students subscription
az account set --subscription "<name or id from the list>"
az account show -o table
```

## 2. Deploy

```bash
SQP_MAX_REPLICAS=1 scripts/azure_up.sh rg-sqp-test westeurope
```

Steps:
1. Register the resource providers it needs and check the region is offered to the subscription.
2. `az deployment group validate` catches policy denials, and SKUs that a region or the subscription refuses, before anything is created.
3. Deploy the infrastructure.
4. Build the image. The script tries `az acr build` first. ACR Tasks are paused for subscriptions running on free credits (Azure for Students), so when that fails it builds locally with Docker, runs `az acr login` and pushes. `SQP_BUILD=local` skips the attempt.
5. Deploy the Container App and wait for `/readyz`.

The region is the second argument. If a student subscription refuses it, try e.g. `northeurope`, `swedencentral` or `germanywestcentral`.

Knobs: `SQP_MIN_REPLICAS` (default 1; 0 = scale to zero, slow first request), `SQP_MAX_REPLICAS`
(default 2), `SQP_ACR_SKU` (default `Basic`).

## 3. Measure, then tear down

```bash
uv sync --group load                     # locust
loadtest/azure_compare.sh rg-sqp-test    # cache on, then off; writes results/load/azure_cache_{on,off}.json
scripts/azure_down.sh rg-sqp-test
```

`azure_up.sh` keeps the generated API key and Postgres password in `~/.sqp-azure/<rg>.env` (mode 600,
outside the repo). The vault has no public network access, so they cannot be read back from your machine;
the load test reads the key from that file. Delete the file after teardown.

`azure_down.sh` deletes the resource group and waits. It then lists anything Azure keeps:
- **Key Vault**: soft-deleted for **30 days**. Purge protection is on, so it cannot be purged early. It costs nothing, but its name stays taken, so a redeploy within 30 days must use a **new resource group name** (the vault name is derived from it).
- **Log Analytics workspace**: soft-deleted for 14 days, no charge.
- **The managed resource group the Container Apps environment creates**: removed with the environment. The script prints any that remain.

## Cost (public retail prices, USD, westeurope, checked 2026-12-31 via prices.azure.com)

One replica, 1 vCPU / 2 GiB, active all the time:

| Resource | Price | Per hour |
|---|---|---|
| Container App, active (vCPU $0.000034/s + memory $0.000004/GiB·s × 2) | | **0.151** |
| (same replica when idle: vCPU $0.000004/s + memory) | | (0.043) |
| Container Registry Basic ($0.1666/day; Standard $0.6666/day = 0.028/h) | | 0.007 |
| PostgreSQL Flexible B1ms | $0.0199/h | 0.020 |
| PostgreSQL storage 32 GB × $0.1369/GB-month | | 0.006 |
| Azure Managed Redis Balanced B0 | $0.019/h | 0.019 |
| Key Vault private endpoint | about $0.01/h (not found in the price API; list price) | 0.010 |
| 2 private DNS zones × $0.50/month | | 0.001 |
| **Total** | | **≈ 0.21/h** (≈ 0.23/h with ACR Standard) |

Not included:
- Log Analytics ingestion ($2.99/GB).
- Traffic.
- Key Vault operations (cents).
- The Container Apps monthly free grant, which would lower the total.

One open question: the price list also shows an "Environment Management Hour" at $0.10/h. Microsoft documents a management charge for environments that use *dedicated* workload profiles. This template uses the Consumption profile only, so it should not apply. Check the first day's cost in Cost Management to be sure.

At ≈ $5 a day, a 4-hour test costs about $1. Left running, the $100 credit lasts about 3 weeks.
