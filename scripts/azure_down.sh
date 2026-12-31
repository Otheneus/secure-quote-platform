#!/usr/bin/env bash
# Delete everything azure_up.sh created and show what Azure keeps afterwards.
#   scripts/azure_down.sh <resource-group>
# Leftovers that cannot be removed right away:
#  - Key Vault: soft-deleted for 30 days and, because purge protection is on, it cannot be purged early.
#    It costs nothing, but its name stays taken, so a redeploy into the SAME resource group name within
#    30 days fails; use a new group name (the vault name is derived from it).
#  - Log Analytics workspace: soft-deleted for 14 days (no charge).
set -euo pipefail
RG=${1:?resource group}
az group show -n "$RG" -o none 2>/dev/null || { echo "no resource group $RG"; exit 0; }
echo "deleting $RG (waits until done, usually 10-20 min)"
az group delete -n "$RG" --yes
echo "remaining resource groups made for the Container Apps environment (should be none):"
az group list --query "[?tags.\"aca-managed-env-id\" != null || starts_with(name, 'ME_')].name" -o tsv
echo "soft-deleted key vaults (expected: one, purged automatically after 30 days):"
az keyvault list-deleted --query "[].{name:name, purgeAfter:properties.scheduledPurgeDate}" -o table
