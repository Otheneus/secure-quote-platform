#!/usr/bin/env bash
# Delete everything. Key Vault stays soft-deleted (purge protection) for 30 days.
set -euo pipefail
az group delete -n "${1:?resource group}" --yes --no-wait
