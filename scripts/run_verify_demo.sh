#!/usr/bin/env bash
# Re-run triage + verify on the tree the scanners saw (first commit), so the fix pass rate is reproducible.
#   scripts/run_verify_demo.sh [rules|claude]
set -euo pipefail
PROVIDER=${1:-rules}
BEFORE=$(git rev-list --max-parents=0 HEAD)
WT=$(mktemp -d)/before
git worktree add -q --detach "$WT" "$BEFORE"
trap 'git worktree remove --force "$WT"' EXIT
OUT=$PWD/results/triage
S=(--scan "bandit:$PWD/results/scans/bandit_before.json"
   --scan "trivy:$PWD/results/scans/trivy_config_final.json::iac"
   --scan "trivy:$PWD/results/scans/trivy_image_final.json"
   --scan "pip-audit:$PWD/results/scans/pip_audit.json")
R=(--runtime "secure-quote-platform:local=$PWD/results/runtime/final.json")
python -m triage run --provider "$PROVIDER" --root "$WT" "${S[@]}" "${R[@]}" --min-severity low --out "$OUT/before_tree_$PROVIDER.json"
python -m triage verify --root "$WT" "${S[@]}" --report "$OUT/before_tree_$PROVIDER.json" --out "$OUT/verify_before_tree_$PROVIDER.json"
