#!/usr/bin/env bash
# Score a triage provider against evalset/labels.jsonl.
#   scripts/run_eval.sh rules            # deterministic baseline, no network
#   scripts/run_eval.sh claude           # needs ANTHROPIC_API_KEY (or `ant auth login`)
# Code findings in the labelled set point at the tree before the triage fixes (first commit),
# so the provider sees the code the scanners saw.
set -euo pipefail
PROVIDER=${1:-rules}
BEFORE=$(git rev-list --max-parents=0 HEAD)
WT=$(mktemp -d)/before
git worktree add -q --detach "$WT" "$BEFORE"
trap 'git worktree remove --force "$WT"' EXIT
python -m triage eval --provider "$PROVIDER" --root "$WT" \
  --scan trivy:results/scans/trivy_image_final.json \
  --scan trivy:results/scans/trivy_image_python312full.json \
  --scan trivy:results/scans/trivy_config_draft.json::iac-draft \
  --scan bandit:results/scans/bandit_before.json \
  --scan sonar:results/scans/sonar_issues_before.json \
  --runtime secure-quote-platform:local=results/runtime/final.json \
  --runtime sqp-candidate:python312-full=results/runtime/python312full.json \
  --labels evalset/labels.jsonl --out "results/triage/eval_${PROVIDER}.json"
