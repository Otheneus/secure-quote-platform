#!/usr/bin/env bash
# Usage: loadtest/run.sh <label> <host> [users] [seconds]
# Writes results/load/<label>_stats.csv and prints p50/p95/p99 + req/s.
set -euo pipefail
label=$1 host=$2 users=${3:-50} secs=${4:-60}
mkdir -p results/load
locust -f loadtest/locustfile.py --headless -u "$users" -r "$users" -t "${secs}s" --host "$host" \
  --csv "results/load/$label" --only-summary >/dev/null 2>&1 || true
python - "$label" <<'PY'
import csv, json, sys
label = sys.argv[1]
row = next(r for r in csv.DictReader(open(f"results/load/{label}_stats.csv")) if r["Name"] == "Aggregated")
out = {"label": label, "requests": int(row["Request Count"]), "failures": int(row["Failure Count"]),
       "rps": round(float(row["Requests/s"]), 1), "p50_ms": float(row["50%"]), "p95_ms": float(row["95%"]),
       "p99_ms": float(row["99%"])}
json.dump(out, open(f"results/load/{label}.json", "w"), indent=1)
print(json.dumps(out))
PY
