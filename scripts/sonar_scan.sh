#!/usr/bin/env bash
# Scan against a fresh, throwaway SonarQube and enforce our own quality gate on OVERALL code.
#   SONAR_URL=http://localhost:9000 scripts/sonar_scan.sh <out_dir>
# Needs coverage.xml + pytest-junit.xml in the repo root. Exits 1 if the gate fails.
# A fresh server has no history, so the built-in "new code" gate would check nothing; the gate below
# puts every condition on overall code. Thresholds come from env so the gate can be shown to fail.
set -euo pipefail
S=${SONAR_URL:-http://localhost:9000}
OUT=${1:-results/scans}
KEY=secure-quote-platform
GATE=sqp-overall
COV=${SQP_GATE_COVERAGE:-85}
mkdir -p "$OUT"
mask() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::add-mask::$1"; fi; }

echo "waiting for SonarQube at $S"
for _ in $(seq 120); do
  [ "$(curl -sf "$S/api/system/status" | python3 -c 'import json,sys;print(json.load(sys.stdin)["status"])' 2>/dev/null)" = UP ] && break
  sleep 3
done
curl -sf "$S/api/system/status"; echo

# throwaway admin password + token, masked in CI logs, never written to disk
PW="L$(head -c 24 /dev/urandom | base64 | tr -dc A-Za-z0-9)9!"
mask "$PW"
if ! curl -sf -u admin:admin -XPOST "$S/api/users/change_password" --data-urlencode login=admin \
     --data-urlencode previousPassword=admin --data-urlencode "password=$PW"; then
  [ -n "${SONAR_ADMIN_PW:-}" ] || { echo "admin password already changed; set SONAR_ADMIN_PW" >&2; exit 2; }
  PW=$SONAR_ADMIN_PW
fi
A=(-u "admin:$PW")
api() { curl -sf "${A[@]}" -XPOST "$S/api/$1" "${@:2}"; }

api projects/create -d project=$KEY -d name=$KEY >/dev/null 2>&1 || true
api user_tokens/revoke -d name=ci-scan >/dev/null || true
TOKEN=$(api user_tokens/generate -d name=ci-scan | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
mask "$TOKEN"

# quality gate: all conditions on overall code
api qualitygates/destroy -d name=$GATE >/dev/null 2>&1 || true
api qualitygates/create -d name=$GATE >/dev/null
cond() { api qualitygates/create_condition -d gateName=$GATE -d metric="$1" -d op="$2" -d error="$3" >/dev/null
         echo "  gate: $1 $2 $3"; }
cond coverage LT "$COV"            # line+branch coverage below threshold fails
cond reliability_rating GT 1       # worse than A (any bug)
cond security_rating GT 1          # worse than A (any vulnerability)
cond sqale_rating GT 1             # maintainability worse than A
cond security_review_rating GT 1   # hotspot review worse than A (unreviewed hotspots)
cond duplicated_lines_density GT 3
api qualitygates/select -d gateName=$GATE -d projectKey=$KEY >/dev/null

docker run --rm --network host -e SONAR_HOST_URL="$S" -e SONAR_TOKEN="$TOKEN" -v "$PWD:/usr/src" \
  "${SCANNER_IMAGE:-sonarsource/sonar-scanner-cli@sha256:8bb84373f00346f9a579adb7ccb2999f8cd050ab7167fa9ae08a16069de03c84}" \
  -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=300 2>&1 \
  | grep -E "QUALITY GATE|ERROR|EXECUTION|ANALYSIS SUCCESSFUL" || true

curl -sf "${A[@]}" "$S/api/qualitygates/project_status?projectKey=$KEY" > "$OUT/sonar_gate.json"
curl -sf "${A[@]}" "$S/api/measures/component?component=$KEY&metricKeys=coverage,bugs,vulnerabilities,security_hotspots,code_smells,ncloc,duplicated_lines_density,reliability_rating,security_rating,sqale_rating" > "$OUT/sonar_measures.json"
curl -sf "${A[@]}" "$S/api/issues/search?componentKeys=$KEY&ps=500&resolved=false" > "$OUT/sonar_issues.json"
curl -sf "${A[@]}" "$S/api/hotspots/search?project=$KEY&ps=500" > "$OUT/sonar_hotspots.json"
python3 - "$OUT" <<'PY'
import json, sys
o = sys.argv[1]
g = json.load(open(f"{o}/sonar_gate.json"))["projectStatus"]
m = {x["metric"]: x["value"] for x in json.load(open(f"{o}/sonar_measures.json"))["component"]["measures"]}
print("quality gate:", g["status"])
for c in g.get("conditions", []):
    print(f"  {c['status']:5s} {c['metricKey']} {c['comparator']} {c['errorThreshold']} (actual {c.get('actualValue')})")
print("measures:", m)
sys.exit(0 if g["status"] == "OK" else 1)
PY
