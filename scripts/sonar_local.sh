#!/usr/bin/env bash
# Scan with a local SonarQube (docker run -p 9000:9000 sonarqube:community) and save results.
# The admin password of the throwaway local instance is generated once and kept in ~/.sqp-sonar.
set -euo pipefail
trap 'echo "failed at line $LINENO" >&2' ERR
S=http://localhost:9000
CRED=~/.sqp-sonar
if [ ! -f "$CRED" ]; then
  PW="L$(head -c 24 /dev/urandom | base64 | tr -dc A-Za-z0-9)9!"
  curl -sf -u admin:admin -XPOST "$S/api/users/change_password" --data-urlencode login=admin \
    --data-urlencode previousPassword=admin --data-urlencode "password=$PW"
  umask 077; echo "$PW" > "$CRED"
fi
PW=$(cat "$CRED")
A=(-u "admin:$PW")
curl -sf "${A[@]}" -XPOST "$S/api/projects/create" -d project=secure-quote-platform -d name=secure-quote-platform >/dev/null || true
curl -sf "${A[@]}" -XPOST "$S/api/user_tokens/revoke" -d name=local-scan >/dev/null || true
TOKEN=$(curl -sf "${A[@]}" -XPOST "$S/api/user_tokens/generate" -d name=local-scan | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
pytest -q -p no:cacheprovider --cov --cov-report=xml:coverage.xml --junitxml=pytest-junit.xml >/dev/null
docker run --rm --network host -e SONAR_HOST_URL=$S -e SONAR_TOKEN="$TOKEN" -v "$PWD:/usr/src" \
  sonarsource/sonar-scanner-cli -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=300 2>&1 | grep -E "QUALITY GATE|ERROR|EXECUTION" || true
out=results/scans
curl -sf "${A[@]}" "$S/api/qualitygates/project_status?projectKey=secure-quote-platform" > $out/sonar_gate.json
curl -sf "${A[@]}" "$S/api/measures/component?component=secure-quote-platform&metricKeys=coverage,bugs,vulnerabilities,security_hotspots,code_smells,ncloc,duplicated_lines_density,reliability_rating,security_rating,sqale_rating" > $out/sonar_measures.json
curl -sf "${A[@]}" "$S/api/issues/search?componentKeys=secure-quote-platform&ps=500&resolved=false" > $out/sonar_issues.json
curl -sf "${A[@]}" "$S/api/hotspots/search?project=secure-quote-platform&ps=500" > $out/sonar_hotspots.json
python3 - <<'PY'
import json
g=json.load(open("results/scans/sonar_gate.json"))["projectStatus"]["status"]
m={x["metric"]:x["value"] for x in json.load(open("results/scans/sonar_measures.json"))["component"]["measures"]}
i=json.load(open("results/scans/sonar_issues.json"))["issues"]; h=json.load(open("results/scans/sonar_hotspots.json"))["hotspots"]
print("quality gate:", g, "|", m)
print("issues:", len(i), "| hotspots:", len(h))
for x in i: print(" ", x["rule"], x.get("component","").split(":")[-1], x.get("line"), x["message"][:90])
for x in h: print("  HOTSPOT", x["ruleKey"], x["component"].split(":")[-1], x.get("line"), x["message"][:90])
PY
