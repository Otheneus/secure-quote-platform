#!/usr/bin/env bash
# Deploy the Helm chart to a throwaway kind cluster and run one quote through it.
# Needs: docker, kind, kubectl, helm, and the image secure-quote-platform:local.
set -euo pipefail
CLUSTER=sqp-smoke
kind create cluster --name "$CLUSTER" --wait 120s
trap 'kind delete cluster --name "$CLUSTER"' EXIT
kind load docker-image secure-quote-platform:local --name "$CLUSTER"
DBPW=$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)
KEY=$(head -c 24 /dev/urandom | base64 | tr -dc A-Za-z0-9)
kubectl create secret generic sqp-dev-db --from-literal=password="$DBPW"
kubectl create secret generic sqp-secrets \
  --from-literal=SQP_DATABASE_URL="postgresql+psycopg_async://sqp:${DBPW}@sqp-postgres:5432/sqp" \
  --from-literal=SQP_REDIS_URL="redis://sqp-redis:6379/0" \
  --from-literal=SQP_API_KEYS="$KEY"
helm install sqp infra/helm/secure-quote --set devDependencies.enabled=true --set image.pullPolicy=Never --wait --timeout 5m
kubectl get pods -o wide
kubectl port-forward svc/sqp-api 18080:80 >/dev/null 2>&1 &
PF=$!
for _ in $(seq 30); do curl -sf localhost:18080/readyz >/dev/null && break; sleep 1; done
curl -sf localhost:18080/readyz; echo
code=$(curl -s -o /dev/null -w '%{http_code}' localhost:18080/v1/products)
echo "no key -> $code"
curl -sf -XPOST localhost:18080/v1/quotes -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  -d '{"line":"health","customer":{"full_name":"Maria Lopez","birth_date":"1980-06-01","email":"m@example.net"},
       "risk":{"age":46,"smoker":false,"bmi":24,"pre_existing_conditions":0,"plan":"silver","deductible":250,"region":"capital"}}' \
  | python3 -c 'import json,sys; q=json.load(sys.stdin); print("quote", q["status"], q["premium"], q["currency"])'
kubectl get pod -l app.kubernetes.io/name=secure-quote -o jsonpath='{range .items[*]}{.metadata.name} uid={.spec.securityContext.runAsUser} ro={.spec.containers[0].securityContext.readOnlyRootFilesystem}{"\n"}{end}'
kill $PF
[ "$code" = 401 ] && echo "KIND SMOKE OK"
