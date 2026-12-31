# secure-quote-platform

Insurance premium-quote API (motor, home, health) built for Azure, with a security and quality pipeline and a
vulnerability-triage tool (Claude API or an offline rules baseline) that has to prove its fixes before anyone
merges them.

**Where it has actually run:** locally with Docker Compose (tests, load tests, scans, local SonarQube), as a
Helm chart on a local kind cluster, and on Azure: **deployed to Azure (Spain Central) for a short test on
2026-12-31, measured, then deleted; not running now** (see [Azure](#azure)). The Claude triage provider is built and unit-tested with a stubbed client but has
**not been run against the API**; every triage number below comes from the rules provider.

Python 3.12 · FastAPI · PostgreSQL · Redis · Azure Container Apps / ACR / Key Vault / App Insights / PostgreSQL / Managed Redis (Bicep) ·
Helm (OpenShift-ready) · GitHub Actions · SonarQube · Trivy · Bandit · pip-audit · CycloneDX · Claude API

## Numbers

Everything below was measured on this repo; the raw output is in [`results/`](results). Rows marked
**not run** have not been run yet; the command to produce them is given.

### API performance (Locust, 50 users, 60 s, API limited to 1 vCPU / 2 GB, 2 uvicorn workers)

| Where | Cache | req/s | p50 | p95 | p99 | failures | quotes written to Postgres |
|---|---|---|---|---|---|---|---|
| local Docker | Redis on | **440.4** | 100 ms | **190 ms** | 300 ms | 0 / 26,334 | 220 |
| local Docker | Redis off | 145.9 | 320 ms | 430 ms | 600 ms | 0 / 8,719 | 8,769 |
| Azure Container Apps (Spain Central), 1 replica | Redis on | **290.3** | 120 ms | **360 ms** | 540 ms | 0 / 18,392 | not measured |
| Azure Container Apps (Spain Central), 1 replica | Redis off | 247.1 | 130 ms | 430 ms | 660 ms | 0 / 15,659 | not measured |

The load mix repeats 200 distinct quote requests, so with the cache on almost every request is a Redis hit.
Locally that gives 3.0x throughput and a 2.3x lower p95.

**The Azure rows are not comparable with the local ones.** On Azure the load generator ran on a home PC over the
internet (median 63.6 ms for `/healthz` alone), against one replica (1 vCPU / 2 GiB, 2 workers), PostgreSQL
`Standard_D2ds_v5` and Azure Managed Redis B0. The network round trip dominates, so the cache gain there is small
(+17% req/s, p95 -16%) and must not be read as the local 3.0x. Reproduce: `loadtest/azure_compare.sh <rg>`
after `scripts/azure_up.sh`.

### Security: findings before vs after

| Scan | Before | After |
|---|---|---|
| Container image (Trivy) | `python:3.12` full base: **4 critical, 271 high**, 935 medium | `python:3.12-slim`, hardened: **0 critical, 47 high**, 64 medium |
| ...of which fixable | 0 critical / 0 high | 0 / 0 (`apt-get upgrade` at build) |
| Python deps (pip-audit, Trivy fs) | 0 | 0 |
| IaC (Trivy config on Bicep) | first draft: **1 critical** (Key Vault open to all networks), 5 low | 0 critical, 4 low (secret expiry: accepted, rotation instead) |
| Python code (Bandit) | 4 low (B101 asserts in rating engine) | **0** (fixed by verified triage patches) |
| SonarQube | gate OK, 2 code smells | gate **OK**, 0 bugs, 0 vulnerabilities, 0 hotspots, 0 smells |

The 47 remaining image HIGHs are Debian packages with no fixed release. Triage with runtime evidence (which
shared objects the live API process actually maps, see below) puts **4** of them at high risk in context;
the rest are in packages the API never loads (perl, util-linux tools, ncurses...).

| Current state, 187 findings → 85 issues | critical | high | medium | low | none |
|---|---|---|---|---|---|
| scanner label | 0 | 11 | 33 | 41 | 0 |
| in context (triage) | 0 | 4 | 20 | 58 | 3 |

### AI triage

Labelled set: 50 issue groups, hand-labelled with a rationale each ([`evalset/labels.jsonl`](evalset/labels.jsonl)),
stratified sample over all scans (image, full-base image, IaC draft, Bandit, Sonar).

| Provider | actionable precision | recall | F1 | risk exact | risk ±1 level | reachability | fix kind |
|---|---|---|---|---|---|---|---|
| scanner as-is (act on high/critical) | 0.125 | 0.333 | 0.182 | 0.18 | 0.32 | 0.00 | 0.32 |
| rules + runtime evidence | **0.667** | **0.667** | **0.667** | 0.22 | 0.90 | 0.90 | 0.42 |
| Claude (`claude-opus-5-5`) | not run | | | | | | |

Run Claude: `ANTHROPIC_API_KEY=... scripts/run_eval.sh claude` (or `ant auth login` first).

| Fix verification (rules provider, first commit's Bandit findings) | |
|---|---|
| fixes proposed | 4 code patches (+4 groups with no fix available: skipped) |
| accepted (ruff + mypy + pytest + re-scan) | **4** |
| rejected | 0 (with the first, too-coarse re-scan: all 4 wrongly rejected; see docs/AI_USAGE.md #5) |
| pass rate | **100%** (4/4) |

Reproduce: `scripts/run_verify_demo.sh rules` ([`results/triage/verify_before_tree_rules.json`](results/triage/verify_before_tree_rules.json)). The accepted patches are what commit 2 applied to
`app/rating/engine.py`. Claude-proposed fixes: `scripts/run_verify_demo.sh claude` (**not run**).

Limits, honestly: the labels are mine, the positive class is small (9 actionable of 50), and the rules
provider was written by someone who had seen the data, so it is a strong baseline, not a blind one.

### Quality

| | |
|---|---|
| Tests | **85** passed (unit, httpx API, Testcontainers Postgres + Redis, triage) |
| Coverage (`app` + `triage`, branch) | **98.0%** pytest-cov; 92.6% in SonarQube, which also counts `scripts/` (gate 85%) |
| SonarQube quality gate | **Passed**: SonarQube 26.12 Community started inside the CI job on every PR (also runs locally with `scripts/sonar_local.sh`); gate on overall code |
| Lint / types | ruff clean, mypy `--strict` clean |
| Rating parity with mini-hx | 500 / 500 premiums identical |

### Delivery

| | |
|---|---|
| Local stack | `docker compose up --build` |
| Kubernetes | `scripts/kind_smoke.sh`: Helm chart on kind, 2 pods as UID 10001 with read-only root FS, 401 without key, quote issued |
| One-command Azure rebuild | `scripts/azure_up.sh <resource-group> [region]` (infra → image build, ACR or local Docker → Container App); `scripts/azure_down.sh`. Used for the 2026-12-31 deployment; the successful run took 650 s, but most of the infrastructure already existed from earlier attempts, so that is **not** a from-scratch time. Runbook: [docs/AZURE_DEPLOY.md](docs/AZURE_DEPLOY.md) |
| Deploy time merge → live | **not run**: `deploy.yml` (GitHub OIDC) has never deployed anything; the Azure test was deployed by hand with `azure_up.sh`. It would write `merge_to_live_seconds` to the job summary |

## What is in here

```
app/            FastAPI service
  rating/       GLM rating engine ported from mini-hx + YAML products in rates/
  verification/ validation, fraud / duplicate / velocity flags, fuzzy sanctions screening
  db/ core/     SQLAlchemy async models, settings (Key Vault), Redis store, App Insights
triage/         AI triage: parse scans -> group -> assess (rules | claude | scanner) -> verify -> report
infra/bicep/    all Azure resources
infra/helm/     Kubernetes / OpenShift chart
loadtest/       Locust
scripts/        azure_up/down, kind_smoke, sonar_local, runtime_evidence, run_eval, run_verify_demo
.github/        ci.yml (every PR), release.yml (SBOM), deploy.yml (Azure, OIDC)
evalset/        50 labelled findings
results/        scans, runtime evidence, load tests, triage reports, SBOMs
```

## API

`POST /v1/quotes` with an `X-API-Key` header. The body is discriminated on `line`:

```json
{"line": "motor", "channel": "online",
 "customer": {"full_name": "Anna Kowalska", "birth_date": "1990-04-12", "email": "anna@example.com"},
 "risk": {"Area": "C", "VehPower": 6, "VehAge": 4, "DrivAge": 36, "BonusMalus": 50, "VehBrand": "B12",
          "VehGas": "Regular", "Density": 1200, "Region": "R24", "MultiCar": "N"}}
```

The response has the premium and a breakdown: frequency and severity base and factors, risk premium,
expense/profit load, discounts, floor or cap. Verification outcome is `clear`, `refer` or `block`; a blocked
quote gets no premium and does not reveal which list entry matched. Repeat requests come from Redis
(`cached: true`). Other routes: `GET /v1/quotes/{id}`, `GET /v1/products`, `/healthz`, `/readyz`.
OpenAPI at `/docs` (off when `SQP_ENV=prod`).

## Azure

Deployed to Azure (Spain Central) for a short test on 2026-12-31 with `scripts/azure_up.sh`, measured, then
deleted; not running now. Checked on the live deployment:
- `/readyz` reported the database and cache ok.
- `/docs` returned 404 (off in prod).
- `/v1/products` returned 401 without a key and 200 with one.
- All four Container App secrets were Key Vault references.
- PostgreSQL 17 had public access disabled.
- A quote `POST` returned 201, the repeat 200 with `cached: true`, and the read-back 200.

What it took on an Azure for Students subscription, and the fixes that went into the template, are in
[docs/AZURE_DEPLOY.md](docs/AZURE_DEPLOY.md). In short:
- A region policy allowed only five regions.
- Capacity was missing for some SKUs.
- The Redis API version had to change.
- PostgreSQL ran on `Standard_D2ds_v5`, because the burstable sizes failed to allocate.
- The image was built locally and pushed, because `az acr build` failed.

`infra/bicep/main.bicep`: Log Analytics + Application Insights, user-assigned managed identity, ACR (admin
user off, AcrPull for the identity), VNet with app / db / private-endpoint subnets, PostgreSQL Flexible Server
17 on the private VNet with TLS required, Azure Managed Redis (TLS only, **public endpoint** protected by its
access key; it is not on the VNet), Key Vault (RBAC, purge protection, no
public network access, private endpoint), and the Container App. The app gets its database URL, Redis URL,
API keys and App Insights connection string as Key Vault references read with the managed identity: no
secret is in the image, the repo or the app settings.

## Security pipeline (`.github/workflows/ci.yml`, every PR)

| Job | Fails the PR when |
|---|---|
| ruff, mypy, pytest + Testcontainers | any lint / type error, any test failure, coverage < 85% |
| SonarQube (throwaway server in the job, no account) | gate on overall code fails: coverage < 85%, reliability / security / maintainability / hotspot-review rating worse than A, duplication > 3% |
| Bandit, pip-audit | any medium+ Bandit issue; any known vuln in the shipped lockfile |
| Trivy image / fs / config | any fixable HIGH or CRITICAL in the image or lockfiles; any HIGH or CRITICAL misconfiguration |
| triage | (report only) comments the triage report, verifies proposed fixes, opens draft PRs only for accepted ones |

What has actually run on GitHub (first on [PR #1](https://github.com/Otheneus/secure-quote-platform/pull/1)):
every job above. SonarQube runs a fresh server inside the job, so there is no "new code" history; the gate is on
overall code, and it was shown to fail on that PR with a temporary 99% coverage threshold before being set back to
85%. The triage job uses the **rules provider** in CI (no `ANTHROPIC_API_KEY` is set), so the Claude provider has
still not run; on PR #1 it reported 5 actionable issues, all with no fix released yet, so no fix was tried and no
draft PR was opened. CycloneDX SBOMs are uploaded as artifacts on every PR. `deploy.yml` skips itself because no
Azure credentials are configured in GitHub (the Azure test deployment was run by hand).

CycloneDX SBOMs (Python environment and full image) are built on every PR (artifacts) and `release.yml`
attaches them to every GitHub release.
Local copies: [`results/sbom/`](results/sbom).

## The triage tool

```
python -m triage run    --scan trivy:image.json --scan bandit:bandit.json --runtime img=runtime.json --provider claude
python -m triage verify --scan ... --report results/triage/report.json
python -m triage eval   --scan ... --labels evalset/labels.jsonl --provider claude
```

1. **Group**: the same CVE across packages, scanners and images becomes one issue; code findings group by rule + location.
2. **Context**: for each group it collects facts: is the package in the image or dev-only, is it imported, does the
   API process load it (from `scripts/runtime_evidence.sh`, which runs the image against real Postgres and Redis and
   maps `/proc/self/maps` to Debian packages), is a fix available, the code around a finding.
3. **Assess**: with `--provider claude`, Claude gets the findings and facts and returns a structured `Assessment` (plain-language
   explanation, reachable, risk in context, actionable, fix with a diff or version). The rules provider is the
   offline baseline (the one measured in this README); the scanner provider is "no triage".
4. **Verify**: each fix is applied to a scratch copy and must pass ruff, mypy, pytest and a re-scan by the scanner
   that found it (the count of that finding must go down). Otherwise it is `rejected`. Suppressions always go to a human.

## Working with AI assistants

[`CLAUDE.md`](CLAUDE.md) / [`AGENTS.md`](AGENTS.md) give the architecture, commands, test rules and the
"never do" list. `.pre-commit-config.yaml` runs ruff, mypy, Bandit and pytest on every commit.
[`docs/AI_USAGE.md`](docs/AI_USAGE.md) lists what the coding agent got wrong on this repo and how each was caught.

## Run it

```bash
uv sync --group dev --group triage && pre-commit install
uv run pytest -q                      # needs Docker for the integration tests
docker compose up --build             # http://localhost:8000/docs
```

Rates for home and health are illustrative; motor is the mini-hx `2026.2` GLM. The sanctions list is synthetic.
