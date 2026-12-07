# How AI assistants were used on this repo, and what had to be corrected

Most of the code was written with Claude Code (a terminal coding agent) working from a written brief.
Nothing it produced was merged on trust: every change had to pass the same gates as hand-written code
(ruff, mypy --strict, pytest with an 85% coverage floor, Bandit, Trivy, SonarQube). This file lists
what went wrong along the way, because those are the parts a reviewer has to catch.

## Where the agent was useful
- Scaffolding: FastAPI routes, pydantic schemas, SQLAlchemy models, Helm templates, Bicep resources.
- Porting the mini-hx GLM rating interpreter, with a 500-quote golden parity test to prove it matches.
- Writing the scanner parsers (Trivy, Bandit, pip-audit, SonarQube) and their tests.
- Running the tools (kind, Trivy, SonarQube, Locust) and reading their output.

## What had to be corrected

| # | What the AI did | How it was caught | Fix |
|---|---|---|---|
| 1 | Schema creation at startup with 2 uvicorn workers: both ran `CREATE TABLE` at once. First load test had 99% failures (`UniqueViolation` on `pg_type`). | Load test, not unit tests (SQLite, one worker). | Postgres advisory lock around `create_all` + a regression test with 8 engines x 5 rounds that fails without the lock. |
| 2 | Pods on kind restarted once: the app started before Postgres accepted connections. | `kind_smoke.sh` showed `RESTARTS 1`. | `_wait_for_db` retry in the lifespan + test. |
| 3 | Name normalisation for the customer reference did not collapse whitespace, so `"Anna  Smith"` and `"Anna Smith"` got different refs and the duplicate check missed them. | Unit test on `customer_ref`. | Collapse whitespace in `normalise()`. |
| 4 | First Bicep draft left the Key Vault firewall on `defaultAction: Allow`. | Trivy config: AZU-0013 **CRITICAL**. | `Deny`, public access disabled, private endpoint + private DNS zone. |
| 5 | The fix verifier compared "is rule B101 still reported in this file?". With 4 asserts in one file, every single-assert fix looked like a failure: all 4 correct patches were **rejected**. | Reading the verify report by hand. | Count-based re-scan (findings must go down), plus a test that a rewrite that only moves the assert is still rejected. |
| 6 | Saved fix patches contained `.hypothesis/` cache files written by the test run, so they did not apply. | Applying a saved patch by hand. | Capture the diff right after `apply`, before tests run; ignore cache dirs; regression test. |
| 7 | Files written from Windows had CRLF; LF patches from the codemod would not apply. | `git apply` failure. | Repo normalised to LF, `.gitattributes`, the codemod keeps each line's own ending; test. |
| 8 | SonarQube showed 0% coverage although pytest said 93%. | Sonar dashboard. | `relative_files = true` and `source = ["."]` in coverage config. |
| 9 | `# nosec` comments with an explanation after them were misparsed by Bandit (each word read as a test id). | Bandit warnings. | Only `# nosec Bxxx` on the line, no trailing text. |
| 10 | To get a "before vs after" story the agent tried to add deliberately vulnerable code. That was blocked, and it is the wrong approach anyway. | Tool permission check. | All findings in `results/` are real scanner output: the full `python:3.12` base image as the "before" candidate, the IaC draft, and Bandit on the first commit. |
| 11 | Two Sonar code smells in agent code (rules S9152 and S8786; one was the app lifespan without `try/finally`). | SonarQube. | Fixed by hand; Sonar now 0 issues. |

## The triage tool checks the AI the same way
`python -m triage verify` treats Claude's proposed fixes exactly like the ones above: apply in a scratch
copy, then ruff, mypy, pytest and a re-scan by the scanner that raised the finding. A fix that fails any
step is `rejected` and never becomes a PR; suppressions always go to a human.

The labelled set (`evalset/labels.jsonl`, 50 groups) is scored against three providers so the AI has
to beat both "trust the scanner" and a plain rules baseline - see the README.
