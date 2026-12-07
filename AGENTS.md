# AGENTS.md

Same rules for every coding agent (Claude Code, Copilot, Codex, ...). The full version is in [CLAUDE.md](CLAUDE.md).

- Setup: `uv sync --group dev --group triage`; `pre-commit install`.
- Before you say "done": `uv run ruff check . && uv run mypy && uv run pytest -q` must pass.
- Small diffs. One concern per PR. Tests in the same PR.
- Do not touch: `tests/golden/`, `rates/*.yaml`, CI gates, security settings in `Dockerfile`, `infra/`.
- No secrets anywhere in the repo. No `nosec`/`noqa`/ignore files to silence scanners.
- Fixes proposed by the triage tool are drafts until `python -m triage verify` accepts them.
