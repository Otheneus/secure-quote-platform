"""Triage providers.

RulesProvider  - deterministic baseline (no network). Used in CI when no API key is set and as
                 the yardstick the Claude provider has to beat on the labelled set.
ClaudeProvider - Claude API with structured output (Assessment schema).
"""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path
from typing import Any, Protocol

from triage.findings import Finding, read_lines
from triage.schema import Assessment, Fix

MODEL = "claude-opus-5-5"


class Provider(Protocol):
    name: str

    def assess(self, grp: list[Finding], facts: dict[str, Any]) -> Assessment: ...


_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "low", "info": "none"}
_RISK = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "none"}
# OS packages whose binaries an HTTP API process never executes (build tools, headers, shells, login tools)
_NEVER_RUN = re.compile(
    r"^(linux-libc-dev|gcc.*|g\+\+.*|cpp.*|binutils.*|libc6-dev|.*-dev|perl.*|libperl.*|git.*|curl|wget|"
    r"imagemagick.*|libmagick.*|ghostscript|libgs.*|openssh.*|subversion|mercurial.*|vim.*|bsdutils|login|"
    r"mount|util-linux|passwd|libsmartcols1|liblastlog2-2|libmount1|libblkid1|tar|patch|dpkg.*|apt.*|"
    r"libtiff.*|libjpeg.*|libpng.*|libwebp.*|libheif.*|libx11.*|libxml2.*|libexpat.*|libcurl.*|libldap.*|"
    r"libkrb5.*|libgssapi.*|libsasl.*|libpq.*|libmysql.*|libmariadb.*|libde265.*|libavif.*|libopenjp2.*)$"
)


class RulesProvider:
    name = "rules"

    def __init__(self, root: str | Path = ".") -> None:
        self.root = Path(root)

    def assess(self, grp: list[Finding], facts: dict[str, Any]) -> Assessment:
        f0 = grp[0]
        sev = facts["max_scanner_severity"]
        if f0.kind == "os-pkg":
            return self._os(grp, facts, sev)
        if f0.kind == "python-pkg":
            return self._py(grp, facts, sev)
        if f0.kind == "iac":
            return self._iac(f0, facts, sev)
        return self._code(f0, facts, sev)

    def _os(self, grp: list[Finding], facts: dict[str, Any], sev: str) -> Assessment:
        loaded = facts.get("loaded_by_app_process") or []
        has_evidence = facts.get("runtime_evidence", False)
        pkgs = facts["packages"]
        if loaded:
            reach, risk = "yes", _RISK[sev]
            why = f"{', '.join(loaded)} is mapped into the running API process."
        elif has_evidence and all(_NEVER_RUN.match(p) for p in pkgs):
            reach, risk = "no", "none" if sev in ("low", "info") else "low"
            why = f"{', '.join(pkgs)} is never executed or loaded by the API process (runtime probe)."
        elif has_evidence:
            reach, risk = "no", _DOWN[sev]
            why = "Not loaded by the API process in the runtime probe; reachable only via a shell in the container."
        else:
            reach, risk = "unknown", _RISK[sev]
            why = "No runtime evidence for this image; scanner severity kept."
        if facts["fix_available"]:
            many_dev = any(p == "linux-libc-dev" or p.endswith("-dev") for p in pkgs)
            fix = (
                Fix(
                    kind="base_image",
                    summary="Use the slim base image: build headers are not needed at runtime.",
                    version="python:3.12-slim",
                )
                if many_dev
                else Fix(
                    kind="rebuild",
                    summary="Rebuild the image; `apt-get upgrade` in the Dockerfile picks up the fix.",
                )
            )
            actionable = risk != "none"
        else:
            fix = Fix(
                kind="none", summary="No fixed package in the distribution yet; re-check on the next rebuild."
            )
            actionable = reach == "yes" and risk in ("critical", "high")
        return Assessment(
            explanation=f"{grp[0].rule} in {', '.join(pkgs)}: {grp[0].title}",
            reachable=reach,
            risk=risk,
            actionable=actionable,
            reasoning=why,
            fix=fix,
            confidence=0.7 if has_evidence else 0.4,
        )

    def _py(self, grp: list[Finding], facts: dict[str, Any], sev: str) -> Assessment:
        pkg = facts["packages"][0] if facts["packages"] else "?"
        if facts.get("dev_only"):
            reach, risk, why = "no", "low", f"{pkg} is a dev-only dependency; it is not in the image."
        elif facts.get("imported_at_runtime") is False:
            reach, risk, why = "no", _DOWN[sev], f"{pkg} ships in the image but the service never imports it."
        else:
            reach, risk, why = (
                "yes" if facts.get("imported_at_runtime") else "unknown",
                _RISK[sev],
                f"{pkg} is used at runtime.",
            )
        fix = (
            Fix(
                kind="dependency_bump",
                summary=f"Bump {pkg} to {facts['fixed_versions'][0]}.",
                package=pkg,
                version=facts["fixed_versions"][0],
            )
            if facts["fix_available"]
            else Fix(kind="none", summary="No fixed release yet.")
        )
        return Assessment(
            explanation=f"{grp[0].rule} in {pkg} {grp[0].installed}: {grp[0].title}",
            reachable=reach,
            risk=risk,
            actionable=facts["fix_available"],
            reasoning=why,
            fix=fix,
            confidence=0.7,
        )

    def _iac(self, f: Finding, facts: dict[str, Any], sev: str) -> Assessment:
        return Assessment(
            explanation=f"{f.rule}: {f.title}. {f.description}",
            reachable="yes",
            risk=_RISK[sev],
            actionable=sev in ("critical", "high", "medium"),
            reasoning="Infrastructure misconfiguration applies to every deployment.",
            fix=Fix(
                kind="iac_patch" if sev in ("critical", "high", "medium") else "none",
                summary=f.description[:200],
            ),
            confidence=0.6,
        )

    def _code(self, f: Finding, facts: dict[str, Any], sev: str) -> Assessment:
        role = facts.get("path_role")
        if f.rule in ("B101", "S101") and role == "app":
            diff = self.assert_codemod(f.file or "", f.line or 0)
            return Assessment(
                explanation="An `assert` is used for a runtime check; asserts are removed when Python runs with -O.",
                reachable="yes",
                risk="low",
                actionable=diff is not None,
                reasoning="Used for type narrowing after spec validation, so -O would not skip a security check, "
                "but an explicit raise is clearer.",
                fix=Fix(
                    kind="code_patch" if diff else "none",
                    summary="Replace assert with an explicit check.",
                    diff=diff,
                ),
                confidence=0.8,
            )
        risk = "low" if role in ("test", "script") else _RISK[sev]
        return Assessment(
            explanation=f"{f.rule}: {f.title}",
            reachable="no" if role == "test" else "unknown",
            risk=risk,
            actionable=risk in ("critical", "high", "medium"),
            reasoning=f"Code finding in a {role} file.",
            fix=Fix(kind="none", summary="Needs a code change; no safe automatic rewrite."),
            confidence=0.5,
        )

    def assert_codemod(self, path: str, line: int) -> str | None:
        """`assert A and B  # noqa` -> `if not (A and B): raise ValueError(...)` at that line."""
        p = self.root / path
        if not p.is_file():
            return None
        src = read_lines(p)
        if not 0 < line <= len(src):
            return None
        raw = src[line - 1]
        eol = "\r\n" if raw.endswith("\r\n") else "\n"
        code = raw.rstrip("\r\n").split("#", 1)[0].rstrip()  # drop the trailing comment
        ind = code[: len(code) - len(code.lstrip())]
        if not code.lstrip().startswith("assert "):
            return None
        cond = code.lstrip()[len("assert ") :]
        new = src[:]
        new[line - 1 : line] = [
            f"{ind}if not ({cond}):{eol}",
            f'{ind}    raise ValueError("invalid rating factor spec"){eol}',
        ]
        return "".join(difflib.unified_diff(src, new, f"a/{path}", f"b/{path}"))


SYSTEM = """You triage security findings for one service: secure-quote-platform, a FastAPI insurance
quote API. It runs as a non-root, read-only container on Azure Container Apps (1 vCPU), behind HTTPS
ingress, talks to Azure PostgreSQL (private VNet) and Azure Managed Redis (TLS), reads secrets from
Key Vault with a managed identity. Requests are JSON only (no file uploads, no form parsing, no
templates, no outbound HTTP calls from request handlers). The container has no shell access for users.

For each finding group you get the scanner records and FACTS gathered from the repo and from a runtime
probe that recorded which OS packages and Python distributions the live API process actually loaded.
Rate the REAL risk for this service, not the scanner label. Use the facts; say which ones you used.
Prefer the smallest fix that removes the finding. For code_patch / iac_patch give a unified diff
against the repo root (paths like a/app/x.py, b/app/x.py) that applies with `git apply`. Never propose
`suppress` unless no fix exists and the code is unreachable; suppressions always go to a human."""


class ClaudeProvider:
    name = "claude"

    def __init__(self, model: str = MODEL, effort: str = "medium", client: Any = None) -> None:
        if client is None:  # pragma: no cover - needs credentials
            import anthropic

            client = anthropic.Anthropic()
        self.client = client
        self.model = model
        self.effort = effort
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}

    def assess(self, grp: list[Finding], facts: dict[str, Any]) -> Assessment:
        records = [f.as_dict() for f in grp[:8]]
        user = json.dumps(
            {"findings": records, "more_occurrences": max(len(grp) - 8, 0), "facts": facts}, indent=1
        )
        resp = self.client.messages.parse(
            model=self.model,
            max_tokens=16000,
            system=[{"type": "text", "text": SYSTEM, "cache_control": {"type": "ephemeral"}}],
            output_config={"effort": self.effort},
            messages=[{"role": "user", "content": user}],
            output_format=Assessment,
        )
        self.usage["calls"] += 1
        u = getattr(resp, "usage", None)
        if u is not None:
            self.usage["input_tokens"] += int(getattr(u, "input_tokens", 0) or 0)
            self.usage["output_tokens"] += int(getattr(u, "output_tokens", 0) or 0)
        if getattr(resp, "stop_reason", None) == "refusal" or resp.parsed_output is None:
            raise RuntimeError(f"no assessment (stop_reason={getattr(resp, 'stop_reason', None)})")
        out: Assessment = resp.parsed_output
        return out


class ScannerProvider:
    """No triage at all: trust the scanner label, act on high/critical. The 'before' baseline."""

    name = "scanner"

    def assess(self, grp: list[Finding], facts: dict[str, Any]) -> Assessment:
        sev = facts["max_scanner_severity"]
        return Assessment(
            explanation=grp[0].title,
            reachable="unknown",
            risk=_RISK[sev],
            actionable=sev in ("critical", "high"),
            reasoning="scanner severity taken as-is",
            fix=Fix(kind="rebuild" if facts["fix_available"] else "none", summary="as reported"),
            confidence=0.5,
        )
