"""Don't trust the fix: apply it in a scratch copy, then require tests + lint + re-scan.

A fix is `accepted` only if every check passes AND the re-scan no longer reports the finding.
Anything else is `rejected` with the failing step. Suppressions are never auto-accepted.
"""

from __future__ import annotations

import difflib
import json
import re
import shutil
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from triage.findings import Finding, parse_bandit, parse_pip_audit, parse_trivy, read_lines
from triage.schema import Fix

IGNORE = shutil.ignore_patterns(
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "results",
    "*.db",
    ".coverage",
)

Runner = Callable[[list[str], Path], "subprocess.CompletedProcess[str]"]


def run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False, timeout=1800)  # noqa: S603  # nosec B603


@dataclass
class Verdict:
    status: str  # accepted | rejected | needs_human | skipped
    steps: list[dict[str, Any]] = field(default_factory=list)
    reason: str = ""
    diff: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "reason": self.reason, "steps": self.steps}


class Verifier:
    def __init__(
        self,
        root: str | Path,
        runner: Runner = run,
        tests: list[str] | None = None,
        image_tag: str = "sqp-verify:candidate",
    ) -> None:
        self.root = Path(root)
        self.run = runner
        self.tests = tests or ["pytest", "-q", "-x", "-m", "not integration", "-p", "no:cacheprovider"]
        self.image_tag = image_tag

    # ---------- apply ----------
    def apply(self, fix: Fix, ws: Path) -> str | None:
        """Change the scratch copy; return an error string on failure."""
        if fix.kind in ("code_patch", "iac_patch"):
            if not fix.diff:
                return "patch has no diff"
            (ws / ".triage.patch").write_text(fix.diff, encoding="utf-8")
            r = self.run(["git", "apply", "--unsafe-paths", "--whitespace=nowarn", ".triage.patch"], ws)
            (ws / ".triage.patch").unlink()
            return None if r.returncode == 0 else f"git apply failed: {r.stderr.strip()[:300]}"
        if fix.kind == "dependency_bump":
            if (
                not fix.package
                or not fix.version
                or not re.fullmatch(r"[A-Za-z0-9_.\-]+", fix.package + fix.version)
            ):
                return "bad package/version"
            for cmd in (
                ["uv", "lock", "--upgrade-package", f"{fix.package}=={fix.version}"],
                [
                    "uv",
                    "export",
                    "--no-dev",
                    "--no-emit-project",
                    "--format",
                    "requirements-txt",
                    "-o",
                    "requirements.lock",
                ],
            ):
                r = self.run(cmd, ws)
                if r.returncode != 0:
                    return f"{cmd[1]} failed: {r.stderr.strip()[:300]}"
            return None
        if fix.kind == "base_image":
            if not fix.version or not re.fullmatch(r"[a-z0-9./:@_\-]+", fix.version):
                return "bad image ref"
            df = ws / "Dockerfile"
            s = df.read_text(encoding="utf-8")
            new = re.sub(r"^FROM\s+\S+", f"FROM {fix.version}", s, flags=re.M)
            df.write_text(new, encoding="utf-8")
            return None
        if fix.kind == "rebuild":
            return None
        return f"fix kind {fix.kind} cannot be applied automatically"

    # ---------- re-scan ----------
    def still_present(self, f: Finding, ws: Path) -> tuple[bool | None, str]:
        """Re-run the scanner that found it. None = could not re-scan."""
        if f.tool == "bandit":
            # same rule may fire several times in one file: the fix must lower the count
            def count(where: Path) -> int:
                r = self.run(["bandit", "-q", "-f", "json", str(f.file)], where)
                return sum(1 for x in parse_bandit(json.loads(r.stdout or "{}")) if x.rule == f.rule)

            before, after = count(self.root), count(ws)
            return after >= before, f"bandit {f.rule} in {f.file}: {before} -> {after}"
        if f.tool == "pip-audit":
            r = self.run(
                ["pip-audit", "-r", "requirements.lock", "--disable-pip", "--no-deps", "-f", "json"], ws
            )
            data = json.loads(r.stdout or "{}")
            ids = {x.rule for x in parse_pip_audit(data)}
            return f.rule in ids, f"pip-audit: {len(ids)} vulns"
        if f.tool == "trivy-config":

            def rules(where: Path) -> list[str]:
                r = self.run(["trivy", "config", "-q", "--format", "json", str(f.file or ".")], where)
                return [x.rule for x in parse_trivy(json.loads(r.stdout or "{}"))]

            before, after = rules(self.root).count(f.rule), rules(ws).count(f.rule)
            return after >= max(before, 1), f"trivy config {f.rule}: {before} -> {after}"
        if f.tool == "trivy-image":
            b = self.run(["docker", "build", "-q", "-t", self.image_tag, "."], ws)
            if b.returncode != 0:
                return None, f"docker build failed: {b.stderr.strip()[-300:]}"
            r = self.run(["trivy", "image", "-q", "--format", "json", self.image_tag], ws)
            got = parse_trivy(json.loads(r.stdout or "{}"))
            present = any(x.rule == f.rule and x.package == f.package for x in got)
            hc = sum(1 for x in got if x.severity in ("critical", "high") and x.fixed)
            return (
                present or hc > 0,
                f"trivy image: finding {'present' if present else 'gone'}, fixable high/critical={hc}",
            )
        return None, f"no re-scan for {f.tool}"

    # ---------- the gate ----------
    def verify(self, fix: Fix, findings: list[Finding], keep: Path | None = None) -> Verdict:
        if fix.kind == "suppress":
            return Verdict("needs_human", reason="suppressions are never merged automatically")
        if fix.kind == "none":
            return Verdict("skipped", reason="no fix proposed")
        with tempfile.TemporaryDirectory(prefix="triage-") as td:
            ws = Path(td) / "repo"
            shutil.copytree(self.root, ws, ignore=IGNORE)
            v = Verdict("rejected")
            err = self.apply(fix, ws)
            v.steps.append({"step": "apply", "ok": err is None, "detail": err or fix.kind})
            if err:
                v.reason = err
                return v
            # the fix is what apply changed, captured before tests write caches into the copy
            v.diff = workspace_diff(self.root, ws)
            checks = [("ruff", ["ruff", "check", "-q", "."]), ("mypy", ["mypy"]), ("tests", self.tests)]
            for name, cmd in checks:
                r = self.run(cmd, ws)
                ok = r.returncode == 0
                v.steps.append({"step": name, "ok": ok, "detail": (r.stdout + r.stderr).strip()[-400:]})
                if not ok:
                    v.reason = f"{name} failed"
                    return v
            for f in findings[:1]:
                present, detail = self.still_present(f, ws)
                v.steps.append({"step": "rescan", "ok": present is False, "detail": detail})
                if present is None:
                    v.reason = "could not re-scan"
                    return v
                if present:
                    v.reason = "finding still reported after the fix"
                    return v
            if keep is not None:
                shutil.rmtree(keep, ignore_errors=True)
                shutil.copytree(ws, keep)
        v.status, v.reason = "accepted", "tests, lint, types and re-scan passed"
        return v


def workspace_diff(root: Path, ws: Path) -> str:
    """Unified diff of every text file the fix changed, relative to the repo root."""
    out = []
    for p in sorted(ws.rglob("*")):
        if not p.is_file() or p.suffix in (".pyc",) or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(ws).as_posix()
        orig = root / rel
        try:
            new = read_lines(p)
            old = read_lines(orig) if orig.exists() else []
        except UnicodeDecodeError:
            continue
        if new != old:
            for ln in difflib.unified_diff(old, new, f"a/{rel}", f"b/{rel}"):
                out.append(ln if ln.endswith("\n") else ln + "\n\\ No newline at end of file\n")
    return "".join(out)
