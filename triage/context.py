"""Facts about the repo and the running service that change how much a finding matters."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from triage.findings import Finding

_REQ = re.compile(r"^([A-Za-z0-9_.\-]+)==", re.M)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class RepoContext:
    root: Path
    prod_packages: set[str] = field(default_factory=set)  # in requirements.lock (shipped in the image)
    dev_packages: set[str] = field(default_factory=set)  # dev-only (uv.lock minus prod)
    runtime_os: dict[str, set[str]] = field(default_factory=dict)  # image -> Debian pkgs loaded by the app
    runtime_py: dict[str, set[str]] = field(default_factory=dict)  # image -> Python dists imported

    @classmethod
    def load(cls, root: str | Path, runtime: dict[str, str] | None = None) -> RepoContext:
        r = Path(root)
        ctx = cls(root=r)
        lock = r / "requirements.lock"
        if lock.exists():
            ctx.prod_packages = {_norm(m) for m in _REQ.findall(lock.read_text(encoding="utf-8"))}
        uvlock = r / "uv.lock"
        if uvlock.exists():
            allp = {
                _norm(p["name"]) for p in tomllib.loads(uvlock.read_text(encoding="utf-8")).get("package", [])
            }
            ctx.dev_packages = allp - ctx.prod_packages - {"secure-quote-platform"}
        for image, path in (runtime or {}).items():
            d = json.loads(Path(path).read_text(encoding="utf-8"))
            ctx.runtime_os[image] = set(d.get("os_packages", []))
            ctx.runtime_py[image] = {_norm(x) for x in d.get("python_dists", [])}
        return ctx

    def facts(self, grp: list[Finding]) -> dict[str, Any]:
        f0 = grp[0]
        facts: dict[str, Any] = {
            "kind": f0.kind,
            "tools": sorted({f.tool for f in grp}),
            "targets": sorted({f.target for f in grp}),
            "packages": sorted({f.package for f in grp if f.package}),
            "fix_available": any(f.fixed for f in grp),
            "fixed_versions": sorted({f.fixed for f in grp if f.fixed}),
            "max_scanner_severity": min((f.severity for f in grp), key=_sev_rank),
            "occurrences": len(grp),
        }
        if f0.kind == "os-pkg":
            loaded = [p for f in grp for p in [f.package] if p and p in self.runtime_os.get(f.target, set())]
            facts["runtime_evidence"] = f0.target in self.runtime_os
            facts["loaded_by_app_process"] = sorted(set(loaded))
        elif f0.kind == "python-pkg":
            pkgs = {_norm(p) for p in facts["packages"]}
            facts["shipped_in_image"] = bool(pkgs & self.prod_packages)
            facts["dev_only"] = bool(pkgs) and pkgs <= self.dev_packages
            imported = set().union(*self.runtime_py.values()) if self.runtime_py else set()
            facts["imported_at_runtime"] = bool(pkgs & imported) if self.runtime_py else None
        elif f0.kind in ("code", "iac"):
            path = f0.file or ""
            facts["file"] = path
            facts["line"] = f0.line
            facts["path_role"] = (
                "test"
                if "/tests/" in f"/{path}" or path.startswith("tests")
                else "script"
                if path.startswith("scripts") or "/scripts/" in path
                else "app"
                if path.startswith("app") or "/app/" in path
                else "infra"
                if f0.kind == "iac"
                else "other"
            )
            snippet = self.snippet(path, f0.line)
            if snippet:
                facts["code"] = snippet
        return facts

    def snippet(self, path: str, line: int | None, radius: int = 6) -> str | None:
        p = self.root / path
        if not path or line is None or not p.is_file():
            return None
        lines = p.read_text(encoding="utf-8").splitlines()
        lo, hi = max(line - radius, 1), min(line + radius, len(lines))
        return "\n".join(f"{i:4d}  {lines[i - 1]}" for i in range(lo, hi + 1))


def _sev_rank(s: str) -> int:
    return (
        ["critical", "high", "medium", "low", "info"].index(s)
        if s in ("critical", "high", "medium", "low", "info")
        else 5
    )
