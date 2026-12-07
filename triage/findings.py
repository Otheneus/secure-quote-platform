"""Normalise scanner output (Trivy, SonarQube, Bandit, pip-audit) into one Finding type."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
_SONAR_SEV = {"BLOCKER": "critical", "CRITICAL": "high", "MAJOR": "medium", "MINOR": "low", "INFO": "info"}
_SONAR_IMPACT = {"BLOCKER": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}


@dataclass
class Finding:
    tool: str  # trivy-image | trivy-config | sonar | bandit | pip-audit
    rule: str  # CVE / GHSA / check id / bandit test id / sonar rule key
    severity: str
    title: str
    target: str = ""  # image, file, or requirements set that was scanned
    kind: str = ""  # os-pkg | python-pkg | code | iac
    package: str | None = None
    installed: str | None = None
    fixed: str | None = None
    file: str | None = None
    line: int | None = None
    description: str = ""
    aliases: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        key = "|".join(
            str(x) for x in (self.tool, self.target, self.rule, self.package, self.file, self.line)
        )
        return hashlib.sha256(key.encode()).hexdigest()[:12]

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, **asdict(self)}


def _sev(s: str | None) -> str:
    s = (s or "").lower()
    return s if s in SEVERITIES else "info"


def parse_trivy(data: dict[str, Any], target: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    tgt = target or str(data.get("ArtifactName", ""))
    for r in data.get("Results") or []:
        kind = "os-pkg" if r.get("Class") == "os-pkgs" else "python-pkg"
        for v in r.get("Vulnerabilities") or []:
            out.append(
                Finding(
                    tool="trivy-image" if data.get("ArtifactType") == "container_image" else "trivy-fs",
                    rule=v["VulnerabilityID"],
                    severity=_sev(v.get("Severity")),
                    title=v.get("Title") or v["VulnerabilityID"],
                    target=tgt,
                    kind=kind,
                    package=v.get("PkgName"),
                    installed=v.get("InstalledVersion"),
                    fixed=v.get("FixedVersion") or None,
                    description=(v.get("Description") or "")[:600],
                )
            )
        for m in r.get("Misconfigurations") or []:
            if m.get("Status") == "PASS":
                continue
            cause = m.get("CauseMetadata") or {}
            out.append(
                Finding(
                    tool="trivy-config",
                    rule=m.get("AVDID") or m.get("ID", ""),
                    severity=_sev(m.get("Severity")),
                    title=m.get("Title", ""),
                    target=tgt,
                    kind="iac",
                    file=r.get("Target"),
                    line=cause.get("StartLine"),
                    description=(m.get("Description", "") + " " + m.get("Resolution", "")).strip()[:600],
                )
            )
    return out


def parse_pip_audit(data: dict[str, Any], target: str = "requirements") -> list[Finding]:
    out = []
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            out.append(
                Finding(
                    tool="pip-audit",
                    rule=v["id"],
                    severity="high",  # pip-audit has no severity; treat as high until triaged
                    title=f"{dep['name']} {dep['version']}: {v['id']}",
                    target=target,
                    kind="python-pkg",
                    package=dep["name"].lower(),
                    installed=dep["version"],
                    fixed=(v.get("fix_versions") or [None])[0],
                    description=(v.get("description") or "")[:600],
                    aliases=list(v.get("aliases", [])),
                )
            )
    return out


def parse_bandit(data: dict[str, Any], target: str = "app") -> list[Finding]:
    return [
        Finding(
            tool="bandit",
            rule=r["test_id"],
            severity=_sev(r["issue_severity"]),
            title=f"{r['test_name']}: {r['issue_text']}",
            target=target,
            kind="code",
            file=r["filename"],
            line=r["line_number"],
            description=r.get("code", "")[:400],
        )
        for r in data.get("results", [])
    ]


def parse_sonar(data: dict[str, Any], target: str = "sonar") -> list[Finding]:
    """SonarQube /api/issues/search and /api/hotspots/search responses."""
    out = []
    for i in data.get("issues", []):
        impacts = i.get("impacts") or []
        sev = (
            _SONAR_IMPACT.get(impacts[0]["severity"], "info")
            if impacts
            else _SONAR_SEV.get(i.get("severity", ""), "info")
        )
        out.append(
            Finding(
                tool="sonar",
                rule=i["rule"],
                severity=sev,
                title=i.get("message", ""),
                target=target,
                kind="code",
                file=i.get("component", "").split(":", 1)[-1],
                line=i.get("line"),
                description=i.get("type", ""),
            )
        )
    for h in data.get("hotspots", []):
        out.append(
            Finding(
                tool="sonar",
                rule=h.get("ruleKey", "hotspot"),
                severity={"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(
                    h.get("vulnerabilityProbability", ""), "low"
                ),
                title=h.get("message", ""),
                target=target,
                kind="code",
                file=h.get("component", "").split(":", 1)[-1],
                line=h.get("line"),
                description="security hotspot: " + h.get("securityCategory", ""),
            )
        )
    return out


PARSERS = {"trivy": parse_trivy, "pip-audit": parse_pip_audit, "bandit": parse_bandit, "sonar": parse_sonar}


def load(kind: str, path: str | Path, target: str | None = None) -> list[Finding]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    fn = PARSERS[kind]
    return fn(data, target) if target else fn(data)


def group(findings: list[Finding]) -> list[list[Finding]]:
    """Merge duplicates: the same CVE on the same package (across targets, tools and binary
    packages built from one source), or the same rule at the same file:line."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        if f.kind in ("os-pkg", "python-pkg"):
            ids = {f.rule, *f.aliases}
            cve = min((i for i in ids if i.startswith("CVE-")), default=f.rule)
            key = f"vuln:{cve}"
        else:
            key = f"rule:{f.rule}:{f.file}:{f.line}"
        groups.setdefault(key, []).append(f)
    return list(groups.values())


def read_lines(path: str | Path) -> list[str]:
    """Lines with their original endings (CRLF stays CRLF), so generated patches apply."""
    with open(path, encoding="utf-8", newline="") as f:
        return f.read().splitlines(keepends=True)
