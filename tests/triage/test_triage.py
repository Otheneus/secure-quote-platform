from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from triage import cli
from triage.context import RepoContext
from triage.findings import Finding, group, load, parse_bandit, parse_pip_audit, parse_sonar
from triage.providers import ClaudeProvider, RulesProvider
from triage.schema import Assessment, Fix
from triage.verify import Verifier, workspace_diff

FIX = Path(__file__).resolve().parents[1] / "fixtures"
ROOT = Path(__file__).resolve().parents[2]


def trivy() -> list[Finding]:
    return load("trivy", FIX / "trivy_image.json")


def test_parse_trivy_image_and_config() -> None:
    f = trivy()
    assert len(f) == 6 and {x.kind for x in f} == {"os-pkg", "python-pkg"}
    assert f[2].fixed == "3.5.1-2" and f[0].fixed is None and f[0].tool == "trivy-image"
    c = load("trivy", FIX / "trivy_config.json", "iac")
    assert [x.rule for x in c] == ["AZU-0013", "AZU-0017"] and c[0].line == 301 and c[0].target == "iac"
    assert c[0].id != c[1].id and len(c[0].id) == 12


def test_parse_other_tools() -> None:
    pa = parse_pip_audit(
        {
            "dependencies": [
                {
                    "name": "Jinja2",
                    "version": "3.1.2",
                    "vulns": [
                        {
                            "id": "GHSA-x",
                            "fix_versions": ["3.1.3"],
                            "aliases": ["CVE-2024-1"],
                            "description": "d",
                        }
                    ],
                },
                {"name": "ok", "version": "1", "vulns": []},
            ]
        }
    )
    assert pa[0].package == "jinja2" and pa[0].fixed == "3.1.3" and pa[0].aliases == ["CVE-2024-1"]
    b = parse_bandit(
        {
            "results": [
                {
                    "test_id": "B101",
                    "test_name": "assert_used",
                    "issue_text": "x",
                    "issue_severity": "LOW",
                    "filename": "app/a.py",
                    "line_number": 3,
                }
            ]
        }
    )
    assert b[0].severity == "low" and b[0].kind == "code"
    s = parse_sonar(
        {
            "issues": [
                {
                    "rule": "python:S1",
                    "component": "p:app/x.py",
                    "line": 4,
                    "message": "m",
                    "impacts": [{"severity": "HIGH"}],
                },
                {"rule": "python:S2", "component": "p:app/y.py", "severity": "MAJOR", "message": "n"},
            ],
            "hotspots": [
                {
                    "ruleKey": "python:S5",
                    "component": "p:app/z.py",
                    "line": 1,
                    "message": "h",
                    "vulnerabilityProbability": "MEDIUM",
                    "securityCategory": "weak-cryptography",
                }
            ],
        }
    )
    assert [(x.severity, x.file) for x in s] == [
        ("high", "app/x.py"),
        ("medium", "app/y.py"),
        ("medium", "app/z.py"),
    ]


def test_group_merges_same_cve_across_packages_and_tools() -> None:
    f = trivy() + parse_pip_audit(
        {
            "dependencies": [
                {
                    "name": "jinja2",
                    "version": "3.1.2",
                    "vulns": [{"id": "GHSA-y", "fix_versions": ["3.1.6"], "aliases": ["CVE-2025-0005"]}],
                }
            ]
        }
    )
    g = group(f)
    sizes = sorted(len(x) for x in g)
    assert sizes == [1, 1, 1, 2, 2]  # util-linux pair, jinja2 trivy+pip-audit pair
    assert (
        cli.group_key(next(x for x in g if len(x) == 2 and x[0].kind == "os-pkg"))
        == "CVE-2025-0001@libmount1,mount"
    )


@pytest.fixture
def ctx(tmp_path: Path) -> RepoContext:
    (tmp_path / "requirements.lock").write_text("jinja2==3.1.2 \\\n    --hash=sha256:x\nfastapi==1\n")
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "jinja2"\n[[package]]\nname = "black"\n[[package]]\nname = "fastapi"\n'
    )
    rt = tmp_path / "rt.json"
    rt.write_text(json.dumps({"os_packages": ["libssl3t64", "libc6"], "python_dists": ["fastapi"]}))
    app = tmp_path / "app"
    app.mkdir()
    (app / "m.py").write_text("def f(x):\n    assert x is not None  # noqa: S101\n    return x\n")
    return RepoContext.load(tmp_path, {"img:1": str(rt)})


def test_context_facts(ctx: RepoContext) -> None:
    assert ctx.prod_packages == {"jinja2", "fastapi"} and ctx.dev_packages == {"black"}
    g = {cli.group_key(x): x for x in group(trivy())}
    f = ctx.facts(g["CVE-2025-0002@libssl3t64"])
    assert f["loaded_by_app_process"] == ["libssl3t64"] and f["fix_available"]
    f = ctx.facts(g["CVE-2025-0005@jinja2"])
    assert f["shipped_in_image"] and f["imported_at_runtime"] is False and not f["dev_only"]
    code = Finding(
        tool="bandit", rule="B101", severity="low", title="t", kind="code", file="app/m.py", line=2
    )
    fc = ctx.facts([code])
    assert fc["path_role"] == "app" and "assert x" in fc["code"]
    assert ctx.snippet("missing.py", 1) is None


def test_rules_provider_context_decisions(ctx: RepoContext) -> None:
    rp = RulesProvider(ctx.root)
    g = {cli.group_key(x): x for x in group(trivy())}
    a = {k: rp.assess(v, ctx.facts(v)) for k, v in g.items()}
    ssl = a["CVE-2025-0002@libssl3t64"]
    assert (ssl.reachable, ssl.risk, ssl.actionable, ssl.fix.kind) == ("yes", "critical", True, "rebuild")
    ul = a["CVE-2025-0001@libmount1,mount"]
    assert (ul.reachable, ul.risk, ul.actionable, ul.fix.kind) == ("no", "low", False, "none")
    hdr = a["CVE-2025-0003@linux-libc-dev"]
    assert hdr.fix.kind == "base_image" and hdr.risk == "low"
    assert a["CVE-2025-0004@libfoo1"].risk == "low"  # not loaded, not in never-run list: one level down
    j = a["CVE-2025-0005@jinja2"]
    assert (j.reachable, j.risk, j.fix.kind, j.fix.version) == ("no", "low", "dependency_bump", "3.1.6")


def test_rules_provider_code_and_iac(ctx: RepoContext) -> None:
    rp = RulesProvider(ctx.root)
    b = Finding(tool="bandit", rule="B101", severity="low", title="t", kind="code", file="app/m.py", line=2)
    a = rp.assess([b], ctx.facts([b]))
    assert a.fix.kind == "code_patch" and a.fix.diff and "if not (x is not None):" in a.fix.diff
    t = Finding(
        tool="bandit", rule="B105", severity="medium", title="t", kind="code", file="tests/t.py", line=1
    )
    assert rp.assess([t], ctx.facts([t])).risk == "low"
    i = load("trivy", FIX / "trivy_config.json")
    assert rp.assess([i[0]], ctx.facts([i[0]])).actionable is True
    assert rp.assess([i[1]], ctx.facts([i[1]])).fix.kind == "none"
    assert rp.assert_codemod("app/m.py", 1) is None and rp.assert_codemod("nope.py", 1) is None


class FakeResp:
    def __init__(self, parsed: Assessment | None, stop: str = "end_turn") -> None:
        self.parsed_output = parsed
        self.stop_reason = stop
        self.usage = type("U", (), {"input_tokens": 100, "output_tokens": 20})()


class FakeClient:
    def __init__(self, resp: FakeResp) -> None:
        self.resp = resp
        self.calls: list[dict[str, Any]] = []
        self.messages = self

    def parse(self, **kw: Any) -> FakeResp:
        self.calls.append(kw)
        return self.resp


def test_claude_provider_request_shape(ctx: RepoContext) -> None:
    want = Assessment(
        explanation="e",
        reachable="no",
        risk="low",
        actionable=False,
        reasoning="r",
        fix=Fix(kind="none", summary="s"),
        confidence=0.9,
    )
    fc = FakeClient(FakeResp(want))
    p = ClaudeProvider(client=fc)
    g = group(trivy())[0]
    assert p.assess(g, ctx.facts(g)) == want
    kw = fc.calls[0]
    assert kw["model"] == "claude-opus-5-5" and kw["output_format"] is Assessment
    assert kw["system"][0]["cache_control"] == {"type": "ephemeral"} and "thinking" not in kw
    assert json.loads(kw["messages"][0]["content"])["facts"]["kind"] == "os-pkg"
    assert p.usage == {"input_tokens": 100, "output_tokens": 20, "calls": 1}
    with pytest.raises(RuntimeError, match="refusal"):
        ClaudeProvider(client=FakeClient(FakeResp(None, "refusal"))).assess(g, ctx.facts(g))


# ---------------- verifier ----------------


class FakeRunner:
    """Records commands; scripted results by first argv word (bandit counts real asserts)."""

    def __init__(self, results: dict[str, tuple[int, str]] | None = None) -> None:
        self.results = results or {}
        self.cmds: list[list[str]] = []

    def __call__(self, cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        self.cmds.append(cmd)
        if cmd[0] == "git" and cmd[1] == "apply":
            real = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)  # noqa: S603
            return real
        if cmd[0] == "bandit" and "bandit" not in self.results:
            src = (cwd / cmd[-1]).read_text()
            res = [
                {
                    "test_id": "B101",
                    "test_name": "a",
                    "issue_text": "x",
                    "issue_severity": "LOW",
                    "filename": cmd[-1],
                    "line_number": i + 1,
                }
                for i, ln in enumerate(src.splitlines())
                if ln.strip().startswith("assert ")
            ]
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"results": res}), "")
        rc, out = self.results.get(cmd[0], (0, ""))
        return subprocess.CompletedProcess(cmd, rc, out, "")


def mini_repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "app").mkdir(parents=True)
    (r / "app" / "m.py").write_text("def f(x):\n    assert x is not None  # noqa: S101\n    return x\n")
    (r / "Dockerfile").write_text("FROM python:3.12 AS build\nRUN true\nFROM python:3.12\n")
    return r


def b101() -> Finding:
    return Finding(
        tool="bandit", rule="B101", severity="low", title="t", kind="code", file="app/m.py", line=2
    )


def test_verify_accepts_good_patch(tmp_path: Path) -> None:
    r = mini_repo(tmp_path)
    m = r / "app" / "m.py"
    m.write_text(m.read_text() + "def g(y):\n    assert y\n    return y\n")
    diff = RulesProvider(r).assert_codemod("app/m.py", 2)
    run = FakeRunner()
    v = Verifier(r, runner=run).verify(
        Fix(kind="code_patch", summary="s", diff=diff), [b101()], keep=tmp_path / "k"
    )
    assert v.status == "accepted", v.steps
    assert [s["step"] for s in v.steps] == ["apply", "ruff", "mypy", "tests", "rescan"]
    assert v.steps[-1]["detail"] == "bandit B101 in app/m.py: 2 -> 1"  # the other assert may stay
    assert "raise ValueError" in v.diff and "a/app/m.py" in v.diff
    assert "raise ValueError" in (tmp_path / "k" / "app" / "m.py").read_text()
    assert "assert x" in (r / "app" / "m.py").read_text()  # the real repo is untouched


def test_verify_rejects_when_tests_fail(tmp_path: Path) -> None:
    r = mini_repo(tmp_path)
    diff = RulesProvider(r).assert_codemod("app/m.py", 2)
    v = Verifier(r, runner=FakeRunner({"pytest": (1, "1 failed")})).verify(
        Fix(kind="code_patch", summary="s", diff=diff), [b101()]
    )
    assert v.status == "rejected" and v.reason == "tests failed"


def test_verify_rejects_when_finding_survives(tmp_path: Path) -> None:
    r = mini_repo(tmp_path)
    diff = RulesProvider(r).assert_codemod("app/m.py", 2)
    still = {
        "results": [
            {
                "test_id": "B101",
                "test_name": "a",
                "issue_text": "x",
                "issue_severity": "LOW",
                "filename": "app/m.py",
                "line_number": 9,
            }
        ]
    }
    v = Verifier(r, runner=FakeRunner({"bandit": (0, json.dumps(still))})).verify(
        Fix(kind="code_patch", summary="s", diff=diff), [b101()]
    )
    assert v.status == "rejected" and v.reason == "finding still reported after the fix"


def test_verify_rejects_fix_that_only_rewrites_the_assert(tmp_path: Path) -> None:
    r = mini_repo(tmp_path)
    sneaky = (
        "--- a/app/m.py\n+++ b/app/m.py\n@@ -1,3 +1,3 @@\n def f(x):\n"
        "-    assert x is not None  # noqa: S101\n+    assert x is not None, 'checked'\n     return x\n"
    )
    v = Verifier(r, runner=FakeRunner()).verify(Fix(kind="code_patch", summary="s", diff=sneaky), [b101()])
    assert v.steps[0]["ok"] and v.status == "rejected"
    assert v.reason == "finding still reported after the fix"


def test_verify_rejects_bad_patch_and_routes_suppressions(tmp_path: Path) -> None:
    r = mini_repo(tmp_path)
    ver = Verifier(r, runner=FakeRunner())
    bad = "--- a/app/m.py\n+++ b/app/m.py\n@@ -1,1 +1,1 @@\n-nothing like this\n+x\n"
    v = ver.verify(Fix(kind="code_patch", summary="s", diff=bad), [b101()])
    assert v.status == "rejected" and v.reason.startswith("git apply failed")
    assert ver.verify(Fix(kind="code_patch", summary="s"), [b101()]).reason == "patch has no diff"
    assert ver.verify(Fix(kind="suppress", summary="s"), []).status == "needs_human"
    assert ver.verify(Fix(kind="none", summary="s"), []).status == "skipped"
    assert (
        ver.verify(Fix(kind="dependency_bump", summary="s", package="x;rm", version="1"), []).reason
        == "bad package/version"
    )
    assert (
        ver.verify(Fix(kind="base_image", summary="s", version="evil; rm -rf"), []).reason == "bad image ref"
    )


def test_verify_base_image_and_dependency_bump(tmp_path: Path) -> None:
    r = mini_repo(tmp_path)
    clean = json.dumps({"ArtifactType": "container_image", "Results": []})
    run = FakeRunner({"trivy": (0, clean), "pip-audit": (0, json.dumps({"dependencies": []}))})
    img = Finding(
        tool="trivy-image", rule="CVE-1", severity="high", title="t", kind="os-pkg", package="linux-libc-dev"
    )
    k = tmp_path / "keep"
    v = Verifier(r, runner=run).verify(
        Fix(kind="base_image", summary="s", version="python:3.12-slim"), [img], keep=k
    )
    assert v.status == "accepted"
    assert (k / "Dockerfile").read_text().count("FROM python:3.12-slim") == 2
    assert ["docker", "build", "-q", "-t", "sqp-verify:candidate", "."] in run.cmds
    pa = Finding(
        tool="pip-audit", rule="GHSA-1", severity="high", title="t", kind="python-pkg", package="jinja2"
    )
    v = Verifier(r, runner=run).verify(
        Fix(kind="dependency_bump", summary="s", package="jinja2", version="3.1.6"), [pa]
    )
    assert v.status == "accepted" and ["uv", "lock", "--upgrade-package", "jinja2==3.1.6"] in run.cmds
    failing = FakeRunner({"uv": (1, "")})
    v = Verifier(r, runner=failing).verify(
        Fix(kind="dependency_bump", summary="s", package="jinja2", version="9"), [pa]
    )
    assert v.reason.startswith("lock failed")
    nb = FakeRunner({"docker": (1, "")})
    v = Verifier(r, runner=nb).verify(Fix(kind="rebuild", summary="s"), [img])
    assert v.reason == "could not re-scan"
    cfg = Finding(
        tool="trivy-config", rule="AZU-1", severity="high", title="t", kind="iac", file="Dockerfile"
    )
    v = Verifier(r, runner=FakeRunner({"trivy": (0, clean)})).verify(Fix(kind="rebuild", summary="s"), [cfg])
    assert v.status == "accepted"
    other = Finding(tool="sonar", rule="S1", severity="high", title="t", kind="code")
    assert (
        Verifier(r, runner=FakeRunner()).verify(Fix(kind="rebuild", summary="s"), [other]).reason
        == "could not re-scan"
    )
    assert (
        Verifier(r, runner=FakeRunner()).verify(Fix(kind="iac_patch", summary="s", diff=None), [cfg]).status
        == "rejected"
    )


def test_workspace_diff(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "x.txt").write_text("1\n")
    (b / "x.txt").write_text("2\n")
    (b / "new.txt").write_text("n\n")
    (b / "bin").write_bytes(b"\xff\xfe")
    d = workspace_diff(a, b)
    assert "-1" in d and "+2" in d and "b/new.txt" in d


# ---------------- CLI end to end ----------------


def test_cli_run_verify_eval(tmp_path: Path, ctx: RepoContext, monkeypatch: pytest.MonkeyPatch) -> None:
    rt = tmp_path / "rt.json"
    out = tmp_path / "out" / "r.json"
    scans = [
        "--scan",
        f"trivy:{FIX / 'trivy_image.json'}",
        "--scan",
        f"trivy:{FIX / 'trivy_config.json'}::iac",
        "--runtime",
        f"img:1={rt}",
        "--root",
        str(ctx.root),
    ]
    assert cli.main(["run", *scans, "--min-severity", "low", "--out", str(out)]) == 0
    rep = json.loads(out.read_text())
    assert rep["provider"] == "rules" and len(rep["groups"]) == 7
    md = out.with_suffix(".md").read_text()
    assert "findings grouped into" in md and "AZU-0013" in md
    assert (
        cli.main(
            [
                "run",
                *scans,
                "--min-severity",
                "critical",
                "--limit",
                "1",
                "--out",
                str(out.with_name("one.json")),
            ]
        )
        == 0
    )
    assert len(json.loads(out.with_name("one.json").read_text())["groups"]) == 1

    class Stub:
        def __init__(self, root: object) -> None: ...

        def verify(self, fix: Fix, fs: list[Finding], keep: object = None) -> Any:
            from triage.verify import Verdict

            return (
                Verdict("accepted", diff="--- a\n+++ b\n")
                if fix.kind == "rebuild"
                else Verdict("rejected", reason="x")
            )

    monkeypatch.setattr(cli, "Verifier", Stub)
    vout = tmp_path / "out" / "v.json"
    assert cli.main(["verify", *scans, "--report", str(out), "--out", str(vout)]) == 0
    v = json.loads(vout.read_text())
    assert v["counts"] == {"accepted": 1, "rejected": 3} and v["pass_rate"] == 0.25
    assert list((tmp_path / "out" / "fixes").glob("*.patch"))

    labels = tmp_path / "labels.jsonl"
    labels.write_text(
        "\n".join(
            json.dumps(x)
            for x in [
                {
                    "group": "CVE-2025-0002@libssl3t64",
                    "risk": "critical",
                    "actionable": True,
                    "reachable": "yes",
                    "fix_kind": "rebuild",
                },
                {
                    "group": "CVE-2025-0001@libmount1,mount",
                    "risk": "none",
                    "actionable": False,
                    "reachable": "no",
                    "fix_kind": "none",
                },
                {
                    "group": "CVE-2025-0004@libfoo1",
                    "risk": "medium",
                    "actionable": True,
                    "reachable": "unknown",
                    "fix_kind": "none",
                },
                {"group": "CVE-1999-9999@ghost", "risk": "low", "actionable": False},
            ]
        )
        + "\n"
    )
    eout = tmp_path / "out" / "e.json"
    assert cli.main(["eval", *scans, "--labels", str(labels), "--out", str(eout)]) == 0
    e = json.loads(eout.read_text())
    assert e["n"] == 3 and e["failed"] == 1
    assert e["actionable"] == {
        "tp": 1,
        "fp": 0,
        "fn": 1,
        "tn": 1,
        "precision": 1.0,
        "recall": 0.5,
        "f1": 0.667,
    }
    assert e["risk_exact"] == 0.333 and e["risk_within_one"] == 1.0 and e["reachability_accuracy"] == 1.0


def test_score_empty_and_errors() -> None:
    assert cli.score([], {})["actionable"]["f1"] == 0.0

    class Boom:
        name = "boom"

        def assess(self, g: object, f: object) -> Assessment:
            raise ValueError("x")

    rows = cli.triage(group(trivy())[:1], RepoContext(root=ROOT), Boom())
    assert rows[0]["error"] == "ValueError: x" and rows[0]["assessment"] is None
    assert "0 actionable" in cli.to_markdown(rows, "boom")


def test_saved_diff_is_only_the_fix(tmp_path: Path) -> None:
    """Regression: test runs wrote caches into the copy and they ended up in the patch."""
    r = mini_repo(tmp_path)
    diff = RulesProvider(r).assert_codemod("app/m.py", 2)

    class Messy(FakeRunner):
        def __call__(self, cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "pytest":
                (cwd / ".cache-from-tests").write_text("junk")
            return super().__call__(cmd, cwd)

    v = Verifier(r, runner=Messy()).verify(Fix(kind="code_patch", summary="s", diff=diff), [b101()])
    assert v.status == "accepted" and "junk" not in v.diff and v.diff.startswith("--- a/app/m.py")
    target = tmp_path / "apply-here"
    shutil.copytree(r, target)
    (target / "fix.patch").write_text(v.diff)
    assert subprocess.run(["git", "apply", "fix.patch"], cwd=target, check=False).returncode == 0  # noqa: S607


def test_codemod_patch_applies_to_crlf_file(tmp_path: Path) -> None:
    """Regression: a CRLF file got an LF patch that `git apply` refused."""
    r = mini_repo(tmp_path)
    m = r / "app" / "m.py"
    m.write_bytes(m.read_bytes().replace(b"\n", b"\r\n"))
    diff = RulesProvider(r).assert_codemod("app/m.py", 2)
    v = Verifier(r, runner=FakeRunner()).verify(Fix(kind="code_patch", summary="s", diff=diff), [b101()])
    assert v.status == "accepted", v.steps


def test_scanner_provider_and_factory(ctx: RepoContext) -> None:
    from triage.providers import ScannerProvider

    g = {cli.group_key(x): x for x in group(trivy())}
    a = ScannerProvider().assess(g["CVE-2025-0002@libssl3t64"], ctx.facts(g["CVE-2025-0002@libssl3t64"]))
    assert (a.risk, a.actionable, a.fix.kind) == ("critical", True, "rebuild")
    assert isinstance(cli.make_provider("scanner", ROOT), ScannerProvider)
    assert isinstance(cli.make_provider("rules", ROOT), RulesProvider)
