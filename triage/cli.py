"""python -m triage {run,verify,eval}

run     scanner JSON -> grouped findings -> provider assessments -> report.json + report.md
verify  apply each actionable fix in a scratch copy; tests + lint + re-scan decide; write patches
eval    score a provider against the hand-labelled set (evalset/labels.jsonl)
"""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from triage.context import RepoContext
from triage.findings import Finding, group, load
from triage.providers import ClaudeProvider, Provider, RulesProvider, ScannerProvider
from triage.schema import Assessment, Fix
from triage.verify import Verifier

ROOT = Path(__file__).resolve().parents[1]
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def make_provider(name: str, root: Path) -> Provider:
    if name == "claude":
        return ClaudeProvider()
    if name == "scanner":
        return ScannerProvider()
    return RulesProvider(root)


def parse_scan(spec: str) -> tuple[str, str, str | None]:
    """kind:path[:target]"""
    kind, rest = spec.split(":", 1)
    path, _, target = rest.partition("::")
    return kind, path, target or None


def collect(scans: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for s in scans:
        kind, path, target = parse_scan(s)
        out += load(kind, path, target)
    return out


def triage(groups: list[list[Finding]], ctx: RepoContext, prov: Provider) -> list[dict[str, Any]]:
    rows = []
    for g in groups:
        facts = ctx.facts(g)
        try:
            a = prov.assess(g, facts)
            err = None
        except Exception as e:  # noqa: BLE001 - one bad group must not stop the run
            a, err = None, f"{type(e).__name__}: {e}"
        rows.append(
            {
                "group": group_key(g),
                "rule": g[0].rule,
                "kind": g[0].kind,
                "scanner_severity": facts["max_scanner_severity"],
                "occurrences": len(g),
                "finding_ids": [f.id for f in g],
                "facts": facts,
                "assessment": a.model_dump() if a else None,
                "error": err,
            }
        )
    return rows


def group_key(g: list[Finding]) -> str:
    f = g[0]
    if f.kind in ("os-pkg", "python-pkg"):
        cves = sorted({i for x in g for i in (x.rule, *x.aliases) if i.startswith("CVE-")}) or [f.rule]
        return f"{cves[0]}@{','.join(sorted({x.package or '' for x in g}))}"
    return f"{f.rule}@{f.file}:{f.line}"


def to_markdown(rows: list[dict[str, Any]], provider: str) -> str:
    ok = [r for r in rows if r["assessment"]]
    c_scan = Counter(r["scanner_severity"] for r in ok)
    c_real = Counter(r["assessment"]["risk"] for r in ok)
    lines = [
        f"# Triage report ({provider})",
        "",
        f"{sum(r['occurrences'] for r in rows)} findings grouped into {len(rows)} issues. "
        f"{sum(1 for r in ok if r['assessment']['actionable'])} actionable.",
        "",
        "| | critical | high | medium | low | none/info |",
        "|---|---|---|---|---|---|",
        f"| scanner | {c_scan['critical']} | {c_scan['high']} | {c_scan['medium']} | {c_scan['low']} | {c_scan['info']} |",
        f"| in context | {c_real['critical']} | {c_real['high']} | {c_real['medium']} | {c_real['low']} | {c_real['none']} |",
        "",
        "## Actionable",
        "",
    ]
    for r in sorted(ok, key=lambda r: _RANK.get(r["assessment"]["risk"], 5)):
        a = r["assessment"]
        if a["actionable"]:
            lines += [
                f"### {r['group']} — {a['risk']} (scanner: {r['scanner_severity']}, x{r['occurrences']})",
                "",
                a["explanation"],
                "",
                f"*Why:* {a['reasoning']}",
                "",
                f"*Fix ({a['fix']['kind']}):* {a['fix']['summary']}",
                "",
            ]
    return "\n".join(lines)


def cmd_run(a: argparse.Namespace) -> int:
    runtime = dict(x.split("=", 1) for x in a.runtime)
    ctx = RepoContext.load(a.root, runtime)
    groups = group(collect(a.scan))
    groups = [g for g in groups if min(_RANK[f.severity] for f in g) <= _RANK[a.min_severity]]
    groups.sort(key=lambda g: (min(_RANK[f.severity] for f in g), group_key(g)))
    if a.limit:
        groups = groups[: a.limit]
    prov = make_provider(a.provider, Path(a.root))
    t = time.perf_counter()
    rows = triage(groups, ctx, prov)
    out = {
        "provider": prov.name,
        "seconds": round(time.perf_counter() - t, 1),
        "groups": rows,
        "usage": getattr(prov, "usage", None),
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1), encoding="utf-8")
    Path(a.out).with_suffix(".md").write_text(to_markdown(rows, prov.name), encoding="utf-8")
    print(f"{len(rows)} groups -> {a.out}")
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    rep = json.loads(Path(a.report).read_text(encoding="utf-8"))
    scans = {f.id: f for f in collect(a.scan)}
    ver = Verifier(a.root)
    fixes_dir = Path(a.out).parent / "fixes"
    fixes_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for r in rep["groups"]:
        asm = r["assessment"]
        if not asm or not asm["actionable"]:
            continue
        fix = Fix.model_validate(asm["fix"])
        fs = [scans[i] for i in r["finding_ids"] if i in scans]
        v = ver.verify(fix, fs)
        if v.status == "accepted" and v.diff:
            (fixes_dir / f"{r['group'].replace('/', '_').replace(':', '_')}.patch").write_text(
                v.diff, encoding="utf-8"
            )
        results.append({"group": r["group"], "fix": fix.kind, **v.as_dict()})
        print(f"{v.status:12s} {fix.kind:16s} {r['group']}  {v.reason}")
    c = Counter(x["status"] for x in results)
    tried = c["accepted"] + c["rejected"]
    summary = {
        "provider": rep["provider"],
        "counts": dict(c),
        "pass_rate": round(c["accepted"] / tried, 3) if tried else None,
        "results": results,
    }
    Path(a.out).write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}))
    return 0


def score(labels: list[dict[str, Any]], preds: dict[str, Assessment | None]) -> dict[str, Any]:
    order = ["none", "low", "medium", "high", "critical"]
    tp = fp = fn = tn = 0
    exact = within1 = reach_ok = reach_n = fixk = n = failed = 0
    for lab in labels:
        p = preds.get(lab["group"])
        if p is None:
            failed += 1
            continue
        n += 1
        if p.actionable and lab["actionable"]:
            tp += 1
        elif p.actionable:
            fp += 1
        elif lab["actionable"]:
            fn += 1
        else:
            tn += 1
        d = abs(order.index(p.risk) - order.index(lab["risk"]))
        exact += d == 0
        within1 += d <= 1
        if lab.get("reachable") in ("yes", "no"):
            reach_n += 1
            reach_ok += p.reachable == lab["reachable"]
        fixk += p.fix.kind == lab.get("fix_kind")
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "n": n,
        "failed": failed,
        "actionable": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(prec, 3),
            "recall": round(rec, 3),
            "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0,
        },
        "risk_exact": round(exact / n, 3) if n else 0.0,
        "risk_within_one": round(within1 / n, 3) if n else 0.0,
        "reachability_accuracy": round(reach_ok / reach_n, 3) if reach_n else None,
        "fix_kind_agreement": round(fixk / n, 3) if n else 0.0,
    }


def cmd_eval(a: argparse.Namespace) -> int:
    labels = [json.loads(x) for x in Path(a.labels).read_text(encoding="utf-8").splitlines() if x.strip()]
    runtime = dict(x.split("=", 1) for x in a.runtime)
    ctx = RepoContext.load(a.root, runtime)
    groups = {group_key(g): g for g in group(collect(a.scan))}
    prov = make_provider(a.provider, Path(a.root))
    preds: dict[str, Assessment | None] = {}
    rows = []
    for lab in labels:
        g = groups.get(lab["group"])
        if g is None:
            preds[lab["group"]] = None
            rows.append({"group": lab["group"], "error": "group not in scans"})
            continue
        try:
            p = prov.assess(g, ctx.facts(g))
        except Exception as e:  # noqa: BLE001
            p = None
            rows.append({"group": lab["group"], "error": str(e)})
        preds[lab["group"]] = p
        if p:
            rows.append({"group": lab["group"], "label": lab, "pred": p.model_dump()})
    res = {"provider": prov.name, **score(labels, preds), "usage": getattr(prov, "usage", None), "rows": rows}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "rows"}, indent=1))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="triage")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--scan", action="append", default=[], help="kind:path[::target] (trivy|pip-audit|bandit|sonar)"
        )
        p.add_argument("--runtime", action="append", default=[], help="image=runtime_probe.json")
        p.add_argument("--root", default=str(ROOT))
        p.add_argument("--provider", choices=["rules", "claude", "scanner"], default="rules")

    r = sub.add_parser("run")
    common(r)
    r.add_argument("--min-severity", default="medium", choices=list(_RANK))
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--out", default="results/triage/report.json")
    r.set_defaults(fn=cmd_run)
    v = sub.add_parser("verify")
    common(v)
    v.add_argument("--report", required=True)
    v.add_argument("--out", default="results/triage/verify.json")
    v.set_defaults(fn=cmd_verify)
    e = sub.add_parser("eval")
    common(e)
    e.add_argument("--labels", default="evalset/labels.jsonl")
    e.add_argument("--out", default="results/triage/eval.json")
    e.set_defaults(fn=cmd_eval)
    args = ap.parse_args(argv)
    rc: int = args.fn(args)
    return rc
