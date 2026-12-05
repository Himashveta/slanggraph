"""Assemble results: per-tool inference + oracle outcome -> JSON and Markdown."""
from __future__ import annotations

import json
import os
from dataclasses import asdict

LEVEL = {"EXACT": 0, "SYNTHESIZED": 1, "UNKNOWN": 2, "UNREPRESENTABLE": 3}


def final_fidelity(inf, oracle) -> str:
    """Static rating, downgraded to UNREPRESENTABLE when the oracle finds a divergence
    that survives the engine's own manifest."""
    if oracle and oracle.applicable and oracle.divergences and LEVEL[inf.fidelity] < LEVEL["UNREPRESENTABLE"]:
        return "UNREPRESENTABLE"
    return inf.fidelity


def confidence(rule, oracle) -> str:
    """high: rated EXACT/SYNTHESIZED, its line ran in the oracle, and no divergence was found.
    medium: statically sound but never exercised (or oracle not run). low: UNKNOWN/UNREPRESENTABLE."""
    if rule.fidelity in ("UNKNOWN", "UNREPRESENTABLE"):
        return "low"
    if oracle and oracle.applicable and rule.exercised and not oracle.divergences:
        return "high"
    return "medium"


def tool_record(inf, oracle, naive_oracle, root, declared=None, boundary=None, e2e=None, e2e_naive=None):
    a = inf.analysis
    rel = os.path.relpath(a.path, root)
    final = final_fidelity(inf, oracle)
    return {
        "tool": inf.name,
        "source": f"{rel}:{a.line}",
        "static_fidelity": inf.fidelity,
        "final_fidelity": final,
        "oracle_downgraded": final != inf.fidelity,
        "deployable": inf.deployable and final in ("EXACT", "SYNTHESIZED"),
        "declared_vs_inferred": declared,
        "boundary_probe": boundary or [],
        "end_to_end": _e2e(e2e), "end_to_end_naive": _e2e(e2e_naive),
        "rules": [{"text": r.text() if r.cls else f"(no expressible rule) {r.family} {r.op}",
                   "map": f"{r.selector[0]}={r.selector[1]}" if r.selector else None,
                   "fidelity": r.fidelity, "evidence": f"{rel}:{r.line}",
                   "exercised": r.exercised, "confidence": confidence(r, oracle)} for r in inf.rules],
        "uncovered_sinks": [f"{rel}:{r.line}" for r in inf.rules if r.exercised is False],
        "findings": [asdict(f) | {"evidence": f"{rel}:{f.line}"} for f in inf.findings],
        "oracle": _oracle_dict(oracle),
        "oracle_naive": _oracle_dict(naive_oracle),
    }


def _e2e(e):
    if e is None:
        return None
    return {"variant": e.variant, "enforceable": e.enforceable, "summary": e.summary(),
            "artifact_dir": e.artifact_dir,
            "scenarios": [{"label": s.label, "principal": s.principal, "outcome": s.outcome,
                           "tool_body_ran": s.executed, "escaped_boundary": s.escaped_boundary,
                           "reason": s.reason, "grant": s.grant} for s in e.scenarios]}


def _oracle_dict(o):
    if o is None:
        return None
    return {"applicable": o.applicable, "variant": o.variant, "summary": o.summary(),
            "divergences": [{"case": c.label, "why": c.detail} for c in o.divergences],
            "denied": [c.label for c in o.cases if c.outcome == "denied"]}


def markdown(records) -> str:
    rows = ["| Tool | Inferred manifest (confidence) | Static | Final | Oracle: engine manifest | Oracle: naive manifest |",
            "| --- | --- | --- | --- | --- | --- |"]
    for r in records:
        rules = "<br>".join(f"`{x['text']}`" + (f" (map {x['map']})" if x["map"] else "") + f" [{x['confidence']}]"
                            for x in r["rules"]) or "none"
        eng = r["oracle"]["summary"] if r["oracle"] else "not run"
        nv = r["oracle_naive"]["summary"] if r["oracle_naive"] else "n/a"
        rows.append(f"| {r['tool']} | {rules} | {r['static_fidelity']} | {r['final_fidelity']} | {eng} | {nv} |")
    out = ["# Grant-action fidelity report", "", *rows, "",
           "## End to end through the real framework (principal -> Cedar -> grant -> dispatch)", "",
           "| Tool | Engine manifest | Naive manifest |", "| --- | --- | --- |"]
    for r in records:
        e, n = r["end_to_end"], r["end_to_end_naive"]
        if e:
            out.append(f"| {r['tool']} | {e['summary']} | {n['summary'] if n else 'n/a'} |")
    out += ["", "A suggested principal-side policy and the Cedar schema, entities, policies and requests for each "
            "run are saved under results/artifacts/.", "", "## Declared authority vs inferred authority", "",
            "| Tool | Declared | Needed | Overprivilege | Underdeclared |", "| --- | --- | --- | --- | --- |"]
    for r in records:
        d = r["declared_vs_inferred"] or {}
        out.append(f"| {r['tool']} | {d.get('declared') or 'none (default EXEC)'} | {d.get('needed')} | "
                   f"{d.get('over') or '-'} | {d.get('under') or '-'} |")
    out += ["", "## Findings and counterexamples", ""]
    for r in records:
        out.append(f"### {r['tool']}  ({r['source']})")
        out.append(f"final fidelity **{r['final_fidelity']}**, "
                   f"{'deployable' if r['deployable'] else 'NOT deployable as inferred'}")
        for f in r["findings"]:
            if f["severity"] != "info":
                out.append(f"- [{f['severity']}] {f['code']} ({f['evidence']}): {f['message']}")
        for blk in ("oracle", "oracle_naive"):
            o = r[blk]
            if o and o["divergences"]:
                out.append(f"- oracle ({o['variant']}) counterexamples:")
                out += [f"  - `{d['case']}`: {d['why']}" for d in o["divergences"][:3]]
        out.append("")
    return "\n".join(out)


def write(records, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w") as fh:
        json.dump(records, fh, indent=2, default=str)
    with open(os.path.join(outdir, "report.md"), "w") as fh:
        fh.write(markdown(records))
