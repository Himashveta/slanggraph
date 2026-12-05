"""Score the engine against ground_truth.json.

  uv run python ../../student/policy_inference/evaluate.py [results/report.json]

Rules are compared as (family, operation, parameters, literal text, requirement, map), so a
delimited pattern `@{a}|@{b}` matches a hand-written `@{a}/@{b}` (same arguments, same
resource) while a missing or extra rule, a wrong need/want, or a wrong operation does not.
Fidelity labels are compared separately.
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FAMILY = {"fsjoin": "fs", "fsjoinw": "fs", "fscreate": "fs"}


def key(text):
    text = text.strip()
    sel = None
    m = re.match(r"map\s+(\w+)=(\S+)\s+(.*)", text)
    if m:
        sel, text = (m.group(1), m.group(2)), m.group(3)
    cls, op, pat, req = text.split()[:4]
    params = tuple(sorted(re.findall(r"@\{(\w+)\}", pat)))
    lits = tuple(x.strip("/|") for x in re.split(r"@\{\w+\}", pat) if x.strip("/|"))
    return (FAMILY.get(cls, cls), op, params, lits, req, sel)


def engine_rules(record):
    out = []
    for r in record["rules"]:
        if r["text"].startswith("(no expressible"):
            continue
        text = r["text"] if not r["map"] else f"map {r['map']} {r['text']}"
        out.append(key(text))
    return out


def main():
    report = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "results" / "report.json"
    records = {r["tool"]: r for r in json.load(open(report))}
    truth = json.load(open(HERE / "ground_truth.json"))["tools"]
    tp = fp = fn = 0
    fid_ok = 0
    unreviewed = [t for t, v in truth.items() if not v.get("reviewed")]
    if unreviewed:
        print(f"WARNING: {len(unreviewed)}/{len(truth)} ground-truth entries are UNREVIEWED drafts; "
              f"scores below are not results until you set reviewed=true.\n")
    print(f"{'tool':24} {'rules P/R':>10}  {'fidelity (engine / truth)':32} reviewed")
    for tool, gt in truth.items():
        rec = records.get(tool)
        if not rec:
            print(f"{tool:24} not in report")
            continue
        want = {key(r) for r in gt["rules"]}
        got = set(engine_rules(rec))
        t, f, m = len(want & got), len(got - want), len(want - got)
        tp, fp, fn = tp + t, fp + f, fn + m
        ok = rec["final_fidelity"] == gt["fidelity"]
        fid_ok += ok
        p = f"{t}/{t + f}" if t + f else "-"
        r = f"{t}/{t + m}" if t + m else "-"
        print(f"{tool:24} {p:>4} {r:>5}  {rec['final_fidelity']:>16} / {gt['fidelity']:<14}"
              f"{'ok ' if ok else 'DIFF'} {'yes' if gt.get('reviewed') else 'NO'}")
        for x in sorted(got - want, key=str):
            print(f"{'':24} extra rule: {x}")
        for x in sorted(want - got, key=str):
            print(f"{'':24} missing rule: {x}")
    prec = tp / (tp + fp) if tp + fp else 1.0
    rec_ = tp / (tp + fn) if tp + fn else 1.0
    print(f"\nrule precision {prec:.2f}  recall {rec_:.2f}   fidelity agreement {fid_ok}/{len(truth)}")


if __name__ == "__main__":
    main()
