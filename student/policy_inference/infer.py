"""Command line entry point.

  cd ~/slanggraph/libs/prebuilt
  uv run python ../../student/policy_inference/infer.py            # analyze + oracle all targets
  uv run python ../../student/policy_inference/infer.py --no-oracle
  uv run python ../../student/policy_inference/infer.py --file path/to/tools.py --tools a,b
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
REPO = HERE.parents[1]

from engine import declared as declared_mod, report          # noqa: E402
from engine.analyze import analyze_file                      # noqa: E402
from engine.classify import infer                            # noqa: E402
from engine.emit import full_text                            # noqa: E402
import shutil                                                # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", default=str(HERE / "targets.json"))
    ap.add_argument("--file")
    ap.add_argument("--tools", help="comma separated function names (with --file)")
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--no-oracle", action="store_true")
    ap.add_argument("--cedar", default=shutil.which("cedar"), help="path to the Cedar CLI (end-to-end checks)")
    args = ap.parse_args()
    if not (HERE / "engine" / "oracle.py").exists():
        args.no_oracle = True
        print("note: engine/oracle.py is not installed yet, running static analysis only\n")

    targets = ([{"file": args.file, "tools": args.tools.split(",") if args.tools else None}]
               if args.file else json.load(open(args.targets))["targets"])
    inferences = []
    for t in targets:
        path = Path(t["file"])
        path = path if path.is_absolute() else REPO / path
        for analysis in analyze_file(str(path), t.get("tools")).values():
            inferences.append(infer(analysis))

    declared_json = declared_mod.load(HERE / "declared.json")
    try:
        from engine import boundary                          # part 2 of the install
    except ImportError:
        boundary = None
    summaries = {inf.name: declared_mod.compare(inf, declared_json) for inf in inferences}
    boundaries = {inf.name: (boundary.probe(inf) if boundary else []) for inf in inferences}
    manifest, naive = full_text(inferences), full_text(inferences, naive=True)
    records = []
    for inf in inferences:
        oracle = naive_oracle = e2e = e2e_naive = None
        if not args.no_oracle and args.cedar:
            from engine.enforce import run_end_to_end
            e2e = run_end_to_end(inf, "engine", args.cedar, Path(args.out) / "artifacts")
            if any(r.cls in ("fsjoin", "fsjoinw") for r in inf.rules):
                e2e_naive = run_end_to_end(inf, "naive", args.cedar, Path(args.out) / "artifacts")
        if not args.no_oracle:
            from engine.oracle import run_oracle             # imports langgraph + executes tool modules
            oracle = run_oracle(inf, manifest, "engine")
            if any(r.cls in ("fsjoin", "fsjoinw") for r in inf.rules):
                naive_oracle = run_oracle(inf, naive, "naive")
        records.append(report.tool_record(inf, oracle, naive_oracle, str(REPO), summaries[inf.name],
                                          boundaries[inf.name], e2e, e2e_naive))

    out = Path(args.out)
    report.write(records, out)
    (out / "manifests.slp").write_text(manifest)
    (out / "manifests_naive.slp").write_text(naive)
    print(report.markdown(records))
    print(f"\nwrote {out}/report.md, report.json, manifests.slp, manifests_naive.slp")


if __name__ == "__main__":
    main()
