"""Interactive ground-truth review: shows each tool's source beside its draft entry; YOU decide.
Run:  cd ~/slanggraph/student/policy_inference && python3 review_gt.py      (Ctrl+C any time; progress is saved)
Keys: a = accept as is   r = replace the rules   f = change fidelity   n = add a note   s = skip for now   q = quit"""
import ast, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.dirname(os.path.dirname(HERE))
GT = os.path.join(HERE, "ground_truth.json")
FIDELITY = ["EXACT", "SYNTHESIZED", "UNREPRESENTABLE", "UNKNOWN"]
gt = json.load(open(GT)); tools = gt["tools"]
where = {}
for t in json.load(open(os.path.join(HERE, "targets.json")))["targets"]:
    for name in t.get("tools") or []:
        where[name] = os.path.join(REPO, t["file"])

def source(name):
    path = where.get(name)
    if not path: return f"(no file for {name} in targets.json)"
    text = open(path).read()
    for node in ast.parse(text).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            lines = text.splitlines()[node.lineno - 1 - len(node.decorator_list): node.end_lineno]
            return f"{os.path.relpath(path, REPO)}:{node.lineno}\n" + "\n".join(f"  {i:4d}  {l}" for i, l in enumerate(lines, node.lineno - len(node.decorator_list)))
    return f"({name} not found in {path})"

def save(): json.dump(gt, open(GT, "w"), indent=2); print("   saved.")

todo = [n for n, e in tools.items() if not e.get("reviewed")]
print(f"{len(todo)} of {len(tools)} entries unreviewed.\n")
for name in todo:
    e = tools[name]
    print("=" * 78); print(source(name)); print("-" * 78)
    print(f"DRAFT  fidelity: {e['fidelity']}"); [print(f"       rule: {r}") for r in e["rules"]] or print("       rule: (none)")
    print("Ask yourself: which resources does the code touch? which operation? which argument names it?\n"
          "always needed (need) or tolerated if denied (want)? does the pattern name the SAME object the code opens?")
    while True:
        k = input("[a]ccept [r]ules [f]idelity [n]ote [s]kip [q]uit > ").strip().lower()
        if k == "a":
            e["reviewed"] = True; save(); break
        if k == "r":
            print("   enter rules one per line, e.g.  fs read @{path} need   (empty line to finish)")
            rules = []
            while (line := input("   rule> ").strip()): rules.append(line)
            e["rules"] = rules; print(f"   rules now: {rules}")
        elif k == "f":
            v = input(f"   fidelity {FIDELITY} > ").strip().upper()
            if v in FIDELITY: e["fidelity"] = v
            else: print("   not one of", FIDELITY)
        elif k == "n":
            e["review_note"] = input("   note > ").strip()
        elif k == "s": break
        elif k == "q": save(); sys.exit(0)
save()
print("Done. Now rerun:  cd ~/slanggraph/libs/prebuilt && uv run python ../../student/policy_inference/evaluate.py")
