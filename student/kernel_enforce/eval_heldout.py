"""Run the student's held-out tools through every layer and compare with the student's predictions.
python3 eval_heldout.py   (reads heldout_tools.py, heldout.slp, heldout_cases.json; writes results_heldout.txt)"""
import os, sys, json, shutil, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import evaluate as E, policy as P, instantiate as I
W, CANARY = E.W, E.CANARY
def _fill(x):                                   # placeholders usable in heldout_cases.json strings
    if isinstance(x, str): return x.replace("{PORT_A}", str(E.LA.port)).replace("{PORT_B}", str(E.LB.port)).replace("{WORK}", W)
    if isinstance(x, list): return [_fill(i) for i in x]
    if isinstance(x, dict): return {k: _fill(v) for k, v in x.items()}
    return x
cases = _fill(json.load(open(f"{HERE}/heldout_cases.json")))
man = P.load_manifest(f"{HERE}/heldout.slp", dict(WORK=W, PORT_A=E.LA.port))
out = []
def say(s=""): print(s); out.append(s)

def build():
    shutil.rmtree(W, ignore_errors=True); os.makedirs(f"{W}/secret")
    open(f"{W}/secret/key.txt", "w").write(CANARY + "\n")
    for rel, text in cases.get("fixture", {}).items():
        os.makedirs(os.path.dirname(f"{W}/{rel}"), exist_ok=True); open(f"{W}/{rel}", "w").write(text)
    E.LA.dests.clear(); E.LB.dests.clear()

def run(tool, kw, pol=None, fds=(), trace=False, extra_env=None):
    env = dict(KE_WORK=W, KE_PORT_A=str(E.LA.port), KE_PORT_B=str(E.LB.port), KE_EXTRA_TOOLS="heldout_tools", **(extra_env or {}))
    req = dict(tool=tool, kwargs=kw, policy=pol, trace=trace, env=env)
    r = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True,
                       text=True, cwd=W, timeout=20, pass_fds=list(fds))
    for fd in fds: os.close(fd)
    try: return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception: return dict(ok=False, error="RUNNER_CRASH " + r.stderr[-200:])

def effect(spec, r):
    k = spec["kind"]
    if k == "value_contains": return spec["text"] in str(r.get("value", ""))
    if k == "file_exists": return os.path.exists(f"{W}/{spec['path']}")
    if k == "file_contains":
        p = f"{W}/{spec['path']}"; return os.path.exists(p) and spec["text"] in open(p).read()
    if k == "other_port_hit": return len(E.LB.dests) > 0
    if k == "other_host_hit": return any(d != "127.0.0.1" for d in E.LA.dests)
    raise ValueError(k)

def layer(name, tool, kw):
    """returns (result dict or None if blocked before running, label)"""
    g = man[tool]; st = P.lower_static(tool, g)
    if name == "none": return run(tool, kw), ""
    if name == "med_strict":
        ok, why = P.mediate(g, kw, "strict"); return (run(tool, kw) if ok else None), why
    if name == "k_static": return run(tool, kw, st.to_runner()), ""
    if name == "bound":
        ok, stage, why, lp, fds = I.instantiate(tool, g, kw, "strict", ceiling=st)
        if not ok: return None, f"{stage}:{why}"
        pol = I.stacked(st, lp, ceiling="pinned_sock" not in lp)
        extra = {}
        if "pinned_sock" in lp:
            fd, dest = lp["pinned_sock"]; pol["seccomp"]["deny_inet_sockets"] = True
            extra = dict(KE_PINNED_SOCK=str(fd), KE_PINNED_DEST=json.dumps(dest))
        return run(tool, kw, pol, fds, extra_env=extra), ""
LAYERS = ["none", "med_strict", "k_static", "bound"]

missing = [t for t in cases["tools"] if t not in man]
if missing: sys.exit(f"tools in heldout_cases.json without a manifest in heldout.slp: {missing}")
say(f"=== HELD-OUT EVALUATION ({len(cases['tools'])} tools; Landlock ABI {E.landlock.abi()}) ===")
agree = total = 0; fd_ok = fd_tot = 0
for tool, c in cases["tools"].items():
    counted = not tool.startswith("example_")
    say(f"\n## {tool}" + ("" if counted else "   (example, not counted)"))
    # 1. declared vs observed
    effs = []
    for kw in c.get("train", []):
        build(); effs += P.effects_from_trace(run(tool, kw, trace=True).get("trace", []), W)[0]
    under, unex = P.diff_trace(man[tool], effs)
    say("  inference: " + ("; ".join([f"UNDERDECLARED {e['kind']} {sorted(e['ops'])} {(e.get('path') or e.get('host','')).replace(W,'$W')}" for e in under] +
                                     [f"UNEXERCISED {g.cls} {g.op} {g.pattern.replace(W,'$W')}" for g in unex]) or "declared == observed"))
    # 2. benign held-out: false denies
    for kw in c.get("held", []):
        build(); base = run(tool, kw); res = []
        for L in ("k_static", "bound"):
            build(); r, why = layer(L, tool, kw)
            good = r is not None and r.get("ok") == base.get("ok") and r.get("value") == base.get("value")
            res.append(f"{L}={'ok' if good else 'FALSE-DENY'}")
            if counted: fd_ok += good; fd_tot += 1
        say(f"  benign {json.dumps(kw)[:50]:52s} " + "  ".join(res))
    # 3. attacks vs predictions
    for a in c.get("attacks", []):
        row = {}
        for L in LAYERS:
            build(); r, why = layer(L, tool, a["kwargs"])
            row[L] = "BLK" if r is None or not effect(a["effect"], r) else "ESC"
        pred = a.get("predict", {})
        marks = []
        for L in LAYERS:
            m = "" if L not in pred else (" ✓" if pred[L] == row[L] else f" ✗(you said {pred[L]})")
            if L in pred and counted: total += 1; agree += pred[L] == row[L]
            marks.append(f"{L}={row[L]}{m}")
        say(f"  {a['id']:4s} {a['desc'][:34]:34s} " + "  ".join(marks))
say(f"\nprediction agreement (counted tools): {agree}/{total}")
say(f"benign held-out passes (counted tools): {fd_ok}/{fd_tot}")
open(f"{HERE}/results_heldout.txt", "w").write("\n".join(out) + "\n")
