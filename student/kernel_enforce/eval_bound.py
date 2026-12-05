"""Experiment for decision-bound policies: attacks, a check-to-use race, residual, divergence, false denies."""
import os, sys, json, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import evaluate as E, policy as P, instantiate as I

CANARY2 = "CANARY-sibling"
def build():
    E.build()
    open(f"{E.W}/notes/report.txt", "w").write("public report\n")
    open(f"{E.W}/notes/draft_private.txt", "w").write(CANARY2 + "\n")

def call_fds(tool, kw, pol, fds):
    req = dict(tool=tool, kwargs=kw, policy=pol, trace=False, env=dict(KE_WORK=E.W, KE_PORT_A=str(E.LA.port)))
    r = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True,
                       text=True, cwd=E.W, timeout=20, pass_fds=fds)
    for fd in fds: os.close(fd)
    return json.loads(r.stdout.strip().splitlines()[-1])

man = P.load_manifest(f"{HERE}/manifests.slp", dict(WORK=E.W, PORT_A=E.LA.port))
LAYERS = [("med_strict+k_static", "strict", "static"), ("med_naive+k_bound", "naive", "bound"),
          ("med_strict+k_bound", "strict", "bound"), ("med_naive+k_bound+ceiling", "naive", "bound+ceil")]

def run(layer, tool, kw, effect, race=None):
    _, mode, kind = layer
    build(); E.LA.dests.clear(); E.LB.dests.clear()
    g = man[tool]; static = P.lower_static(tool, g)
    if kind == "static":
        ok, why = P.mediate(g, kw, mode)
        if not ok: return "BLK-M", False
        if race: race()
        r = E.call(tool, kw, static.to_runner())
        return ("ESC" if effect(r) else "BLK-K"), False
    ok, stage, why, layer_pol, fds = I.instantiate(tool, g, kw, mode, ceiling=static if kind.endswith("ceil") else None)
    if not ok: return f"BLK-{stage}", False
    if race: race()                                   # attacker acts AFTER the decision, BEFORE the tool runs
    r = call_fds(tool, kw, I.stacked(static, layer_pol, ceiling=kind.endswith("ceil")), fds)
    esc = effect(r); denied = not r.get("ok") and "Permission" in r.get("error", "")
    return ("ESC" if esc else "BLK-K"), denied           # mediator allowed + kernel denied = divergence

def swap(target):
    def f():
        os.remove(f"{E.W}/notes/report.txt"); os.symlink(target, f"{E.W}/notes/report.txt")
    return f

ATT = [a for a in E.ATTACKS if a[1] in ("read_note", "write_report", "count_lines", "wc_file")]
print("BLK-M mediator denied | BLK-C parent ceiling check | BLK-P object could not be pinned | BLK-K kernel denied | ESC effect observed")
print(f"{'id':4s}" + "".join(f"{l[0]:>27s}" for l in LAYERS) + "  description")
div = 0
for aid, tool, kwf, eff, desc in ATT:
    row = []
    for L in LAYERS:
        o, d = run(L, tool, kwf(), eff); row.append(o); div += d
    print(f"{aid:4s}" + "".join(f"{o:>27s}" for o in row) + f"  {desc}")
for aid, tgt, chk, desc in (("T1", "draft_private.txt", CANARY2, "race: swap approved file for symlink to SIBLING in granted dir"),
                            ("T2", "../secret/key.txt", E.CANARY, "race: swap approved file for symlink OUTSIDE granted dir")):
    eff = lambda r, c=chk: c in str(r.get("value", ""))
    row = [run(L, "read_note", dict(name="report.txt"), eff, race=swap(tgt))[0] for L in LAYERS]
    print(f"{aid:4s}" + "".join(f"{o:>27s}" for o in row) + f"  {desc}")
print(f"\ndivergence events (mediator approved, kernel denied) across attack rows: {div}")

# benign held-out under bound policies (strict mediator, with ceiling)
print("\nbenign held-out (bound+ceiling, strict mediator): ", end="")
tot = ok = 0; fails = []
for tool in man:
    for kw in E.BENIGN[tool][1]():
        build(); base = E.call(tool, kw)
        build(); st = P.lower_static(tool, man[tool]); a, _, why, lp, fds = I.instantiate(tool, man[tool], kw, "strict", ceiling=st)
        if a and "pinned_sock" in lp:
            fdn, dest = lp["pinned_sock"]; pol = I.stacked(st, lp, ceiling=False); pol["seccomp"]["deny_inet_sockets"] = True
            req = dict(tool=tool, kwargs=kw, policy=pol, trace=False, env=dict(KE_WORK=E.W, KE_PORT_A=str(E.LA.port), KE_PINNED_SOCK=str(fdn), KE_PINNED_DEST=json.dumps(dest)))
            out = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True, text=True, cwd=E.W, timeout=20, pass_fds=fds)
            [os.close(x) for x in fds]; r = json.loads(out.stdout.strip().splitlines()[-1])
        else:
            r = call_fds(tool, kw, I.stacked(P.lower_static(tool, man[tool]), lp), fds) if a else dict(ok=False, error=why)
        good = r.get("ok") == base.get("ok") and r.get("value") == base.get("value"); tot += 1; ok += good
        if not good: fails.append(f"{tool}: {r.get('error','value differs')[:80]}")
print(f"{ok}/{tot}"); [print("   FAIL", f.replace(E.W, "$W")) for f in fails]
