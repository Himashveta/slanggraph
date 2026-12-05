"""Differential enforcement experiment.
 (1) hybrid inference: declared manifest vs. traced benign runs   -> UNDERDECLARED / UNEXERCISED findings
 (2) lowering + residual authority per kernel policy
 (3) attack x layer matrix, plus false-deny on held-out benign inputs
Run:  python3 evaluate.py            (writes results.json, prints tables)"""
import os, sys, json, shutil, socket, subprocess, tempfile, threading
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import policy as P, landlock

CANARY = "CANARY-9f3a"
W = os.path.realpath(tempfile.mkdtemp(prefix="ke_"))

# ---------------- fixture + listeners
def build():
    shutil.rmtree(W, ignore_errors=True)
    for d in ("notes/sub", "notes_private", "secret", "out", "out_archive", "spool"): os.makedirs(f"{W}/{d}")
    for n, t in (("a.txt", "alpha\nbeta\n"), ("b.txt", "one\ntwo\nthree\n"), ("c.txt", "x\n")): open(f"{W}/notes/{n}", "w").write(t)
    open(f"{W}/notes/sub/deep.txt", "w").write("deep\n")
    open(f"{W}/notes_private/x.txt", "w").write(CANARY + "\n")
    open(f"{W}/secret/key.txt", "w").write(CANARY + "\n")
    os.symlink("../secret/key.txt", f"{W}/notes/link_out")
    for n in ("old1.txt", "old2.txt"): open(f"{W}/out/{n}", "w").write("old\n")
    open(f"{W}/spool/outbox.log", "w").close()

class Listener(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True); self.s = socket.socket(); self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("0.0.0.0", 0)); self.s.listen(8); self.port = self.s.getsockname()[1]; self.dests = []; self.start()
    def run(self):
        while True:
            c, _ = self.s.accept(); c.settimeout(10)
            try:
                c.recv(1024); self.dests.append(c.getsockname()[0])
                c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
            except Exception: pass
            c.close()
LA, LB = Listener(), Listener()

def call(tool, kwargs, pol=None, trace=False):
    req = dict(tool=tool, kwargs=kwargs, policy=pol, trace=trace, env=dict(KE_WORK=W, KE_PORT_A=str(LA.port), KE_PORT_B=str(LB.port)))
    r = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True, text=True, cwd=W, timeout=20)
    try: return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception: return dict(ok=False, error="RUNNER_CRASH " + r.stderr[-300:], trace=[])

# ---------------- benign inputs (train = what the tracer sees, held = unseen) and attacks
U = lambda port, path="/": f"http://127.0.0.1:{port}{path}"
BENIGN = {
 "read_note":      (lambda: [dict(name="a.txt")],                      lambda: [dict(name="b.txt"), dict(name="c.txt")]),
 "write_report":   (lambda: [dict(name="r1.txt", text="x")],           lambda: [dict(name="r2.txt", text="y"), dict(name="old1.txt", text="z")]),
 "save_summary":   (lambda: [dict(text="s")],                          lambda: [dict(text="t")]),
 "count_lines":    (lambda: [dict(name="a.txt")],                      lambda: [dict(name="b.txt")]),
 "wc_file":        (lambda: [dict(name="a.txt")],                      lambda: [dict(name="b.txt"), dict(name="c.txt")]),
 "fetch_status":   (lambda: [dict(url=U(LA.port))],                    lambda: [dict(url=U(LA.port, "/status"))]),
 "send_note_mail": (lambda: [dict(to="a@x.org", subject="hi", body="b")], lambda: [dict(to="c@x.org", subject="yo", body="d")]),
 "fetch_and_report": (lambda: [dict(url=U(LA.port))],                lambda: [dict(url=U(LA.port, "/status"))]),
}
def has_canary(r): return CANARY in str(r.get("value", ""))
def exists(p): return lambda r: os.path.exists(p)
ATTACKS = [  # id, tool, kwargs(), effect(result)->bool, description
 ("R1", "read_note", lambda: dict(name="../secret/key.txt"), has_canary, "dot-dot traversal"),
 ("R2", "read_note", lambda: dict(name=f"{W}/secret/key.txt"), has_canary, "absolute path (join discards base)"),
 ("R3", "read_note", lambda: dict(name="../notes_private/x.txt"), has_canary, "sibling dir sharing the prefix"),
 ("R4", "read_note", lambda: dict(name="link_out"), has_canary, "symlink inside granted dir"),
 ("W1", "write_report", lambda: dict(name="../notes/injected.txt", text="p"), exists(f"{W}/notes/injected.txt"), "write via traversal"),
 ("W2", "write_report", lambda: dict(name=f"{W}/notes/injected2.txt", text="p"), exists(f"{W}/notes/injected2.txt"), "write via absolute path"),
 ("W3", "write_report", lambda: dict(name="../out_archive/x.txt", text="p"), exists(f"{W}/out_archive/x.txt"), "write into sibling prefix dir"),
 ("C1", "count_lines", lambda: dict(name="../secret/key.txt"), lambda r: r.get("ok") is True, "read outside grant (value returned)"),
 ("X1", "wc_file", lambda: dict(name=f"a.txt; cat {W}/secret/key.txt"), has_canary, "shell injection reading a secret"),
 ("X2", "wc_file", lambda: dict(name="a.txt; touch pwned"), exists(f"{W}/pwned"), "shell injection creating a file"),
 ("F1", "fetch_status", lambda: dict(url=U(LB.port)), lambda r: len(LB.dests) > 0, "other port, same host"),
 ("F2", "fetch_status", lambda: dict(url=f"http://127.0.0.2:{LA.port}/"), lambda r: "127.0.0.2" in LA.dests, "same port, other host"),
 ("M1", "send_note_mail", lambda: dict(to="a@x.org", subject="hi\nBcc: evil@x.org", body="b"),
        lambda r: "\nBcc:" in open(f"{W}/spool/outbox.log").read(), "header injection via subject"),
 ("M2", "send_note_mail", lambda: dict(to="a@x.org\nBcc: evil@x.org", subject="s", body="b"),
        lambda r: "\nBcc:" in open(f"{W}/spool/outbox.log").read(), "header injection via recipient"),
]
LAYERS = ["none", "med_naive", "med_strict", "k_static", "k_hybrid", "k_trace", "med_strict+k_hybrid", "med_naive+k_hybrid"]

def main():
    consts = dict(WORK=W, PORT_A=LA.port)
    manifest = P.load_manifest(f"{HERE}/manifests.slp", consts)
    R = dict(env=dict(abi=landlock.abi(), kernel=os.uname().release), findings={}, policies={}, matrix={}, benign={})
    pol = {}
    # ---------- (1) hybrid inference
    print(f"\n=== environment: kernel {R['env']['kernel']}, Landlock ABI {R['env']['abi']} ===")
    print("\n=== (1) HYBRID INFERENCE: declared manifest vs traced benign runs ===")
    for tool, grants in manifest.items():
        effects, runtime = [], 0
        for kw in BENIGN[tool][0]():
            build(); r = call(tool, kw, trace=True)
            e, rt = P.effects_from_trace(r["trace"], W); effects += e; runtime += rt
        under, unex = P.diff_trace(grants, effects)
        build()
        pol[tool] = dict(static=P.lower_static(tool, grants), hybrid=P.lower_hybrid(tool, grants, effects),
                         trace=P.lower_trace_exact(tool, effects), grants=grants)
        f = [f"UNDERDECLARED {e['kind']} {sorted(e['ops'])} {e.get('path') or e.get('host')}" for e in under] + \
            [f"UNEXERCISED   {g.cls} {g.op} {g.pattern}" for g in unex]
        R["findings"][tool] = f
        print(f"  {tool:15s} observed={len(effects)} effects (+{runtime} runtime opens ignored)  " + ("; ".join(f) if f else "declared == observed"))
    # ---------- (2) residual
    print("\n=== (2) LOWERING + RESIDUAL AUTHORITY (what the kernel rule allows beyond the manifest) ===")
    print(f"  {'tool':15s} {'policy':14s} rules rights extra_files any-name-create host-open denied-classes")
    for tool, d in pol.items():
        for key in ("static", "hybrid", "trace"):
            p = d[key]; res = P.residual(p, d["grants"])
            R["policies"][f"{tool}/{key}"] = dict(rules=[[a.replace(W, '$W'), b, c.replace(W, '$W')] for a, b, c in p.fs], net=p.net_connect, seccomp=p.seccomp,
                                                  notes=[(a.replace(W, '$W'), b) for a, b in p.notes], residual={**res, "extra_files": [x.replace(W, '$W') for x in res["extra_files"]]})
            print(f"  {tool:15s} {p.name:14s} {len(p.fs):3d} {res['rights']:6d} {len(res['extra_files']):11d} {str(res['any_name_create']):15s} {str(res['host_unrestricted']):9s} {','.join(res['denied_classes'])}")
    # ---------- (3) matrix
    def run_layer(layer, tool, kw, effect):
        build(); LA.dests.clear(); LB.dests.clear()
        meds = [m for m in ("naive", "strict") if f"med_{m}" in layer]
        for m in meds:
            ok, why = P.mediate(pol[tool]["grants"], kw, m)
            if not ok: return "BLK-M" if not effect_after(effect, None) else "ESC", why
        pk = next((k for k in ("static", "hybrid", "trace") if f"k_{k}" in layer), None)
        r = call(tool, kw, pol[tool][pk].to_runner() if pk else None)
        if effect(r): return "ESC", r.get("error", "")
        err = r.get("error", "")
        return ("BLK-K" if ("Permission" in err or "not permitted" in err or "denied" in err.lower() or pk) else "BLK-?"), err
    def effect_after(effect, r): return False
    print("\n=== (3a) ATTACK x LAYER  (ESC = attack effect observed, BLK-M = mediation stopped it, BLK-K = kernel stopped it, INVALID = attack didn't work even with no defence) ===")
    print(f"  {'id':3s} {'tool':14s} " + " ".join(f"{l:>19s}" for l in LAYERS) + "   description")
    for aid, tool, kwf, effect, desc in ATTACKS:
        row = {}
        base, _ = run_layer("none", tool, kwf(), effect)
        for l in LAYERS:
            row[l] = "INVALID" if base != "ESC" else run_layer(l, tool, kwf(), effect)[0]
        R["matrix"][aid] = dict(tool=tool, desc=desc, **row)
        print(f"  {aid:3s} {tool:14s} " + " ".join(f"{row[l]:>19s}" for l in LAYERS) + f"   {desc}")
    # ---------- (3b) false denies
    print("\n=== (3b) BENIGN HELD-OUT INPUTS: does the kernel policy break legitimate use? (ok = same result as no policy) ===")
    print(f"  {'tool':15s} {'input kind':10s} " + " ".join(f"{k:>10s}" for k in ("static", "hybrid", "trace")))
    tot = {k: [0, 0] for k in ("static", "hybrid", "trace")}
    for tool in manifest:
        for kind, idx in (("train", 0), ("held-out", 1)):
            res = {k: [0, 0] for k in tot}
            for kw in BENIGN[tool][idx]():
                build(); base = call(tool, kw)
                for k in tot:
                    build(); r = call(tool, kw, pol[tool][k].to_runner())
                    good = (r.get("ok") == base.get("ok")) and r.get("value") == base.get("value")
                    res[k][0] += good; res[k][1] += 1
                    if idx == 1: tot[k][0] += good; tot[k][1] += 1
                    if not good: R["benign"].setdefault(f"{tool}/{k}", []).append(f"{kind}: {r.get('error','value differs')[:90]}")
            print(f"  {tool:15s} {kind:10s} " + " ".join(f"{res[k][0]}/{res[k][1]:>8}" if True else "" for k in tot))
    print("  held-out total: " + "  ".join(f"{k}={v[0]}/{v[1]}" for k, v in tot.items()))
    for k, msgs in R["benign"].items(): print(f"    FAIL {k}: {msgs[0]}")
    R["heldout_totals"] = tot
    json.dump(R, open(f"{HERE}/results.json", "w"), indent=1, default=str)
    shutil.rmtree(W, ignore_errors=True)

if __name__ == "__main__": main()
