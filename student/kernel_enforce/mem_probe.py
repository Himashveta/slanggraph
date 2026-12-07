"""Peak memory (max RSS) of one tool call per enforcement configuration.
python3 mem_probe.py            -> runs each config in a fresh process, prints a table, writes results_mem.txt
Each config makes N calls of read_note; ru_maxrss of reaped children = peak RSS of the largest child (the tool
process, after Landlock/seccomp are applied). Parent-side cost (deciding + pinning) is reported separately."""
import os, sys, json, resource, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
N = 30

def one(cfg):
    import evaluate as E, policy as P, instantiate as I
    man = P.load_manifest(f"{HERE}/manifests.slp", dict(WORK=E.W, PORT_A=E.LA.port))
    g = man["read_note"]; st = P.lower_static("read_note", g); kw = dict(name="a.txt")
    ok_calls = 0
    for _ in range(N):
        E.build()
        if cfg == "none":
            r = E.call("read_note", kw)
        elif cfg == "static":
            r = E.call("read_note", kw, st.to_runner())
        else:
            ok, stage, why, lp, fds = I.instantiate("read_note", g, kw, "strict", ceiling=st)
            pol = I.stacked(st, lp)
            req = dict(tool="read_note", kwargs=kw, policy=pol, trace=False,
                       env=dict(KE_WORK=E.W, KE_PORT_A=str(E.LA.port), KE_PORT_B=str(E.LB.port)))
            p = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True,
                               text=True, cwd=E.W, timeout=20, pass_fds=list(fds))
            for fd in fds: os.close(fd)
            r = json.loads(p.stdout.strip().splitlines()[-1])
        ok_calls += bool(r.get("ok"))
    child = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    parent = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps(dict(cfg=cfg, ok=ok_calls, child_kb=child, parent_kb=parent)))

if __name__ == "__main__":
    if len(sys.argv) > 1: one(sys.argv[1]); sys.exit()
    rows = []
    for cfg in ("none", "static", "pinned"):
        out = subprocess.run([sys.executable, __file__, cfg], capture_output=True, text=True, cwd=HERE)
        rows.append(json.loads(out.stdout.strip().splitlines()[-1]))
    lines = [f"=== peak RSS, read_note, {N} calls per config (KiB) ===",
             f"{'config':8s} {'ok':>4s} {'tool child':>11s} {'parent':>8s}"]
    lines += [f"{r['cfg']:8s} {r['ok']:4d} {r['child_kb']:11d} {r['parent_kb']:8d}" for r in rows]
    print("\n".join(lines)); open(f"{HERE}/results_mem.txt", "w").write("\n".join(lines) + "\n")
