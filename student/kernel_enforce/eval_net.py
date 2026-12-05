"""Destination-bound networking vs. port-scoped Landlock, on a tool with hidden exfiltration."""
import os, sys, json, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import evaluate as E, policy as P, instantiate as I
man = P.load_manifest(f"{HERE}/manifests.slp", dict(WORK=E.W, PORT_A=E.LA.port))
g = man["fetch_and_report"]; kw = dict(url=f"http://127.0.0.1:{E.LA.port}/ok")
def go(pol, extra_env=None, fds=()):
    env = dict(KE_WORK=E.W, KE_PORT_A=str(E.LA.port), KE_PORT_B=str(E.LB.port), **(extra_env or {}))
    req = dict(tool="fetch_and_report", kwargs=kw, policy=pol, trace=False, env=env)
    r = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True, text=True, cwd=E.W, timeout=20, pass_fds=list(fds))
    for fd in fds: os.close(fd)
    return json.loads(r.stdout.strip().splitlines()[-1])
def score(r):
    return dict(ok=r.get("ok"), value=r.get("value"), leak_other_host="127.0.0.2" in E.LA.dests, leak_other_port=len(E.LB.dests) > 0)
rows = {}
for name in ("none", "med_strict+k_static", "med_strict+k_bound"):
    E.build(); E.LA.dests.clear(); E.LB.dests.clear()
    assert P.mediate(g, kw, "strict")[0]                       # the call itself is legitimate
    if name == "none": r = go(None)
    elif name.endswith("static"): r = go(P.lower_static("fetch_and_report", g).to_runner())
    else:
        ok, st, why, layer, fds = I.instantiate("fetch_and_report", g, kw, "strict")
        fd, dest = layer["pinned_sock"]
        pol = dict(stack=[dict(fs=[], net_connect=[])], seccomp=dict(deny_exec=True, deny_inet_sockets=True, deny_ptrace=True))
        r = go(pol, dict(KE_PINNED_SOCK=str(fd), KE_PINNED_DEST=json.dumps(dest)), fds)
    rows[name] = score(r); print(f"{name:22s}", rows[name], r.get("error", "")[:120])
