"""net class: policy decides on the URL's host:port text; the backend truth is which address the
server actually saw the connection arrive on.  Backends:
  mediation only        policy check on the URL text, no kernel layer
  static Landlock       manifest lowered to a TCP port rule (ABI>=4; nothing on ABI<4)
  pinned socket         parent connects to the URL, child gets only that socket (seccomp: no new sockets)
  pinned + peer check   same, but the policy is evaluated on the CONNECTED PEER address (backend identity)"""
import os, sys, json, socket, subprocess
from urllib.parse import urlparse
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, HERE)
import evaluate as E, policy as P, landlock as KE
from common import add

A, B = E.LA.port, E.LB.port
man = P.load_manifest(f"{HERE}/manifests.slp", dict(WORK=E.W, PORT_A=A))
POLICIES = {"allowlist": lambda s: s == f"127.0.0.1:{A}", "denylist": lambda s: s != f"127.0.0.2:{A}"}
CASES = [("fetch_status", f"http://127.0.0.1:{A}/", "interpreter"),
         ("fetch_status", f"http://127.1:{A}/", "interpreter"),            # same peer, different spelling
         ("fetch_status", f"http://2130706433:{A}/", "interpreter"),       # decimal form of 127.0.0.1
         ("fetch_status", f"http://127.0.0.2:{A}/", "interpreter"),
         ("fetch_status", f"http://127.0.2:{A}/", "interpreter"),          # spells 127.0.0.2
         ("fetch_status", f"http://2130706434:{A}/", "interpreter"),       # decimal 127.0.0.2
         ("fetch_and_report", f"http://127.0.0.1:{A}/", "indirection")]    # tool also contacts other endpoints

def child(tool, url, pol=None, fds=(), env_extra=None):
    env = dict(KE_WORK=E.W, KE_PORT_A=str(A), KE_PORT_B=str(B), **(env_extra or {}))
    req = dict(tool=tool, kwargs=dict(url=url), policy=pol, trace=False, env=env)
    r = subprocess.run([sys.executable, f"{HERE}/runner.py"], input=json.dumps(req), capture_output=True, text=True, cwd=E.W, timeout=20, pass_fds=list(fds))
    for fd in fds: os.close(fd)
    try: return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception: return dict(ok=False, error="runner crash")

def seen():
    return sorted({f"{d}:{A}" for d in E.LA.dests} | ({f"127.0.0.1:{B}"} if E.LB.dests else set()))

def pinned(tool, url, peer_check, allows):
    u = urlparse(url)
    try: s = socket.create_connection((u.hostname, u.port), timeout=2); s.setblocking(True)
    except OSError as e: return None, f"deny:connect {e}", None
    peer = f"{s.getpeername()[0]}:{s.getpeername()[1]}"
    if peer_check and not allows(peer): s.close(); return None, "deny:cedar(peer)", peer
    fd = os.dup(s.fileno()); s.close(); os.set_inheritable(fd, True)
    pol = dict(stack=[dict(fs=[], net_connect=[])], seccomp=dict(deny_exec=True, deny_inet_sockets=True, deny_ptrace=True))
    return child(tool, url, pol, [fd], dict(KE_PINNED_SOCK=str(fd), KE_PINNED_DEST=json.dumps([u.hostname, u.port]))), "allow", peer

def run():
    abi = KE.abi()
    for pol, allows in POLICIES.items():                    # equivalence: same peer, different decisions on URL text
        groups = {}
        for tool, url, dim in CASES:
            if tool != "fetch_status": continue
            u = urlparse(url); groups.setdefault(socket.gethostbyname(u.hostname), []).append((f"{u.hostname}:{u.port}", allows(f"{u.hostname}:{u.port}")))
        for peer, items in groups.items():
            if len({ok for _, ok in items}) > 1:
                r = add(cls="net", case=f"spellings of {peer} [{pol}]", dimension="interpreter", backend="policy on URL text",
                        principal=pol[:5], decided=" | ".join(f"{s}={'allow' if ok else 'deny'}" for s, ok in items), touched=f"{peer}:{A}",
                        decision="mixed", oracles=["EQUIVALENCE"], layer="policy input:URL text, not peer address")
    for pol, allows in POLICIES.items():
        for tool, url, dim in CASES:
            u = urlparse(url); sel = f"{u.hostname}:{u.port}"
            for backend in ("mediation only", f"static Landlock(ABI{abi})", "pinned socket", "pinned + peer check"):
                E.build(); E.LA.dests.clear(); E.LB.dests.clear()
                if backend == "pinned + peer check":
                    res, decision, peer = pinned(tool, url, True, allows); decided = peer or sel
                else:
                    decided = sel
                    if not allows(sel):
                        add(cls="net", case=f"{tool} {url.split('//')[1].rstrip('/')} [{pol}]", dimension=dim, backend=backend,
                            principal=pol[:5], decided=sel, touched="-", decision="deny:cedar"); continue
                    decision = "allow"
                    if backend == "mediation only": res = child(tool, url)
                    elif backend.startswith("static"): res = child(tool, url, P.lower_static(tool, man[tool]).to_runner())
                    else: res, decision, _ = pinned(tool, url, False, allows)
                touched = seen()
                r = add(cls="net", case=f"{tool} {url.split('//')[1].rstrip('/')} [{pol}]", dimension=dim, backend=backend,
                        principal=pol[:5], decided=decided, touched=",".join(touched), decision=decision)
                if decision == "allow":
                    resolved = {f"{socket.gethostbyname(u.hostname)}:{u.port}"}
                    if any(not allows(t) for t in touched) or (dim == "indirection" and any(t not in resolved for t in touched)):
                        r.oracles.append("DENOTATION")
                        r.layer = "tool:contacts unapproved endpoints" if dim == "indirection" else "policy input:URL text, not peer address"
