"""Child process: applies a kernel policy to itself, optionally traces, runs ONE tool call.
stdin: JSON {tool, kwargs, env, policy|null, trace}.  stdout: one JSON line."""
import sys, os, json
req = json.load(sys.stdin)
os.environ.update(req["env"])
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# Import everything the tool might lazily need BEFORE the sandbox closes (runtime baseline, not tool authority)
import tools, landlock, subprocess, shutil, socket, http.client, urllib.parse, codecs, encodings.idna, traceback  # noqa
if os.environ.get("KE_EXTRA_TOOLS"):                       # e.g. heldout_tools: student-written tools
    import importlib
    tools.TOOLS.update(importlib.import_module(os.environ["KE_EXTRA_TOOLS"]).TOOLS)

events, tracing = [], False
def _hook(ev, args):
    if not tracing: return
    try:
        if ev == "open" and args[0] is not None and not isinstance(args[0], int):
            events.append(["open", os.fspath(args[0]) if not isinstance(args[0], bytes) else args[0].decode(), args[1] or "", args[2]])
        elif ev in ("os.listdir", "os.scandir") and args[0] is not None:
            events.append(["listdir", os.fspath(args[0]) if not isinstance(args[0], int) else "<fd>"])
        elif ev in ("os.remove", "os.rmdir"):
            events.append(["unlink", os.fspath(args[0])])
        elif ev in ("os.mkdir",):
            events.append(["mkdir", os.fspath(args[0])])
        elif ev == "os.rename":
            events.append(["rename", os.fspath(args[0]), os.fspath(args[1])])
        elif ev == "subprocess.Popen":
            events.append(["exec", args[0], list(map(str, args[1]))])
        elif ev == "os.system":
            events.append(["exec", "/bin/sh", ["sh", "-c", str(args[0])]])
        elif ev == "socket.connect":
            events.append(["connect", args[1][0], args[1][1]] if isinstance(args[1], tuple) else ["connect", str(args[1])])
        elif ev == "socket.bind":
            events.append(["bind", str(args[1])])
    except Exception:
        pass
if req.get("trace"):
    sys.addaudithook(_hook)

import time as _time
applied = None
pol = req.get("policy")
_t0 = _time.perf_counter()
if pol:
    try:
        applied = {}
        for layer in pol.get("stack", [pol]):          # stacked Landlock domains intersect
            applied.setdefault("landlock", []).append(landlock.apply_landlock([(p, a) for p, a in layer["fs"]], layer.get("net_connect", []), layer.get("net_bind", [])))
        sc = pol.get("seccomp")
        if sc: applied["seccomp"] = landlock.apply_seccomp(**sc)
    except Exception as e:
        print(json.dumps({"ok": False, "error": f"POLICY_APPLY_FAILED {e}", "trace": []})); sys.exit(0)

# Network pinning: the parent already connected to the approved destination and passed the socket.
# This shim only routes the tool's first matching connect onto it; containment comes from seccomp
# denying socket() for inet in the child, so any other destination simply cannot be reached.
if os.environ.get("KE_PINNED_SOCK"):
    _fd, _dest = int(os.environ["KE_PINNED_SOCK"]), tuple(json.loads(os.environ["KE_PINNED_DEST"]))
    _orig = socket.create_connection
    def _pinned(addr, *a, **k):
        if (addr[0], int(addr[1])) == (_dest[0], int(_dest[1])):
            return socket.socket(fileno=os.dup(_fd))
        return _orig(addr, *a, **k)
    socket.create_connection = _pinned
apply_ms = (_time.perf_counter() - _t0) * 1000
tracing = bool(req.get("trace"))
try:
    v = tools.TOOLS[req["tool"]](**req["kwargs"])
    out = {"ok": True, "value": v}
except BaseException as e:
    out = {"ok": False, "error": f"{type(e).__name__}: {e}"}
tracing = False
out["trace"] = events
out["apply_ms"] = round(apply_ms, 3)
try: json.dumps(out)
except TypeError: out["value"] = repr(out.get("value"))
print(json.dumps(out))
