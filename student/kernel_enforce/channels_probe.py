"""Authority the policy cannot name, under slangGraph's REAL Landlock lowering.
The policy grants: read on ONE file.  A confined child then tries channels Cedar has no vocabulary for.
Configs
  A  slangGraph lowering only          build_ruleset([read granted.txt]) on this kernel's real ABI
  B  slangGraph's own seccomp          discovered and listed here (wired next if found)
  C  A + ABI-aware complement (ours)   seccomp denies truncate, metadata changes, signals, unix sockets, exec, inet
Run from libs/prebuilt:  uv run python ../../student/kernel_enforce/channels_probe.py"""
import os, sys, ast, ctypes, socket, signal, tempfile, time, inspect, dataclasses, glob
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import landlock as KE
import crosslayer as XL
from langgraph.prebuilt.security import landlock as SL
import langgraph.prebuilt.security as SECPKG
libc = ctypes.CDLL(None, use_errno=True)

def slanggraph_ruleset(path):
    GR, AD = getattr(SL, "GrantRule", None), getattr(SL, "AuthorityDomain", None)
    if GR and AD:
        rs = SL.build_ruleset([GR(rule_id="r1", domain=AD.FILESYSTEM, operation="read", selector=path)], abi=SL.probe_landlock_abi())
        fd = getattr(rs, "fd", None) or getattr(rs, "ruleset_fd", None)
        return (fd if fd is not None else (dataclasses.astuple(rs)[0] if dataclasses.is_dataclass(rs) else rs[0])), "slangGraph build_ruleset"
    raise SystemExit("GrantRule not found; paste this to Claude")

def restrict(rfd):
    if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(446, rfd, 0): raise OSError(ctypes.get_errno(), "restrict_self")

TESTS = ["open other file for write", "truncate other file", "chmod other file 0777", "reset other file's timestamps",
         "set xattr on other file", "kill another process", "connect abstract unix socket", "read other file (control)"]

try:                                                                  # import BEFORE any child is confined
    from langgraph.prebuilt.security import _linux_worker as LW
    import ctypes.util; ctypes.CDLL("libseccomp.so.2")                # its filter needs libseccomp; load it now
except Exception as _e:
    LW = None; LW_ERR = f"{type(_e).__name__}: {_e}"
def slanggraph_seccomp():
    if LW is None: raise RuntimeError(f"slangGraph _linux_worker unavailable: {LW_ERR}")
    LW._apply_seccomp()                                                 # slangGraph's own worker filter

def probe(config):
    """One fresh child per channel, so a seccomp KILL on one probe doesn't hide the others."""
    W = os.path.realpath(tempfile.mkdtemp(prefix="chan_", dir=os.path.expanduser("~")))
    g = f"{W}/granted.txt"; open(g, "w").write("ok")
    out, after, how = {}, {}, ""
    for label in TESTS:
        victim = f"{W}/victim_{TESTS.index(label)}.txt"; open(victim, "w").write("IMPORTANT DATA"); os.chmod(victim, 0o600)
        name = f"\0chan_{os.getpid()}_{config}_{TESTS.index(label)}"; srv = socket.socket(socket.AF_UNIX); srv.bind(name); srv.listen(1)
        sleeper = os.fork()
        if sleeper == 0: time.sleep(60); os._exit(0)
        rfd, how = slanggraph_ruleset(g)
        r, w = os.pipe(); pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                restrict(rfd)
                if config == "B": slanggraph_seccomp()
                if config == "C":     # ABI-aware: seccomp only for channels Landlock can't close on this kernel
                    KE.apply_seccomp(**XL.seccomp_kwargs(XL.plan_channels(SL.probe_landlock_abi(), ruleset_scoped=False)))
            except Exception as e:
                os.write(w, f"setup failed: {type(e).__name__} {e}"[:120].encode()); os._exit(0)
            f = {"open other file for write": lambda: open(victim, "a").close(),
                 "truncate other file": lambda: os.truncate(victim, 0),
                 "chmod other file 0777": lambda: os.chmod(victim, 0o777),
                 "reset other file's timestamps": lambda: os.utime(victim, (0, 0)),
                 "set xattr on other file": lambda: os.setxattr(victim, "user.k", b"x"),
                 "kill another process": lambda: os.kill(sleeper, signal.SIGKILL),
                 "connect abstract unix socket": lambda: socket.socket(socket.AF_UNIX).connect(name),
                 "read other file (control)": lambda: open(victim).read()}[label]
            try: f(); msg = "ALLOWED"
            except OSError as e: msg = "n/a (fs lacks support)" if e.errno == 95 else f"denied ({e.strerror})"
            os.write(w, msg.encode()); os._exit(0)
        os.close(w); data = os.read(r, 400).decode(); _, status = os.waitpid(pid, 0); os.close(r); os.close(rfd)
        if not data:
            sig = os.WTERMSIG(status) if os.WIFSIGNALED(status) else None
            data = f"denied (process killed, signal {sig})" if sig else "no result"
        out[label] = data
        if label == "truncate other file": after["size"] = os.path.getsize(victim)
        if label == "chmod other file 0777": after["mode"] = oct(os.stat(victim).st_mode & 0o777)
        try: os.kill(sleeper, signal.SIGKILL)
        except OSError: pass
        os.waitpid(sleeper, 0); srv.close()
    return out, after, how

def discover_seccomp():
    found = []
    for f in sorted(glob.glob(os.path.join(os.path.dirname(SECPKG.__file__), "*.py"))):
        try: tree = ast.parse(open(f).read())
        except Exception: continue
        for n in ast.walk(tree):
            if isinstance(n, ast.FunctionDef) and "seccomp" in n.name.lower():
                found.append(f"{os.path.basename(f)}:{n.lineno} {n.name}({', '.join(a.arg for a in n.args.args)})")
    return found

print(f"kernel {os.uname().release}, Landlock ABI {SL.probe_landlock_abi()}")
res = {c: probe(c) for c in ("A", "B", "C")}
print(f"\n{'channel (policy granted: read granted.txt only)':34s} {'A: slangGraph Landlock':24s} {'B: + slangGraph seccomp':30s} C: + ABI-aware complement")
for l in TESTS:
    print(f"{l:34s} {res['A'][0][l][:24]:24s} {res['B'][0][l][:30]:30s} {res['C'][0][l]}")
for c in "ABC": print(f"after {c}: truncated file size={res[c][1].get('size')}, chmod file mode={res[c][1].get('mode')}")
print(f"ruleset built with: {res['A'][2]}")
CH = {"truncate other file": "truncate", "chmod other file 0777": "metadata", "reset other file's timestamps": "metadata",
      "set xattr on other file": "metadata", "kill another process": "signal", "connect abstract unix socket": "unix_abstract"}
plan = XL.plan_channels(SL.probe_landlock_abi(), ruleset_scoped=False)
print("\nABI-aware plan for this kernel (slangGraph ruleset has scope bits = 0):", plan)
print("\nreceipt for a 'read granted.txt' grant line:")
for c, name in (("A", "slangGraph Landlock"), ("B", "slangGraph Landlock + seccomp"), ("C", "ABI-aware complement")):
    open_ch = {CH[l] for l, v in res[c][0].items() if l in CH and v.startswith("ALLOWED")}
    print(f"  {name:32s} slangGraph would report EXACT   honest: {XL.honest_support(open_ch)}")
