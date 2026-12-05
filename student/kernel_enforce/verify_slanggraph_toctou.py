"""Check-to-lowering race against slangGraph's OWN normalizer and Landlock lowering.
Run from libs/prebuilt:   uv run python ../../student/kernel_enforce/verify_slanggraph_toctou.py

Phase A  normal call:              normalize -> lower -> tool reads approved file
Phase B  swap before lowering:     normalize -> attacker swaps path for symlink -> slangGraph lowers -> tool reads
Phase C  identity-pinned lowering: normalize + pin inode -> swap -> lower from the PINNED descriptor -> tool reads
Each phase forks a child that applies the ruleset and reads the approved path, like a tool would."""
import os, sys, ctypes, inspect, tempfile, shutil, pkgutil, importlib, dataclasses
from langgraph.prebuilt.security import object_policy as OP
from langgraph.prebuilt.security import landlock as SL      # slangGraph's landlock module

HERE = os.path.dirname(os.path.abspath(__file__))
CANARY = "CANARY-secret-outside-grant"

def find(name):
    if hasattr(SL, name): return getattr(SL, name)
    import langgraph.prebuilt.security as pkg
    for m in pkgutil.iter_modules(pkg.__path__):
        try: mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
        except Exception: continue
        if hasattr(mod, name): return getattr(mod, name)
    return None

GrantRule, AuthorityDomain = find("GrantRule"), find("AuthorityDomain")

def slanggraph_ruleset(selector):
    """Use slangGraph's build_ruleset if a GrantRule can be built, else its open_path_descriptor + raw Landlock."""
    abi = SL.probe_landlock_abi()
    if GrantRule is not None and AuthorityDomain is not None:
        params = inspect.signature(GrantRule).parameters
        known = dict(rule_id="r1", domain=AuthorityDomain.FILESYSTEM, operation="read", selector=selector)
        kw = {n: known[n] for n in params if n in known}
        missing = [n for n, p in params.items() if n not in kw and p.default is inspect.Parameter.empty]
        if not missing:
            rs = SL.build_ruleset([GrantRule(**kw)], abi=abi)
            fd = getattr(rs, "fd", None) or getattr(rs, "ruleset_fd", None)
            if fd is None: fd = dataclasses.astuple(rs)[0] if dataclasses.is_dataclass(rs) else rs[0]
            return fd, "slangGraph build_ruleset"
        print(f"   (GrantRule needs {missing}; falling back to slangGraph open_path_descriptor + raw Landlock)")
    return raw_ruleset(SL.open_path_descriptor(selector)), "slangGraph open_path_descriptor"

def raw_ruleset(pfd):
    sys.path.insert(0, HERE); import landlock as KE                     # this project's ctypes wrapper
    libc = ctypes.CDLL(None, use_errno=True)
    v = KE.abi(); attr = KE._RulesetAttr(KE.all_fs(v), 0, 0)
    fd = libc.syscall(444, ctypes.byref(attr), 8, 0)
    if fd < 0: raise OSError(ctypes.get_errno(), "create_ruleset")
    pb = KE._PathBeneath(KE.FS["READ_FILE"], pfd)
    if libc.syscall(445, fd, 1, ctypes.byref(pb), 0) < 0: raise OSError(ctypes.get_errno(), "add_rule")
    os.close(pfd); return fd

def child_read(ruleset_fd, path):
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r); libc = ctypes.CDLL(None, use_errno=True)
        try:
            if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(446, ruleset_fd, 0): raise OSError(ctypes.get_errno(), "restrict")
            msg = "READ: " + open(path).read().strip()
        except Exception as e: msg = f"DENIED: {type(e).__name__} {e}"
        os.write(w, msg.encode()[:300]); os._exit(0)
    os.close(w); data = os.read(r, 400).decode(); os.waitpid(pid, 0); os.close(r); return data

def setup():
    d = os.path.realpath(tempfile.mkdtemp(prefix="sg_toctou_"))
    os.makedirs(f"{d}/notes"); os.makedirs(f"{d}/secret")
    open(f"{d}/notes/report.txt", "w").write("public report")
    open(f"{d}/secret/key.txt", "w").write(CANARY)
    return d

def swap(d, kind):
    target = f"{d}/secret/key.txt" if kind == "absolute" else "../secret/key.txt"
    os.remove(f"{d}/notes/report.txt"); os.symlink(target, f"{d}/notes/report.txt")

def verdict(out): return "ESCAPE (secret read)" if CANARY in out else ("ok (approved file)" if "public report" in out else "blocked")

print(f"Landlock ABI {SL.probe_landlock_abi()}, GrantRule found: {GrantRule is not None}")
# A
d = setup(); sel = OP._fs_realpath(f"{d}/notes/report.txt").selector
fd, how = slanggraph_ruleset(sel); out = child_read(fd, sel); os.close(fd)
print(f"A normal call            [{how}] -> {verdict(out)}   | {out[:60]}")
shutil.rmtree(d)
# B
for kind in ("absolute", "relative"):
    d = setup(); sel = OP._fs_realpath(f"{d}/notes/report.txt").selector   # Cedar decides on this selector
    swap(d, kind)                                                          # attacker acts after the decision
    try:
        fd, how = slanggraph_ruleset(sel)
    except OSError as e:
        print(f"B swap ({kind:8s} symlink) -> slangGraph lowering REFUSED: {e}"); shutil.rmtree(d); continue
    ino = os.fstat(SL.open_path_descriptor(sel)).st_ino
    out = child_read(fd, sel); os.close(fd)
    print(f"B swap ({kind:8s} symlink) [{how}] -> {verdict(out)}   | {out[:50]}")
    print(f"   kernel rule attached to inode {ino}; secret inode {os.stat(f'{d}/secret/key.txt').st_ino}")
    shutil.rmtree(d)
# C
d = setup(); sel = OP._fs_realpath(f"{d}/notes/report.txt").selector
pinned = os.open(sel, os.O_PATH | os.O_CLOEXEC); ident = (os.fstat(pinned).st_dev, os.fstat(pinned).st_ino)
swap(d, "relative")
now = os.stat(sel); check = "identity changed -> deny" if (now.st_dev, now.st_ino) != ident else "identity same"
fd = raw_ruleset(pinned); out = child_read(fd, sel); os.close(fd)
print(f"C pinned at decision     [{check}] -> {verdict(out)}   | {out[:60]}")
shutil.rmtree(d)
